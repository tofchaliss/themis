package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// RedHatAdvisorySourceName is the source name Red Hat's security advisories are stored under
// in the PSIRT world index. It is the vendor; the record's own id is the advisory id.
const RedHatAdvisorySourceName = "redhat"

const (
	// redhatAdvisoryPageSize is how many advisories one request asks for. A day holds far
	// fewer; the read still pages until a short page, so a busy day drops nothing.
	redhatAdvisoryPageSize = 1000
	// redhatAdvisoryMaxPages bounds one slice. A slice that needs more is an answer nobody
	// expects, and it is an error rather than a silent cut.
	redhatAdvisoryMaxPages = 50
	// redhatAdvisoryMaxBody bounds one answer.
	redhatAdvisoryMaxBody = 64 << 20
	redhatDateLayout      = "2006-01-02"
)

// RedHatAdvisorySource reads Red Hat's public list of security advisories as a source of world
// records for the PSIRT ingest worker (EDR-PSIRT-02 D3 item 9, step I7). One advisory is ONE
// record, however many CVEs it names: the record's id is the advisory id and the CVEs are its
// content, so the index holds one record with one link per CVE and never a copy per CVE.
//
// The list (the Security Data API's `csaf.json`) is slim, which is all a source record is: the
// advisory id, the day it was released, the vendor's severity word, the CVEs it names and the
// packages it shipped. It states no score, no text and no change date.
//
// It is NOT the card path. Nothing it returns is folded onto a Faultline, and the per-CVE Red
// Hat feed (RedHatClient) stays what tells the engine which build fixes what.
type RedHatAdvisorySource struct {
	baseURL string
	http    *http.Client
}

// NewRedHatAdvisorySource builds the source over the Security Data API's base URL ("" → the
// public one) and an HTTP client (nil → http.DefaultClient).
func NewRedHatAdvisorySource(baseURL string, httpClient *http.Client) *RedHatAdvisorySource {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultRedHatBaseURL
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &RedHatAdvisorySource{baseURL: strings.TrimRight(baseURL, "/"), http: httpClient}
}

var _ app.WorldSource = (*RedHatAdvisorySource)(nil)

// redhatAdvisoryRow is one row of the list.
type redhatAdvisoryRow struct {
	ID               string   `json:"RHSA"`
	Severity         string   `json:"severity"`
	ReleasedOn       string   `json:"released_on"`
	CVEs             []string `json:"CVEs"`
	ReleasedPackages []string `json:"released_packages"`
}

// Page reads the advisories released in [from, to), all of them in one page: a slice is a day
// and holds tens of rows, so startIndex is not used. The list is asked by date, a day wider on
// each side than the slice, and the rows are cut to the slice here by their own release time,
// so it does not matter whether the list reads its bounds as inclusive. The list is paged
// until a page brings no row not seen before: that ends on an empty page, and it also ends
// when the list ignores the page number, whatever page size it really serves. The shape
// (the fields, the release time with its zone, builds as name-epoch:version-release.arch, and
// that the date bounds and the page number are honoured) was confirmed against the live list
// on 2026-12-07 (EDR-PSIRT-02 section 17.6). A row with no
// id or no readable release time counts toward the total and gives no statement.
//
// The list cannot be walked by change date, so the worker runs this source without a changes
// walk (app.PSIRTIngestService.WithoutChangesWalk) and that walk is refused here.
func (s *RedHatAdvisorySource) Page(ctx context.Context, walk app.IngestWalk, from, to time.Time, _ int) (app.WorldPage, error) {
	if walk != app.WalkPublished {
		return app.WorldPage{}, fmt.Errorf("redhat advisories: the list has no %s walk", walk)
	}
	seen := map[string]struct{}{}
	var statements []domain.SourceStatement
	total := 0
	for page := 1; ; page++ {
		if page > redhatAdvisoryMaxPages {
			return app.WorldPage{}, fmt.Errorf("redhat advisories: more than %d pages for one slice", redhatAdvisoryMaxPages)
		}
		rows, err := s.list(ctx, from, to, page)
		if err != nil {
			return app.WorldPage{}, err
		}
		fresh := 0
		for _, row := range rows {
			key := row.ID + "\x1f" + row.ReleasedOn
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			fresh++
			st, released, ok := redhatAdvisoryStatement(row)
			// A row with no release time cannot be placed in any slice: it is counted in
			// the slice that read it, so the total says a row was there.
			if !released.IsZero() && (released.Before(from) || !released.Before(to)) {
				continue
			}
			total++
			if ok {
				statements = append(statements, st)
			}
		}
		if fresh == 0 {
			break
		}
	}
	sort.Slice(statements, func(i, j int) bool { return statements[i].SourceID < statements[j].SourceID })
	return app.WorldPage{Statements: statements, Total: total, Next: total}, nil
}

// list reads one page of the list around the slice.
func (s *RedHatAdvisorySource) list(ctx context.Context, from, to time.Time, page int) ([]redhatAdvisoryRow, error) {
	q := url.Values{}
	q.Set("after", from.UTC().AddDate(0, 0, -1).Format(redhatDateLayout))
	q.Set("before", to.UTC().AddDate(0, 0, 1).Format(redhatDateLayout))
	q.Set("per_page", strconv.Itoa(redhatAdvisoryPageSize))
	// The first page is asked without a page number, so it is the list's own first page
	// whatever number the list gives it.
	if page > 1 {
		q.Set("page", strconv.Itoa(page))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"/csaf.json?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("redhat advisories: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("redhat advisories: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, redhatAdvisoryMaxBody))
	if err != nil {
		return nil, fmt.Errorf("redhat advisories: %w", err)
	}
	var rows []redhatAdvisoryRow
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("redhat advisories: the list is not a list of advisories: %w", err)
	}
	return rows, nil
}

// redhatAdvisoryStatement is the slim, source-stated content of one advisory: its id, the day
// it was released, the vendor's severity word, the CVE ids it names and the packages it
// shipped, each as "redhat:<package name>". released is zero when the row states no readable
// release time; ok is false when the row is not a record (no id, or no release time).
//
// What is deliberately not said: no score (the list has none, and the word is not turned into
// one), no change date, and no package identity. The list names builds, not purls, and an
// identity made up here would put the tie on a rung the source did not earn (D4): a name is
// what the vendor stated, so a name match is what it can make.
func redhatAdvisoryStatement(row redhatAdvisoryRow) (st domain.SourceStatement, released time.Time, ok bool) {
	published := domain.CanonicalTime(redhatReleased(row.ReleasedOn))
	if !published.Ordered {
		return domain.SourceStatement{}, time.Time{}, false
	}
	id := strings.ToUpper(strings.TrimSpace(row.ID))
	if id == "" {
		return domain.SourceStatement{}, published.Instant, false
	}
	var cves, affected []string
	for _, c := range row.CVEs {
		if cve, err := value.NewCVEID(c); err == nil {
			cves = append(cves, cve.String())
		}
	}
	for _, p := range row.ReleasedPackages {
		if name := value.RPMPackageName(p); name != "" {
			affected = append(affected, RedHatAdvisorySourceName+":"+strings.ToLower(name))
		}
	}
	// The source and the id are there, which is all NewSourceStatement asks for.
	st, _ = domain.NewSourceStatement(domain.SourceStatement{
		Source: RedHatAdvisorySourceName, SourceID: id, CVEs: cves, Published: published,
		Status: domain.SourceStatusPublished, Severity: row.Severity, Affected: affected,
	})
	return st, published.Instant, true
}

// redhatDayOnly matches a release time written as a bare day.
var redhatDayOnly = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// redhatReleased spells the list's release time as RFC 3339. The list writes a full time with
// its zone, and that is passed through untouched. Two other spellings are read rather than
// lost, because a row with no readable time is not a record: a time with no zone is UTC (as
// everywhere in the Security Data API), and a bare day is that day's first second.
func redhatReleased(raw string) string {
	s := strings.TrimSpace(raw)
	if redhatDayOnly.MatchString(s) {
		return s + "T00:00:00Z"
	}
	return nvdZoned(s)
}
