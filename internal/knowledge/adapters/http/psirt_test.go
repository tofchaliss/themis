package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	knhttp "github.com/themis-project/themis/internal/knowledge/adapters/http"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// psirtEstate is an estate of one product with two releases; only r1 has an SBOM.
type psirtEstate struct{}

func (psirtEstate) ReleaseProducts(context.Context) (map[string]app.ProductRef, error) {
	return map[string]app.ProductRef{"r1": {ID: "p1", Name: "product-a"}, "r2": {ID: "p1", Name: "product-a"}}, nil
}

type psirtSBOMs struct{}

func (psirtSBOMs) SBOMForRelease(_ context.Context, releaseID string) (string, bool, error) {
	return "e1", releaseID == "r1", nil
}

type psirtInv struct{}

func (psirtInv) GetInventory(context.Context, string) (app.Inventory, error) {
	return app.Inventory{Components: []app.InventoryComponent{{Name: "libfoo"}}}, nil
}

// psirtMem is Knowledge's own store as the matching, the alias list and the alert see it
// (EDR-PSIRT-02 I3), in memory.
type psirtMem struct {
	lines   []app.IndexLineNames
	aliases []domain.Alias
	rows    []domain.Association
	err     error
}

func (m *psirtMem) IndexNames(context.Context) ([]app.IndexLineNames, error) { return m.lines, m.err }

func (m *psirtMem) IndexEngineTies(context.Context) ([]app.EngineTie, error) { return nil, nil }

// AssociatedSince answers every CVE with a tie in force first found at or after since.
func (m *psirtMem) AssociatedSince(_ context.Context, since time.Time) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, a := range m.rows {
		if a.Active() && !a.FirstAssociatedAt.Before(since) && !seen[a.Key.CVE] {
			seen[a.Key.CVE] = true
			out = append(out, a.Key.CVE)
		}
	}
	return out, m.err
}

func (m *psirtMem) AliasesInForce(ctx context.Context) ([]domain.Alias, error) {
	return m.Aliases(ctx, false)
}

func (m *psirtMem) Associations(context.Context) ([]domain.Association, error) {
	return append([]domain.Association(nil), m.rows...), nil
}

func (m *psirtMem) ActiveAssociations(context.Context, []string) ([]domain.Association, error) {
	var out []domain.Association
	for _, a := range m.rows {
		if a.Active() {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *psirtMem) ApplyAssociationChanges(_ context.Context, changes []domain.AssociationChange) error {
	for _, c := range changes {
		if c.Kind == domain.ChangeCreate {
			c.Association.ID = int64(len(m.rows) + 1)
			m.rows = append(m.rows, c.Association)
			continue
		}
		m.rows[c.Association.ID-1] = c.Association
	}
	return nil
}

func (m *psirtMem) SetAlias(_ context.Context, a domain.Alias) (domain.Alias, error) {
	if m.err != nil {
		return domain.Alias{}, m.err
	}
	for i := range m.aliases {
		if m.aliases[i].Pair == a.Pair && m.aliases[i].InForce() {
			m.aliases[i].EndedAt, m.aliases[i].EndedBy, m.aliases[i].EndCause = a.SetAt, a.ActorID, domain.AliasEndSuperseded
		}
	}
	a.ID = int64(len(m.aliases) + 1)
	m.aliases = append(m.aliases, a)
	return a, nil
}

func (m *psirtMem) Aliases(_ context.Context, includeEnded bool) ([]domain.Alias, error) {
	var out []domain.Alias
	for _, a := range m.aliases {
		if includeEnded || a.InForce() {
			out = append(out, a)
		}
	}
	return out, m.err
}

// libfooLines is an index that says CVE-2026-1 affects "libfoo", which the estate ships.
func libfooLines() []app.IndexLineNames {
	return []app.IndexLineNames{{CVE: "CVE-2026-1", Affected: []string{"acme:libfoo"}}}
}

// fakeWorldIndex is the stored world index, served from a fakePublishedSrc's rows as NVD
// source records (EDR-PSIRT-02 I1). It counts reads on the same counter and fails the same way.
type fakeWorldIndex struct {
	src         *fakePublishedSrc
	checkpoints []app.IngestCheckpoint
	health      []app.IngestHealth
	enrich      app.EnrichCounts
	// carded and exploited are what the cards say; waiting marks the records that still wait
	// for their second source.
	carded    map[string]struct{}
	exploited map[string]struct{}
	waiting   map[string]bool
	// advisories are records that only name their CVEs, as a vendor's advisory does.
	advisories []app.WorldRecord
}

func (f fakeWorldIndex) EnrichCounts(context.Context) (app.EnrichCounts, error) {
	return f.enrich, nil
}

func (f fakeWorldIndex) WorldRecordsPublishedSince(context.Context, time.Time) ([]app.WorldRecord, error) {
	return f.records()
}

func (f fakeWorldIndex) WorldRecordsModifiedSince(context.Context, time.Time) ([]app.WorldRecord, error) {
	return f.records()
}

func (f fakeWorldIndex) WorldRecordsOf(_ context.Context, cves []string) ([]app.WorldRecord, error) {
	all, err := f.records()
	var out []app.WorldRecord
	for _, r := range all {
		for _, c := range cves {
			if r.CVE == c {
				out = append(out, r)
			}
		}
	}
	return out, err
}

func (f fakeWorldIndex) KnownExploitedCVEs(context.Context, []string) (map[string]struct{}, error) {
	return f.exploited, nil
}

func (f fakeWorldIndex) records() ([]app.WorldRecord, error) {
	f.src.calls++
	if f.src.err != nil {
		return nil, f.src.err
	}
	seen := time.Unix(1_700_000_500, 0).UTC()
	var out []app.WorldRecord
	for _, r := range f.src.rows {
		refs := append([]string(nil), r.AffectedRefs...)
		for _, name := range r.Affected {
			refs = append(refs, ":"+name)
		}
		modified := ""
		if !r.Modified.IsZero() {
			modified = r.Modified.Format(time.RFC3339Nano)
		}
		st, err := domain.NewSourceStatement(domain.SourceStatement{
			Source: "nvd", SourceID: r.CVE, CVEs: []string{r.CVE}, Summary: r.Summary, Score: r.Score, Severity: r.Severity,
			Published: domain.CanonicalTime(r.Published.Format(time.RFC3339Nano)), Modified: domain.CanonicalTime(modified),
			CWEs: r.Weaknesses, Affected: refs,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, app.WorldRecord{CVE: r.CVE, Statement: st, FirstSeenAt: seen, LastSeenAt: seen, FirstNamedBy: "nvd", FirstNamedAt: seen,
			Waiting: f.waiting[r.CVE]})
	}
	return append(out, f.advisories...), nil
}

func (f fakeWorldIndex) CardedCVEs(context.Context, []string) (map[string]struct{}, error) {
	if f.carded == nil {
		return map[string]struct{}{}, nil
	}
	return f.carded, nil
}

func (f fakeWorldIndex) IngestCheckpoints(context.Context) ([]app.IngestCheckpoint, error) {
	return f.checkpoints, nil
}

func (f fakeWorldIndex) IngestHealthRows(context.Context) ([]app.IngestHealth, error) {
	return f.health, nil
}

// psirtFromIndex wires the alert over a stored index and the ties one matching pass stored.
func psirtFromIndex(index app.WorldIndexStore, fed bool) *app.PSIRTService {
	svc, _, _ := psirtWithMatching(index, fed)
	return svc
}

// psirtWithMatching is psirtFromIndex with the matching and its store handed out too.
func psirtWithMatching(index app.WorldIndexStore, fed bool) (*app.PSIRTService, *app.CandidateService, *psirtMem) {
	mem := &psirtMem{lines: libfooLines()}
	matching := app.NewCandidateService(psirtEstate{}, psirtSBOMs{}, psirtInv{}, mem, feedClock{})
	if _, err := matching.RunOnce(context.Background()); err != nil {
		panic(err)
	}
	world := app.NewWorldIndexService(index, feedClock{}, fed, time.Hour).WithEnrichment("cveorg")
	return app.NewPSIRTService(world, mem).WithMatching(matching), matching, mem
}

func psirtServer(t *testing.T, src *fakePublishedSrc, wirePSIRT bool) *httptest.Server {
	t.Helper()
	repo := fakeRepo{card: sampleCard(t), found: true}
	h := knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{}))
	if src != nil && wirePSIRT {
		h = h.WithPSIRT(psirtFromIndex(fakeWorldIndex{src: src}, true))
	}
	srv := httptest.NewServer(h.Router())
	t.Cleanup(srv.Close)
	return srv
}

// EDR-PSIRT-01 P2: the alert answers original score + rating, the CWE word, the matched
// components, never a Themis score; it validates the floor, caches a repeat, and answers 503
// when it is not wired and 502 when the stored index cannot be read (EDR-PSIRT-02 I1).
func TestGetPSIRTAlerts(t *testing.T) {
	src := &fakePublishedSrc{rows: []app.PublishedCVE{
		{CVE: "CVE-2026-1", Published: time.Unix(1_700_000_000, 0).UTC(), Summary: "flaw", Severity: "critical", Score: 9.8,
			Modified: time.Unix(1_700_100_000, 0).UTC(), Weaknesses: []string{"CWE-78"}, Affected: []string{"libfoo"}},
		{CVE: "CVE-2026-2", Published: time.Unix(1_700_000_000, 0).UTC(), Severity: "high", Score: 7.5},
		{CVE: "CVE-2026-3", Published: time.Unix(1_700_000_000, 0).UTC(), Severity: "medium", Score: 5.0},
	}}
	srv := psirtServer(t, src, true)
	status, body := get(t, srv.URL+"/psirt/alerts?days=99")
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var out struct {
		Alerts []struct {
			Cve              string     `json:"cve"`
			OriginalScore    float64    `json:"original_score"`
			OriginalSeverity string     `json:"original_severity"`
			ScoreSource      string     `json:"score_source"`
			IssueType        *string    `json:"issue_type"`
			Modified         *time.Time `json:"modified"`
			Summary          *string    `json:"summary"`
			Affected         []string   `json:"affected_products"`
			Matches          []struct {
				ProductName       string     `json:"product_name"`
				Component         string     `json:"component"`
				MatchedOn         string     `json:"matched_on"`
				Rung              int        `json:"rung"`
				Kind              string     `json:"kind"`
				ComponentIdentity *string    `json:"component_identity"`
				SourceVendor      *string    `json:"source_vendor"`
				SourceName        *string    `json:"source_name"`
				ReleaseIDs        []string   `json:"release_ids"`
				FirstAssociatedAt *time.Time `json:"first_associated_at"`
			} `json:"matches"`
			ExpertScore *float64 `json:"expert_score"`
		} `json:"alerts"`
		EstateUnavailable bool   `json:"estate_unavailable"`
		Table             string `json:"issue_type_table"`
		Fed               *bool  `json:"fed"`
		Matching          *struct {
			LastSuccessAt *time.Time `json:"last_success_at"`
			LastError     *string    `json:"last_error"`
			Releases      int        `json:"releases"`
			Checked       int        `json:"checked"`
			NotChecked    []struct {
				ReleaseID   string `json:"release_id"`
				ProductName string `json:"product_name"`
				Reason      string `json:"reason"`
			} `json:"not_checked"`
		} `json:"matching"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Alerts) != 2 || out.EstateUnavailable || out.Table == "" || out.Fed == nil || !*out.Fed {
		t.Fatalf("out = %+v", out)
	}
	a := out.Alerts[0]
	if a.Cve != "CVE-2026-1" || a.OriginalScore < 9.79 || a.OriginalSeverity != "critical" || a.ScoreSource != "nvd" ||
		a.IssueType == nil || *a.IssueType != "Code execution" || a.Modified == nil || a.Summary == nil ||
		len(a.Affected) != 1 || len(a.Matches) != 1 || a.Matches[0].Component != "libfoo" || a.ExpertScore != nil {
		t.Errorf("first = %+v", a)
	}
	// EDR-PSIRT-02 I3: the match says how strong it is and which pair an alias statement about
	// it would name; the matching says what it could not check.
	if m := a.Matches[0]; m.Rung != 4 || m.Kind != "name" || m.MatchedOn != "libfoo" || m.ComponentIdentity == nil || *m.ComponentIdentity != "name:libfoo" ||
		m.SourceVendor == nil || *m.SourceVendor != "acme" || m.SourceName == nil || *m.SourceName != "libfoo" ||
		len(m.ReleaseIDs) != 1 || m.ReleaseIDs[0] != "r1" || m.FirstAssociatedAt == nil {
		t.Errorf("match = %+v", m)
	}
	if m := out.Matching; m == nil || m.LastSuccessAt == nil || m.LastError != nil || m.Releases != 2 || m.Checked != 1 ||
		len(m.NotChecked) != 1 || m.NotChecked[0].ReleaseID != "r2" || m.NotChecked[0].Reason != "no_sbom" || m.NotChecked[0].ProductName != "product-a" {
		t.Errorf("matching = %+v: %s", m, body)
	}
	if b := out.Alerts[1]; b.IssueType != nil || b.Modified != nil || b.Matches == nil || len(b.Matches) != 0 {
		t.Errorf("a row stating nothing carries nothing, and matches is [] not null: %+v", b)
	}
	if s, _ := get(t, srv.URL+"/psirt/alerts?days=99"); s != http.StatusOK || src.calls != 1 {
		t.Errorf("cached repeat: status %d, source calls %d", s, src.calls)
	}
	if s, b := get(t, srv.URL+"/psirt/alerts?min_severity=medium"); s != http.StatusOK || len(b) == 0 || src.calls != 2 {
		t.Errorf("medium floor: status %d, calls %d", s, src.calls)
	}
	if s, _ := get(t, srv.URL+"/psirt/alerts?min_severity="); s != http.StatusOK {
		t.Errorf("empty floor = %d", s)
	}
	if s, _ := get(t, srv.URL+"/psirt/alerts?min_severity=urgent"); s != http.StatusBadRequest {
		t.Errorf("bad floor = %d, want 400", s)
	}
	if s, _ := get(t, psirtServer(t, &fakePublishedSrc{err: errors.New("db down")}, true).URL+"/psirt/alerts"); s != http.StatusBadGateway {
		t.Errorf("index unreadable = %d, want 502", s)
	}
	if s, _ := get(t, psirtServer(t, src, false).URL+"/psirt/alerts"); s != http.StatusServiceUnavailable {
		t.Errorf("not wired = %d, want 503", s)
	}
	if s, _ := get(t, psirtServer(t, nil, false).URL+"/psirt/alerts"); s != http.StatusServiceUnavailable {
		t.Errorf("no source = %d, want 503", s)
	}
}

// EDR-PSIRT-02 I7: a CVE only a vendor's advisory names so far is an alert on the vendor's
// severity word. The answer says the word and whose it is, says that no own record of the CVE
// is stored, and states no score: none was made of the word. A scored CVE carries none of the
// three.
func TestGetPSIRTAlerts_AVendorWord(t *testing.T) {
	now := feedClock{}.Now()
	advisory, err := domain.NewSourceStatement(domain.SourceStatement{
		Source: "vendor-a", SourceID: "ADV-1", CVEs: []string{"CVE-2026-7"}, Severity: "important",
		Published: domain.CanonicalTime(now.Add(-2 * time.Hour).Format(time.RFC3339)), Affected: []string{"vendor-a:libbar"},
	})
	if err != nil {
		t.Fatal(err)
	}
	src := &fakePublishedSrc{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Published: now.Add(-time.Hour), Severity: "critical", Score: 9.8}}}
	index := fakeWorldIndex{src: src, advisories: []app.WorldRecord{{
		CVE: "CVE-2026-7", Statement: advisory, FirstSeenAt: now, LastSeenAt: now, FirstNamedBy: "vendor-a", FirstNamedAt: now, Waiting: true,
	}}}
	h := knhttp.NewHandler(app.NewReadService(fakeRepo{card: sampleCard(t), found: true}, fakeProjection{}),
		app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).WithPSIRT(psirtFromIndex(index, true))
	srv := httptest.NewServer(h.Router())
	t.Cleanup(srv.Close)
	status, body := get(t, srv.URL+"/psirt/alerts")
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var out struct {
		Alerts []struct {
			Cve                  string  `json:"cve"`
			OriginalScore        float64 `json:"original_score"`
			VendorSeverity       *string `json:"vendor_severity"`
			VendorSeveritySource *string `json:"vendor_severity_source"`
			NamedOnly            *bool   `json:"named_only"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Alerts) != 2 {
		t.Fatalf("alerts = %s", body)
	}
	if a := out.Alerts[0]; a.Cve != "CVE-2026-1" || a.VendorSeverity != nil || a.VendorSeveritySource != nil || a.NamedOnly != nil {
		t.Errorf("a scored CVE = %+v", a)
	}
	a := out.Alerts[1]
	if a.Cve != "CVE-2026-7" || a.OriginalScore != 0 || a.VendorSeverity == nil || *a.VendorSeverity != "important" ||
		a.VendorSeveritySource == nil || *a.VendorSeveritySource != "vendor-a" || a.NamedOnly == nil || !*a.NamedOnly {
		t.Errorf("a CVE only an advisory names = %+v: %s", a, body)
	}
}

// EDR-PSIRT-02 I1: the read says whether the index is fed and what each source's worker has
// stored, and every alert names the source records behind it, each with its own score and with
// first-seen kept apart from published. A node whose worker is off answers 200 with fed=false
// and an empty list: "not fed" is stated, never shown as "no alerts". Step I2: the read states
// the enrichment queue (how many records wait for CVE.org, and the worker's last error) and
// counts no skipped lookup, because it makes none.
func TestGetPSIRTAlerts_FedCoverageAndSources(t *testing.T) {
	now := feedClock{}.Now()
	src := &fakePublishedSrc{rows: []app.PublishedCVE{
		{CVE: "CVE-2026-1", Published: now.Add(-time.Hour), Severity: "high", Score: 7.4},
	}}
	index := fakeWorldIndex{src: src,
		checkpoints: []app.IngestCheckpoint{
			{Source: "nvd", Walk: app.WalkPublished, CoveredFrom: now.Add(-720 * time.Hour), CoveredUpTo: now.Add(-time.Minute)},
			{Source: "nvd", Walk: app.WalkModified, CoveredFrom: now.Add(-24 * time.Hour), CoveredUpTo: now.Add(-2 * time.Minute)},
			{Source: "vendor-a", Walk: app.WalkPublished, CoveredFrom: now.Add(-720 * time.Hour), CoveredUpTo: now.Add(-48 * time.Hour)},
		},
		health: []app.IngestHealth{
			{Source: "nvd", LastSuccessAt: now.Add(-time.Minute)},
			{Source: "vendor-a", LastError: "status 503", ConsecutiveFailures: 3},
			{Source: "cveorg", LastSuccessAt: now.Add(-time.Hour), LastError: "5 lookups failed in a row", ConsecutiveFailures: 1},
		},
		enrich: app.EnrichCounts{Pending: 41, Recheck: 5, Failing: 3},
	}
	repo := fakeRepo{card: sampleCard(t), found: true}
	serve := func(svc *app.PSIRTService) *httptest.Server {
		h := knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).WithPSIRT(svc)
		srv := httptest.NewServer(h.Router())
		t.Cleanup(srv.Close)
		return srv
	}
	type coverage struct {
		Source        string     `json:"source"`
		Status        string     `json:"status"`
		CoveredFrom   *time.Time `json:"covered_from"`
		CoveredUpTo   *time.Time `json:"covered_up_to"`
		ChangesUpTo   *time.Time `json:"changes_up_to"`
		LastSuccessAt *time.Time `json:"last_success_at"`
		LastError     *string    `json:"last_error"`
	}
	var out struct {
		Fed      bool       `json:"fed"`
		Coverage []coverage `json:"coverage"`
		Alerts   []struct {
			Cve          string     `json:"cve"`
			FirstNamedBy *string    `json:"first_named_by"`
			FirstNamedAt *time.Time `json:"first_named_at"`
			Sources      []struct {
				Source      string     `json:"source"`
				SourceID    string     `json:"source_id"`
				Status      string     `json:"status"`
				Score       *float64   `json:"score"`
				Severity    *string    `json:"severity"`
				Published   *time.Time `json:"published"`
				Modified    *time.Time `json:"modified"`
				FirstSeenAt *time.Time `json:"first_seen_at"`
				LastSeenAt  *time.Time `json:"last_seen_at"`
			} `json:"sources"`
		} `json:"alerts"`
		OlderNotRead   *int `json:"older_not_read"`
		LookupsSkipped *int `json:"lookups_skipped"`
		Enrichment     *struct {
			Source        string     `json:"source"`
			Pending       *int       `json:"pending"`
			Failing       *int       `json:"failing"`
			LastSuccessAt *time.Time `json:"last_success_at"`
			LastError     *string    `json:"last_error"`
		} `json:"enrichment"`
	}
	status, body := get(t, serve(psirtFromIndex(index, true)).URL+"/psirt/alerts")
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Fed || len(out.Coverage) != 2 || len(out.Alerts) != 1 || out.OlderNotRead != nil || out.LookupsSkipped != nil {
		t.Fatalf("out = %+v", out)
	}
	if e := out.Enrichment; e == nil || e.Source != "cveorg" || e.Pending == nil || *e.Pending != 41 || e.Failing == nil || *e.Failing != 3 ||
		e.LastSuccessAt == nil || e.LastError == nil || *e.LastError != "5 lookups failed in a row" {
		t.Fatalf("enrichment = %+v: %s", e, body)
	}
	if c := out.Coverage[0]; c.Source != "nvd" || c.Status != "ok" || c.CoveredFrom == nil || c.CoveredUpTo == nil || c.ChangesUpTo == nil || c.LastSuccessAt == nil || c.LastError != nil {
		t.Errorf("nvd coverage = %+v", c)
	}
	if c := out.Coverage[1]; c.Source != "vendor-a" || c.Status != "failing" || c.LastError == nil || *c.LastError != "status 503" || c.ChangesUpTo != nil || c.LastSuccessAt != nil {
		t.Errorf("a failing source names itself and its error: %+v", c)
	}
	a := out.Alerts[0]
	if a.FirstNamedBy == nil || *a.FirstNamedBy != "nvd" || a.FirstNamedAt == nil || len(a.Sources) != 1 {
		t.Fatalf("alert = %+v", a)
	}
	s := a.Sources[0]
	if s.Source != "nvd" || s.SourceID != "CVE-2026-1" || s.Status != "published" || s.Score == nil || *s.Score < 7.39 || s.Severity == nil ||
		s.Published == nil || s.Modified != nil || s.FirstSeenAt == nil || s.LastSeenAt == nil || s.FirstSeenAt.Equal(*s.Published) {
		t.Errorf("source = %+v", s)
	}

	// The worker is off and nothing was ever stored.
	status, body = get(t, serve(psirtFromIndex(fakeWorldIndex{src: &fakePublishedSrc{}}, false)).URL+"/psirt/alerts")
	var empty struct {
		Fed        *bool       `json:"fed"`
		Coverage   *[]coverage `json:"coverage"`
		Alerts     *[]struct{} `json:"alerts"`
		Enrichment *struct {
			Pending       *int       `json:"pending"`
			Failing       *int       `json:"failing"`
			LastSuccessAt *time.Time `json:"last_success_at"`
			LastError     *string    `json:"last_error"`
		} `json:"enrichment"`
	}
	if err := json.Unmarshal(body, &empty); err != nil || status != http.StatusOK {
		t.Fatalf("not fed: status %d, %v", status, err)
	}
	if empty.Fed == nil || *empty.Fed || empty.Coverage == nil || len(*empty.Coverage) != 0 || empty.Alerts == nil || len(*empty.Alerts) != 0 {
		t.Errorf("not fed must be stated, with [] and not null lists: %s", body)
	}
	// An empty queue is stated as zero, and a worker that never ran states no time and no error.
	if e := empty.Enrichment; e == nil || e.Pending == nil || *e.Pending != 0 || e.Failing == nil || *e.Failing != 0 || e.LastSuccessAt != nil || e.LastError != nil {
		t.Errorf("empty queue = %+v: %s", e, body)
	}
}

type downEstate struct{}

func (downEstate) ReleaseProducts(context.Context) (map[string]app.ProductRef, error) {
	return nil, errors.New("registry down")
}

// The warm-up (PSIRT-COLD-READ-1) computes ahead of time the answer the first reader would wait
// for: after it, the Overview's opening view is answered from memory, and another view is not.
// It walks no inventory (EDR-PSIRT-02 I3): a matching that could not read the estate is stated
// in the kept answer and is no failure of the warm-up. An index that cannot be read keeps
// nothing.
func TestWarmPSIRT(t *testing.T) {
	ctx := context.Background()
	newHandler := func() *knhttp.Handler {
		repo := fakeRepo{card: sampleCard(t), found: true}
		return knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{}))
	}
	if err := newHandler().WarmPSIRT(ctx); err != nil {
		t.Errorf("a node without the alert has nothing to warm: %v", err)
	}
	rows := []app.PublishedCVE{{CVE: "CVE-2026-1", Published: time.Unix(1_700_000_000, 0).UTC(), Severity: "critical", Score: 9.8, Affected: []string{"libfoo"}}}
	var out struct {
		Alerts []struct {
			Matches []struct{} `json:"matches"`
		} `json:"alerts"`
		EstateUnavailable bool `json:"estate_unavailable"`
		Matching          *struct {
			LastError *string `json:"last_error"`
		} `json:"matching"`
	}

	src := &fakePublishedSrc{rows: rows}
	h := newHandler().WithPSIRT(psirtFromIndex(fakeWorldIndex{src: src}, true))
	srv := httptest.NewServer(h.Router())
	defer srv.Close()
	if err := h.WarmPSIRT(ctx); err != nil || src.calls != 1 {
		t.Fatalf("warm: %v, index reads %d", err, src.calls)
	}
	status, body := get(t, srv.URL+"/psirt/alerts")
	if err := json.Unmarshal(body, &out); err != nil || status != http.StatusOK {
		t.Fatalf("status %d, %v", status, err)
	}
	if src.calls != 1 || len(out.Alerts) != 1 || len(out.Alerts[0].Matches) != 1 || out.EstateUnavailable {
		t.Errorf("the opening view is answered from memory: index reads %d, %+v", src.calls, out)
	}
	if s, _ := get(t, srv.URL+"/psirt/alerts?days=30"); s != http.StatusOK || src.calls != 2 {
		t.Errorf("another view is read when asked: status %d, index reads %d", s, src.calls)
	}
	// The next warm-up replaces the kept answer with a fresh one.
	if err := h.WarmPSIRT(ctx); err != nil || src.calls != 3 {
		t.Errorf("second warm: %v, index reads %d", err, src.calls)
	}

	// The matching never read the estate: the kept answer says so, with the error.
	src = &fakePublishedSrc{rows: rows}
	mem := &psirtMem{lines: libfooLines()}
	matching := app.NewCandidateService(downEstate{}, psirtSBOMs{}, psirtInv{}, mem, feedClock{})
	if _, err := matching.RunOnce(ctx); err == nil {
		t.Fatal("a pass with Registry down is an error")
	}
	world := app.NewWorldIndexService(fakeWorldIndex{src: src}, feedClock{}, true, time.Hour)
	h = newHandler().WithPSIRT(app.NewPSIRTService(world, mem).WithMatching(matching))
	down := httptest.NewServer(h.Router())
	defer down.Close()
	if err := h.WarmPSIRT(ctx); err != nil {
		t.Errorf("the warm-up reads rows and walks nothing: %v", err)
	}
	_, body = get(t, down.URL+"/psirt/alerts")
	if err := json.Unmarshal(body, &out); err != nil || !out.EstateUnavailable || len(out.Alerts) != 1 || src.calls != 1 ||
		out.Matching == nil || out.Matching.LastError == nil || *out.Matching.LastError != "registry down" {
		t.Errorf("kept answer with the estate marked unread: %+v, %v, index reads %d", out, err, src.calls)
	}

	// The index cannot be read: an error, and nothing kept.
	src = &fakePublishedSrc{err: errors.New("db down")}
	h = newHandler().WithPSIRT(psirtFromIndex(fakeWorldIndex{src: src}, true))
	if err := h.WarmPSIRT(ctx); err == nil {
		t.Error("an unreadable index is an error")
	}
}

// EDR-PSIRT-02 I3: a matching pass that changed a tie drops the kept alert answers, so that
// the next read shows the ties as they are; a pass that changed nothing, or failed, keeps them.
func TestMatchPSIRT(t *testing.T) {
	ctx := context.Background()
	src := &fakePublishedSrc{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Published: time.Unix(1_700_000_000, 0).UTC(), Severity: "critical", Score: 9.8}}}
	svc, matching, mem := psirtWithMatching(fakeWorldIndex{src: src}, true)
	repo := fakeRepo{card: sampleCard(t), found: true}
	h := knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).WithPSIRT(svc)
	srv := httptest.NewServer(h.Router())
	defer srv.Close()
	match := h.MatchPSIRT(matching)
	reads := func() int {
		if s, _ := get(t, srv.URL+"/psirt/alerts"); s != http.StatusOK {
			t.Fatalf("status %d", s)
		}
		return src.calls
	}

	if reads() != 1 {
		t.Fatalf("first read: %d index reads", src.calls)
	}
	if rep, err := match(ctx); err != nil || rep.Created+rep.Changed+rep.Retired != 0 || reads() != 1 {
		t.Errorf("a pass that changed nothing keeps the answer: %+v, %v, index reads %d", rep, err, src.calls)
	}
	mem.lines = nil
	if rep, err := match(ctx); err != nil || rep.Retired != 1 || reads() != 2 {
		t.Errorf("a pass that retired a tie drops the answer: %+v, %v, index reads %d", rep, err, src.calls)
	}
	mem.err = errors.New("db down")
	if _, err := match(ctx); err == nil || reads() != 2 {
		t.Errorf("a failed pass keeps the answer: %v, index reads %d", err, src.calls)
	}
}

// tiesOnly is the stored ties with a switch that makes the read fail.
type tiesOnly struct {
	rows []domain.Association
	err  error
}

func (t tiesOnly) ActiveAssociations(context.Context, []string) ([]domain.Association, error) {
	return t.rows, t.err
}

func (t tiesOnly) AssociatedSince(context.Context, time.Time) ([]string, error) { return nil, t.err }

// EDR-PSIRT-02 step I5: the ties of one CVE, one row per component of a release, as a PSIRT
// case in Governance reads them. Optional fields are absent when there is nothing to state.
func TestGetPSIRTAssociations(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	engine := domain.Association{
		Key:           domain.AssociationKey{CVE: "CVE-2026-1", ReleaseID: "r1", ComponentKey: "pkg:generic/libfoo@1.0"},
		ComponentName: "libfoo", ComponentPURL: "pkg:generic/libfoo@1.0", ComponentIdentity: "generic/libfoo",
		ProductID: "p1", ProductName: "product-a", Evidence: domain.Evidence{Rung: domain.RungMatch}, FirstAssociatedAt: at,
		EngineCode: domain.ReasonInRange,
	}
	name := domain.Association{
		Key:       domain.AssociationKey{CVE: "CVE-2026-1", ReleaseID: "r2", ComponentKey: "name:libfoo"},
		ProductID: "p2", ProductName: "product-b", Evidence: domain.Evidence{Rung: domain.RungName}, FirstAssociatedAt: at,
	}
	serve := func(ties tiesOnly) *httptest.Server {
		world := app.NewWorldIndexService(fakeWorldIndex{src: &fakePublishedSrc{}}, feedClock{}, true, time.Hour)
		h := knhttp.NewHandler(app.NewReadService(fakeRepo{}, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).
			WithPSIRT(app.NewPSIRTService(world, ties))
		srv := httptest.NewServer(h.Router())
		t.Cleanup(srv.Close)
		return srv
	}
	srv := serve(tiesOnly{rows: []domain.Association{engine, name}})

	status, body := get(t, srv.URL+"/psirt/associations?cve=cve-2026-1")
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var out struct {
		Cve  string `json:"cve"`
		Ties []struct {
			ReleaseID         string     `json:"release_id"`
			ProductID         string     `json:"product_id"`
			ProductName       string     `json:"product_name"`
			ComponentKey      string     `json:"component_key"`
			ComponentName     *string    `json:"component_name"`
			ComponentPURL     *string    `json:"component_purl"`
			ComponentIdentity *string    `json:"component_identity"`
			Rung              int        `json:"rung"`
			Kind              string     `json:"kind"`
			VersionStatus     string     `json:"version_status"`
			ReasonCode        *string    `json:"reason_code"`
			Pending           *string    `json:"pending"`
			FirstAssociatedAt *time.Time `json:"first_associated_at"`
		} `json:"ties"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Cve != "CVE-2026-1" || len(out.Ties) != 2 {
		t.Fatalf("out = %+v", out)
	}
	e := out.Ties[0]
	if e.ReleaseID != "r1" || e.ProductID != "p1" || e.ProductName != "product-a" || e.ComponentKey != "pkg:generic/libfoo@1.0" ||
		e.ComponentName == nil || *e.ComponentName != "libfoo" || e.ComponentPURL == nil || e.ComponentIdentity == nil ||
		e.Rung != 1 || e.Kind != "match" || e.VersionStatus != "affected" || e.ReasonCode == nil || *e.ReasonCode != "in_range" ||
		e.Pending != nil || e.FirstAssociatedAt == nil {
		t.Errorf("engine tie = %+v", e)
	}
	n := out.Ties[1]
	if n.Kind != "name" || n.Rung != 4 || n.VersionStatus != "unknown" || n.ReasonCode != nil || n.Pending == nil || *n.Pending != "person" ||
		n.ComponentName != nil || n.ComponentPURL != nil || n.ComponentIdentity != nil {
		t.Errorf("name tie = %+v", n)
	}

	// A CVE tied to nothing answers an empty list, never null.
	if s, b := get(t, serve(tiesOnly{}).URL+"/psirt/associations?cve=CVE-2026-2"); s != http.StatusOK || !strings.Contains(string(b), `"ties":[]`) {
		t.Errorf("no ties: %d %s", s, b)
	}
	if s, _ := get(t, srv.URL+"/psirt/associations?cve=libfoo"); s != http.StatusBadRequest {
		t.Errorf("not a CVE id = %d, want 400", s)
	}
	if s, _ := get(t, srv.URL+"/psirt/associations"); s != http.StatusBadRequest {
		t.Errorf("no cve = %d, want 400", s)
	}
	if s, _ := get(t, serve(tiesOnly{err: errors.New("db down")}).URL+"/psirt/associations?cve=CVE-2026-1"); s != http.StatusBadGateway {
		t.Errorf("ties unreadable = %d, want 502", s)
	}
	if s, _ := get(t, psirtServer(t, nil, false).URL+"/psirt/associations?cve=CVE-2026-1"); s != http.StatusServiceUnavailable {
		t.Errorf("not wired = %d, want 503", s)
	}
}

// EDR-PSIRT-02 D8 (step I6): the window the days count, the rows that are not complete, and
// what the card says about exploitation. Known exploited is stated for a carded CVE only: for
// any other it is absent, which is "not stated", never "no".
func TestGetPSIRTAlerts_WindowsAndWhatIsKnown(t *testing.T) {
	at := time.Unix(1_700_000_000, 0).UTC()
	src := &fakePublishedSrc{rows: []app.PublishedCVE{
		{CVE: "CVE-2026-1", Published: at, Severity: "critical", Score: 9.8, Modified: at.Add(time.Hour), Affected: []string{"libfoo"}},
		{CVE: "CVE-2026-2", Published: at, Severity: "high", Score: 7.5},
		{CVE: "CVE-2026-4", Published: at},
		{CVE: "CVE-2026-5", Published: at, Severity: "medium", Score: 5.0},
	}}
	index := fakeWorldIndex{
		src:       src,
		carded:    map[string]struct{}{"CVE-2026-1": {}, "CVE-2026-2": {}},
		exploited: map[string]struct{}{"CVE-2026-1": {}},
		waiting:   map[string]bool{"CVE-2026-5": true},
	}
	repo := fakeRepo{card: sampleCard(t), found: true}
	h := knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).
		WithPSIRT(psirtFromIndex(index, true))
	srv := httptest.NewServer(h.Router())
	defer srv.Close()

	type answer struct {
		Window string `json:"window"`
		Alerts []struct {
			Cve            string `json:"cve"`
			KnownExploited *bool  `json:"known_exploited"`
			Incomplete     *bool  `json:"incomplete"`
		} `json:"alerts"`
	}
	read := func(query string) answer {
		t.Helper()
		status, body := get(t, srv.URL+"/psirt/alerts"+query)
		var out answer
		if err := json.Unmarshal(body, &out); err != nil || status != http.StatusOK {
			t.Fatalf("%s: status %d, %v: %s", query, status, err, body)
		}
		return out
	}

	out := read("?window=")
	if out.Window != "published" || len(out.Alerts) != 2 {
		t.Fatalf("the default window: %+v", out)
	}
	if a := out.Alerts[0]; a.Cve != "CVE-2026-1" || a.KnownExploited == nil || !*a.KnownExploited || a.Incomplete != nil {
		t.Errorf("a carded, known exploited CVE: %+v", a)
	}
	if a := out.Alerts[1]; a.Cve != "CVE-2026-2" || a.KnownExploited == nil || *a.KnownExploited {
		t.Errorf("a carded CVE the card does not call exploited states false: %+v", a)
	}

	out = read("?min_severity=unscored")
	if len(out.Alerts) != 2 || out.Alerts[0].Cve != "CVE-2026-5" || out.Alerts[1].Cve != "CVE-2026-4" {
		t.Fatalf("unscored or incomplete: %+v", out)
	}
	if a := out.Alerts[0]; a.Incomplete == nil || !*a.Incomplete || a.KnownExploited != nil {
		t.Errorf("a waiting CVE with no card states incomplete and nothing about exploitation: %+v", a)
	}

	// Only the first CVE was changed after it was published; only it is tied to the estate.
	for _, window := range []string{"updated", "associated"} {
		out = read("?window=" + window)
		if out.Window != window || len(out.Alerts) != 1 || out.Alerts[0].Cve != "CVE-2026-1" {
			t.Errorf("window %s: %+v", window, out)
		}
	}
	// Each window is kept apart in the memory of answers.
	calls := src.calls
	read("?window=updated")
	if src.calls != calls {
		t.Errorf("a repeat of a window is answered from memory: index reads %d, want %d", src.calls, calls)
	}
	if s, _ := get(t, srv.URL+"/psirt/alerts?window=soon"); s != http.StatusBadRequest {
		t.Errorf("an unknown window: status %d", s)
	}
}

// EDR-PSIRT-02 step I9: the records that name one CVE, each in its source's own words, the
// CVE's own record marked own. Optional fields are absent when the source stated nothing.
func TestGetPSIRTRecords(t *testing.T) {
	now := feedClock{}.Now()
	advisory, err := domain.NewSourceStatement(domain.SourceStatement{
		Source: "vendor-a", SourceID: "ADV-1", CVEs: []string{"CVE-2026-1", "CVE-2026-2"}, Severity: "important",
		Published: domain.CanonicalTime(now.Add(-2 * time.Hour).Format(time.RFC3339)),
	})
	if err != nil {
		t.Fatal(err)
	}
	serve := func(src *fakePublishedSrc) *httptest.Server {
		index := fakeWorldIndex{src: src, advisories: []app.WorldRecord{{
			CVE: "CVE-2026-1", Statement: advisory, FirstSeenAt: now, LastSeenAt: now, FirstNamedBy: "nvd", FirstNamedAt: now,
		}}}
		h := knhttp.NewHandler(app.NewReadService(fakeRepo{}, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).
			WithPSIRT(psirtFromIndex(index, true))
		srv := httptest.NewServer(h.Router())
		t.Cleanup(srv.Close)
		return srv
	}
	srv := serve(&fakePublishedSrc{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Published: now.Add(-time.Hour), Severity: "critical", Score: 9.8}}})
	status, body := get(t, srv.URL+"/psirt/records?cve=cve-2026-1")
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var out struct {
		Cve     string `json:"cve"`
		Records []struct {
			Source      string     `json:"source"`
			SourceID    string     `json:"source_id"`
			Own         bool       `json:"own"`
			Status      string     `json:"status"`
			Score       *float64   `json:"score"`
			Severity    *string    `json:"severity"`
			PublishedAt *time.Time `json:"published_at"`
			ModifiedAt  *time.Time `json:"modified_at"`
		} `json:"records"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Cve != "CVE-2026-1" || len(out.Records) != 2 {
		t.Fatalf("out = %s", body)
	}
	own, adv := out.Records[0], out.Records[1]
	if own.Source != "nvd" || own.SourceID != "CVE-2026-1" || !own.Own || own.Score == nil || *own.Score != 9.8 ||
		own.Severity == nil || own.PublishedAt == nil || own.ModifiedAt != nil {
		t.Errorf("own record = %+v", own)
	}
	if adv.Source != "vendor-a" || adv.SourceID != "ADV-1" || adv.Own || adv.Score != nil || adv.Severity == nil ||
		*adv.Severity != "important" || adv.Status == "" {
		t.Errorf("advisory = %+v", adv)
	}

	if s, b := get(t, srv.URL+"/psirt/records?cve=CVE-2026-5"); s != http.StatusOK || !strings.Contains(string(b), `"records":[]`) {
		t.Errorf("a CVE the index does not hold: %d %s", s, b)
	}
	if s, _ := get(t, srv.URL+"/psirt/records?cve=libfoo"); s != http.StatusBadRequest {
		t.Errorf("not a CVE id = %d, want 400", s)
	}
	if s, _ := get(t, serve(&fakePublishedSrc{err: errors.New("db down")}).URL+"/psirt/records?cve=CVE-2026-1"); s != http.StatusBadGateway {
		t.Errorf("unreadable = %d, want 502", s)
	}
	bare := knhttp.NewHandler(app.NewReadService(fakeRepo{}, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{}))
	none := httptest.NewServer(bare.Router())
	t.Cleanup(none.Close)
	if s, _ := get(t, none.URL+"/psirt/records?cve=CVE-2026-1"); s != http.StatusServiceUnavailable {
		t.Errorf("no PSIRT wired = %d, want 503", s)
	}
}
