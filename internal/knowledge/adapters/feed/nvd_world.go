package feed

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// NVDSourceName is the source name NVD's records are stored under in the PSIRT world index.
const NVDSourceName = "nvd"

// NVDWorldSource reads NVD as a source of world records for the PSIRT ingest worker
// (EDR-PSIRT-02 D3, step I1): one page of one slice of one walk per call. It keeps no page
// budget and decides nothing about a slice being done — the worker pages until NVD's own total
// is reached, so no row is dropped by a read limit.
//
// It is NOT the card path: nothing it returns is folded onto a Faultline. A stored source
// record is a line in a list of what exists, and EDR-KNOWLEDGE-01 D5's relevance bound keeps
// applying to cards.
type NVDWorldSource struct {
	c *NVDClient
}

// NewNVDWorldSource wraps an NVD client.
func NewNVDWorldSource(c *NVDClient) *NVDWorldSource { return &NVDWorldSource{c: c} }

var _ app.WorldSource = (*NVDWorldSource)(nil)

// Page reads one page of the records NVD published (or last modified) in [from, to]. One-day
// slices at the full page size are the shape NVD is known to serve without a reset.
func (s *NVDWorldSource) Page(ctx context.Context, walk app.IngestWalk, from, to time.Time, startIndex int) (app.WorldPage, error) {
	startKey, endKey := "pubStartDate", "pubEndDate"
	if walk == app.WalkModified {
		startKey, endKey = "lastModStartDate", "lastModEndDate"
	}
	q := url.Values{}
	q.Set(startKey, from.UTC().Format(nvdTimeLayout))
	q.Set(endKey, to.UTC().Format(nvdTimeLayout))
	q.Set("resultsPerPage", fmt.Sprintf("%d", nvdPageSize))
	q.Set("startIndex", fmt.Sprintf("%d", startIndex))
	resp, err := s.c.get(ctx, q, "nvd world index ("+string(walk)+")")
	if err != nil {
		return app.WorldPage{}, err
	}
	page := app.WorldPage{Total: resp.TotalResults, Next: startIndex + len(resp.Vulnerabilities)}
	for _, v := range resp.Vulnerabilities {
		if st, ok := nvdSourceStatement(v.CVE); ok {
			page.Statements = append(page.Statements, st)
		}
	}
	return page, nil
}

// nvdSourceStatement is the slim, source-stated content of one NVD record: its id (which is
// also the one CVE it names), its dates, whether NVD rejected it, the English description, the
// one score extractNVDCVSS selects, the CWE ids and the application products with their
// vendors. A record without an id is not a record.
func nvdSourceStatement(cve nvdLiveCVE) (domain.SourceStatement, bool) {
	id := strings.ToUpper(strings.TrimSpace(cve.ID))
	if id == "" {
		return domain.SourceStatement{}, false
	}
	status := domain.SourceStatusPublished
	if strings.EqualFold(strings.TrimSpace(cve.VulnStatus), "Rejected") {
		status = domain.SourceStatusRejected
	}
	severity, score, _, _ := extractNVDCVSS(cve.Metrics)
	st, err := domain.NewSourceStatement(domain.SourceStatement{
		Source: NVDSourceName, SourceID: id, CVEs: []string{id},
		Published: domain.CanonicalTime(nvdZoned(cve.Published)), Modified: domain.CanonicalTime(nvdZoned(cve.LastModified)),
		Status: status, Summary: nvdEnglishDescription(cve), Score: score, Severity: severity,
		CWEs: nvdCWEs(cve), Affected: nvdVulnerableVendorProducts(cve.Configurations),
	})
	return st, err == nil
}

// zoneSuffix matches a timestamp that already states its zone.
var zoneSuffix = regexp.MustCompile(`([Zz]|[+-]\d{2}:\d{2})$`)

// nvdZoned states the zone NVD leaves out. NVD writes its timestamps without one
// ("2026-11-19T07:17:11.740") and documents them as UTC, so "Z" is appended and every digit is
// kept: the domain's rule is to normalize the zone and never the precision.
func nvdZoned(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || zoneSuffix.MatchString(s) {
		return s
	}
	return s + "Z"
}
