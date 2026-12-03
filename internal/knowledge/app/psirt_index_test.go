package app_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

type indexStore struct {
	records     []app.WorldRecord
	carded      map[string]struct{}
	checkpoints []app.IngestCheckpoint
	health      []app.IngestHealth
	since       time.Time
	asked       []string
	failOn      string
}

func (s *indexStore) fail(op string) error {
	if s.failOn == op {
		return errStore
	}
	return nil
}

func (s *indexStore) WorldRecordsPublishedSince(_ context.Context, since time.Time) ([]app.WorldRecord, error) {
	s.since = since
	return s.records, s.fail("records")
}

func (s *indexStore) CardedCVEs(_ context.Context, cves []string) (map[string]struct{}, error) {
	s.asked = cves
	return s.carded, s.fail("carded")
}

func (s *indexStore) IngestCheckpoints(context.Context) ([]app.IngestCheckpoint, error) {
	return s.checkpoints, s.fail("checkpoints")
}

func (s *indexStore) IngestHealthRows(context.Context) ([]app.IngestHealth, error) {
	return s.health, s.fail("health")
}

func record(t *testing.T, cve string, st domain.SourceStatement) app.WorldRecord {
	t.Helper()
	st, err := domain.NewSourceStatement(st)
	if err != nil {
		t.Fatal(err)
	}
	return app.WorldRecord{CVE: cve, Statement: st, FirstNamedBy: "nvd", FirstNamedAt: day(2), FirstSeenAt: day(2), LastSeenAt: day(9)}
}

// One line per CVE, each source beside its own score, nothing merged: the line shows the
// highest stated score and names its source, the earliest publish date and the latest change.
// A line with no live record is left out, and so is one published before the window.
func TestWorldIndex_ListingPutsSourcesSideBySide(t *testing.T) {
	now := day(10)
	st := &indexStore{carded: map[string]struct{}{"CVE-2026-1": {}}}
	st.records = []app.WorldRecord{
		record(t, "CVE-2026-1", domain.SourceStatement{Source: "vendor-a", SourceID: "ADV-1", CVEs: []string{"CVE-2026-1", "CVE-2026-2"},
			Published: domain.CanonicalTime("2026-12-08T00:00:00Z"), Modified: domain.CanonicalTime("2026-12-09T12:00:00Z"),
			Score: 9.1, Severity: "critical", CWEs: []string{"CWE-79"}, Affected: []string{"vendor-a:product-a"}}),
		record(t, "CVE-2026-1", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-1", CVEs: []string{"CVE-2026-1"},
			Published: domain.CanonicalTime("2026-12-09T00:00:00Z"), Modified: domain.CanonicalTime("2026-12-09T06:00:00Z"),
			Summary: "the NVD text", Score: 7.4, Severity: "high", CWEs: []string{"CWE-20", "CWE-79"}, Affected: []string{"vendor-a:product-a", "vendor-b:product-b"}}),
		record(t, "CVE-2026-2", domain.SourceStatement{Source: "vendor-a", SourceID: "ADV-1", CVEs: []string{"CVE-2026-1", "CVE-2026-2"},
			Published: domain.CanonicalTime("2026-12-08T00:00:00Z"), Score: 9.1, Severity: "critical"}),
		// A second advisory of the same vendor names it too: two records, one line.
		record(t, "CVE-2026-2", domain.SourceStatement{Source: "vendor-a", SourceID: "ADV-0", CVEs: []string{"CVE-2026-2"},
			Published: domain.CanonicalTime("2026-12-08T06:00:00Z"), Score: 9.1, Severity: "critical"}),
		record(t, "CVE-2026-3", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-3", CVEs: []string{"CVE-2026-3"},
			Published: domain.CanonicalTime("2026-12-09T00:00:00Z"), Status: "rejected", Score: 9.9}),
		// Published before the window (the store returns it; the line is still not listed).
		record(t, "CVE-2026-4", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-4", CVEs: []string{"CVE-2026-4"},
			Published: domain.CanonicalTime("2026-11-01T00:00:00Z")}),
		record(t, "CVE-2026-5", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-5", CVEs: []string{"CVE-2026-5"},
			Published: domain.CanonicalTime("2026-12-09T00:00:00Z")}),
		record(t, "CVE-2026-6", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-6", CVEs: []string{"CVE-2026-6"}, Published: domain.CanonicalTime("unknown")}),
	}
	svc := app.NewWorldIndexService(st, &movingClock{now: now}, true, 0)
	got, err := svc.Listing(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Fed || !st.since.Equal(now.Add(-7*24*time.Hour)) {
		t.Fatalf("fed = %v, since = %v", got.Fed, st.since)
	}
	var ids []string
	for _, l := range got.Lines {
		ids = append(ids, l.CVE)
	}
	if fmt.Sprint(ids) != "[CVE-2026-5 CVE-2026-1 CVE-2026-2]" {
		t.Fatalf("lines = %v (newest first, then by id)", ids)
	}
	one := got.Lines[1]
	if one.Score != 9.1 || one.ScoreSource != "vendor-a" || one.Severity != "critical" || !one.Carded {
		t.Errorf("score = %v from %q, carded %v", one.Score, one.ScoreSource, one.Carded)
	}
	if !one.Published.Equal(day(8)) || !one.Modified.Equal(day(9).Add(12*time.Hour)) || one.Summary != "the NVD text" {
		t.Errorf("published %v modified %v summary %q", one.Published, one.Modified, one.Summary)
	}
	if fmt.Sprint(one.Weaknesses) != "[CWE-20 CWE-79]" || fmt.Sprint(one.AffectedRefs) != "[vendor-a:product-a vendor-b:product-b]" || fmt.Sprint(one.Affected) != "[product-a product-b]" {
		t.Errorf("weaknesses %v refs %v names %v", one.Weaknesses, one.AffectedRefs, one.Affected)
	}
	if len(one.Sources) != 2 || one.Sources[0].Source != "nvd" || one.Sources[0].Score != 7.4 || one.Sources[1].Source != "vendor-a" || one.Sources[1].SourceID != "ADV-1" ||
		!one.Sources[0].LastSeenAt.Equal(day(9)) || one.FirstNamedBy != "nvd" || !one.FirstNamedAt.Equal(day(2)) {
		t.Errorf("sources = %+v", one.Sources)
	}
	if two := got.Lines[2]; len(two.Sources) != 2 || two.Sources[0].SourceID != "ADV-0" || two.Sources[1].SourceID != "ADV-1" || !two.Published.Equal(day(8)) {
		t.Errorf("two records of one source on one line: %+v", two)
	}
	if five := got.Lines[0]; five.Carded || five.ScoreSource != "" || five.AffectedRefs != nil || five.Weaknesses != nil {
		t.Errorf("an unscored line: %+v", five)
	}
	// The window is clamped like the live read was.
	if _, err := svc.Listing(context.Background(), 999); err != nil || !st.since.Equal(now.Add(-30*24*time.Hour)) {
		t.Errorf("clamp: since = %v, %v", st.since, err)
	}
}

// Coverage is stated per source: its own range, its own status. A list is never presented as
// complete when the worker is behind, failing or has not started.
func TestWorldIndex_CoverageIsStatedPerSource(t *testing.T) {
	now := day(10)
	st := &indexStore{
		checkpoints: []app.IngestCheckpoint{
			{Source: "nvd", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: now.Add(-time.Hour)},
			{Source: "nvd", Walk: app.WalkModified, CoveredFrom: day(5), CoveredUpTo: now.Add(-2 * time.Hour)},
			{Source: "vendor-a", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: day(8)},
			{Source: "vendor-b", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: now},
			{Source: "vendor-c", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: day(1)},
		},
		health: []app.IngestHealth{
			{Source: "nvd", LastSuccessAt: now.Add(-time.Hour)},
			{Source: "vendor-b", LastSuccessAt: day(9), LastError: "status 503", ConsecutiveFailures: 2},
			{Source: "vendor-d", LastError: "no route", ConsecutiveFailures: 1},
			{Source: "vendor-e"},
		},
	}
	cov, err := app.NewWorldIndexService(st, &movingClock{now: now}, false, 6*time.Hour).Coverage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"nvd": app.CoverageOK, "vendor-a": app.CoverageBehind, "vendor-b": app.CoverageFailing,
		"vendor-c": app.CoverageNotStarted, "vendor-d": app.CoverageFailing, "vendor-e": app.CoverageNotStarted}
	if len(cov) != len(want) {
		t.Fatalf("coverage = %+v", cov)
	}
	for i, c := range cov {
		if c.Status != want[c.Source] {
			t.Errorf("%s: status %q, want %q", c.Source, c.Status, want[c.Source])
		}
		if i > 0 && cov[i-1].Source >= c.Source {
			t.Errorf("not sorted by source: %v then %v", cov[i-1].Source, c.Source)
		}
	}
	nvd := cov[0]
	if !nvd.CoveredFrom.Equal(day(1)) || !nvd.CoveredUpTo.Equal(now.Add(-time.Hour)) || !nvd.ChangesUpTo.Equal(now.Add(-2*time.Hour)) || !nvd.LastSuccessAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("nvd = %+v", nvd)
	}
	if cov[2].LastError != "status 503" {
		t.Errorf("a failing source names its error: %+v", cov[2])
	}
	// Not fed: the listing says so and still serves what an earlier run stored.
	got, err := app.NewWorldIndexService(st, &movingClock{now: now}, false, time.Hour).Listing(context.Background(), 7)
	if err != nil || got.Fed || len(got.Coverage) != len(want) || len(got.Lines) != 0 {
		t.Fatalf("listing = %+v, %v", got, err)
	}
}

func TestWorldIndex_StoreErrors(t *testing.T) {
	for _, op := range []string{"records", "carded", "checkpoints", "health"} {
		st := &indexStore{failOn: op}
		if _, err := app.NewWorldIndexService(st, &movingClock{now: day(10)}, true, time.Hour).Listing(context.Background(), 7); !errors.Is(err, errStore) {
			t.Errorf("%s: err = %v", op, err)
		}
	}
}
