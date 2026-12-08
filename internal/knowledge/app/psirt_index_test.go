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
	enrich      app.EnrichCounts
	since       time.Time
	asked       []string
	failOn      string
	// exploited are the CVEs whose card says known exploited; ofAsked what WorldRecordsOf was asked.
	exploited map[string]struct{}
	ofAsked   []string
}

func (s *indexStore) WorldRecordsModifiedSince(_ context.Context, since time.Time) ([]app.WorldRecord, error) {
	s.since = since
	return s.records, s.fail("modified")
}

func (s *indexStore) WorldRecordsOf(_ context.Context, cves []string) ([]app.WorldRecord, error) {
	s.ofAsked = cves
	return s.records, s.fail("of")
}

func (s *indexStore) KnownExploitedCVEs(context.Context, []string) (map[string]struct{}, error) {
	return s.exploited, s.fail("exploited")
}

func (s *indexStore) EnrichCounts(context.Context) (app.EnrichCounts, error) {
	return s.enrich, s.fail("enrich")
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
// highest stated score and names its source. Its dates and its text are the CVE's own record's
// (step I7): an advisory that names the CVE says when a vendor shipped a fix, not when the CVE
// was published. A line only an advisory names takes the advisory's date and says so. A line
// with no live record is left out, and so is one published before the window.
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
	if fmt.Sprint(ids) != "[CVE-2026-1 CVE-2026-5 CVE-2026-2]" {
		t.Fatalf("lines = %v (newest first, then by id)", ids)
	}
	one := got.Lines[0]
	if one.Score != 9.1 || one.ScoreSource != "vendor-a" || one.Severity != "critical" || !one.Carded {
		t.Errorf("score = %v from %q, carded %v", one.Score, one.ScoreSource, one.Carded)
	}
	// The advisory was released a day before NVD published the CVE and changed after it:
	// neither date is the CVE's.
	if !one.Published.Equal(day(9)) || !one.Modified.Equal(day(9).Add(6*time.Hour)) || one.Summary != "the NVD text" || one.NamedOnly {
		t.Errorf("published %v modified %v summary %q named only %v", one.Published, one.Modified, one.Summary, one.NamedOnly)
	}
	if fmt.Sprint(one.Weaknesses) != "[CWE-20 CWE-79]" || fmt.Sprint(one.AffectedRefs) != "[vendor-a:product-a vendor-b:product-b]" || fmt.Sprint(one.Affected) != "[product-a product-b]" {
		t.Errorf("weaknesses %v refs %v names %v", one.Weaknesses, one.AffectedRefs, one.Affected)
	}
	if len(one.Sources) != 2 || one.Sources[0].Source != "nvd" || one.Sources[0].Score != 7.4 || one.Sources[1].Source != "vendor-a" || one.Sources[1].SourceID != "ADV-1" ||
		!one.Sources[0].LastSeenAt.Equal(day(9)) || one.FirstNamedBy != "nvd" || !one.FirstNamedAt.Equal(day(2)) {
		t.Errorf("sources = %+v", one.Sources)
	}
	if two := got.Lines[2]; len(two.Sources) != 2 || two.Sources[0].SourceID != "ADV-0" || two.Sources[1].SourceID != "ADV-1" ||
		!two.Published.Equal(day(8)) || !two.NamedOnly || !two.Modified.IsZero() {
		t.Errorf("two records of one source on one line, named only: %+v", two)
	}
	if five := got.Lines[1]; five.Carded || five.ScoreSource != "" || five.AffectedRefs != nil || five.Weaknesses != nil || five.NamedOnly || five.VendorSeverity != "" {
		t.Errorf("an unscored line: %+v", five)
	}
	// The window is clamped like the live read was.
	if _, err := svc.Listing(context.Background(), 999); err != nil || !st.since.Equal(now.Add(-30*24*time.Hour)) {
		t.Errorf("clamp: since = %v, %v", st.since, err)
	}
}

// EDR-PSIRT-02 step I7: a vendor advisory is a record that NAMES its CVEs. It rates itself with
// a word and no score. The line keeps the word apart from the scores, beside the vendor, and
// takes the highest word of the advisories that give one. An advisory waits in the queue for
// the own record of a CVE it names: that makes a line incomplete only while the line has no
// own record.
func TestWorldIndex_AnAdvisoryNamesItsCVEs(t *testing.T) {
	now := day(10)
	advisory := func(id, severity string, released int, modified string, cves ...string) domain.SourceStatement {
		return domain.SourceStatement{Source: "vendor-a", SourceID: id, CVEs: cves, Severity: severity,
			Published: domain.CanonicalTime(day(released).Format(time.RFC3339)), Modified: domain.CanonicalTime(modified),
			Summary: "the text of " + id, Affected: []string{"vendor-a:" + id}}
	}
	waiting := func(r app.WorldRecord) app.WorldRecord { r.Waiting = true; return r }
	st := &indexStore{}
	st.records = []app.WorldRecord{
		// Scored by NVD, and named by an advisory that still waits for another CVE of its own.
		record(t, "CVE-2026-1", domain.SourceStatement{Source: "nvd", SourceID: "cve-2026-1", CVEs: []string{"CVE-2026-1"},
			Published: domain.CanonicalTime("2026-12-07T00:00:00Z"), Score: 5.3, Severity: "medium", Summary: "the NVD text"}),
		waiting(record(t, "CVE-2026-1", advisory("ADV-1", "important", 9, "", "CVE-2026-1", "CVE-2026-2"))),
		// Only advisories name it: two words, the higher one is the line's; the earliest
		// release and the latest change are all the dates there are.
		waiting(record(t, "CVE-2026-2", advisory("ADV-1", "important", 9, "", "CVE-2026-1", "CVE-2026-2"))),
		record(t, "CVE-2026-2", advisory("ADV-2", "critical", 8, "2026-12-09T03:00:00Z", "CVE-2026-2")),
		record(t, "CVE-2026-2", advisory("ADV-3", "moderate", 9, "2026-12-09T01:00:00Z", "CVE-2026-2")),
		// NVD holds it and rejected it; an advisory still names it. The own record is there,
		// so the line is not "named only", and the advisory's date is what is left.
		record(t, "CVE-2026-3", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-3", CVEs: []string{"CVE-2026-3"},
			Published: domain.CanonicalTime("2026-12-06T00:00:00Z"), Status: "rejected"}),
		record(t, "CVE-2026-3", advisory("ADV-4", "a word nobody knows", 9, "", "CVE-2026-3")),
		// An advisory that states no release time: the line has no date, and the window
		// leaves it out.
		record(t, "CVE-2026-4", domain.SourceStatement{Source: "vendor-a", SourceID: "ADV-5", CVEs: []string{"CVE-2026-4"}, Severity: "low"}),
	}
	got, err := app.NewWorldIndexService(st, &movingClock{now: now}, true, 0).ListingOf(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]app.WorldLine{}
	for _, l := range got.Lines {
		by[l.CVE] = l
	}
	if len(by) != 4 {
		t.Fatalf("lines = %+v", got.Lines)
	}
	if one := by["CVE-2026-1"]; one.NamedOnly || one.Incomplete || !one.Published.Equal(day(7)) || one.Summary != "the NVD text" ||
		one.Score != 5.3 || one.ScoreSource != "nvd" || one.VendorSeverity != "important" || one.VendorSeveritySource != "vendor-a" ||
		fmt.Sprint(one.AffectedRefs) != "[vendor-a:ADV-1]" {
		t.Errorf("an own record and an advisory: %+v", one)
	}
	if two := by["CVE-2026-2"]; !two.NamedOnly || !two.Incomplete || !two.Published.Equal(day(8)) || !two.Modified.Equal(day(9).Add(3*time.Hour)) ||
		two.Summary != "the text of ADV-1" || two.Score != 0 || two.ScoreSource != "" || two.VendorSeverity != "critical" || len(two.Sources) != 3 {
		t.Errorf("only advisories: %+v", two)
	}
	if three := by["CVE-2026-3"]; three.NamedOnly || !three.Published.Equal(day(9)) || three.VendorSeverity != "" || three.Summary != "the text of ADV-4" {
		t.Errorf("a rejected own record and an advisory: %+v", three)
	}
	if four := by["CVE-2026-4"]; !four.NamedOnly || !four.Published.IsZero() || four.VendorSeverity != "low" {
		t.Errorf("an advisory with no release time: %+v", four)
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
			// The history run's marker is no coverage: "marker-only" must not be listed.
			{Source: "marker-only", Walk: app.WalkIdentityRecheck, CoveredFrom: day(2), CoveredUpTo: day(2)},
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

// EDR-PSIRT-02 I2: the answer of the enrichment queue is CVE.org's own record beside NVD's. A
// record NVD left without a score takes CVE.org's and names it; the names of both join; nothing
// is merged into NVD's record. The queue's source is asked per record, so it has a queue state
// and no coverage line.
func TestWorldIndex_EnrichedLineAndQueueState(t *testing.T) {
	now := day(10)
	st := &indexStore{
		enrich: app.EnrichCounts{Pending: 12, Recheck: 3, Failing: 2},
		checkpoints: []app.IngestCheckpoint{
			{Source: "nvd", Walk: app.WalkPublished, CoveredFrom: day(1), CoveredUpTo: now},
		},
		health: []app.IngestHealth{
			{Source: "nvd", LastSuccessAt: now},
			{Source: "cveorg", LastSuccessAt: day(9), LastError: "cveorg: 5 lookups failed in a row", ConsecutiveFailures: 1},
		},
	}
	st.records = []app.WorldRecord{
		record(t, "CVE-2026-1", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-1", CVEs: []string{"CVE-2026-1"},
			Published: domain.CanonicalTime("2026-12-09T00:00:00Z"), Summary: "the NVD text"}),
		record(t, "CVE-2026-1", domain.SourceStatement{Source: "cveorg", SourceID: "CVE-2026-1", CVEs: []string{"CVE-2026-1"},
			Published: domain.CanonicalTime("2026-12-08T22:00:00Z"), Summary: "the CNA text", Score: 9.1, Severity: "critical", Affected: []string{"acme:widget"}}),
		// NVD scored it higher than the CNA: NVD's score stays the line's, the CNA's names join.
		record(t, "CVE-2026-2", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-2", CVEs: []string{"CVE-2026-2"},
			Published: domain.CanonicalTime("2026-12-09T00:00:00Z"), Score: 8.8, Severity: "high"}),
		record(t, "CVE-2026-2", domain.SourceStatement{Source: "cveorg", SourceID: "CVE-2026-2", CVEs: []string{"CVE-2026-2"},
			Published: domain.CanonicalTime("2026-12-09T00:00:00Z"), Score: 7.2, Severity: "high", Affected: []string{"acme:gadget"}}),
	}
	svc := app.NewWorldIndexService(st, &movingClock{now: now}, true, time.Hour).WithEnrichment("cveorg")
	got, err := svc.Listing(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]app.WorldLine{}
	for _, l := range got.Lines {
		by[l.CVE] = l
	}
	one := by["CVE-2026-1"]
	if one.Score != 9.1 || one.ScoreSource != "cveorg" || fmt.Sprint(one.AffectedRefs) != "[acme:widget]" || len(one.Sources) != 2 {
		t.Errorf("an unscored NVD record takes the CNA's score and names: %+v", one)
	}
	if one.Sources[1].Source != "nvd" || one.Sources[1].Score != 0 {
		t.Errorf("NVD's own record is not changed: %+v", one.Sources)
	}
	if two := by["CVE-2026-2"]; two.Score != 8.8 || two.ScoreSource != "nvd" || fmt.Sprint(two.AffectedRefs) != "[acme:gadget]" {
		t.Errorf("the highest score names its source, the names join: %+v", two)
	}
	e := got.Enrichment
	if e == nil || e.Source != "cveorg" || e.Pending != 12 || e.Failing != 2 || !e.LastSuccessAt.Equal(day(9)) || e.LastError != "cveorg: 5 lookups failed in a row" {
		t.Fatalf("enrichment = %+v", e)
	}
	if len(got.Coverage) != 1 || got.Coverage[0].Source != "nvd" || got.Coverage[0].Status != app.CoverageOK {
		t.Errorf("the queue's source has no coverage line: %+v", got.Coverage)
	}
	// Without a queue wired the same health row is an ordinary source's, and no state is given.
	plain, err := app.NewWorldIndexService(st, &movingClock{now: now}, true, time.Hour).Listing(context.Background(), 7)
	if err != nil || plain.Enrichment != nil || len(plain.Coverage) != 2 {
		t.Errorf("no queue: enrichment %+v, coverage %+v, %v", plain.Enrichment, plain.Coverage, err)
	}
}

func TestWorldIndex_StoreErrors(t *testing.T) {
	for _, op := range []string{"records", "carded", "exploited", "checkpoints", "health", "enrich"} {
		st := &indexStore{failOn: op}
		if _, err := app.NewWorldIndexService(st, &movingClock{now: day(10)}, true, time.Hour).WithEnrichment("cveorg").Listing(context.Background(), 7); !errors.Is(err, errStore) {
			t.Errorf("%s: err = %v", op, err)
		}
	}
	svc := app.NewWorldIndexService(&indexStore{failOn: "modified"}, &movingClock{now: day(10)}, true, time.Hour)
	if _, err := svc.ListingUpdated(context.Background(), 7); !errors.Is(err, errStore) {
		t.Errorf("modified: err = %v", err)
	}
	svc = app.NewWorldIndexService(&indexStore{failOn: "of"}, &movingClock{now: day(10)}, true, time.Hour)
	if _, err := svc.ListingOf(context.Background(), []string{"CVE-2026-1"}); !errors.Is(err, errStore) {
		t.Errorf("of: err = %v", err)
	}
}

// EDR-PSIRT-02 D8, "recently updated": a line a source changed in the window AFTER publishing
// it, the latest change first. A CVE published in the window and not changed since is new,
// not updated. A change before the window is not listed either.
func TestWorldIndex_ListingUpdated(t *testing.T) {
	now := day(10)
	st := &indexStore{}
	st.records = []app.WorldRecord{
		// Published long ago, changed yesterday.
		record(t, "CVE-2026-1", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-1", CVEs: []string{"CVE-2026-1"},
			Published: domain.CanonicalTime("2026-10-01T00:00:00Z"), Modified: domain.CanonicalTime("2026-12-09T00:00:00Z"), Score: 7.5}),
		// Published long ago, changed two hours later than the first.
		record(t, "CVE-2026-2", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-2", CVEs: []string{"CVE-2026-2"},
			Published: domain.CanonicalTime("2026-10-01T00:00:00Z"), Modified: domain.CanonicalTime("2026-12-09T02:00:00Z"), Score: 7.5}),
		// Published in the window and never changed since: new, not updated.
		record(t, "CVE-2026-3", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-3", CVEs: []string{"CVE-2026-3"},
			Published: domain.CanonicalTime("2026-12-08T00:00:00Z"), Modified: domain.CanonicalTime("2026-12-08T00:00:00Z"), Score: 7.5}),
		// Changed before the window.
		record(t, "CVE-2026-4", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-4", CVEs: []string{"CVE-2026-4"},
			Published: domain.CanonicalTime("2026-10-01T00:00:00Z"), Modified: domain.CanonicalTime("2026-11-01T00:00:00Z"), Score: 7.5}),
		// The same moment of change as the first: the id decides.
		record(t, "CVE-2026-0", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2026-0", CVEs: []string{"CVE-2026-0"},
			Published: domain.CanonicalTime("2026-10-01T00:00:00Z"), Modified: domain.CanonicalTime("2026-12-09T00:00:00Z"), Score: 7.5}),
	}
	svc := app.NewWorldIndexService(st, &movingClock{now: now}, true, 0)
	got, err := svc.ListingUpdated(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, l := range got.Lines {
		ids = append(ids, l.CVE)
	}
	if fmt.Sprint(ids) != "[CVE-2026-2 CVE-2026-0 CVE-2026-1]" || !st.since.Equal(now.Add(-7*24*time.Hour)) {
		t.Errorf("updated lines = %v, since %v", ids, st.since)
	}
}

// EDR-PSIRT-02 D8: the lines of named CVEs, whatever their dates ("newly associated" reads
// them). A record that still waits for its second source makes the line incomplete. Known
// exploited is the card's word: it is stated only where there is a card.
func TestWorldIndex_ListingOfStatesWhatIsKnown(t *testing.T) {
	st := &indexStore{
		carded:    map[string]struct{}{"CVE-2025-1": {}, "CVE-2025-2": {}},
		exploited: map[string]struct{}{"CVE-2025-1": {}, "CVE-2025-3": {}},
	}
	waiting := record(t, "CVE-2025-3", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2025-3", CVEs: []string{"CVE-2025-3"},
		Published: domain.CanonicalTime("2025-03-01T00:00:00Z")})
	waiting.Waiting = true
	st.records = []app.WorldRecord{
		record(t, "CVE-2025-1", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2025-1", CVEs: []string{"CVE-2025-1"},
			Published: domain.CanonicalTime("2025-01-01T00:00:00Z"), Score: 9.8}),
		record(t, "CVE-2025-2", domain.SourceStatement{Source: "nvd", SourceID: "CVE-2025-2", CVEs: []string{"CVE-2025-2"},
			Published: domain.CanonicalTime("2025-02-01T00:00:00Z"), Score: 9.8}),
		waiting,
	}
	svc := app.NewWorldIndexService(st, &movingClock{now: day(10)}, true, 0)
	got, err := svc.ListingOf(context.Background(), []string{"CVE-2025-1", "CVE-2025-2", "CVE-2025-3"})
	if err != nil || len(got.Lines) != 3 || fmt.Sprint(st.ofAsked) != "[CVE-2025-1 CVE-2025-2 CVE-2025-3]" {
		t.Fatalf("lines = %+v, asked %v, %v", got.Lines, st.ofAsked, err)
	}
	three, two, one := got.Lines[0], got.Lines[1], got.Lines[2]
	if one.CVE != "CVE-2025-1" || !one.Carded || !one.KnownExploited || one.Incomplete {
		t.Errorf("a carded, known exploited line: %+v", one)
	}
	if !two.Carded || two.KnownExploited {
		t.Errorf("a carded line the card does not call exploited: %+v", two)
	}
	// No card: nobody looked, so nothing is stated, whatever the store answered.
	if three.Carded || three.KnownExploited || !three.Incomplete {
		t.Errorf("a line with no card that still waits: %+v", three)
	}
	// The window's start, with the default and the clamp of every listing.
	if !svc.Since(0).Equal(day(3)) || !svc.Since(999).Equal(day(10).Add(-30*24*time.Hour)) || !svc.Since(2).Equal(day(8)) {
		t.Errorf("since = %v, %v, %v", svc.Since(0), svc.Since(999), svc.Since(2))
	}
}
