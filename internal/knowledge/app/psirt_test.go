package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

type psirtWorld struct {
	rows     []app.PublishedCVE
	fed      bool
	coverage []app.SourceCoverage
	// scoreSource names, per CVE, the source whose score the line shows; "nvd" when absent.
	scoreSource map[string]string
	enrichment  *app.EnrichStatus
	err         error
	// updated are the rows the "updated" window serves; incomplete and exploited mark rows by
	// CVE; now is the end of every window; ofAsked what ListingOf was asked for.
	updated    []app.PublishedCVE
	incomplete map[string]bool
	exploited  map[string]bool
	now        time.Time
	ofAsked    []string
	// vendor is, per CVE, the severity word a vendor gave its advisory; namedOnly marks the
	// rows no source holds an own record for.
	vendor    map[string]string
	namedOnly map[string]bool
	// sources are, per CVE, more records naming it beside the CVE's own NVD record.
	sources map[string][]app.LineSource
}

func (w *psirtWorld) ListingUpdated(context.Context, int) (app.WorldListing, error) {
	return w.lines(w.updated), w.err
}

func (w *psirtWorld) ListingOf(_ context.Context, cves []string) (app.WorldListing, error) {
	w.ofAsked = cves
	want := map[string]bool{}
	for _, c := range cves {
		want[c] = true
	}
	var rows []app.PublishedCVE
	for _, r := range w.rows {
		if want[r.CVE] {
			rows = append(rows, r)
		}
	}
	return w.lines(rows), w.err
}

func (w *psirtWorld) Since(days int) time.Time {
	return w.now.Add(-time.Duration(days) * 24 * time.Hour)
}

// Listing serves the rows as index lines: a scored row is one NVD stated, as the stored index
// would name it, unless scoreSource names another source for it.
func (w *psirtWorld) Listing(context.Context, int) (app.WorldListing, error) {
	return w.lines(w.rows), w.err
}

func (w *psirtWorld) lines(rows []app.PublishedCVE) app.WorldListing {
	out := app.WorldListing{Fed: w.fed, Coverage: w.coverage, Enrichment: w.enrichment}
	for _, r := range rows {
		l := app.WorldLine{PublishedCVE: r, FirstNamedBy: "nvd", Sources: append([]app.LineSource{{Source: "nvd", SourceID: r.CVE, Score: r.Score}}, w.sources[r.CVE]...),
			Incomplete: w.incomplete[r.CVE], KnownExploited: w.exploited[r.CVE], NamedOnly: w.namedOnly[r.CVE]}
		if word := w.vendor[r.CVE]; word != "" {
			l.VendorSeverity, l.VendorSeveritySource = word, "vendor-a"
		}
		if r.Score > 0 {
			l.ScoreSource = "nvd"
			if src, ok := w.scoreSource[r.CVE]; ok {
				l.ScoreSource = src
			}
		}
		out.Lines = append(out.Lines, l)
	}
	return out
}

// psirtTies is the stored ties as the alert reads them.
type psirtTies struct {
	rows []domain.Association
	err  error
	got  []string
	// tied are the CVEs AssociatedSince answers; tiedErr makes it fail; since what it was asked.
	tied    []string
	tiedErr error
	since   time.Time
}

func (t *psirtTies) AssociatedSince(_ context.Context, since time.Time) ([]string, error) {
	t.since = since
	return t.tied, t.tiedErr
}

func (t *psirtTies) ActiveAssociations(_ context.Context, cves []string) ([]domain.Association, error) {
	t.got = append(t.got, cves...)
	if t.err != nil {
		return nil, t.err
	}
	want := map[string]bool{}
	for _, c := range cves {
		want[c] = true
	}
	var out []domain.Association
	for _, a := range t.rows {
		if want[a.Key.CVE] && a.Active() {
			out = append(out, a)
		}
	}
	return out, nil
}

// storedTie is one stored tie of a release's component on a rung.
func storedTie(cve, release, product, component string, rung int, at time.Time) domain.Association {
	e := domain.Evidence{Rung: rung, MatchedOn: component, Field: domain.FieldName, SourceName: component}
	if rung == domain.RungMatch {
		e = domain.Evidence{Rung: rung, MatchedOn: domain.MatchedOnEngine, Field: domain.FieldEngine}
	}
	return domain.Association{
		Key:           domain.AssociationKey{CVE: cve, ReleaseID: release, ComponentKey: "name:" + component},
		ComponentName: component, ComponentIdentity: "name:" + component,
		ProductID: product, ProductName: "product-" + product, Evidence: e,
		FirstAssociatedAt: at, RungSince: at,
	}
}

type psirtEstate struct {
	releases map[string]app.ProductRef
	err      error
	calls    int
}

func (e *psirtEstate) ReleaseProducts(context.Context) (map[string]app.ProductRef, error) {
	e.calls++
	return e.releases, e.err
}

type psirtSBOMs struct {
	ids    map[string]string
	errFor map[string]error // per release
}

func (s psirtSBOMs) SBOMForRelease(_ context.Context, releaseID string) (string, bool, error) {
	id, ok := s.ids[releaseID]
	return id, ok, s.errFor[releaseID]
}

type psirtInventory struct {
	inv    map[string]app.Inventory
	errFor map[string]error // per evidence id
}

func (i psirtInventory) GetInventory(_ context.Context, evidenceID string) (app.Inventory, error) {
	return i.inv[evidenceID], i.errFor[evidenceID]
}

type movingClock struct{ now time.Time }

func (c *movingClock) Now() time.Time { return c.now }

func psirtEstateFixture() (*psirtEstate, psirtSBOMs, psirtInventory) {
	estate := &psirtEstate{releases: map[string]app.ProductRef{
		"r1": {ID: "p1", Name: "product-a"},
		"r2": {ID: "p1", Name: "product-a"},
		"r3": {ID: "p2", Name: "product-b"},
		"r4": {ID: "p2", Name: "product-b"}, // no SBOM filed
	}}
	sboms := psirtSBOMs{ids: map[string]string{"r1": "e1", "r2": "e2", "r3": "e3"}}
	inv := psirtInventory{inv: map[string]app.Inventory{
		"e1": {Components: []app.InventoryComponent{{Name: "openssl-libs", Source: "openssl"}, {Name: " "}}},
		"e2": {Components: []app.InventoryComponent{{Name: "openssl-libs", Source: "openssl"}, {Name: "libxml2"}}},
		"e3": {Components: []app.InventoryComponent{{Name: "net", PURL: "pkg:golang/example.org/x/net@v0.1.0"}}},
	}}
	return estate, sboms, inv
}

// EDR-PSIRT-01 P2, EDR-PSIRT-02 I3: the floor filters by original score (unscored rows never
// alert), rows sort by score then newest, and each row carries the STORED ties of its CVE: one
// match per product, component and rung, the strongest first, with the releases beside it.
func TestPSIRT_AlertsReadStoredTies(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	cov := []app.SourceCoverage{{Source: "nvd", Status: app.CoverageOK, CoveredFrom: now.Add(-720 * time.Hour), CoveredUpTo: now}}
	world := &psirtWorld{fed: true, coverage: cov, rows: []app.PublishedCVE{
		{CVE: "CVE-2026-1", Score: 9.8, Severity: "critical", Published: now.Add(-time.Hour)},
		{CVE: "CVE-2026-2", Score: 7.5, Severity: "high", Published: now.Add(-2 * time.Hour)},
		{CVE: "CVE-2026-3", Score: 7.5, Severity: "high", Published: now.Add(-time.Hour)},
		{CVE: "CVE-2026-4", Score: 5.0, Severity: "medium", Published: now},
		{CVE: "CVE-2026-5", Score: 2.0, Severity: "low", Published: now},
		{CVE: "CVE-2026-6", Published: now}, // unscored
		{CVE: "CVE-2026-7", Score: 7.5, Severity: "high", Published: now.Add(-time.Hour)},
	}}
	early, late := now.Add(-48*time.Hour), now.Add(-time.Hour)
	noName := storedTie("CVE-2026-2", "r3", "p2", "", domain.RungIdentity, late)
	noName.ComponentPURL, noName.Evidence.MatchedOn = "pkg:golang/example.org/x/net@v0.1.0", "golang/example.org/x/net"
	retired := storedTie("CVE-2026-1", "r9", "p9", "gone", domain.RungName, early)
	retired.RetiredAt = now
	ties := &psirtTies{rows: []domain.Association{
		// One component in two releases of a product is one match; the earliest find is kept.
		storedTie("CVE-2026-1", "r2", "p1", "openssl-libs", domain.RungName, late),
		storedTie("CVE-2026-1", "r1", "p1", "openssl-libs", domain.RungName, early),
		storedTie("CVE-2026-1", "r1", "p1", "openssl-libs", domain.RungName, late),
		// The same component on another rung is its own match, and the stronger comes first.
		storedTie("CVE-2026-1", "r3", "p2", "zlib", domain.RungMatch, late),
		storedTie("CVE-2026-1", "r3", "p2", "openssl-libs", domain.RungName, late),
		retired,
		noName,
		storedTie("CVE-2026-4", "r1", "p1", "libxml2", domain.RungAlias, late),
	}}
	svc := app.NewPSIRTService(world, ties).WithMatching(nil)

	res, err := svc.Alerts(context.Background(), 7, "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range res.Alerts {
		got = append(got, fmt.Sprintf("%s:%s:%d", a.CVE, a.ScoreSource, len(a.Matches)))
	}
	if fmt.Sprint(got) != "[CVE-2026-1:nvd:3 CVE-2026-3:nvd:0 CVE-2026-7:nvd:0 CVE-2026-2:nvd:1]" {
		t.Errorf("high floor = %v", got)
	}
	if fmt.Sprint(ties.got) != "[CVE-2026-1 CVE-2026-2 CVE-2026-3 CVE-2026-7]" {
		t.Errorf("asked about %v, want the rows at or above the floor", ties.got)
	}
	if !res.Fed || len(res.Coverage) != 1 || res.Enrichment != nil {
		t.Errorf("the index's flags were not passed on: %+v", res)
	}
	if a := res.Alerts[0]; a.FirstNamedBy != "nvd" || len(a.Sources) != 1 || a.Sources[0].SourceID != a.CVE {
		t.Errorf("the line's sources were not passed on: %+v", a)
	}
	// No matching runs on this node: the page must not read "no product hit".
	if !res.EstateUnavailable || res.Matching != nil {
		t.Errorf("no matching wired: %+v", res)
	}

	m := res.Alerts[0].Matches
	if m[0].Component != "zlib" || m[0].Rung != domain.RungMatch || m[0].Kind != "match" || m[0].MatchedOn != app.MatchedOnThemis || m[0].SourceName != "" {
		t.Errorf("the engine's match comes first: %+v", m[0])
	}
	if a := m[1]; a.ProductID != "p1" || a.Component != "openssl-libs" || a.Kind != "name" || fmt.Sprint(a.ReleaseIDs) != "[r1 r2]" ||
		!a.FirstAssociatedAt.Equal(early) || a.ComponentIdentity != "name:openssl-libs" || a.SourceName != "openssl-libs" {
		t.Errorf("one product, one component across two releases: %+v", a)
	}
	if a := m[2]; a.ProductID != "p2" || a.Component != "openssl-libs" || fmt.Sprint(a.ReleaseIDs) != "[r3]" {
		t.Errorf("the same component in another product: %+v", a)
	}
	// A component the SBOM gave no name shows its purl.
	if a := res.Alerts[3].Matches[0]; a.Component != "pkg:golang/example.org/x/net@v0.1.0" || a.Kind != "identity" || a.MatchedOn != "golang/example.org/x/net" {
		t.Errorf("identity match = %+v", a)
	}

	for floor, want := range map[string]int{"critical": 1, "medium": 5, "LOW": 6, "bogus": 4} {
		res, err := svc.Alerts(context.Background(), 7, floor)
		if err != nil || len(res.Alerts) != want {
			t.Errorf("floor %q: %d rows (%v), want %d", floor, len(res.Alerts), err, want)
		}
	}
}

// EDR-PSIRT-02 I2: the read asks no source. A line the enrichment queue has already filled
// arrives from the index with CVE.org's score on it, and the queue's state is passed on beside
// the list.
func TestPSIRT_ReadsEnrichedLinesAndStatesTheQueue(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	world := &psirtWorld{
		rows: []app.PublishedCVE{
			{CVE: "CVE-2026-10", Score: 9.1, Severity: "critical", Published: now},
			{CVE: "CVE-2026-11", Published: now}, // still waiting: no score, so not an alert
		},
		scoreSource: map[string]string{"CVE-2026-10": "cveorg"},
		enrichment:  &app.EnrichStatus{Source: "cveorg", Pending: 1, Failing: 1, LastError: "status 429"},
	}
	ties := &psirtTies{rows: []domain.Association{storedTie("CVE-2026-10", "r1", "p1", "openssl-libs", domain.RungName, now)}}
	res, err := app.NewPSIRTService(world, ties).Alerts(context.Background(), 7, "high")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Alerts) != 1 || res.Alerts[0].CVE != "CVE-2026-10" || res.Alerts[0].ScoreSource != "cveorg" || len(res.Alerts[0].Matches) != 1 {
		t.Errorf("alerts = %+v", res.Alerts)
	}
	if e := res.Enrichment; e == nil || e.Pending != 1 || e.Failing != 1 || e.LastError != "status 429" {
		t.Errorf("enrichment = %+v", e)
	}
}

// A world index or a tie store that cannot be read is an error, never an empty list. The state
// of the matching is passed on, and a matching that has never completed and last failed never
// reads as "no product hit".
func TestPSIRT_FailuresAndMatchingState(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()
	world := &psirtWorld{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Score: 9.8, Published: now}}}

	if _, err := app.NewPSIRTService(&psirtWorld{err: app.ErrPublishedUnavailable}, &psirtTies{}).Alerts(ctx, 7, "high"); !errors.Is(err, app.ErrPublishedUnavailable) {
		t.Errorf("world failure = %v", err)
	}
	down := errors.New("db down")
	if _, err := app.NewPSIRTService(world, &psirtTies{err: down}).Alerts(ctx, 7, "high"); !errors.Is(err, down) {
		t.Errorf("tie store failure = %v", err)
	}

	estate, sboms, inv := psirtEstateFixture()
	store := &candStore{}
	matching := app.NewCandidateService(estate, sboms, inv, store, &movingClock{now: now})
	svc := app.NewPSIRTService(world, &psirtTies{}).WithMatching(matching)

	// Before the first pass: nothing has failed, so nothing is claimed either way.
	res, err := svc.Alerts(ctx, 7, "high")
	if err != nil || res.EstateUnavailable || res.Matching == nil || !res.Matching.LastSuccessAt.IsZero() {
		t.Fatalf("before the first pass: %+v, %v", res, err)
	}
	// A pass that fails before any has completed: the estate was never read.
	estate.err = errors.New("registry down")
	if _, err := matching.RunOnce(ctx); err == nil {
		t.Fatal("a failed walk is an error")
	}
	if res, _ := svc.Alerts(ctx, 7, "high"); !res.EstateUnavailable || res.Matching.LastError != "registry down" {
		t.Errorf("never completed, last try failed: %+v", res)
	}
	// A pass completes: the state says when and what it could not check.
	estate.err = nil
	if _, err := matching.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	res, _ = svc.Alerts(ctx, 7, "high")
	if res.EstateUnavailable || !res.Matching.LastSuccessAt.Equal(now) || res.Matching.LastError != "" ||
		res.Matching.Releases != 4 || res.Matching.Checked != 3 || len(res.Matching.NotChecked) != 1 {
		t.Errorf("after a complete pass: %+v", res.Matching)
	}
	// A later failure keeps the stored ties in force: the last complete pass stands.
	estate.err = errors.New("registry down")
	_, _ = matching.RunOnce(ctx)
	if res, _ := svc.Alerts(ctx, 7, "high"); res.EstateUnavailable || res.Matching.LastError == "" || res.Matching.LastSuccessAt.IsZero() {
		t.Errorf("a later failure: %+v", res.Matching)
	}
}

// Rows sort deterministically: same score and time order by CVE id. Two products with one name
// stay two products, ordered by id.
func TestPSIRT_TieOrder(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	world := &psirtWorld{rows: []app.PublishedCVE{
		{CVE: "CVE-2026-9", Score: 7.5, Published: now},
		{CVE: "CVE-2026-8", Score: 7.5, Published: now},
	}}
	a, b := storedTie("CVE-2026-8", "r1", "p9", "a1b", domain.RungName, now), storedTie("CVE-2026-8", "r2", "p8", "a1b", domain.RungName, now)
	a.ProductName, b.ProductName = "same", "same"
	c := storedTie("CVE-2026-8", "r2", "p8", "a0a", domain.RungName, now)
	c.ProductName = "same"
	res, _ := app.NewPSIRTService(world, &psirtTies{rows: []domain.Association{a, b, c}}).Alerts(context.Background(), 7, "high")
	if len(res.Alerts) != 2 || res.Alerts[0].CVE != "CVE-2026-8" {
		t.Errorf("row order = %+v", res.Alerts)
	}
	if m := res.Alerts[0].Matches; len(m) != 3 || m[0].ProductID != "p8" || m[0].Component != "a0a" || m[1].ProductID != "p8" || m[2].ProductID != "p9" {
		t.Errorf("same-name products = %+v", m)
	}
}

// A match states what the engine says about the version (EDR-PSIRT-02 D5): two releases of one
// product with different answers are two matches, the latest check and the earliest tie are
// kept, and matches that differ only in the answer have a fixed order.
func TestPSIRT_MatchesCarryTheEngineAnswer(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	world := &psirtWorld{rows: []app.PublishedCVE{{CVE: "CVE-2026-8", Score: 9.1, Published: now}}}
	judged := func(release string, rung int, code domain.VerdictReasonCode, at time.Time) domain.Association {
		a := storedTie("CVE-2026-8", release, "p1", "libz", rung, now)
		a.Judgement = domain.AssociationJudgement{Code: code, JudgedAt: at}
		return a
	}
	in1 := judged("r1", domain.RungIdentity, domain.ReasonInRange, now.Add(time.Hour))
	in2 := judged("r2", domain.RungIdentity, domain.ReasonInRange, now.Add(2*time.Hour))
	in2.FirstAssociatedAt = now.Add(-time.Hour)
	in3 := judged("r5", domain.RungIdentity, domain.ReasonInRange, now.Add(30*time.Minute))
	out := judged("r3", domain.RungIdentity, domain.ReasonOutOfRange, now.Add(time.Hour))
	waitingCard := storedTie("CVE-2026-8", "r4", "p1", "libz", domain.RungIdentity, now)
	waitingCard.Judgement = domain.Waiting(domain.PendingCardNotFound)
	waitingInv := storedTie("CVE-2026-8", "r6", "p1", "libz", domain.RungIdentity, now)
	waitingInv.Judgement = domain.Waiting(domain.PendingInventory)
	engine := storedTie("CVE-2026-8", "r1", "p1", "zlib", domain.RungMatch, now)
	engine.EngineCode = domain.ReasonBelowVendorFix
	engine.Judgement = domain.AssociationJudgement{Code: domain.ReasonOutOfRange, JudgedAt: now.Add(9 * time.Hour)}
	name := storedTie("CVE-2026-8", "r1", "p1", "zlibng", domain.RungName, now)
	asked := storedTie("CVE-2026-8", "r2", "p1", "zlibng", domain.RungName, now)
	asked.CheckRequestedAt, asked.CheckRequestedBy = now, "key:k1"
	asked.Judgement = domain.Waiting(domain.PendingCard)

	ties := &psirtTies{rows: []domain.Association{name, asked, waitingInv, waitingCard, out, in3, in2, in1, engine}}
	res, err := app.NewPSIRTService(world, ties).Alerts(context.Background(), 7, "high")
	if err != nil || len(res.Alerts) != 1 {
		t.Fatalf("alerts = %+v, %v", res, err)
	}
	var got []string
	for _, m := range res.Alerts[0].Matches {
		got = append(got, fmt.Sprintf("%d %s %s/%s/%s %v asked:%t", m.Rung, m.Component, m.VersionStatus, m.ReasonCode, m.Pending, m.ReleaseIDs, m.CheckRequested))
	}
	sameLines(t, "matches", got, []string{
		"1 zlib affected/below_vendor_fix/ [r1] asked:false",
		"2 libz unknown//card_not_found [r4] asked:false",
		"2 libz unknown//inventory [r6] asked:false",
		"2 libz affected/in_range/ [r1 r2 r5] asked:false",
		"2 libz not_affected/out_of_range/ [r3] asked:false",
		"4 zlibng unknown//card [r2] asked:true",
		"4 zlibng unknown//person [r1] asked:false",
	})
	m := res.Alerts[0].Matches
	if !m[0].CheckedAt.IsZero() {
		t.Errorf("the engine's own match states no check time of a tie: %s", m[0].CheckedAt)
	}
	if !m[3].CheckedAt.Equal(now.Add(2*time.Hour)) || !m[3].FirstAssociatedAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("latest check and earliest tie: checked %s, first %s", m[3].CheckedAt, m[3].FirstAssociatedAt)
	}
	if !m[1].CheckedAt.IsZero() || !m[6].CheckedAt.IsZero() {
		t.Error("a waiting match was never checked")
	}
}

// EDR-PSIRT-02 step I5: the ties of one CVE, ungrouped, as a PSIRT case in Governance reads
// them: one row per component of a release, with the rung by name and the engine's word.
func TestPSIRT_TiesOfOneCVE(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	engine := storedTie("CVE-2026-8", "r1", "p1", "zlib", domain.RungMatch, now)
	engine.ComponentPURL, engine.EngineCode = "pkg:generic/zlib@1.2", domain.ReasonNoRange
	judged := storedTie("CVE-2026-8", "r2", "p2", "libz", domain.RungIdentity, now)
	judged.Judgement = domain.AssociationJudgement{Code: domain.ReasonOutOfRange, JudgedAt: now}
	name := storedTie("CVE-2026-8", "r3", "p2", "zlibng", domain.RungName, now)
	retired := storedTie("CVE-2026-8", "r4", "p2", "gone", domain.RungName, now)
	retired.RetiredAt = now
	other := storedTie("CVE-2026-9", "r1", "p1", "zlib", domain.RungMatch, now)

	ties := &psirtTies{rows: []domain.Association{engine, judged, name, retired, other}}
	svc := app.NewPSIRTService(&psirtWorld{}, ties)
	got, err := svc.Ties(context.Background(), "CVE-2026-8")
	if err != nil || len(got) != 3 {
		t.Fatalf("ties = %+v, %v", got, err)
	}
	if len(ties.got) != 1 || ties.got[0] != "CVE-2026-8" {
		t.Fatalf("asked the store for %v", ties.got)
	}
	if e := got[0]; e.ReleaseID != "r1" || e.ProductID != "p1" || e.ProductName != "product-p1" || e.ComponentKey != "name:zlib" ||
		e.ComponentName != "zlib" || e.ComponentPURL != "pkg:generic/zlib@1.2" || e.ComponentIdentity != "name:zlib" ||
		e.Rung != domain.RungMatch || e.Kind != "match" || e.ReasonCode != domain.ReasonNoRange ||
		e.VersionStatus != domain.VersionCannotTell || e.Pending != "" || !e.FirstAssociatedAt.Equal(now) {
		t.Fatalf("engine tie = %+v", e)
	}
	if j := got[1]; j.Kind != "identity" || j.VersionStatus != domain.VersionNotAffected || j.ReasonCode != domain.ReasonOutOfRange {
		t.Fatalf("judged tie = %+v", j)
	}
	if n := got[2]; n.Kind != "name" || n.VersionStatus != domain.VersionUnknown || n.Pending != domain.PendingPerson {
		t.Fatalf("name tie = %+v", n)
	}

	ties.err = errors.New("db down")
	if _, err := svc.Ties(context.Background(), "CVE-2026-8"); err == nil {
		t.Fatal("a store that cannot be read is an error")
	}
}

// EDR-PSIRT-02 D8: the window says which date the days count. "Updated" reads the lines a
// source changed; "associated" reads the CVEs first tied to the estate in the window, whatever
// their publish date. An unknown window is the default one, and the answer says which it was.
func TestPSIRT_Windows(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()
	world := &psirtWorld{
		now:     now,
		rows:    []app.PublishedCVE{{CVE: "CVE-2026-1", Score: 9.8, Published: now}, {CVE: "CVE-2024-7", Score: 8.1, Published: now.AddDate(-2, 0, 0)}},
		updated: []app.PublishedCVE{{CVE: "CVE-2025-3", Score: 7.5, Published: now.AddDate(-1, 0, 0), Modified: now}},
	}
	ties := &psirtTies{tied: []string{"CVE-2024-7"}}
	svc := app.NewPSIRTService(world, ties)

	res, err := svc.AlertsIn(ctx, app.AlertQuery{Days: 7, Window: app.WindowUpdated})
	if err != nil || res.Window != app.WindowUpdated || len(res.Alerts) != 1 || res.Alerts[0].CVE != "CVE-2025-3" {
		t.Errorf("updated: %+v, %v", res, err)
	}
	res, err = svc.AlertsIn(ctx, app.AlertQuery{Days: 7, Window: app.WindowAssociated})
	if err != nil || res.Window != app.WindowAssociated || len(res.Alerts) != 1 || res.Alerts[0].CVE != "CVE-2024-7" {
		t.Errorf("associated: %+v, %v", res, err)
	}
	if !ties.since.Equal(now.AddDate(0, 0, -7)) || fmt.Sprint(world.ofAsked) != "[CVE-2024-7]" {
		t.Errorf("associated asked since %v for %v", ties.since, world.ofAsked)
	}
	res, err = svc.AlertsIn(ctx, app.AlertQuery{Days: 7, Window: "bogus"})
	if err != nil || res.Window != app.WindowPublished || len(res.Alerts) != 2 {
		t.Errorf("default window: %+v, %v", res, err)
	}
	// The ties cannot be read: an error, never "nothing newly associated".
	down := errors.New("db down")
	if _, err := app.NewPSIRTService(world, &psirtTies{tiedErr: down}).AlertsIn(ctx, app.AlertQuery{Window: app.WindowAssociated}); !errors.Is(err, down) {
		t.Errorf("associated with the ties down: %v", err)
	}
}

// EDR-PSIRT-02 D8, the filter "unscored or incomplete": instead of a floor, the rows no source
// has scored and the rows whose record still waits. A scored, complete row is left out. What
// the line knows about completeness and exploitation is carried onto the alert.
func TestPSIRT_UnscoredListsWhatIsNotComplete(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	world := &psirtWorld{
		rows: []app.PublishedCVE{
			{CVE: "CVE-2026-1", Score: 9.8, Published: now},
			{CVE: "CVE-2026-2", Published: now},
			{CVE: "CVE-2026-3", Score: 5.0, Published: now},
		},
		incomplete: map[string]bool{"CVE-2026-3": true},
		exploited:  map[string]bool{"CVE-2026-1": true},
	}
	svc := app.NewPSIRTService(world, &psirtTies{})
	res, err := svc.AlertsIn(context.Background(), app.AlertQuery{MinSeverity: " Unscored "})
	if err != nil || len(res.Alerts) != 2 || res.Alerts[0].CVE != "CVE-2026-3" || res.Alerts[1].CVE != "CVE-2026-2" || !res.Alerts[0].Incomplete || res.Alerts[1].Incomplete {
		t.Errorf("unscored: %+v, %v", res.Alerts, err)
	}
	res, err = svc.Alerts(context.Background(), 7, "high")
	if err != nil || len(res.Alerts) != 1 || !res.Alerts[0].KnownExploited {
		t.Errorf("high: %+v, %v", res.Alerts, err)
	}
}

// EDR-PSIRT-02 step I7: a CVE no source has scored is listed at the severity word a vendor gave
// its advisory ("important" is high, "moderate" medium). A score always wins over the word,
// whichever is higher, because the word rates a whole advisory. A row listed by its word sits
// with its band, below the scored rows of that band. A word nobody knows lists nothing.
func TestPSIRT_AVendorWordStartsAnAlert(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	world := &psirtWorld{
		rows: []app.PublishedCVE{
			{CVE: "CVE-2026-1", Score: 7.5, Published: now},
			{CVE: "CVE-2026-2", Published: now},                               // important, no score
			{CVE: "CVE-2026-3", Published: now},                               // critical, no score
			{CVE: "CVE-2026-4", Published: now},                               // moderate, no score
			{CVE: "CVE-2026-5", Score: 4.0, Published: now},                   // scored medium, the vendor says critical
			{CVE: "CVE-2026-6", Published: now},                               // a word nobody knows
			{CVE: "CVE-2026-7", Score: 9.1, Published: now},                   // scored critical
			{CVE: "CVE-2026-8", Published: now.Add(time.Hour), Summary: "s8"}, // important, no score, newer
		},
		vendor: map[string]string{"CVE-2026-2": "important", "CVE-2026-3": "critical", "CVE-2026-4": "moderate",
			"CVE-2026-5": "critical", "CVE-2026-6": "urgent", "CVE-2026-8": "important"},
		namedOnly: map[string]bool{"CVE-2026-3": true},
	}
	svc := app.NewPSIRTService(world, &psirtTies{})
	ids := func(min string) string {
		t.Helper()
		res, err := svc.AlertsIn(context.Background(), app.AlertQuery{MinSeverity: min})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range res.Alerts {
			out = append(out, a.CVE[len("CVE-2026-"):])
		}
		return fmt.Sprint(out)
	}
	if got := ids("high"); got != "[7 3 1 8 2]" {
		t.Errorf("high and above = %v", got)
	}
	if got := ids("critical"); got != "[7 3]" {
		t.Errorf("critical = %v", got)
	}
	if got := ids("medium"); got != "[7 3 1 8 2 5 4]" {
		t.Errorf("medium and above = %v", got)
	}
	// The rows with no score stay what they are: unscored. The word does not hide them.
	if got := ids("unscored"); got != "[3 8 2 4 6]" {
		t.Errorf("unscored = %v", got)
	}
	res, err := svc.Alerts(context.Background(), 7, "critical")
	if err != nil {
		t.Fatal(err)
	}
	if a := res.Alerts[1]; a.CVE != "CVE-2026-3" || !a.NamedOnly || a.VendorSeverity != "critical" || a.VendorSeveritySource != "vendor-a" || a.Score != 0 {
		t.Errorf("the row a vendor rated: %+v", a)
	}
}

// EDR-PSIRT-02 step I9: the records that name one CVE, as Governance reads them to propose a
// join. The CVE's own records come first, then the others by source and id; a record of another
// CVE is not among them.
func TestPSIRT_RecordsNamingOneCVE(t *testing.T) {
	world := &psirtWorld{
		rows: []app.PublishedCVE{{CVE: "CVE-2026-8", Score: 9.8}, {CVE: "CVE-2026-9", Score: 5}},
		sources: map[string][]app.LineSource{"CVE-2026-8": {
			{Source: "vendor-b", SourceID: "ADV-2", Severity: "important"},
			{Source: "cveorg", SourceID: "CVE-2026-8"},
			{Source: "vendor-a", SourceID: "ADV-9"},
			{Source: "vendor-a", SourceID: "ADV-1"},
		}},
	}
	svc := app.NewPSIRTService(world, &psirtTies{})
	got, err := svc.Records(context.Background(), "CVE-2026-8")
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, r := range got {
		order = append(order, fmt.Sprintf("%s/%s/%v", r.Source, r.SourceID, r.Own))
	}
	if want := "cveorg/CVE-2026-8/true nvd/CVE-2026-8/true vendor-a/ADV-1/false vendor-a/ADV-9/false vendor-b/ADV-2/false"; strings.Join(order, " ") != want {
		t.Fatalf("records = %v, want %s", order, want)
	}
	if got[4].Severity != "important" {
		t.Errorf("the source's own words are carried: %+v", got[4])
	}
	if len(world.ofAsked) != 1 || world.ofAsked[0] != "CVE-2026-8" {
		t.Errorf("asked the index for %v", world.ofAsked)
	}
	if none, err := svc.Records(context.Background(), "CVE-2026-7"); err != nil || len(none) != 0 {
		t.Errorf("a CVE the index does not hold = %v, %v", none, err)
	}
	world.err = errors.New("db down")
	if _, err := svc.Records(context.Background(), "CVE-2026-8"); err == nil {
		t.Fatal("an index that cannot be read is an error")
	}
}
