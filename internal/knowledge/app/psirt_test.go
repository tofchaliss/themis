package app_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
)

type psirtWorld struct {
	rows     []app.PublishedCVE
	fed      bool
	coverage []app.SourceCoverage
	// scoreSource names, per CVE, the source whose score the line shows; "nvd" when absent.
	scoreSource map[string]string
	enrichment  *app.EnrichStatus
	err         error
}

// Listing serves the rows as index lines: a scored row is one NVD stated, as the stored index
// would name it, unless scoreSource names another source for it.
func (w *psirtWorld) Listing(context.Context, int) (app.WorldListing, error) {
	out := app.WorldListing{Fed: w.fed, Coverage: w.coverage, Enrichment: w.enrichment}
	for _, r := range w.rows {
		l := app.WorldLine{PublishedCVE: r, FirstNamedBy: "nvd", Sources: []app.LineSource{{Source: "nvd", SourceID: r.CVE, Score: r.Score}}}
		if r.Score > 0 {
			l.ScoreSource = "nvd"
			if src, ok := w.scoreSource[r.CVE]; ok {
				l.ScoreSource = src
			}
		}
		out.Lines = append(out.Lines, l)
	}
	return out, w.err
}

type psirtEngine struct {
	m   map[string][]app.EngineMatch
	err error
	got []string
}

func (e *psirtEngine) MatchesByCVE(_ context.Context, cves []string) (map[string][]app.EngineMatch, error) {
	e.got = append(e.got, cves...)
	return e.m, e.err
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
	ids map[string]string
	err error
}

func (s psirtSBOMs) SBOMForRelease(_ context.Context, releaseID string) (string, bool, error) {
	id, ok := s.ids[releaseID]
	return id, ok, s.err
}

type psirtInventory struct {
	inv map[string]app.Inventory
	err error
}

func (i psirtInventory) GetInventory(_ context.Context, evidenceID string) (app.Inventory, error) {
	return i.inv[evidenceID], i.err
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
		"e3": {Components: []app.InventoryComponent{{Name: "golang.org/x/net"}}},
	}}
	return estate, sboms, inv
}

// EDR-PSIRT-01 P2: the floor filters by original score (unscored rows never alert), rows sort by
// score then newest, and each row carries the components it may hit in every product.
func TestPSIRT_AlertsMatchAndFilter(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	world := &psirtWorld{rows: []app.PublishedCVE{
		{CVE: "CVE-2026-1", Score: 9.8, Severity: "critical", Published: now.Add(-time.Hour), Affected: []string{"openssl"}},
		{CVE: "CVE-2026-2", Score: 7.5, Severity: "high", Published: now.Add(-2 * time.Hour), Affected: []string{"net", "libxml2"}, AffectedRefs: []string{"golang:net", "xmlsoft:libxml2"}},
		{CVE: "CVE-2026-3", Score: 7.5, Severity: "high", Published: now.Add(-time.Hour), Affected: []string{"nothing-here"}},
		{CVE: "CVE-2026-4", Score: 5.0, Severity: "medium", Published: now, Affected: []string{"openssl"}},
		{CVE: "CVE-2026-5", Score: 2.0, Severity: "low", Published: now, Affected: []string{"openssl"}},
		{CVE: "CVE-2026-6", Published: now, Affected: []string{"openssl"}}, // unscored
		{CVE: "CVE-2026-7", Score: 7.5, Severity: "high", Published: now.Add(-time.Hour), Affected: []string{"x1y"}},
	}}
	estate, sboms, inv := psirtEstateFixture()
	svc := app.NewPSIRTService(world, estate, sboms, inv, &movingClock{now: now})

	res, err := svc.Alerts(context.Background(), 7, "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range res.Alerts {
		got = append(got, fmt.Sprintf("%s:%s:%d", a.CVE, a.ScoreSource, len(a.Matches)))
	}
	if fmt.Sprint(got) != "[CVE-2026-1:nvd:1 CVE-2026-3:nvd:0 CVE-2026-7:nvd:0 CVE-2026-2:nvd:2]" {
		t.Errorf("high floor = %v", got)
	}
	if res.EstateUnavailable || res.Enrichment != nil {
		t.Errorf("flags = %+v", res)
	}
	m := res.Alerts[3].Matches
	if fmt.Sprintf("%+v", m) != "[{ProductID:p1 ProductName:product-a Component:libxml2 MatchedOn:libxml2} {ProductID:p2 ProductName:product-b Component:golang.org/x/net MatchedOn:golang:net}]" {
		t.Errorf("matches = %+v", m)
	}
	if mm := res.Alerts[0].Matches; len(mm) != 1 || mm[0].Component != "openssl-libs" || mm[0].MatchedOn != "openssl" {
		t.Errorf("one product, one component even across two releases: %+v", mm)
	}

	for floor, want := range map[string]int{"critical": 1, "medium": 5, "LOW": 6, "bogus": 4} {
		res, err := svc.Alerts(context.Background(), 7, floor)
		if err != nil || len(res.Alerts) != want {
			t.Errorf("floor %q: %d rows (%v), want %d", floor, len(res.Alerts), err, want)
		}
	}
	// The estate walk is reused within its TTL.
	if estate.calls != 1 {
		t.Errorf("estate walked %d times, want once within the TTL", estate.calls)
	}
}

// EDR-PSIRT-02 I2: the read asks no source. A line the enrichment queue has already filled
// arrives from the index with CVE.org's score and names on it, and the queue's state is passed
// on beside the list.
func TestPSIRT_ReadsEnrichedLinesAndStatesTheQueue(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	world := &psirtWorld{
		rows: []app.PublishedCVE{
			{CVE: "CVE-2026-10", Score: 9.1, Severity: "critical", Published: now, Affected: []string{"openssl"}, AffectedRefs: []string{"example:openssl"}},
			{CVE: "CVE-2026-11", Published: now}, // still waiting: no score, so not an alert
		},
		scoreSource: map[string]string{"CVE-2026-10": "cveorg"},
		enrichment:  &app.EnrichStatus{Source: "cveorg", Pending: 1, Failing: 1, LastError: "status 429"},
	}
	estate, sboms, inv := psirtEstateFixture()
	res, err := app.NewPSIRTService(world, estate, sboms, inv, &movingClock{now: now}).Alerts(context.Background(), 7, "high")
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

// An estate that cannot be read never reads as "no product hit": the rows are listed and the
// flag is set. A world source failure is an error.
func TestPSIRT_EstateAndWorldFailures(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	world := &psirtWorld{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Score: 9.8, Published: now, Affected: []string{"openssl"}}}}
	estate, sboms, inv := psirtEstateFixture()

	cases := map[string]*app.PSIRTService{
		"unwired":         app.NewPSIRTService(world, nil, sboms, inv, &movingClock{now: now}),
		"registry down":   app.NewPSIRTService(world, &psirtEstate{err: errors.New("registry down")}, sboms, inv, &movingClock{now: now}),
		"evidence list":   app.NewPSIRTService(world, estate, psirtSBOMs{err: errors.New("401")}, inv, &movingClock{now: now}),
		"inventory fails": app.NewPSIRTService(world, estate, sboms, psirtInventory{err: errors.New("500")}, &movingClock{now: now}),
	}
	for name, svc := range cases {
		res, err := svc.Alerts(context.Background(), 7, "high")
		if err != nil || !res.EstateUnavailable || len(res.Alerts) != 1 || len(res.Alerts[0].Matches) != 0 {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
	}

	if _, err := app.NewPSIRTService(&psirtWorld{err: app.ErrPublishedUnavailable}, estate, sboms, inv, &movingClock{now: now}).
		Alerts(context.Background(), 7, "high"); !errors.Is(err, app.ErrPublishedUnavailable) {
		t.Errorf("world failure = %v", err)
	}

	// The estate cache expires after its TTL.
	clock := &movingClock{now: now}
	fresh := &psirtEstate{releases: estate.releases}
	svc := app.NewPSIRTService(world, fresh, sboms, inv, clock)
	_, _ = svc.Alerts(context.Background(), 7, "high")
	clock.now = now.Add(app.PSIRTEstateTTL + time.Second)
	_, _ = svc.Alerts(context.Background(), 7, "high")
	if fresh.calls != 2 {
		t.Errorf("estate walked %d times, want 2 across the TTL", fresh.calls)
	}
}

// Ties sort deterministically: same score and time order by CVE id.
func TestPSIRT_TieOrder(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	world := &psirtWorld{rows: []app.PublishedCVE{
		{CVE: "CVE-2026-9", Score: 7.5, Published: now, Affected: []string{"a1b"}},
		{CVE: "CVE-2026-8", Score: 7.5, Published: now, Affected: []string{"a1b"}},
	}}
	// Two products with one name stay two products, ordered by id.
	estate := &psirtEstate{releases: map[string]app.ProductRef{"r1": {ID: "p9", Name: "same"}, "r2": {ID: "p8", Name: "same"}}}
	sboms := psirtSBOMs{ids: map[string]string{"r1": "e1", "r2": "e1"}}
	inv := psirtInventory{inv: map[string]app.Inventory{"e1": {Components: []app.InventoryComponent{{Name: "a1b"}}}}}
	res, _ := app.NewPSIRTService(world, estate, sboms, inv, &movingClock{now: now}).Alerts(context.Background(), 7, "high")
	if len(res.Alerts) != 2 || res.Alerts[0].CVE != "CVE-2026-8" {
		t.Errorf("tie order = %+v", res.Alerts)
	}
	if m := res.Alerts[0].Matches; len(m) != 2 || m[0].ProductID != "p8" || m[1].ProductID != "p9" {
		t.Errorf("same-name products = %+v", m)
	}
}

// EDR-PSIRT-01 P4: a CVE Themis already filed shows the products its own correlation found,
// marked "themis" and listed first; a name match for the same component is not repeated; a
// release outside the estate walk is left out; only carded rows are asked about. The index's
// "fed" flag, its coverage and each line's own sources are passed on (EDR-PSIRT-02 I1).
func TestPSIRT_EngineMatchesForCardedRows(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	cov := []app.SourceCoverage{{Source: "nvd", Status: app.CoverageOK, CoveredFrom: now.Add(-720 * time.Hour), CoveredUpTo: now}}
	world := &psirtWorld{fed: true, coverage: cov, rows: []app.PublishedCVE{
		{CVE: "CVE-2026-30", Score: 8.2, Published: now, Carded: true, Affected: []string{"libxml2", "openssl"}},
		{CVE: "CVE-2026-31", Score: 7.5, Published: now, Carded: true},
		{CVE: "CVE-2026-32", Score: 7.5, Published: now, Affected: []string{"openssl"}},
		{CVE: "CVE-2026-33", Score: 4.0, Published: now, Carded: true},
	}}
	engine := &psirtEngine{m: map[string][]app.EngineMatch{
		"CVE-2026-30": {{ReleaseID: "r2", Component: "libxml2"}, {ReleaseID: "r1", Component: "libxml2"}, {ReleaseID: "r3", Component: "libxml2"}, {ReleaseID: "r1", Component: "libxml2-utils"}, {ReleaseID: "gone", Component: "x"}},
		"CVE-2026-31": {{ReleaseID: "gone", Component: "x"}},
	}}
	estate, sboms, inv := psirtEstateFixture()
	svc := app.NewPSIRTService(world, estate, sboms, inv, &movingClock{now: now}).WithEngine(engine)
	res, err := svc.Alerts(context.Background(), 7, "high")
	if err != nil || !res.Fed || len(res.Coverage) != 1 || res.Coverage[0].Status != app.CoverageOK || res.EstateUnavailable {
		t.Fatalf("res = %+v, %v", res, err)
	}
	if a := res.Alerts[0]; a.FirstNamedBy != "nvd" || len(a.Sources) != 1 || a.Sources[0].SourceID != a.CVE || a.ScoreSource != "nvd" {
		t.Errorf("the line's sources were not passed on: %+v", a)
	}
	if fmt.Sprint(engine.got) != "[CVE-2026-30 CVE-2026-31]" {
		t.Errorf("asked about %v, want the carded rows at or above the floor", engine.got)
	}
	by := map[string][]app.PSIRTMatch{}
	for _, a := range res.Alerts {
		by[a.CVE] = a.Matches
	}
	if got := fmt.Sprintf("%+v", by["CVE-2026-30"]); got != "[{ProductID:p1 ProductName:product-a Component:libxml2 MatchedOn:themis} {ProductID:p1 ProductName:product-a Component:libxml2-utils MatchedOn:themis} {ProductID:p2 ProductName:product-b Component:libxml2 MatchedOn:themis} {ProductID:p1 ProductName:product-a Component:openssl-libs MatchedOn:openssl}]" {
		t.Errorf("engine matches = %s", got)
	}
	if len(by["CVE-2026-31"]) != 0 || len(by["CVE-2026-32"]) != 1 {
		t.Errorf("a release gone from the estate adds nothing; an uncarded row keeps its name match: %+v", by)
	}

	// An engine read that fails says the estate view is incomplete, never "no product hit".
	failing := app.NewPSIRTService(world, estate, sboms, inv, &movingClock{now: now}).WithEngine(&psirtEngine{err: errors.New("db down")})
	if res, err := failing.Alerts(context.Background(), 7, "high"); err != nil || !res.EstateUnavailable {
		t.Errorf("engine down: %+v, %v", res, err)
	}
	// Without an estate there is no product to name, so the engine is not asked.
	unwired := &psirtEngine{}
	_, _ = app.NewPSIRTService(world, nil, sboms, inv, &movingClock{now: now}).WithEngine(unwired).Alerts(context.Background(), 7, "high")
	if len(unwired.got) != 0 {
		t.Errorf("asked without an estate: %v", unwired.got)
	}
}

// The background refresh (PSIRT-COLD-READ-1): it walks when the kept inventory is older than
// the age it is given and not before; a page read after it pays for no walk; a failed refresh
// keeps the old copy until its time is over, and only then does the read say the inventory
// could not be read.
func TestPSIRT_RefreshEstate(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	world := &psirtWorld{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Published: now, Score: 9.8, Severity: "critical", Affected: []string{"openssl"}}}}
	estate, sboms, inv := psirtEstateFixture()
	ctx := context.Background()

	// Nothing to refresh on a node with no estate source: no error to log every few minutes.
	if err := app.NewPSIRTService(world, nil, sboms, inv, &movingClock{now: now}).RefreshEstate(ctx, time.Minute); err != nil {
		t.Errorf("unwired: %v", err)
	}

	clock := &movingClock{now: now}
	svc := app.NewPSIRTService(world, estate, sboms, inv, clock)
	const age = 8 * time.Minute
	if err := svc.RefreshEstate(ctx, age); err != nil || estate.calls != 1 {
		t.Fatalf("first refresh: %v, walks %d", err, estate.calls)
	}
	res, err := svc.Alerts(ctx, 7, "high")
	if err != nil || res.EstateUnavailable || len(res.Alerts[0].Matches) != 1 || estate.calls != 1 {
		t.Fatalf("a read after the refresh walks nothing: %+v, %v, walks %d", res, err, estate.calls)
	}
	clock.now = now.Add(4 * time.Minute)
	if err := svc.RefreshEstate(ctx, age); err != nil || estate.calls != 1 {
		t.Fatalf("a young copy is not walked again: %v, walks %d", err, estate.calls)
	}
	clock.now = now.Add(9 * time.Minute)
	if err := svc.RefreshEstate(ctx, age); err != nil || estate.calls != 2 {
		t.Fatalf("an old copy is walked again: %v, walks %d", err, estate.calls)
	}

	// Registry goes down. The refresh says so; the read keeps the copy of minute 9.
	estate.err = errors.New("registry down")
	clock.now = now.Add(18 * time.Minute)
	if err := svc.RefreshEstate(ctx, age); err == nil {
		t.Fatal("a failed walk is an error")
	}
	if res, _ := svc.Alerts(ctx, 7, "high"); res.EstateUnavailable || len(res.Alerts[0].Matches) != 1 {
		t.Errorf("the kept copy still serves inside its time: %+v", res)
	}
	clock.now = now.Add(9*time.Minute + app.PSIRTEstateTTL + time.Second)
	if res, _ := svc.Alerts(ctx, 7, "high"); !res.EstateUnavailable {
		t.Errorf("past its time the read says the inventory could not be read: %+v", res)
	}
}

// gatedEstate holds a walk open until it is released, and says when a walk has entered.
type gatedEstate struct {
	*psirtEstate
	entered chan struct{}
	release chan struct{}
}

func (g *gatedEstate) ReleaseProducts(ctx context.Context) (map[string]app.ProductRef, error) {
	g.entered <- struct{}{}
	<-g.release
	return g.psirtEstate.ReleaseProducts(ctx)
}

// A read is not held up by a refresh that is under way: it is answered from the copy already
// kept. And two readers that both find nothing kept cause one walk, not two.
func TestPSIRT_OneWalkAtATimeAndReadsDoNotWait(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	world := &psirtWorld{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Published: now, Score: 9.8, Severity: "critical", Affected: []string{"openssl"}}}}
	inner, sboms, inv := psirtEstateFixture()
	estate := &gatedEstate{psirtEstate: inner, entered: make(chan struct{}), release: make(chan struct{})}
	svc := app.NewPSIRTService(world, estate, sboms, inv, &movingClock{now: now})
	ctx := context.Background()
	read := func(done chan<- app.PSIRTResult) {
		res, _ := svc.Alerts(ctx, 7, "high")
		done <- res
	}

	// Two cold readers: the first is inside the walk, the second starts while it is.
	first, second := make(chan app.PSIRTResult, 1), make(chan app.PSIRTResult, 1)
	go read(first)
	<-estate.entered
	go read(second)
	estate.release <- struct{}{}
	for _, done := range []chan app.PSIRTResult{first, second} {
		select {
		case res := <-done:
			if res.EstateUnavailable || len(res.Alerts[0].Matches) != 1 {
				t.Errorf("cold reader = %+v", res)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a cold reader did not return")
		}
	}
	if inner.calls != 1 {
		t.Fatalf("two cold readers walked %d times, want once", inner.calls)
	}

	// A forced refresh is held inside its walk; a read meanwhile returns at once.
	refreshed := make(chan error, 1)
	go func() { refreshed <- svc.RefreshEstate(ctx, 0) }()
	<-estate.entered
	during := make(chan app.PSIRTResult, 1)
	go read(during)
	select {
	case res := <-during:
		if res.EstateUnavailable || len(res.Alerts[0].Matches) != 1 {
			t.Errorf("read during a refresh = %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a read waited for the refresh under way")
	}
	estate.release <- struct{}{}
	if err := <-refreshed; err != nil || inner.calls != 2 {
		t.Fatalf("refresh: %v, walks %d", err, inner.calls)
	}
}
