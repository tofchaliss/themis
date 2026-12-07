//go:build integration

package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

func cancelledCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// indexLine stores one live source record that names the CVE, so the CVE has an index line.
func indexLine(t *testing.T, st *store.Store, source, cve string, affected, packages []string, at time.Time) {
	t.Helper()
	applyOne(t, st, sourceStatement(t, domain.SourceStatement{
		Source: source, SourceID: cve, CVEs: []string{cve}, Affected: affected, Packages: packages, Score: 9.8, Severity: "critical",
	}, "2026-11-19T00:00:00Z", "2026-11-19T00:00:00Z"), at)
}

// What a pass reads from the index: per CVE, the names and package identities of its LIVE
// current records, side by side. A rejected record, a superseded statement and a record that
// names nothing give nothing.
func TestPSIRTCandidates_IndexNames(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	at := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)

	indexLine(t, st, "nvd", "CVE-2026-0001", []string{"apache:http_server"}, nil, at)
	indexLine(t, st, "cveorg", "CVE-2026-0001", []string{"apache:httpd"}, []string{"npm/left-pad"}, at)
	// A revision: the old names are history and are not read.
	applyOne(t, st, sourceStatement(t, domain.SourceStatement{
		Source: "nvd", SourceID: "CVE-2026-0001", CVEs: []string{"CVE-2026-0001"}, Affected: []string{"apache:http_server", "apache:tomcat"},
	}, "2026-11-19T00:00:00Z", "2026-11-20T00:00:00Z"), at.Add(time.Hour))
	applyOne(t, st, sourceStatement(t, domain.SourceStatement{
		Source: "nvd", SourceID: "CVE-2026-0002", CVEs: []string{"CVE-2026-0002"}, Affected: []string{"acme:widget"}, Status: domain.SourceStatusRejected,
	}, "2026-11-19T00:00:00Z", "2026-11-19T00:00:00Z"), at)
	indexLine(t, st, "nvd", "CVE-2026-0003", nil, nil, at)
	indexLine(t, st, "cveorg", "CVE-2026-0004", nil, []string{"pypi/acme-lib"}, at)
	// A vendor advisory (step I7) names three CVEs: one with own records that name something,
	// one whose own record names nothing, and one no other source holds. Its names are kept
	// apart from the own records' names, and the own record without names still says that the
	// CVE has one and when it was published.
	applyOne(t, st, sourceStatement(t, domain.SourceStatement{
		Source: "vendor-a", SourceID: "ADV-1", CVEs: []string{"CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0005"},
		Severity: "important", Affected: []string{"vendor-a:httpd"},
	}, "2026-12-01T00:00:00Z", ""), at)
	// An own record with a later date: the earliest own date is the one kept.
	applyOne(t, st, sourceStatement(t, domain.SourceStatement{
		Source: "cveorg", SourceID: "CVE-2026-0003", CVEs: []string{"CVE-2026-0003"},
	}, "2026-11-25T00:00:00Z", "2026-11-25T00:00:00Z"), at)

	got, err := st.IndexNames(ctx)
	if err != nil {
		t.Fatal(err)
	}
	own := "2026-11-19 00:00:00 +0000 UTC"
	want := "[{CVE-2026-0001 [apache:httpd apache:http_server apache:tomcat] [npm/left-pad] [vendor-a:httpd] [] true " + own + "}" +
		" {CVE-2026-0003 [] [] [vendor-a:httpd] [] true " + own + "}" +
		" {CVE-2026-0004 [] [pypi/acme-lib] [] [] true " + own + "}" +
		" {CVE-2026-0005 [] [] [vendor-a:httpd] [] false 0001-01-01 00:00:00 +0000 UTC}]"
	if fmt.Sprint(got) != want {
		t.Errorf("IndexNames = %v\n want %v", got, want)
	}
	if _, err := st.IndexNames(cancelledCtx()); err == nil {
		t.Error("a failed query must surface")
	}
}

// Rung 1 comes from the engine's own match table: live rows only, and only for a CVE that has
// an index line.
func TestPSIRTCandidates_IndexEngineTies(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	at := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)

	for _, cve := range []string{"CVE-2024-13", "CVE-2024-14"} {
		f, _, err := service(pool).FoldProposal(ctx, cveID(t, cve), vulnFacts(t, "nvd", value.SeverityHigh))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []app.Match{
			{ReleaseID: "rel-a", Component: app.InventoryComponent{PURL: "pkg:rpm/distro/expat@2.5", Name: "expat"}},
			{ReleaseID: "rel-b", Component: app.InventoryComponent{PURL: "pkg:deb/distro/expat@2.5"}},
			{ReleaseID: "rel-c", Component: app.InventoryComponent{PURL: "pkg:rpm/distro/expat-devel@2.5", Name: "expat-devel"}},
		} {
			m.FaultlineID, m.CVE, m.OccurredAt = f.ID(), cve, time.Now().UTC()
			if _, err := recordCurrent(ctx, st, m); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := pool.Exec(ctx, "UPDATE faultline_matches SET retired_at = now() WHERE release_id = 'rel-c'"); err != nil {
		t.Fatal(err)
	}
	// Only CVE-2024-13 is in the world index.
	indexLine(t, st, "nvd", "CVE-2024-13", []string{"libexpat:expat"}, nil, at)

	got, err := st.IndexEngineTies(ctx)
	if err != nil || fmt.Sprint(got) != "[{CVE-2024-13 rel-a pkg:rpm/distro/expat@2.5 expat} {CVE-2024-13 rel-b pkg:deb/distro/expat@2.5 }]" {
		t.Errorf("IndexEngineTies = %v, %v", got, err)
	}
	if _, err := st.IndexEngineTies(cancelledCtx()); err == nil {
		t.Error("a failed query must surface")
	}
}

func tie(cve, release, key string, rung int, at time.Time) domain.Association {
	return domain.Association{
		Key:           domain.AssociationKey{CVE: cve, ReleaseID: release, ComponentKey: key},
		ComponentName: "httpd", ComponentPURL: key, ComponentIdentity: "rpm/distro/httpd", ProductID: "p1", ProductName: "P1",
		Evidence:          domain.Evidence{Rung: rung, MatchedOn: "apache:http-server", Field: domain.FieldName, SourceVendor: "apache", SourceName: "http-server"},
		FirstAssociatedAt: at, RungSince: at,
	}
}

// An association is written once and keeps its id through a change of rung, a retirement and
// a reactivation; a pass is written whole or not at all; a read lists only what is in force.
func TestPSIRTAssociations_ApplyAndRead(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	at := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	indexLine(t, st, "nvd", "CVE-2026-0001", []string{"apache:http_server"}, nil, at)
	indexLine(t, st, "nvd", "CVE-2026-0002", []string{"apache:http_server"}, nil, at)

	if err := st.ApplyAssociationChanges(ctx, nil); err != nil {
		t.Fatalf("no changes: %v", err)
	}
	a, b := tie("CVE-2026-0001", "rel-a", "pkg:rpm/distro/httpd@2.4.57", domain.RungName, at), tie("CVE-2026-0002", "rel-b", "pkg:rpm/distro/httpd@2.4.57", domain.RungName, at)
	if err := st.ApplyAssociationChanges(ctx, []domain.AssociationChange{{Kind: domain.ChangeCreate, Association: a}, {Kind: domain.ChangeCreate, Association: b}}); err != nil {
		t.Fatal(err)
	}
	all, err := st.Associations(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("Associations = %v, %v", all, err)
	}
	a.ID, b.ID = all[0].ID, all[1].ID
	if all[0] != a || all[1] != b {
		t.Errorf("stored rows read back differently:\n got %+v\n     %+v\nwant %+v\n     %+v", all[0], all[1], a, b)
	}

	// A pass with one row the database refuses writes nothing: the good row beside it is not kept.
	ghost := tie("CVE-2026-9999", "rel-a", "pkg:rpm/distro/httpd@2.4.57", domain.RungName, at)
	third := tie("CVE-2026-0001", "rel-c", "pkg:rpm/distro/httpd@2.4.57", domain.RungName, at)
	if err := st.ApplyAssociationChanges(ctx, []domain.AssociationChange{{Kind: domain.ChangeCreate, Association: third}, {Kind: domain.ChangeCreate, Association: ghost}}); err == nil {
		t.Fatal("a tie to a CVE with no index line must be refused")
	}
	if all, _ := st.Associations(ctx); len(all) != 2 {
		t.Fatalf("a refused pass left %d rows, want 2", len(all))
	}

	// The rung rises, the other row is retired: the ids stay.
	later := at.Add(24 * time.Hour)
	a.Evidence = domain.Evidence{Rung: domain.RungMatch, MatchedOn: domain.MatchedOnEngine, Field: domain.FieldEngine}
	a.PreviousRung, a.RungSince, a.ProductName = domain.RungName, later, "P1 renamed"
	b.RetiredAt, b.RetireCause = later, domain.RetireAliasRejected
	if err := st.ApplyAssociationChanges(ctx, []domain.AssociationChange{{Kind: domain.ChangeUpdate, Association: a}, {Kind: domain.ChangeRetire, Association: b}}); err != nil {
		t.Fatal(err)
	}
	all, _ = st.Associations(ctx)
	if all[0] != a || all[1] != b {
		t.Errorf("after the pass:\n got %+v\n     %+v\nwant %+v\n     %+v", all[0], all[1], a, b)
	}
	active, err := st.ActiveAssociations(ctx, []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"})
	if err != nil || len(active) != 1 || active[0] != a {
		t.Errorf("ActiveAssociations = %+v, %v", active, err)
	}
	if none, err := st.ActiveAssociations(ctx, nil); err != nil || none != nil {
		t.Errorf("no CVEs asked = %v, %v", none, err)
	}

	// What is new to the estate in a window (EDR-PSIRT-02 D8): the CVEs with a tie in force
	// first found in it. The retired tie does not count; a window that starts later has none.
	if got, err := st.AssociatedSince(ctx, at.Add(-time.Hour)); err != nil || fmt.Sprint(got) != "[CVE-2026-0001]" {
		t.Errorf("AssociatedSince = %v, %v", got, err)
	}
	if got, err := st.AssociatedSince(ctx, at.Add(time.Hour)); err != nil || len(got) != 0 {
		t.Errorf("AssociatedSince a later window = %v, %v", got, err)
	}
	if _, err := st.AssociatedSince(cancelledCtx(), at); err == nil {
		t.Error("AssociatedSince: a failed query must surface")
	}

	// Reactivated under the id it was born with.
	b.RetiredAt, b.RetireCause = time.Time{}, ""
	if err := st.ApplyAssociationChanges(ctx, []domain.AssociationChange{{Kind: domain.ChangeUpdate, Association: b}}); err != nil {
		t.Fatal(err)
	}
	if active, _ := st.ActiveAssociations(ctx, []string{"CVE-2026-0002"}); len(active) != 1 || active[0] != b {
		t.Errorf("reactivated = %+v", active)
	}

	for name, call := range map[string]func(context.Context) error{
		"Associations": func(c context.Context) error { _, err := st.Associations(c); return err },
		"ActiveAssociations": func(c context.Context) error {
			_, err := st.ActiveAssociations(c, []string{"CVE-2026-0001"})
			return err
		},
		"ApplyAssociationChanges": func(c context.Context) error {
			return st.ApplyAssociationChanges(c, []domain.AssociationChange{{Kind: domain.ChangeUpdate, Association: a}})
		},
	} {
		if err := call(cancelledCtx()); err == nil {
			t.Errorf("%s: a failed query must surface", name)
		}
	}
}

func aliasStatement(t *testing.T, vendor, name, identity, state, actor string, at time.Time) domain.Alias {
	t.Helper()
	a, err := domain.NewAliasStatement(vendor, name, identity, state, "checked by hand", actor, at)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// One statement per pair is in force. A later statement ends it, says who ended it and why,
// and both stay on record.
func TestPSIRTAliases_ALaterStatementEndsTheOneInForce(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	at := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)

	first, err := st.SetAlias(ctx, aliasStatement(t, "apache", "http_server", "rpm/distro/httpd", domain.AliasRejected, "key:k1", at))
	if err != nil || first.ID == 0 || !first.InForce() || !first.SetAt.Equal(at) {
		t.Fatalf("first statement = %+v, %v", first, err)
	}
	other, err := st.SetAlias(ctx, aliasStatement(t, "", "left-pad", "npm/left-pad", domain.AliasProposed, "key:k1", at))
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.SetAlias(ctx, aliasStatement(t, "apache", "http_server", "rpm/distro/httpd", domain.AliasConfirmed, "key:k2", at.Add(time.Hour)))
	if err != nil || second.ID == first.ID {
		t.Fatalf("second statement = %+v, %v", second, err)
	}

	inForce, err := st.AliasesInForce(ctx)
	if err != nil || len(inForce) != 2 || inForce[0] != second || inForce[1] != other {
		t.Errorf("in force = %+v, %v", inForce, err)
	}
	history, err := st.Aliases(ctx, true)
	if err != nil || len(history) != 3 {
		t.Fatalf("history = %+v, %v", history, err)
	}
	ended := history[2]
	if ended.ID != first.ID || ended.State != domain.AliasRejected || !ended.EndedAt.Equal(at.Add(time.Hour)) || ended.EndedBy != "key:k2" || ended.EndCause != domain.AliasEndSuperseded {
		t.Errorf("the ended statement = %+v", ended)
	}

	// The database itself refuses a second statement in force for one pair.
	_, err = pool.Exec(ctx, `INSERT INTO psirt_aliases (source_vendor, source_name, component_identity, state, actor_id, set_at, reason)
		VALUES ('apache', 'http-server', 'rpm/distro/httpd', 'rejected', 'key:k3', now(), 'by hand')`)
	if err == nil || !strings.Contains(err.Error(), "idx_psirt_aliases_in_force") {
		t.Errorf("a second statement in force for one pair: err = %v", err)
	}

	if _, err := st.SetAlias(cancelledCtx(), first); err == nil {
		t.Error("SetAlias: a failed write must surface")
	}
	if _, err := st.Aliases(cancelledCtx(), true); err == nil {
		t.Error("Aliases: a failed query must surface")
	}
}

type estateOf map[string]app.ProductRef

func (e estateOf) ReleaseProducts(context.Context) (map[string]app.ProductRef, error) { return e, nil }

type inventories map[string][]app.InventoryComponent

func (i inventories) SBOMForRelease(_ context.Context, releaseID string) (string, bool, error) {
	_, ok := i[releaseID]
	return releaseID, ok, nil
}

func (i inventories) GetInventory(_ context.Context, evidenceID string) (app.Inventory, error) {
	if evidenceID == "rel-broken" {
		return app.Inventory{}, errors.New("evidence is down")
	}
	return app.Inventory{Components: i[evidenceID]}, nil
}

// The whole step over Postgres: a pass stores the ties with their rungs, a rejected alias
// retires a name tie and a later statement brings the same row back, a confirmed alias ties
// names that are not alike, and the engine's match is rung 1. The alert then reads rows.
func TestPSIRTCandidates_OverPostgres(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	clock := &movingClock{now: now}

	indexLine(t, st, "nvd", "CVE-2026-0001", []string{"apache:http_server"}, nil, now)
	indexLine(t, st, "nvd", "CVE-2026-0002", []string{"acme:dashboard"}, nil, now)
	indexLine(t, st, "cveorg", "CVE-2026-0003", []string{"acme:left_pad"}, []string{"npm/left-pad"}, now)
	f, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2026-0002"), vulnFacts(t, "nvd", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}

	estate := estateOf{"rel-a": {ID: "p1", Name: "P1"}, "rel-b": {ID: "p1", Name: "P1"}, "rel-none": {ID: "p2", Name: "P2"}, "rel-broken": {ID: "p2", Name: "P2"}}
	inv := inventories{
		"rel-a": {
			{PURL: "pkg:rpm/distro/httpd@2.4.57", Name: "httpd"},
			{PURL: "pkg:npm/dashboard@2.0.0", Name: "dashboard"},
			{PURL: "pkg:npm/left-pad@1.3.0", Name: "left-pad"},
		},
		"rel-b":      {{PURL: "pkg:npm/dashboard@2.1.0", Name: "dashboard"}},
		"rel-broken": {{PURL: "pkg:npm/dashboard@2.0.0", Name: "dashboard"}},
	}
	matcher := app.NewCandidateService(estate, inv, inv, st, clock)
	aliases := app.NewAliasService(st, clock).WithTies(matcher)
	alerts := app.NewPSIRTService(app.NewWorldIndexService(st, clock, true, time.Hour), st).WithMatching(matcher)

	rep, err := matcher.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Releases != 4 || rep.Checked != 2 || rep.NotChecked != 2 || rep.Created != 3 || rep.Ties != 3 {
		t.Errorf("first pass = %+v", rep)
	}
	rows := func() map[string]string {
		t.Helper()
		all, err := st.Associations(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, a := range all {
			state := "active"
			if !a.Active() {
				state = a.RetireCause
			}
			out[a.Key.CVE+" "+a.Key.ReleaseID+" "+a.ComponentName] = fmt.Sprintf("%d %s %s", a.Evidence.Rung, a.Evidence.MatchedOn, state)
		}
		return out
	}
	want := map[string]string{
		"CVE-2026-0002 rel-a dashboard": "4 dashboard active",
		"CVE-2026-0002 rel-b dashboard": "4 dashboard active",
		"CVE-2026-0003 rel-a left-pad":  "2 npm/left-pad active",
	}
	if got := rows(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("after the first pass = %v\n want %v", got, want)
	}

	// "Not ours": the name tie of that pair is retired at once, with its cause.
	clock.now = now.Add(time.Hour)
	res, err := aliases.Set(ctx, app.AliasInput{SourceVendor: "acme", SourceName: "dashboard", ComponentIdentity: "npm/dashboard", State: domain.AliasRejected, Reason: "another vendor's product"}, "key:k1")
	if err != nil || !res.Applied {
		t.Fatalf("reject = %+v, %v", res, err)
	}
	want["CVE-2026-0002 rel-a dashboard"], want["CVE-2026-0002 rel-b dashboard"] = "4 dashboard alias_rejected", "4 dashboard alias_rejected"
	if got := rows(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("after the rejection = %v\n want %v", got, want)
	}

	// A confirmed alias ties names that are not alike, on rung 3; and the engine's own match
	// of the rejected pair's component is rung 1, on the row that was retired.
	if _, err := aliases.Set(ctx, app.AliasInput{SourceVendor: "apache", SourceName: "http_server", ComponentIdentity: "pkg:rpm/distro/httpd@2.4.57", State: domain.AliasConfirmed, Reason: "the same server"}, "key:k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := recordCurrent(ctx, st, app.Match{ReleaseID: "rel-a", FaultlineID: f.ID(), CVE: "CVE-2026-0002", OccurredAt: now,
		Component: app.InventoryComponent{PURL: "pkg:npm/dashboard@2.0.0", Name: "dashboard"}}); err != nil {
		t.Fatal(err)
	}
	clock.now = now.Add(2 * time.Hour)
	if rep, err = matcher.RunOnce(ctx); err != nil || rep.Ties != 3 {
		t.Fatalf("second pass = %+v, %v", rep, err)
	}
	want["CVE-2026-0001 rel-a httpd"] = "3 apache:http-server active"
	want["CVE-2026-0002 rel-a dashboard"] = "1 themis active"
	if got := rows(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("after the second pass = %v\n want %v", got, want)
	}
	all, _ := st.Associations(ctx)
	for _, a := range all {
		if a.Key.CVE == "CVE-2026-0002" && a.Key.ReleaseID == "rel-a" {
			if a.PreviousRung != domain.RungName || !a.FirstAssociatedAt.Equal(now) || !a.RungSince.Equal(now.Add(2*time.Hour)) {
				t.Errorf("the raised row keeps its first date and records the rung before: %+v", a)
			}
		}
	}

	// The alert reads the stored rows and states what could not be checked.
	out, err := alerts.Alerts(ctx, 30, "high")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range out.Alerts {
		for _, m := range a.Matches {
			got[a.CVE] += fmt.Sprintf("[%s %s %s %s %v]", m.ProductName, m.Component, m.Kind, m.MatchedOn, m.ReleaseIDs)
		}
	}
	wantAlerts := map[string]string{
		"CVE-2026-0001": "[P1 httpd alias apache:http-server [rel-a]]",
		"CVE-2026-0002": "[P1 dashboard match themis [rel-a]]",
		"CVE-2026-0003": "[P1 left-pad identity npm/left-pad [rel-a]]",
	}
	if fmt.Sprint(got) != fmt.Sprint(wantAlerts) {
		t.Errorf("alert matches = %v\n want %v", got, wantAlerts)
	}
	if out.EstateUnavailable || out.Matching == nil || out.Matching.Checked != 2 ||
		fmt.Sprint(out.Matching.NotChecked) != "[{rel-broken p2 P2 inventory_unreadable} {rel-none p2 P2 no_sbom}]" {
		t.Errorf("matching state = %+v (estate unavailable %v)", out.Matching, out.EstateUnavailable)
	}
}

type movingClock struct{ now time.Time }

func (c *movingClock) Now() time.Time { return c.now }
