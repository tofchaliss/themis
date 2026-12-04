//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/kernel/event"
	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// tieOf is tie() for another component of the same release.
func tieOf(cve, release, name, version string, rung int, at time.Time) domain.Association {
	purl := "pkg:rpm/distro/" + name + "@" + version
	a := tie(cve, release, purl, rung, at)
	a.ComponentName, a.ComponentIdentity = name, "rpm/distro/"+name
	return a
}

func ids(rows []domain.Association) []int64 {
	out := make([]int64, 0, len(rows))
	for _, a := range rows {
		out = append(out, a.ID)
	}
	return out
}

func sameIDs(t *testing.T, what string, got []domain.Association, want ...int64) {
	t.Helper()
	g := ids(got)
	if len(g) != len(want) {
		t.Errorf("%s: ids %v, want %v", what, g, want)
		return
	}
	for i := range g {
		if g[i] != want[i] {
			t.Errorf("%s: ids %v, want %v", what, g, want)
			return
		}
	}
}

// Which ties a judging pass is given (EDR-PSIRT-02 D5): in force, on a rung that fetches by
// itself or asked for by a person, and with no answer or one computed from other inputs than
// today's. The ties a pass looked at longest ago come first.
func TestPSIRTJudgement_TiesToJudge(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	at := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	const gen = domain.VerdictGeneration
	indexLine(t, st, "nvd", "CVE-2026-0001", []string{"apache:http_server"}, nil, at)
	indexLine(t, st, "nvd", "CVE-2026-0002", []string{"apache:http_server"}, nil, at)

	same := tieOf("CVE-2026-0001", "rel-a", "httpd", "2.4.57", domain.RungIdentity, at)
	alias := tieOf("CVE-2026-0001", "rel-b", "httpd", "2.4.57", domain.RungAlias, at)
	name := tieOf("CVE-2026-0002", "rel-a", "httpd-tools", "2.4.57", domain.RungName, at)
	name2 := tieOf("CVE-2026-0002", "rel-b", "httpd-tools", "2.4.57", domain.RungName, at)
	engine := tieOf("CVE-2026-0002", "rel-a", "mod_ssl", "2.4.57", domain.RungMatch, at)
	gone := tieOf("CVE-2026-0002", "rel-c", "httpd", "2.4.57", domain.RungIdentity, at)
	var changes []domain.AssociationChange
	for _, a := range []domain.Association{same, alias, name, name2, engine, gone} {
		changes = append(changes, domain.AssociationChange{Kind: domain.ChangeCreate, Association: a})
	}
	if err := st.ApplyAssociationChanges(ctx, changes); err != nil {
		t.Fatal(err)
	}
	all, err := st.Associations(ctx)
	if err != nil || len(all) != 6 {
		t.Fatalf("Associations = %d rows, %v", len(all), err)
	}
	byKey := map[domain.AssociationKey]int64{}
	for _, a := range all {
		byKey[a.Key] = a.ID
	}
	sameID, aliasID, nameID, name2ID, goneID := byKey[same.Key], byKey[alias.Key], byKey[name.Key], byKey[name2.Key], byKey[gone.Key]
	gone.ID, gone.RetiredAt, gone.RetireCause = goneID, at, domain.RetireNoLongerTied
	if err := st.ApplyAssociationChanges(ctx, []domain.AssociationChange{{Kind: domain.ChangeRetire, Association: gone}}); err != nil {
		t.Fatal(err)
	}
	toJudge := func(cve string, limit int) []domain.Association {
		t.Helper()
		rows, err := st.AssociationsToJudge(ctx, gen, cve, limit)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}

	// Rungs 2 and 3 by themselves; a name match, the engine's own match and a retired tie not.
	sameIDs(t, "before anybody asked", toJudge("", 10), sameID, aliasID)

	// A person asks about the name match: every tie in force of that CVE and component.
	if n, err := st.RequestCheck(ctx, "CVE-2026-0002", "rpm/distro/httpd-tools", "key:k1", at.Add(time.Hour)); err != nil || n != 2 {
		t.Fatalf("RequestCheck = %d, %v; want 2", n, err)
	}
	if n, err := st.RequestCheck(ctx, "CVE-2026-0002", "rpm/distro/httpd-tools", "key:k2", at.Add(2*time.Hour)); err != nil || n != 2 {
		t.Fatalf("asked again = %d, %v; want 2", n, err)
	}
	for name, c := range map[string][2]string{
		"another component":  {"CVE-2026-0002", "rpm/distro/other"},
		"another CVE":        {"CVE-2026-0001", "rpm/distro/httpd-tools"},
		"the engine's match": {"CVE-2026-0002", "rpm/distro/mod_ssl"},
		"a retired tie":      {"CVE-2026-0002", "rpm/distro/httpd"},
	} {
		if n, err := st.RequestCheck(ctx, c[0], c[1], "key:k1", at); err != nil || n != 0 {
			t.Errorf("%s: RequestCheck = %d, %v; want 0", name, n, err)
		}
	}
	rows := toJudge("", 10)
	sameIDs(t, "after the request", rows, sameID, aliasID, nameID, name2ID)
	if asked := rows[2]; !asked.CheckRequestedAt.Equal(at.Add(time.Hour)) || asked.CheckRequestedBy != "key:k1" || !asked.Judgeable() {
		t.Errorf("the first request is kept: %s by %q", asked.CheckRequestedAt, asked.CheckRequestedBy)
	}
	sameIDs(t, "one CVE", toJudge("CVE-2026-0002", 10), nameID, name2ID)
	sameIDs(t, "bounded", toJudge("", 1), sameID)

	// A tie that waits stays in the list, behind the ties no pass looked at yet.
	if err := st.SaveJudgement(ctx, sameID, domain.Waiting(domain.PendingCard), at.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	rows = toJudge("", 10)
	sameIDs(t, "a waiting tie goes to the back", rows, aliasID, nameID, name2ID, sameID)
	if w := rows[3].Judgement; w != domain.Waiting(domain.PendingCard) {
		t.Errorf("the reason to wait reads back as %+v", w)
	}

	// An answer computed from today's card, inventory and logic is not asked again.
	card, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2026-0001"), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := st.AdvanceInventory(ctx, "rel-b", "ev-1", at)
	if err != nil || stamp.Version != 1 {
		t.Fatalf("AdvanceInventory = %+v, %v", stamp, err)
	}
	answer := domain.AssociationJudgement{
		Code: domain.ReasonOutOfRange, Reason: "2.4.57 is outside every published range", JudgedAt: at.Add(4 * time.Hour),
		CardVersion: card.Version(), InventoryVersion: stamp.Version, Generation: gen,
	}
	if err := st.SaveJudgement(ctx, aliasID, answer, at.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	sameIDs(t, "answered", toJudge("CVE-2026-0001", 10), sameID)
	all, _ = st.Associations(ctx)
	for _, a := range all {
		if a.ID == aliasID && a.Judgement != answer {
			t.Errorf("the answer reads back as %+v, want %+v", a.Judgement, answer)
		}
	}

	// It is asked again when the judging logic, the card or the inventory moved.
	if rows, err := st.AssociationsToJudge(ctx, gen+1, "CVE-2026-0001", 10); err != nil || len(rows) != 2 {
		t.Errorf("another generation: %v, %v", ids(rows), err)
	}
	if _, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2026-0001"), vulnFacts(t, "nvd", value.SeverityCritical)); err != nil {
		t.Fatal(err)
	}
	sameIDs(t, "the card moved", toJudge("CVE-2026-0001", 10), sameID, aliasID)
	moved, found, err := st.GetByCVE(ctx, "CVE-2026-0001")
	if err != nil || !found || moved.Version() == card.Version() {
		t.Fatalf("the card after a second fold: version %d, %v, %v", moved.Version(), found, err)
	}
	answer.CardVersion = moved.Version()
	if err := st.SaveJudgement(ctx, aliasID, answer, at.Add(5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	sameIDs(t, "answered again", toJudge("CVE-2026-0001", 10), sameID)
	if _, err := st.AdvanceInventory(ctx, "rel-b", "ev-2", at.Add(6*time.Hour)); err != nil {
		t.Fatal(err)
	}
	sameIDs(t, "the inventory moved", toJudge("CVE-2026-0001", 10), sameID, aliasID)

	for name, call := range map[string]func(context.Context) error{
		"AssociationsToJudge": func(c context.Context) error { _, err := st.AssociationsToJudge(c, gen, "", 10); return err },
		"SaveJudgement":       func(c context.Context) error { return st.SaveJudgement(c, sameID, answer, at) },
		"RequestCheck": func(c context.Context) error {
			_, err := st.RequestCheck(c, "CVE-2026-0002", "rpm/distro/httpd-tools", "key:k1", at)
			return err
		},
	} {
		if err := call(cancelledCtx()); err == nil {
			t.Errorf("%s: a failed query must surface", name)
		}
	}
}

// The record of fetching one CVE's card: one row per CVE, rewritten by each attempt, with the
// first attempt's time kept.
func TestPSIRTJudgement_CardGathers(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	t0 := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)

	if got, err := st.CardGathers(ctx, []string{"CVE-2026-0001"}); err != nil || len(got) != 0 {
		t.Fatalf("never asked = %v, %v", got, err)
	}
	first := domain.CardGather{CVE: "CVE-2026-0001"}.Attempted(domain.GatherNotFound, "", domain.GatherActorPass, t0)
	other := domain.CardGather{CVE: "CVE-2026-0002"}.Attempted(domain.GatherFailed, "nvd: status 503", "key:k1", t0)
	for _, g := range []domain.CardGather{first, other} {
		if err := st.SaveCardGather(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.CardGathers(ctx, []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"})
	if err != nil || len(got) != 2 || got["CVE-2026-0001"] != first || got["CVE-2026-0002"] != other {
		t.Errorf("CardGathers = %+v, %v\nwant %+v\n     %+v", got, err, first, other)
	}

	found := first.Attempted(domain.GatherFound, "", "key:k1", t0.Add(13*time.Hour))
	if err := st.SaveCardGather(ctx, found); err != nil {
		t.Fatal(err)
	}
	got, err = st.CardGathers(ctx, []string{"CVE-2026-0001"})
	if g := got["CVE-2026-0001"]; err != nil || g != found || g.Attempts != 2 || !g.FirstAttempt.Equal(t0) || !g.NextAttempt.IsZero() || g.Due(t0.Add(1000*time.Hour)) {
		t.Errorf("after a card was found = %+v, %v", g, err)
	}
	if n := count(t, pool, "SELECT count(*) FROM psirt_card_gathers"); n != 2 {
		t.Errorf("%d rows, want one per CVE", n)
	}

	bad := domain.CardGather{CVE: "CVE-2026-0009", State: "asked", Attempts: 1, FirstAttempt: t0, LastAttempt: t0}
	if err := st.SaveCardGather(ctx, bad); err == nil {
		t.Error("a state outside the closed set must be refused")
	}
	if _, err := st.CardGathers(cancelledCtx(), []string{"CVE-2026-0001"}); err == nil {
		t.Error("CardGathers: a failed query must surface")
	}
	if err := st.SaveCardGather(cancelledCtx(), first); err == nil {
		t.Error("SaveCardGather: a failed query must surface")
	}
}

// A tie on rung 1 is read with the reason code of the engine's own live match of that
// component; no other rung is, and a retired match states nothing.
func TestPSIRTAssociations_EngineCodeOfTheMatch(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	at := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	const cve = "CVE-2026-0001"
	indexLine(t, st, "nvd", cve, []string{"apache:http_server"}, nil, at)
	card, _, err := service(pool).FoldProposal(ctx, cveID(t, cve), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	verdict := domain.OpenVerdict()
	verdict.Code = domain.ReasonInRange
	for _, release := range []string{"rel-a", "rel-b"} {
		if _, err := recordCurrent(ctx, st, app.Match{ReleaseID: release, FaultlineID: card.ID(), CVE: cve,
			Component: patchable, Verdict: verdict, OccurredAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	engine := tie(cve, "rel-a", patchable.PURL, domain.RungMatch, at)
	samePkg := tie(cve, "rel-b", patchable.PURL, domain.RungIdentity, at)
	noMatch := tie(cve, "rel-c", patchable.PURL, domain.RungMatch, at)
	var changes []domain.AssociationChange
	for _, a := range []domain.Association{engine, samePkg, noMatch} {
		changes = append(changes, domain.AssociationChange{Kind: domain.ChangeCreate, Association: a})
	}
	if err := st.ApplyAssociationChanges(ctx, changes); err != nil {
		t.Fatal(err)
	}
	codes := func() map[string]domain.VerdictReasonCode {
		t.Helper()
		rows, err := st.ActiveAssociations(ctx, []string{cve})
		if err != nil || len(rows) != 3 {
			t.Fatalf("ActiveAssociations = %d rows, %v", len(rows), err)
		}
		out := map[string]domain.VerdictReasonCode{}
		for _, a := range rows {
			out[a.Key.ReleaseID] = a.EngineCode
		}
		return out
	}
	if got := codes(); got["rel-a"] != domain.ReasonInRange || got["rel-b"] != "" || got["rel-c"] != "" {
		t.Errorf("engine codes = %v", got)
	}
	all, _ := st.Associations(ctx)
	for _, a := range all {
		if a.EngineCode != "" {
			t.Errorf("a pass reads no engine code: %+v", a)
		}
	}
	if _, err := pool.Exec(ctx, "UPDATE faultline_matches SET retired_at = now() WHERE release_id = 'rel-a'"); err != nil {
		t.Fatal(err)
	}
	if got := codes(); got["rel-a"] != "" {
		t.Errorf("a retired match states %q", got["rel-a"])
	}
}

// The inbox calls its after-commit function once per envelope it applied: never for a
// redelivery, never when the unit of work rolled back.
func TestInboxAfterCommit(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	calls, fail := 0, false
	inner := &recordingApply{fn: func(context.Context) error {
		if fail {
			return context.DeadlineExceeded
		}
		// The claim is not committed yet while the unit of work runs.
		if calls != 0 {
			t.Error("called before the commit")
		}
		return nil
	}}
	inbox := store.NewInboxConsumer(pool, inner).WithAfterCommit(func() {
		calls++
		if n := count(t, pool, "SELECT count(*) FROM processed_events"); n != 1 {
			t.Errorf("called with %d committed claims, want 1", n)
		}
	})
	env := event.Envelope{ID: "evt-after-commit", Type: "EvidenceRegistered"}
	if err := inbox.Handle(ctx, env); err != nil || calls != 1 {
		t.Fatalf("applied: %v, calls %d", err, calls)
	}
	if err := inbox.Handle(ctx, env); err != nil || calls != 1 {
		t.Errorf("a redelivery: %v, calls %d", err, calls)
	}
	fail = true
	if err := inbox.Handle(ctx, event.Envelope{ID: "evt-after-commit-2", Type: "EvidenceRegistered"}); err == nil || calls != 1 {
		t.Errorf("a failed unit of work: %v, calls %d", err, calls)
	}
}

// Migration 19 is reversible: down removes the gather record and the answer columns and keeps
// the ties; up again brings them back empty.
func TestMigration_PSIRTJudgement(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	at := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	t.Cleanup(func() {
		if err := migrateUp(testDSN); err != nil {
			t.Errorf("restore the schema: %v", err)
		}
	})
	indexLine(t, st, "nvd", "CVE-2026-0001", []string{"apache:http_server"}, nil, at)
	a := tieOf("CVE-2026-0001", "rel-a", "httpd", "2.4.57", domain.RungIdentity, at)
	if err := st.ApplyAssociationChanges(ctx, []domain.AssociationChange{{Kind: domain.ChangeCreate, Association: a}}); err != nil {
		t.Fatal(err)
	}
	all, _ := st.Associations(ctx)
	if err := st.SaveJudgement(ctx, all[0].ID, domain.Waiting(domain.PendingCardNotFound), at); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCardGather(ctx, domain.CardGather{CVE: "CVE-2026-0001"}.Attempted(domain.GatherNotFound, "", domain.GatherActorPass, at)); err != nil {
		t.Fatal(err)
	}
	columns := `SELECT count(*) FROM information_schema.columns WHERE table_name = 'psirt_associations' AND column_name IN
		('check_requested_at', 'check_requested_by', 'judged_at', 'judged_code', 'judged_reason', 'judged_card_version',
		 'judged_inventory_version', 'judged_generation', 'judge_pending', 'judge_tried_at')`

	if err := m.Migrate(18); err != nil {
		t.Fatalf("down to 18: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'psirt_card_gathers'`); n != 0 {
		t.Fatal("down leaves the gather record")
	}
	if n := count(t, pool, columns); n != 0 {
		t.Fatalf("down leaves %d of the ten columns", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_psirt_associations_judgeable'"); n != 0 {
		t.Fatal("down leaves the index")
	}
	if n := count(t, pool, "SELECT count(*) FROM psirt_associations"); n != 1 {
		t.Fatalf("down lost the tie (%d rows)", n)
	}

	if err := m.Migrate(19); err != nil {
		t.Fatalf("up to 19: %v", err)
	}
	// A fresh pool: the statements the first one prepared describe columns that were dropped.
	fresh, err := pgxpool.New(ctx, testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	if n := count(t, fresh, columns); n != 10 {
		t.Errorf("up brings back %d of the ten columns", n)
	}
	rows, err := store.New(fresh).AssociationsToJudge(ctx, domain.VerdictGeneration, "", 10)
	if err != nil || len(rows) != 1 || rows[0].Judgement != (domain.AssociationJudgement{}) || !rows[0].CheckRequestedAt.IsZero() {
		t.Errorf("the tie after the migration: %+v, %v", rows, err)
	}
	if n := count(t, fresh, "SELECT count(*) FROM psirt_card_gathers"); n != 0 {
		t.Errorf("the gather record comes back with %d rows", n)
	}
}

// oneCVESource answers the gather for one CVE with a proposal, and counts how often it is asked.
type oneCVESource struct {
	cve   string
	facts domain.Proposal
	asked int
}

func (s *oneCVESource) VulnsForCVE(_ context.Context, id value.CVEID) (app.CVEFacts, error) {
	s.asked++
	if id.String() != s.cve {
		return app.CVEFacts{}, nil
	}
	return app.CVEFacts{Found: true, Proposal: app.ProposalFor{CVE: id, Proposal: s.facts}}, nil
}

// The whole step over Postgres: a match with no card has the card fetched, the engine answers,
// affected is recorded as an occurrence under the assessment contract and announced once, not
// affected is kept on the match, and nothing is asked again while nothing moved — also not
// because the first occurrence advanced the card it was recorded against.
func TestPSIRTJudgement_OverPostgres(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	const cve = "CVE-2026-0001"
	indexLine(t, st, "cveorg", cve, []string{"acme:lib"}, []string{"pypi/lib"}, now)

	lib := func(version string) app.InventoryComponent {
		return app.InventoryComponent{PURL: "pkg:pypi/lib@" + version, Name: "lib", Version: version, Ecosystem: "pypi"}
	}
	inv := inventories{"ev-a": {lib("1.0")}, "ev-b": {lib("1.5")}, "ev-c": {lib("3.0")}}
	var changes []domain.AssociationChange
	// The not-affected tie comes first: it is answered before the first occurrence advances the
	// card, which is the order that must still settle in one pass.
	for _, tie := range [][2]string{{"rel-c", "ev-c"}, {"rel-a", "ev-a"}, {"rel-b", "ev-b"}} {
		release, evidence := tie[0], tie[1]
		if _, err := st.AdvanceInventory(ctx, release, evidence, now); err != nil {
			t.Fatal(err)
		}
		c := inv[evidence][0]
		changes = append(changes, domain.AssociationChange{Kind: domain.ChangeCreate, Association: domain.Association{
			Key:           domain.AssociationKey{CVE: cve, ReleaseID: release, ComponentKey: domain.ComponentKey(c.PURL, c.Name)},
			ComponentName: c.Name, ComponentPURL: c.PURL, ComponentIdentity: "pypi/lib", ProductID: "p1", ProductName: "P1",
			Evidence:          domain.Evidence{Rung: domain.RungIdentity, MatchedOn: "pypi/lib", Field: domain.FieldName},
			FirstAssociatedAt: now, RungSince: now,
		}})
	}
	if err := st.ApplyAssociationChanges(ctx, changes); err != nil {
		t.Fatal(err)
	}

	src := &oneCVESource{cve: cve, facts: vulnFacts(t, "nvd", value.SeverityHigh, "<2.0")}
	gather := app.NewGatherService(service(pool), app.GatherSource{Name: "nvd", Src: src})
	judge := app.NewCandidateJudgeService(st, st, gather, st, inv, st, &movingClock{now: now}, 5)

	rep, err := judge.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep != (app.JudgeReport{Ties: 3, Fetched: 1, Affected: 2, NotAffected: 1, Changed: 3}) || src.asked != 1 {
		t.Errorf("first pass = %+v, source asked %d times", rep, src.asked)
	}
	if n := count(t, pool, `SELECT count(*) FROM faultline_matches WHERE detection_origin = 'psirt' AND verdict_state = 'open'
		AND verdict_reason_code = 'in_range' AND release_id IN ('rel-a', 'rel-b')`); n != 2 {
		t.Errorf("%d occurrences of the affected matches, want 2", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM faultline_matches"); n != 2 {
		t.Errorf("%d occurrences in all: the not-affected match must record none", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventComponentMatched); n != 2 {
		t.Errorf("%d component_matched notes, want 2", n)
	}
	g, err := st.CardGathers(ctx, []string{cve})
	if err != nil || g[cve].State != domain.GatherFound || g[cve].Attempts != 1 || g[cve].LastRequester != domain.GatherActorPass {
		t.Errorf("the fetch on record = %+v, %v", g[cve], err)
	}
	active, err := st.ActiveAssociations(ctx, []string{cve})
	if err != nil || len(active) != 3 {
		t.Fatalf("ActiveAssociations = %d, %v", len(active), err)
	}
	answers := map[string]domain.VerdictReasonCode{}
	for _, a := range active {
		code, pending := a.Answer()
		if pending != "" {
			t.Errorf("%s still waits for %q", a.Key.ReleaseID, pending)
		}
		answers[a.Key.ReleaseID] = code
	}
	if answers["rel-a"] != domain.ReasonInRange || answers["rel-b"] != domain.ReasonInRange || answers["rel-c"] != domain.ReasonOutOfRange {
		t.Errorf("answers = %v", answers)
	}

	// Nothing moved: no match is given to a pass again, and nothing is announced again.
	if rows, err := st.AssociationsToJudge(ctx, domain.VerdictGeneration, "", 10); err != nil || len(rows) != 0 {
		t.Errorf("matches asked again with nothing moved: %v, %v", ids(rows), err)
	}
	if rep, err := judge.RunOnce(ctx); err != nil || rep != (app.JudgeReport{}) || src.asked != 1 {
		t.Errorf("second pass = %+v, %v, source asked %d times", rep, err, src.asked)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventComponentMatched); n != 2 {
		t.Errorf("%d component_matched notes after the second pass, want 2", n)
	}

	// The card moves: every match is asked again, the answers are the same, and an unchanged
	// recalculation announces nothing.
	if _, _, err := service(pool).FoldProposal(ctx, cveID(t, cve), vulnFacts(t, "osv", value.SeverityHigh, "<2.0")); err != nil {
		t.Fatal(err)
	}
	rep, err = judge.RunOnce(ctx)
	if err != nil || rep != (app.JudgeReport{Ties: 3, Affected: 2, NotAffected: 1}) {
		t.Errorf("after the card moved = %+v, %v", rep, err)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventComponentMatched); n != 2 {
		t.Errorf("%d component_matched notes after a recalculation, want 2", n)
	}
	if rows, _ := st.AssociationsToJudge(ctx, domain.VerdictGeneration, "", 10); len(rows) != 0 {
		t.Errorf("matches still stale after the recalculation: %v", ids(rows))
	}
}
