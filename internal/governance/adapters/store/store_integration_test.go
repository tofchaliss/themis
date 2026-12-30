//go:build integration

package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/event"
	"github.com/themis-project/themis/internal/kernel/value"
)

var testDSN string

func TestMain(m *testing.M) {
	if dsn := os.Getenv("THEMIS_TEST_DATABASE_DSN"); dsn != "" {
		testDSN = dsn
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "governance-store-*")
	if err != nil {
		panic(err)
	}
	cfg := embeddedpostgres.DefaultConfig().
		Username("themis").Password("themis").Database("themis").
		Version(embeddedpostgres.V16).Port(15511).
		DataPath(filepath.Join(dir, "data")).
		RuntimePath(filepath.Join(dir, "runtime")).
		BinariesPath(filepath.Join(dir, "bin")).
		StartParameters(map[string]string{"max_connections": "30"})
	db := embeddedpostgres.NewDatabase(cfg)
	if err := db.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "embedded postgres unavailable, skipping governance store integration tests: %v\n", err)
		os.Exit(0)
	}
	testDSN = "postgres://themis:themis@localhost:15511/themis?sslmode=disable"
	if err := migrateUp(testDSN); err != nil {
		_ = db.Stop()
		panic(err)
	}
	code := m.Run()
	_ = db.Stop()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func migrationsDir() string {
	path, _ := filepath.Abs("migrations")
	return "file://" + path
}

func migrateUp(dsn string) error {
	m, err := migrate.New(migrationsDir(), dsn)
	if err != nil {
		return err
	}
	defer m.Close()
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return err
	}
	return nil
}

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if testDSN == "" {
		t.Skip("no database")
	}
	pool, err := pgxpool.New(context.Background(), testDSN)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	truncate(t, pool)
	t.Cleanup(func() {
		truncate(t, pool)
		pool.Close()
	})
	return pool
}

func truncate(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`TRUNCATE ai_triage_outcomes, psirt_case_consolidations, psirt_issue_case_required, psirt_reports, psirt_issue_merges, psirt_issue_identifiers, psirt_issues, psirt_case_signals, psirt_case_rules, psirt_triage_states, psirt_workstream_dispositions, psirt_exposures, psirt_workstreams, psirt_case_events, psirt_cases, rebuild_triggers, rebuild_decisions, release_evaluated_events, fix_notices, rebuild_policies, rebuild_policy_history, finding_owner_severities, component_score_revisions, finding_score_revisions, review_warnings, sla_breaches, sla_policies, processed_events, governance_outbox, release_evaluations_pending, finding_positions, finding_proposals, finding_components, findings RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
}

func count(t *testing.T, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

var (
	human = domain.Actor{Kind: domain.ActorHuman, ID: "alice"}
	epoch = time.Unix(1_700_000_000, 0).UTC()
)

func newFinding(t *testing.T, id, rel, fl, cve string) domain.Finding {
	t.Helper()
	f, err := domain.NewFinding(domain.FindingID(id), rel, fl, cve)
	if err != nil {
		t.Fatalf("NewFinding: %v", err)
	}
	return f
}

// --- tests ---------------------------------------------------------------------------

func TestSaveAndLoadRoundTrip(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:apk/openssl@3", Name: "openssl", Version: "3", Ecosystem: "Alpine", DetectionOrigin: "scanner/trivy"}); err != nil {
		t.Fatal(err)
	}
	notes := []app.OutboxNote{{EventType: app.EventFindingOpened, Event: domain.NewFindingOpened(f, epoch), OccurredAt: epoch}}
	if err := st.Save(ctx, f, true, 0, notes); err != nil {
		t.Fatalf("save: %v", err)
	}

	got, err := st.GetByID(ctx, "fnd-1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.ReleaseID() != "rel-1" || got.FaultlineID() != "fl-1" || got.CVE() != "CVE-2024-1" || got.Stage() != domain.StageIdentified {
		t.Errorf("finding = %+v", got)
	}
	if len(got.Components()) != 1 || got.Components()[0].PURL != "pkg:apk/openssl@3" {
		t.Errorf("components = %+v", got.Components())
	}
	// KN-SCAN-2: detection origin survives the column round-trip.
	if got.Components()[0].DetectionOrigin != "scanner/trivy" {
		t.Errorf("detection origin = %q, want scanner/trivy", got.Components()[0].DetectionOrigin)
	}

	// GetByKey resolves the same aggregate.
	byKey, found, err := st.GetByKey(ctx, "rel-1", "fl-1")
	if err != nil || !found || byKey.ID() != "fnd-1" {
		t.Errorf("by key: found=%v id=%q err=%v", found, byKey.ID(), err)
	}
	// Unknown key / id.
	if _, found, _ := st.GetByKey(ctx, "rel-x", "fl-x"); found {
		t.Error("unknown key should be not found")
	}
	if _, err := st.GetByID(ctx, "ghost"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown id err = %v, want ErrNotFound", err)
	}
	if got := count(t, pool, `SELECT count(*) FROM governance_outbox`); got != 1 {
		t.Errorf("outbox rows = %d, want 1", got)
	}
}

// The verdict mirror columns (EDR-VERDICT-01 D5): the verdict rides the component upsert,
// survives the round-trip, an EMPTY replayed state never blanks a recorded one, and
// SetComponentVerdict re-points the row in place — including a clearance flipping back to
// open — while a miss (unknown key or purl) is a silent no-op.
func TestComponentVerdictMirror(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-2025-47273")
	if _, err := f.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:pypi/setuptools@39.2.0", Name: "setuptools", Version: "39.2.0", Ecosystem: "pypi",
		VerdictState: "cleared_vendor_fix", VerdictGrade: "inferred", VerdictReason: "matched to python-setuptools"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := st.GetByID(ctx, "fnd-1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if c := got.Components()[0]; c.VerdictState != "cleared_vendor_fix" || c.VerdictGrade != "inferred" || c.VerdictReason != "matched to python-setuptools" {
		t.Errorf("round-trip verdict = %+v", c)
	}

	// A replayed older payload (empty verdict) must not blank the recorded clearance.
	f2, _, _ := load(t, st, "fnd-1")
	if _, err := f2.AbsorbComponent(domain.MatchedComponent{
		PURL: "pkg:pypi/setuptools@39.2.0", Name: "setuptools", Version: "39.2.0", Ecosystem: "pypi"}); err == nil {
		_ = st.Save(ctx, f2, false, f2.Version(), nil)
	}
	var state string
	if err := pool.QueryRow(ctx, "SELECT verdict_state FROM finding_components WHERE purl=$1", "pkg:pypi/setuptools@39.2.0").Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "cleared_vendor_fix" {
		t.Errorf("after empty replay = %q, want the recorded clearance kept", state)
	}

	// The mirror write: a re-judgement flips the clearance back to open, in place.
	if err := st.SetComponentVerdict(ctx, "rel-1", "fl-1", domain.MatchedComponent{
		PURL: "pkg:pypi/setuptools@39.2.0", VerdictState: "open", VerdictReason: "bounds withdrawn"}); err != nil {
		t.Fatalf("set verdict: %v", err)
	}
	if err := pool.QueryRow(ctx, "SELECT verdict_state FROM finding_components WHERE purl=$1", "pkg:pypi/setuptools@39.2.0").Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "open" {
		t.Errorf("after mirror = %q, want open", state)
	}
	// A miss is a no-op, never an error (the creating ComponentMatched carries the verdict).
	if err := st.SetComponentVerdict(ctx, "rel-ghost", "fl-ghost", domain.MatchedComponent{PURL: "pkg:none"}); err != nil {
		t.Errorf("miss must be a no-op, got %v", err)
	}
}

func TestDecisionRoundTrip(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatal(err)
	}

	// Raise + accept, then persist the mutated aggregate.
	f, _, _ = load(t, st, "fnd-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "confirmed exploitable", epoch, value.TrustAsserted)
	if err := f.RaiseProposal(p); err != nil {
		t.Fatal(err)
	}
	pos, err := f.AcceptProposal("p1", human, epoch)
	if err != nil {
		t.Fatal(err)
	}
	notes := []app.OutboxNote{
		{EventType: app.EventProposalAccepted, Event: domain.NewProposalAccepted(f, "p1", pos, epoch), OccurredAt: epoch},
	}
	if err := st.Save(ctx, f, false, 0, notes); err != nil {
		t.Fatalf("save decision: %v", err)
	}

	got, _, _ := load(t, st, "fnd-1")
	if got.Stage() != domain.StagePositionEstablished {
		t.Errorf("stage = %q", got.Stage())
	}
	cur, ok := got.CurrentPosition()
	if !ok || cur.Version() != 1 || cur.Stance() != domain.StanceAffected || cur.Actor() != human {
		t.Errorf("current position = %+v ok=%v", cur, ok)
	}
	if cur.Inputs().AcceptedProposalID != "p1" || cur.Inputs().FaultlineRef != "fl-1" {
		t.Errorf("inputs = %+v", cur.Inputs())
	}
	if ps := got.Proposals(); len(ps) != 1 || ps[0].Status() != domain.StatusAccepted || ps[0].DecidedBy() != human {
		t.Errorf("proposal = %+v", got.Proposals())
	}
	// The materialized current-position columns are set.
	if got := count(t, pool, `SELECT count(*) FROM findings WHERE current_stance = 'affected' AND current_position_version = 1`); got != 1 {
		t.Errorf("materialized current position not set (%d)", got)
	}
}

func TestOptimisticConcurrency(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatal(err)
	}

	// Two loads at version 0; each resolves and saves — the second must lose.
	a, _, _ := load(t, st, "fnd-1")
	b, _, _ := load(t, st, "fnd-1")
	_ = a.Resolve()
	_ = b.Archive()
	if err := st.Save(ctx, a, false, 0, nil); err != nil {
		t.Fatalf("first save: %v", err)
	}
	if err := st.Save(ctx, b, false, 0, nil); !errors.Is(err, app.ErrConcurrent) {
		t.Errorf("second save err = %v, want ErrConcurrent", err)
	}
}

func TestConcurrentCreateConverges(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	// Two different Finding ids for the same (Release, Faultline) — the unique business
	// key makes the second create collapse to ErrConcurrent so the app retries as update.
	a := newFinding(t, "fnd-a", "rel-1", "fl-1", "CVE-1")
	b := newFinding(t, "fnd-b", "rel-1", "fl-1", "CVE-1")
	if err := st.Save(ctx, a, true, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, b, true, 0, nil); !errors.Is(err, app.ErrConcurrent) {
		t.Errorf("duplicate (release,faultline) create err = %v, want ErrConcurrent", err)
	}
}

func TestOutboxRelay(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	notes := []app.OutboxNote{{EventType: app.EventFindingOpened, Event: domain.NewFindingOpened(f, epoch), OccurredAt: epoch}}
	if err := st.Save(ctx, f, true, 0, notes); err != nil {
		t.Fatal(err)
	}

	// A failing publisher increments attempts and delivers nothing.
	fp := &fakePublisher{failFirst: true}
	relay := store.NewRelay(pool, fp, 10)
	if n, err := relay.DeliverPending(ctx); err != nil || n != 0 {
		t.Fatalf("failing relay: n=%d err=%v", n, err)
	}
	if got := count(t, pool, `SELECT attempts FROM governance_outbox WHERE subject = 'fnd-1'`); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}

	// A healthy pass delivers and marks sent; a second pass is a no-op.
	fp.failFirst = false
	if n, err := relay.DeliverPending(ctx); err != nil || n != 1 {
		t.Fatalf("healthy relay: n=%d err=%v", n, err)
	}
	// The relay reads the full kernel Envelope from the outbox (M5 EB-02): metadata intact.
	if len(fp.delivered) != 1 {
		t.Fatalf("delivered %d envelopes, want 1", len(fp.delivered))
	}
	env := fp.delivered[0]
	if env.ID == "" || env.SourceContext != "governance" || env.Subject != "fnd-1" ||
		env.Type != app.EventFindingOpened || env.SchemaRef != "governance.finding_opened.v1" ||
		env.CorrelationID != "fnd-1" || len(env.Payload) == 0 {
		t.Errorf("delivered envelope = %+v", env)
	}
	if n, _ := relay.DeliverPending(ctx); n != 0 {
		t.Errorf("second pass delivered %d, want 0", n)
	}
	if got := count(t, pool, `SELECT count(*) FROM governance_outbox WHERE sent_at IS NULL`); got != 0 {
		t.Errorf("unsent = %d, want 0", got)
	}
}

func TestProjectionsAndFanout(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	// Two Findings on one Faultline (two releases) + one unrelated.
	seed := func(id, rel, fl string, stance domain.Stance) {
		f := newFinding(t, id, rel, fl, "CVE-1")
		if stance != "" {
			p, _ := domain.NewGovernanceProposal(domain.ProposalID("p-"+id), human, stance, "x", epoch, value.TrustAsserted)
			_ = f.RaiseProposal(p)
			_, _ = f.AcceptProposal(domain.ProposalID("p-"+id), human, epoch)
		}
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("fnd-1", "rel-1", "fl-1", domain.StanceAffected)
	seed("fnd-2", "rel-2", "fl-1", "")
	seed("fnd-3", "rel-3", "fl-9", domain.StanceNotAffected)

	// Fan-out: both Findings on fl-1.
	ids, err := st.FindingsByFaultline(ctx, "fl-1")
	if err != nil || len(ids) != 2 {
		t.Fatalf("fan-out = %v err=%v", ids, err)
	}

	// Undecided Faultlines (KN-GO-2): fl-1 still has fnd-2 with no Position, so it is listed;
	// fl-9's only Finding is decided, so it is not — a decided Finding is never re-judged.
	undecided, err := st.UndecidedFaultlines(ctx)
	if err != nil || len(undecided) != 1 || undecided[0] != "fl-1" {
		t.Fatalf("undecided faultlines = %v err=%v, want [fl-1]", undecided, err)
	}

	// Blast radius: releases affected by fl-1.
	blast, err := st.FaultlineBlastRadius(ctx, "fl-1")
	if err != nil || len(blast) != 2 || blast[0] != "rel-1" || blast[1] != "rel-2" {
		t.Errorf("blast = %v err=%v", blast, err)
	}

	// Release posture: rel-1 has one Finding with an established Position.
	posture, err := st.ReleasePosture(ctx, "rel-1")
	if err != nil || len(posture) != 1 {
		t.Fatalf("posture = %+v err=%v", posture, err)
	}
	if !posture[0].HasPosition || posture[0].Stance != domain.StanceAffected {
		t.Errorf("posture[0] = %+v", posture[0])
	}
	// The row names its release and who decided when (EDR-GUI-02 D13).
	if posture[0].ReleaseID != "rel-1" || posture[0].DecidedByKind == "" || posture[0].DecidedAt.IsZero() {
		t.Errorf("posture[0] release/decider = %q %q %v", posture[0].ReleaseID, posture[0].DecidedByKind, posture[0].DecidedAt)
	}
	// rel-2's Finding has no Position yet.
	p2, _ := st.ReleasePosture(ctx, "rel-2")
	if len(p2) != 1 || p2[0].HasPosition || p2[0].DecidedByKind != "" || !p2[0].DecidedAt.IsZero() {
		t.Errorf("rel-2 posture = %+v", p2)
	}

	// C6: materializing a base score onto fl-1 reflects on ALL its Findings (rel-1 and rel-2).
	if err := st.SetBaseScore(ctx, "fl-1", 77); err != nil {
		t.Fatalf("SetBaseScore: %v", err)
	}
	if p, _ := st.ReleasePosture(ctx, "rel-1"); len(p) != 1 || p[0].BaseScore != 77 {
		t.Errorf("rel-1 base score = %+v, want 77", p)
	}
	if p, _ := st.ReleasePosture(ctx, "rel-2"); len(p) != 1 || p[0].BaseScore != 77 {
		t.Errorf("rel-2 base score = %+v, want 77", p)
	}
}

func TestCrashResumePendingDecisionSurvives(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	// A Finding awaiting a human: Under Investigation with an open proposal.
	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "needs review", epoch, value.TrustAsserted)
	_ = f.RaiseProposal(p)
	if err := store.New(pool).Save(ctx, f, true, 0, nil); err != nil {
		t.Fatal(err)
	}

	// "Restart": a fresh Store over the same pool re-reads the durable human-wait state —
	// the pending decision is never lost and never auto-decided (D12).
	revived := store.New(pool)
	got, err := revived.GetByID(ctx, "fnd-1")
	if err != nil {
		t.Fatalf("resume get: %v", err)
	}
	if got.Stage() != domain.StageUnderInvestigation {
		t.Errorf("stage = %q, want under_investigation", got.Stage())
	}
	ps := got.Proposals()
	if len(ps) != 1 || !ps[0].IsOpen() {
		t.Errorf("proposal not preserved open: %+v", ps)
	}
	if _, ok := got.CurrentPosition(); ok {
		t.Error("a pending decision must never auto-establish a Position")
	}
}

func TestPurge(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-1")
	_, _ = f.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:a"})
	notes := []app.OutboxNote{{EventType: app.EventFindingOpened, Event: domain.NewFindingOpened(f, epoch), OccurredAt: epoch}}
	if err := st.Save(ctx, f, true, 0, notes); err != nil {
		t.Fatal(err)
	}
	if err := st.Purge(ctx); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if got := count(t, pool, `SELECT count(*) FROM findings`); got != 0 {
		t.Errorf("findings after purge = %d", got)
	}
}

func TestMigrationDownUp(t *testing.T) {
	if testDSN == "" {
		t.Skip("no database")
	}
	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer m.Close()
	if err := m.Down(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("down: %v", err)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("up: %v", err)
	}
}

// load reloads a Finding by id, failing the test on error.
func load(t *testing.T, st *store.Store, id domain.FindingID) (domain.Finding, bool, error) {
	t.Helper()
	f, err := st.GetByID(context.Background(), id)
	if err != nil {
		t.Fatalf("load %s: %v", id, err)
	}
	return f, true, nil
}

type fakePublisher struct {
	failFirst bool
	delivered []event.Envelope
}

func (p *fakePublisher) Publish(_ context.Context, env event.Envelope) error {
	if p.failFirst {
		return errors.New("bus down")
	}
	p.delivered = append(p.delivered, env)
	return nil
}

// DASH-2 / PLAN-3: the band and the per-component fix selection are materialized onto the Finding
// and come back on the posture rollup, so a dashboard renders in ONE read rather than ~460.
func TestSetBandAndFixes_RidesThePostureRollup(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	s := store.New(pool)

	f := newFinding(t, "fnd-band", "rel-band", "fl-band", "CVE-2024-9")
	if err := s.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatalf("save: %v", err)
	}
	fixes := []app.FixedVersion{{Package: "python-ply", Version: "0:3.11-10"}}
	if err := s.SetBandAndFixes(ctx, string(f.ID()), "high", fixes); err != nil {
		t.Fatalf("SetBandAndFixes: %v", err)
	}

	rows, err := s.ReleasePosture(ctx, "rel-band")
	if err != nil {
		t.Fatalf("posture: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	if rows[0].Band != "high" {
		t.Errorf("band = %q, want high — a rollup that cannot answer 'which are critical?' needs a read per row", rows[0].Band)
	}
	if len(rows[0].Fixes) != 1 || rows[0].Fixes[0].Package != "python-ply" || rows[0].Fixes[0].Version != "0:3.11-10" {
		t.Errorf("fixes = %+v, want the selected python-ply fix", rows[0].Fixes)
	}

	// A write that carries only fixes keeps the stored band (GOV-FIX-STALE-1: the restamp pass
	// has no band to give), and the vendor of a fix round-trips.
	again := []app.FixedVersion{{Package: "python-ply", Version: "0:3.11-11", Ecosystem: "rpm", Vendor: "redhat"}}
	if err := s.SetBandAndFixes(ctx, string(f.ID()), "", again); err != nil {
		t.Fatalf("SetBandAndFixes without a band: %v", err)
	}
	rows, err = s.ReleasePosture(ctx, "rel-band")
	if err != nil {
		t.Fatalf("posture: %v", err)
	}
	if rows[0].Band != "high" || len(rows[0].Fixes) != 1 || rows[0].Fixes[0].Version != "0:3.11-11" || rows[0].Fixes[0].Vendor != "redhat" {
		t.Errorf("after a fixes-only write: band %q fixes %+v, want the band kept and the new fix with its vendor", rows[0].Band, rows[0].Fixes)
	}

	// Empty is the honest default for a Finding nothing has been stamped onto yet — not a guess.
	bare := newFinding(t, "fnd-bare", "rel-band", "fl-bare", "CVE-2024-8")
	if err := s.Save(ctx, bare, true, 0, nil); err != nil {
		t.Fatalf("save bare: %v", err)
	}
	rows, err = s.ReleasePosture(ctx, "rel-band")
	if err != nil {
		t.Fatalf("posture: %v", err)
	}
	for _, r := range rows {
		if r.FindingID == "fnd-bare" && (r.Band != "" || len(r.Fixes) != 0) {
			t.Errorf("an unstamped Finding must read empty, got band=%q fixes=%+v", r.Band, r.Fixes)
		}
	}
}

// KN-CLAIM-1 Q1, 2026-09-17: the empty-value rule INVERTS for claim_class.
//
// Everywhere else an empty incoming field means "a poorer observation" and must never blank a
// recorded value. For claim_class, empty means UNKNOWN — and unknown ACTS AS CARRIER — so empty
// is the safe value, not the poorer one. A card can legitimately hold no carriers (every CPE
// product it named was a bundler, or its only sources are distro records, which cannot attribute
// a carrier at all), and a row that once recorded `scope` would otherwise keep it: out of the
// triage queue, out of remediation plans and out of the AI's grounding, on evidence that no
// longer supports the exclusion.
//
// So unknown CLEARS a recorded `scope` and never disturbs a recorded `carrier`. Monotone toward
// safety in both directions.
func TestClaimClassUnknownClearsScopeButNeverCarrier(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	const scoped = "pkg:rpm/rocky/javapackages-filesystem@5.3.0"
	const carried = "pkg:rpm/rocky/httpd@2.4.57"

	f := newFinding(t, "fnd-cc", "rel-cc", "fl-cc", "CVE-2019-10086")
	for _, c := range []domain.MatchedComponent{
		{PURL: scoped, Name: "javapackages-filesystem", Version: "5.3.0", Ecosystem: "rpm", ClaimClass: "scope"},
		{PURL: carried, Name: "httpd", Version: "2.4.57", Ecosystem: "rpm", ClaimClass: "carrier"},
	} {
		if _, err := f.AbsorbComponent(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatalf("save: %v", err)
	}

	classOf := func(purl string) string {
		t.Helper()
		var got string
		if err := pool.QueryRow(ctx,
			"SELECT claim_class FROM finding_components WHERE purl=$1", purl).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if classOf(scoped) != "scope" || classOf(carried) != "carrier" {
		t.Fatalf("setup = %q/%q, want scope/carrier", classOf(scoped), classOf(carried))
	}

	// A re-announcement whose card now attributes nothing: both arrive as unknown. The version
	// is captured BEFORE absorbing, because absorbing a change bumps the aggregate.
	f2, _, _ := load(t, st, "fnd-cc")
	prev := f2.Version()
	for _, c := range []domain.MatchedComponent{
		{PURL: scoped, Name: "javapackages-filesystem", Version: "5.3.0", Ecosystem: "rpm"},
		{PURL: carried, Name: "httpd", Version: "2.4.57", Ecosystem: "rpm"},
	} {
		_, _ = f2.AbsorbComponent(c)
	}
	if err := st.Save(ctx, f2, false, prev, nil); err != nil {
		t.Fatalf("re-save: %v", err)
	}
	if got := classOf(scoped); got != "" {
		t.Errorf("scope under unknown = %q, want cleared to unknown — unknown acts as carrier, the fail-safe direction", got)
	}
	if got := classOf(carried); got != "carrier" {
		t.Errorf("carrier under unknown = %q, want carrier kept — the more specific value loses nothing", got)
	}

	// And a non-empty class still wins outright, in either direction.
	f3, _, _ := load(t, st, "fnd-cc")
	prev3 := f3.Version()
	_, _ = f3.AbsorbComponent(domain.MatchedComponent{
		PURL: scoped, Name: "javapackages-filesystem", Version: "5.3.0", Ecosystem: "rpm", ClaimClass: "carrier"})
	if err := st.Save(ctx, f3, false, prev3, nil); err != nil {
		t.Fatalf("re-save 2: %v", err)
	}
	if got := classOf(scoped); got != "carrier" {
		t.Errorf("after a decided class = %q, want carrier", got)
	}
}

// KN-SCAN-4(b) on the Governance side: a retired component leaves the ACTIVE projection and
// stays in the aggregate. The measured defect it closes — one real httpd component rendered
// twice per Finding, 87 raw rows beside 87 canonical ones, verdict-identical.
func TestRetireComponent_LeavesTheProjectionAndStaysStored(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	const raw = "app:httpd@2.4.37"
	const good = "pkg:rpm/rocky/httpd@2.4.37"

	f := newFinding(t, "fnd-r", "rel-r", "fl-r", "CVE-2023-31122")
	for _, c := range []domain.MatchedComponent{
		{PURL: good, Name: "httpd", Version: "2.4.37", Ecosystem: "rpm", ClaimClass: "carrier"},
		{PURL: raw, Name: "httpd", Version: "2.4.37", ClaimClass: "carrier"},
	} {
		if _, err := f.AbsorbComponent(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatalf("save: %v", err)
	}

	if err := st.RetireComponent(ctx, "rel-r", "fl-r", raw, "duplicate_identity", time.Now().UTC()); err != nil {
		t.Fatalf("retire: %v", err)
	}

	// STORED: the row is still there, so the audit trail keeps the observation.
	var retiredReason string
	if err := pool.QueryRow(ctx,
		"SELECT retired_reason FROM finding_components WHERE purl=$1", raw).Scan(&retiredReason); err != nil {
		t.Fatalf("the retired row must still exist — retirement is not an erasure: %v", err)
	}
	if retiredReason != "duplicate_identity" {
		t.Errorf("retired_reason = %q, want duplicate_identity", retiredReason)
	}

	// AGGREGATE keeps it, which is what makes a re-delivered ComponentMatched a no-op instead
	// of resurrecting the duplicate.
	got, err := st.GetByID(ctx, "fnd-r")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Components()) != 2 {
		t.Errorf("aggregate components = %d, want 2 — the write model keeps the row", len(got.Components()))
	}
	// ...and the aggregate knows WHICH row is withdrawn, so a read projection built from it can
	// exclude the twin. Without this flag the Attribution projection reported `httpd, httpd` for
	// one installed component (measured on the estate 2026-09-22).
	active := got.ActiveComponents()
	if len(active) != 1 || active[0].PURL != good {
		t.Errorf("ActiveComponents() = %+v, want only %s", active, good)
	}

	// ACTIVE PROJECTION drops it: the posture is what openCarriers and the cleared tile read.
	entries, err := st.ReleasePosture(ctx, "rel-r")
	if err != nil {
		t.Fatalf("posture: %v", err)
	}
	var seen int
	for _, e := range entries {
		for _, c := range e.Components {
			if c.PURL == raw {
				t.Error("a retired component must not appear in the active posture")
			}
			if c.PURL == good {
				seen++
			}
		}
	}
	if seen != 1 {
		t.Errorf("canonical component appeared %d times in the posture, want exactly 1", seen)
	}

	// Idempotent, and a miss is a no-op rather than an error (events can arrive out of order).
	if err := st.RetireComponent(ctx, "rel-r", "fl-r", raw, "duplicate_identity", time.Now().UTC()); err != nil {
		t.Errorf("a second retirement must be a no-op: %v", err)
	}
	if err := st.RetireComponent(ctx, "rel-ghost", "fl-ghost", "pkg:none", "x", time.Now().UTC()); err != nil {
		t.Errorf("a miss must be a no-op: %v", err)
	}
}

// TestReleaseScope resolves a release's product scope from EVERY Finding on it (EDR-VEX-02 D12,
// DEF_GOV_RELEASE_SCOPE_FROM_FINDING).
//
// The defect this guards: the scope used to be read from one Finding's own matched components, so
// a Finding carrying only Maven/PyPI packages reported its release unplaceable — and then a
// vendor statement that genuinely APPLIED could not raise a proposal. Measured on the deployment:
// a release with 688 of 721 components at `el8`, and a Java Finding on it that could place
// nothing at all.
func TestReleaseScope(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	save := func(id, rel, fl string, comps ...domain.MatchedComponent) {
		t.Helper()
		f := newFinding(t, id, rel, fl, "CVE-2024-1")
		for _, c := range comps {
			if _, err := f.AbsorbComponent(c); err != nil {
				t.Fatalf("absorb %s: %v", id, err)
			}
		}
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatalf("save %s: %v", id, err)
		}
	}

	// rel-el8: one rpm Finding places it; a second Finding carries only Maven, exactly the shape
	// that used to report the whole release unplaceable.
	save("fnd-rpm", "rel-el8", "fl-1", domain.MatchedComponent{
		PURL: "pkg:rpm/rocky/httpd@2.4.37-65.el8", Name: "httpd", Version: "2.4.37-65.el8"})
	// VEX-SCOPE-2: an Alpine release places from the apk purl's distro qualifier.
	save("fnd-apk", "rel-alpine", "fl-9", domain.MatchedComponent{
		PURL: "pkg:apk/alpine/zlib@1.3.2-r0?arch=x86_64&distro=alpine-3.24.2", Name: "zlib", Version: "1.3.2-r0"})
	if got, err := st.ReleaseScope(ctx, "rel-alpine"); err != nil || got != (value.ProductScope{Family: value.FamilyAlpine, Major: "3.24"}) {
		t.Fatalf("alpine release scope = %+v err=%v, want alpine/3.24", got, err)
	}
	save("fnd-java", "rel-el8", "fl-2", domain.MatchedComponent{
		PURL: "pkg:maven/org.apache.xbean/xbean@4.5", Name: "xbean", Version: "4.5"})

	scope, err := st.ReleaseScope(ctx, "rel-el8")
	if err != nil {
		t.Fatalf("ReleaseScope: %v", err)
	}
	if scope.Family != value.FamilyEnterpriseLinux || scope.Major != "8" {
		t.Errorf("scope = %+v, want enterprise-linux/8 — the rpm Finding places the release", scope)
	}

	// A release with nothing that places it stays unresolved. This is the honest answer, and it
	// keeps DEF_VEX_NONRPM_RELEASE_UNPLACEABLE a real and separate gap rather than a fixed one.
	save("fnd-pypi", "rel-none", "fl-3", domain.MatchedComponent{
		PURL: "pkg:pypi/requests@2.31.0", Name: "requests", Version: "2.31.0"})
	if scope, err := st.ReleaseScope(ctx, "rel-none"); err != nil || scope.Known() {
		t.Errorf("scope = %+v err=%v, want an unresolved scope", scope, err)
	}

	// A release STRADDLING two majors resolves to nothing — there is no count at which a conflict
	// becomes an answer. A container built FROM one base with packages from another is the real
	// case, and asserting a single major for it would be a guess dressed as a fact.
	save("fnd-a", "rel-mixed", "fl-4", domain.MatchedComponent{
		PURL: "pkg:rpm/rocky/httpd@2.4.37-65.el8", Name: "httpd", Version: "2.4.37-65.el8"})
	save("fnd-b", "rel-mixed", "fl-5", domain.MatchedComponent{
		PURL: "pkg:rpm/rocky/curl@7.76.1-31.el9", Name: "curl", Version: "7.76.1-31.el9"})
	if scope, err := st.ReleaseScope(ctx, "rel-mixed"); err != nil || scope.Known() {
		t.Errorf("straddling release scope = %+v err=%v, want unresolved", scope, err)
	}

	// An unknown release is not an error — it simply resolves to nothing.
	if scope, err := st.ReleaseScope(ctx, "rel-ghost"); err != nil || scope.Known() {
		t.Errorf("unknown release = %+v err=%v, want unresolved and no error", scope, err)
	}
}

// EDR-ROLLFORWARD-01: the per-release undecided lister — decided Findings and other releases
// are left out, ids come back in a stable order.
func TestUndecidedFindingsByRelease(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	for _, id := range []string{"fnd-b", "fnd-a"} {
		if err := st.Save(ctx, newFinding(t, id, "rel-1", "fl-"+id, "CVE-2026-1"), true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Save(ctx, newFinding(t, "fnd-other", "rel-2", "fl-x", "CVE-2026-1"), true, 0, nil); err != nil {
		t.Fatal(err)
	}
	decided := newFinding(t, "fnd-decided", "rel-1", "fl-d", "CVE-2026-2")
	if err := st.Save(ctx, decided, true, 0, nil); err != nil {
		t.Fatal(err)
	}
	decided, _, _ = load(t, st, "fnd-decided")
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "", epoch, value.TrustAsserted)
	if err := decided.RaiseProposal(p); err != nil {
		t.Fatal(err)
	}
	if _, err := decided.AcceptProposal("p1", human, epoch); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, decided, false, 0, nil); err != nil {
		t.Fatal(err)
	}

	got, err := st.UndecidedFindingsByRelease(ctx, "rel-1")
	if err != nil || len(got) != 2 || got[0] != "fnd-a" || got[1] != "fnd-b" {
		t.Fatalf("undecided rel-1 = %v err=%v, want [fnd-a fnd-b]", got, err)
	}
	if none, _ := st.UndecidedFindingsByRelease(ctx, "rel-none"); len(none) != 0 {
		t.Fatalf("unknown release = %v, want none", none)
	}
}

// RF-2: the re-surfacing mark round-trips through the aggregate and the posture read, and the
// expired-review lister returns only suppressed, dated, not-yet-marked Findings, oldest first.
func TestDispositionStaleRoundTripAndExpiredLister(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	decide := func(id string, stance domain.Stance, reviewBy time.Time) {
		t.Helper()
		f := newFinding(t, id, "rel-1", "fl-"+id, "CVE-2026-1")
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatal(err)
		}
		f, _, _ = load(t, st, domain.FindingID(id))
		prev := f.Version()
		p, _ := domain.NewGovernanceProposal("p1", human, stance, "", epoch, value.TrustAsserted)
		if err := f.RaiseProposal(p); err != nil {
			t.Fatal(err)
		}
		var err error
		if reviewBy.IsZero() {
			_, err = f.AcceptProposalWith("p1", human, epoch, domain.AcceptanceTerms{Owner: ownerFor(stance)})
		} else {
			_, err = f.AcceptProposalWith("p1", human, epoch, domain.AcceptanceTerms{ReviewBy: reviewBy, Owner: ownerFor(stance)})
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Save(ctx, f, false, prev, nil); err != nil {
			t.Fatal(err)
		}
	}
	decide("fnd-late", domain.StanceNotAffected, epoch.Add(time.Hour))      // expired
	decide("fnd-later", domain.StanceAcceptedRisk, epoch.Add(2*time.Hour))  // expired, later
	decide("fnd-ahead", domain.StanceNotAffected, epoch.Add(240*time.Hour)) // not yet
	decide("fnd-nodate", domain.StanceNotAffected, time.Time{})             // no date agreed
	decide("fnd-affected", domain.StanceAffected, epoch.Add(time.Hour))     // not suppressing
	decide("fnd-deferred", domain.StanceDeferred, epoch.Add(30*time.Minute)) // REVIEW-DEFER-1: expires too

	now := epoch.Add(3 * time.Hour)
	got, err := st.SuppressedWithExpiredReview(ctx, now, 10)
	if err != nil || len(got) != 3 || got[0] != "fnd-deferred" || got[1] != "fnd-late" || got[2] != "fnd-later" {
		t.Fatalf("expired = %v err=%v, want [fnd-deferred fnd-late fnd-later]", got, err)
	}
	if one, _ := st.SuppressedWithExpiredReview(ctx, now, 1); len(one) != 1 || one[0] != "fnd-deferred" {
		t.Fatalf("limit 1 = %v", one)
	}

	// Mark one; it leaves the lister, survives the round-trip, and shows on the posture read.
	f, _, _ := load(t, st, "fnd-late")
	prev := f.Version()
	if !f.MarkDispositionStale("the review-by date on this decision has passed", now) {
		t.Fatal("mark refused")
	}
	if err := st.Save(ctx, f, false, prev, nil); err != nil {
		t.Fatal(err)
	}
	back, _, _ := load(t, st, "fnd-late")
	if since, reason, ok := back.DispositionStale(); !ok || !since.Equal(now) || reason == "" {
		t.Fatalf("round-trip mark = %v %q ok=%v", since, reason, ok)
	}
	if rest, _ := st.SuppressedWithExpiredReview(ctx, now, 10); len(rest) != 2 || rest[1] != "fnd-later" {
		t.Fatalf("after mark = %v, want [fnd-deferred fnd-later]", rest)
	}
	posture, err := st.ReleasePosture(ctx, "rel-1")
	if err != nil {
		t.Fatal(err)
	}
	marked := 0
	for _, e := range posture {
		if e.FindingID == "fnd-late" {
			if e.StaleSince.IsZero() || e.StaleReason == "" {
				t.Fatalf("posture entry lacks the mark: %+v", e)
			}
			marked++
		} else if !e.StaleSince.IsZero() {
			t.Fatalf("unmarked entry carries a mark: %+v", e)
		}
	}
	if marked != 1 {
		t.Fatalf("marked entries = %d", marked)
	}
	// A new Position clears it on the way through the store.
	f, _, _ = load(t, st, "fnd-late")
	prev = f.Version()
	p2, _ := domain.NewGovernanceProposal("p2", human, domain.StanceAffected, "", now, value.TrustAsserted)
	_ = f.RaiseProposal(p2)
	if _, err := f.AcceptProposal("p2", human, now); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, f, false, prev, nil); err != nil {
		t.Fatal(err)
	}
	if cleared, _, _ := load(t, st, "fnd-late"); func() bool { _, _, ok := cleared.DispositionStale(); return ok }() {
		t.Fatal("a new Position must clear the stored mark")
	}
}

// VEX-RAISE-2: the per-release undecided Faultline lister — distinct, decided ones left out.
func TestUndecidedFaultlinesByRelease(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	for _, f := range []struct{ id, rel, fl string }{{"a", "rel-1", "fl-2"}, {"b", "rel-1", "fl-1"}, {"c", "rel-2", "fl-9"}} {
		if err := st.Save(ctx, newFinding(t, f.id, f.rel, f.fl, "CVE-2026-1"), true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	d := newFinding(t, "d", "rel-1", "fl-3", "CVE-2026-2")
	if err := st.Save(ctx, d, true, 0, nil); err != nil {
		t.Fatal(err)
	}
	d, _, _ = load(t, st, "d")
	prev := d.Version()
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAffected, "", epoch, value.TrustAsserted)
	_ = d.RaiseProposal(p)
	if _, err := d.AcceptProposal("p1", human, epoch); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, d, false, prev, nil); err != nil {
		t.Fatal(err)
	}
	got, err := st.UndecidedFaultlinesByRelease(ctx, "rel-1")
	if err != nil || len(got) != 2 || got[0] != "fl-1" || got[1] != "fl-2" {
		t.Fatalf("rel-1 = %v err=%v, want [fl-1 fl-2]", got, err)
	}
}

// EDR-REMEDIATION-01 D5: the KEV due date and ransomware flag round-trip on the Finding's
// signals (migration 000018), and a Position records the ransomware flag it was decided with.
func TestKEVDetailSignalsRoundTrip(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	f := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-2024-1")
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatal(err)
	}
	due := time.Date(2024, 3, 26, 0, 0, 0, 0, time.UTC)
	if err := st.SetSignals(ctx, "fl-1", domain.ExploitSignals{KEV: true, KEVRansomware: true, KEVDue: due, EPSS: 0.5}); err != nil {
		t.Fatalf("set signals: %v", err)
	}
	got, _, _ := load(t, st, "fnd-1")
	if s := got.Signals(); !s.KEV || !s.KEVRansomware || !s.KEVDue.Equal(due) || s.EPSS != 0.5 {
		t.Fatalf("signals = %+v", s)
	}
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAcceptedRisk, "compensating control", epoch, value.TrustAsserted)
	if err := got.RaiseProposal(p); err != nil {
		t.Fatal(err)
	}
	if _, err := got.AcceptProposalWith("p1", human, epoch, domain.AcceptanceTerms{Owner: "risk-owner"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, got, false, 0, nil); err != nil {
		t.Fatalf("save: %v", err)
	}
	again, _, _ := load(t, st, "fnd-1")
	cur, ok := again.CurrentPosition()
	if !ok || !cur.Inputs().DecidedWith.KEVRansomware || !cur.Inputs().DecidedWith.KEV {
		t.Errorf("position decided with = %+v", cur.Inputs().DecidedWith)
	}
	// Clearing the due date stores NULL and reads back as not stated.
	if err := st.SetSignals(ctx, "fl-1", domain.ExploitSignals{KEV: true}); err != nil {
		t.Fatal(err)
	}
	cleared, _, _ := load(t, st, "fnd-1")
	if s := cleared.Signals(); s.KEVRansomware || !s.KEVDue.IsZero() {
		t.Errorf("cleared signals = %+v", s)
	}
}

// EDR-REMEDIATION-01 D1: the SLA store — the frozen bucket (Q1), the stage stop, the policy
// table, the facts the clock reads, and the breach log written once per period with its outbox
// note and nothing else (S1).
func TestSLAStore(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	// Policies: none stored, then the estate and one override, then a replace.
	if recs, err := st.SLAPolicies(ctx); err != nil || len(recs) != 0 {
		t.Fatalf("empty policies = %v %v", recs, err)
	}
	strict := domain.DefaultSLAPolicy()
	strict.Critical.Days = 3
	for _, r := range []app.SLAPolicyRecord{
		{Scope: "", Policy: domain.DefaultSLAPolicy(), UpdatedAt: epoch, UpdatedBy: "alice"},
		{Scope: "prod-1", Policy: domain.DefaultSLAPolicy(), UpdatedAt: epoch, UpdatedBy: "alice"},
		{Scope: "prod-1", Policy: strict, UpdatedAt: epoch.Add(time.Hour), UpdatedBy: "bob"},
	} {
		if err := st.PutSLAPolicy(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	recs, err := st.SLAPolicies(ctx)
	if err != nil || len(recs) != 2 || recs[0].Scope != "" || recs[1].Policy != strict || recs[1].UpdatedBy != "bob" {
		t.Fatalf("policies = %+v %v", recs, err)
	}

	// Q1: the first score freezes the bucket; a later one moves only the current bucket.
	for _, id := range []string{"a", "b"} {
		if err := st.Save(ctx, newFinding(t, id, "rel-1", "fl-"+id, "CVE-2026-"+id), true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetBaseScore(ctx, "fl-a", 75); err != nil {
		t.Fatal(err)
	}
	if err := st.SetBaseScore(ctx, "fl-a", 95); err != nil {
		t.Fatal(err)
	}
	facts, err := st.SLAFactsForRelease(ctx, "rel-1")
	if err != nil || len(facts) != 2 {
		t.Fatalf("facts = %+v %v", facts, err)
	}
	a := facts[0]
	if a.FindingID != "a" || a.Input.Bucket != "high" || a.Input.CurrentBucket != "critical" || a.CVE != "CVE-2026-a" || a.Input.CreatedAt.IsZero() {
		t.Fatalf("frozen bucket = %+v", a)
	}

	// Positions ride the facts in version order, review-by included.
	f, _, _ := load(t, st, "a")
	prev := f.Version()
	p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceAcceptedRisk, "", epoch, value.TrustAsserted)
	_ = f.RaiseProposal(p)
	if _, err := f.AcceptProposalWith("p1", human, epoch, domain.AcceptanceTerms{ReviewBy: epoch.Add(48 * time.Hour), Owner: "risk-owner"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, f, false, prev, nil); err != nil {
		t.Fatal(err)
	}
	facts, _ = st.SLAFactsForRelease(ctx, "rel-1")
	if ps := facts[0].Input.Positions; len(ps) != 1 || ps[0].Stance != domain.StanceAcceptedRisk || !ps[0].ReviewBy.Equal(epoch.Add(48*time.Hour)) {
		t.Fatalf("positions = %+v", ps)
	}

	// The running lister: b has no score and no KEV date, so it has no clock; a has one.
	running, err := st.RunningSLAFacts(ctx, "", 10)
	if err != nil || len(running) != 1 || running[0].FindingID != "a" {
		t.Fatalf("running = %+v %v", running, err)
	}
	if after, _ := st.RunningSLAFacts(ctx, "a", 10); len(after) != 0 {
		t.Fatalf("paging past a = %+v", after)
	}

	// The stage stop is stamped once, kept through archive, cleared on reopen.
	b, _, _ := load(t, st, "b")
	prev = b.Version()
	if err := b.Resolve(); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, b, false, prev, nil); err != nil {
		t.Fatal(err)
	}
	stopped := func() *time.Time {
		var at *time.Time
		if err := pool.QueryRow(ctx, `SELECT stage_stopped_at FROM findings WHERE id = 'b'`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	first := stopped()
	if first == nil {
		t.Fatal("resolve did not stamp the stage stop")
	}
	b, _, _ = load(t, st, "b")
	prev = b.Version()
	if err := b.Reopen(); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(ctx, b, false, prev, nil); err != nil {
		t.Fatal(err)
	}
	if stopped() != nil {
		t.Fatal("reopen kept the stage stop")
	}

	// S1: a breach writes the breach row and its outbox note, once per period, and no Finding
	// column moves.
	var beforeVersion int
	var beforeUpdated time.Time
	_ = pool.QueryRow(ctx, `SELECT version, updated_at FROM findings WHERE id = 'a'`).Scan(&beforeVersion, &beforeUpdated)
	outboxBefore := count(t, pool, `SELECT count(*) FROM governance_outbox`)
	ev := domain.SLABreachedEvent{FindingID: "a", ReleaseID: "rel-1", FaultlineID: "fl-a", CVE: "CVE-2026-a", Bucket: "high",
		PeriodStart: epoch, Due: epoch.Add(30 * 24 * time.Hour), OccurredAt: epoch.Add(31 * 24 * time.Hour)}
	note := app.OutboxNote{EventType: app.EventSLABreached, Event: ev, OccurredAt: ev.OccurredAt}
	if ok, err := st.RecordSLABreach(ctx, "a", epoch, note); err != nil || !ok {
		t.Fatalf("first breach = %v %v", ok, err)
	}
	if ok, err := st.RecordSLABreach(ctx, "a", epoch, note); err != nil || ok {
		t.Fatalf("repeat breach = %v %v", ok, err)
	}
	// S2: a restarted period is its own breach.
	if ok, err := st.RecordSLABreach(ctx, "a", epoch.Add(40*24*time.Hour), note); err != nil || !ok {
		t.Fatalf("new period breach = %v %v", ok, err)
	}
	if n := count(t, pool, `SELECT count(*) FROM sla_breaches WHERE finding_id = 'a'`); n != 2 {
		t.Fatalf("breach rows = %d", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM governance_outbox WHERE event_type = $1 AND schema_ref = 'governance.sla_breached.v1'`, app.EventSLABreached); n != 2 || outboxBefore+2 != count(t, pool, `SELECT count(*) FROM governance_outbox`) {
		t.Fatalf("breach outbox rows = %d", n)
	}
	var afterVersion int
	var afterUpdated time.Time
	_ = pool.QueryRow(ctx, `SELECT version, updated_at FROM findings WHERE id = 'a'`).Scan(&afterVersion, &afterUpdated)
	if afterVersion != beforeVersion || !afterUpdated.Equal(beforeUpdated) {
		t.Fatal("S1: the breach path wrote the Finding")
	}
	// A payload that cannot marshal writes nothing.
	if _, err := st.RecordSLABreach(ctx, "a", epoch.Add(time.Hour), app.OutboxNote{EventType: app.EventSLABreached, Event: make(chan int)}); err == nil {
		t.Fatal("unmarshalable payload accepted")
	}
	// A breach for an unknown Finding is refused by the foreign key.
	if _, err := st.RecordSLABreach(ctx, "ghost", epoch, note); err == nil {
		t.Fatal("breach for an unknown Finding accepted")
	}
}

func ownerFor(s domain.Stance) string {
	if s == domain.StanceAcceptedRisk {
		return "risk-owner"
	}
	return ""
}

// EDR-REMEDIATION-01 D2: the acceptance terms round-trip on the Position, and the review warning
// lists a decision once per version inside the window, never a passed or far date.
func TestRiskAcceptanceTermsAndReviewWarnings(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	decide := func(id string, stance domain.Stance, terms domain.AcceptanceTerms) {
		t.Helper()
		if err := st.Save(ctx, newFinding(t, id, "rel-1", "fl-"+id, "CVE-2026-"+id), true, 0, nil); err != nil {
			t.Fatal(err)
		}
		f, _, _ := load(t, st, domain.FindingID(id))
		prev := f.Version()
		p, _ := domain.NewGovernanceProposal("p1", human, stance, "", epoch, value.TrustAsserted)
		_ = f.RaiseProposal(p)
		if _, err := f.AcceptProposalWith("p1", human, epoch, terms); err != nil {
			t.Fatal(err)
		}
		if err := st.Save(ctx, f, false, prev, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := epoch.Add(time.Hour)
	decide("near", domain.StanceAcceptedRisk, domain.AcceptanceTerms{ReviewBy: now.Add(5 * 24 * time.Hour), Owner: "owner@example.test",
		Treatment: domain.TreatmentTransfer, Proof: "https://wiki.example.test/risk/42"})
	decide("deferred", domain.StanceDeferred, domain.AcceptanceTerms{ReviewBy: now.Add(10 * 24 * time.Hour), Treatment: domain.TreatmentMitigateLater})
	decide("far", domain.StanceAcceptedRisk, domain.AcceptanceTerms{ReviewBy: now.Add(60 * 24 * time.Hour), Owner: "o"})
	decide("passed", domain.StanceNotAffected, domain.AcceptanceTerms{ReviewBy: epoch})
	decide("affected", domain.StanceAffected, domain.AcceptanceTerms{ReviewBy: now.Add(24 * time.Hour)})

	got, _, _ := load(t, st, "near")
	pos, _ := got.CurrentPosition()
	if in := pos.Inputs(); in.Owner != "owner@example.test" || in.Treatment != domain.TreatmentTransfer || in.Proof != "https://wiki.example.test/risk/42" {
		t.Fatalf("terms round-trip = %+v", in)
	}

	window := now.Add(domain.DefaultReviewWarning)
	due, err := st.ReviewsDueSoon(ctx, now, window, 10)
	if err != nil || len(due) != 2 || due[0] != "near" || due[1] != "deferred" {
		t.Fatalf("due soon = %v %v, want [near deferred]", due, err)
	}
	if one, _ := st.ReviewsDueSoon(ctx, now, window, 1); len(one) != 1 {
		t.Fatalf("limit = %v", one)
	}
	ev := domain.NewReviewDueSoon(got, pos, now)
	note := app.OutboxNote{EventType: app.EventReviewDueSoon, Event: ev, OccurredAt: now}
	if ok, err := st.RecordReviewWarning(ctx, "near", pos.Version(), pos.Inputs().ReviewBy, note); err != nil || !ok {
		t.Fatalf("record = %v %v", ok, err)
	}
	if ok, err := st.RecordReviewWarning(ctx, "near", pos.Version(), pos.Inputs().ReviewBy, note); err != nil || ok {
		t.Fatalf("repeat = %v %v", ok, err)
	}
	if left, _ := st.ReviewsDueSoon(ctx, now, window, 10); len(left) != 1 || left[0] != "deferred" {
		t.Fatalf("after warning = %v", left)
	}
	if n := count(t, pool, `SELECT count(*) FROM governance_outbox WHERE schema_ref = 'governance.review_due_soon.v1'`); n != 1 {
		t.Fatalf("warning outbox rows = %d", n)
	}
	if _, err := st.RecordReviewWarning(ctx, "near", 9, epoch, app.OutboxNote{EventType: app.EventReviewDueSoon, Event: make(chan int)}); err == nil {
		t.Fatal("unmarshalable payload accepted")
	}
	if _, err := st.RecordReviewWarning(ctx, "ghost", 1, epoch, note); err == nil {
		t.Fatal("warning for an unknown Finding accepted")
	}
}

// The fix-notice store (EDR-INCIDENT-01 D1): a notice is recorded once per (release, card,
// purl, fix); pending lists the unannounced ones with their Finding joined, keeping out a
// release whose Finding rests on not_affected (an accepted risk IS told); marking writes the
// release's announcement to the outbox with the release as subject and stamps exactly the
// listed notices, so the next listing is empty.
func TestFixNoticeStore(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	// Three Findings: undecided, accepted risk, not affected — and one notice for a release
	// Governance has no Finding for yet.
	seed := func(id, rel, fl string, stance domain.Stance) {
		f := newFinding(t, id, rel, fl, "CVE-2026-"+id)
		if stance != "" {
			p, _ := domain.NewGovernanceProposal(domain.ProposalID("p-"+id), human, stance, "x", epoch, value.TrustAsserted)
			_ = f.RaiseProposal(p)
			_, _ = f.AcceptProposalWith(domain.ProposalID("p-"+id), human, epoch, domain.AcceptanceTerms{Owner: ownerFor(stance)})
		}
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("open", "rel-1", "fl-1", "")
	seed("risk", "rel-1", "fl-2", domain.StanceAcceptedRisk)
	seed("na", "rel-2", "fl-3", domain.StanceNotAffected)

	at := epoch.Add(time.Hour)
	notices := []app.FixNotice{
		{ReleaseID: "rel-1", FaultlineID: "fl-1", CVE: "CVE-2026-open", PURL: "pkg:rpm/redhat/kernel@1", Package: "kernel", Ecosystem: "rpm", Fix: "0:2.el8", Advisories: []string{"RHSA-2026:1"}, LearnedAt: at},
		{ReleaseID: "rel-1", FaultlineID: "fl-2", CVE: "CVE-2026-risk", PURL: "pkg:rpm/redhat/openssl@1", Package: "openssl", Ecosystem: "rpm", Fix: "1:1.1.1k-14.el8_6", LearnedAt: at.Add(time.Minute)},
		{ReleaseID: "rel-2", FaultlineID: "fl-3", CVE: "CVE-2026-na", PURL: "pkg:rpm/redhat/curl@1", Package: "curl", Ecosystem: "rpm", Fix: "0:7.61.1-34.el8", LearnedAt: at},
		{ReleaseID: "rel-3", FaultlineID: "fl-1", CVE: "CVE-2026-open", PURL: "pkg:rpm/redhat/kernel@1", Package: "kernel", Ecosystem: "rpm", Fix: "0:2.el8", LearnedAt: at.Add(2 * time.Minute)},
	}
	if err := st.RecordFixNotices(ctx, notices); err != nil {
		t.Fatal(err)
	}
	// A re-delivery records nothing new.
	if err := st.RecordFixNotices(ctx, notices[:1]); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, "SELECT count(*) FROM fix_notices"); n != 4 {
		t.Fatalf("notice rows = %d, want 4", n)
	}

	pending, err := st.PendingFixNotices(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 3 {
		t.Fatalf("pending = %+v, want 3 (the not_affected release is not news)", pending)
	}
	if pending[0].FindingID != "open" || pending[0].CVE != "CVE-2026-open" || len(pending[0].Advisories) != 1 || !pending[0].LearnedAt.Equal(at) {
		t.Errorf("first pending = %+v", pending[0])
	}
	if pending[1].FindingID != "risk" || pending[2].FindingID != "" || pending[2].ReleaseID != "rel-3" {
		t.Errorf("pending order/join = %+v", pending)
	}

	// Announce rel-1 (its two notices).
	ev := domain.NewFixAvailable("rel-1", []domain.FixAvailableItem{{FindingID: "open", CVE: "CVE-2026-open", Package: "kernel", Ecosystem: "rpm", Fixes: []string{"0:2.el8"}}}, at)
	if err := st.MarkFixNoticesAnnounced(ctx, "rel-1", pending[:2], app.OutboxNote{EventType: app.EventFixAvailable, Event: ev, OccurredAt: at}); err != nil {
		t.Fatal(err)
	}
	var subject, schemaRef string
	if err := pool.QueryRow(ctx, "SELECT subject, schema_ref FROM governance_outbox WHERE event_type=$1", app.EventFixAvailable).Scan(&subject, &schemaRef); err != nil {
		t.Fatal(err)
	}
	if subject != "rel-1" || schemaRef != "governance.fix_available.v1" {
		t.Errorf("outbox note = %s / %s", subject, schemaRef)
	}
	if n := count(t, pool, "SELECT count(*) FROM fix_notices WHERE announced_at IS NOT NULL AND announcement <> ''"); n != 2 {
		t.Errorf("announced rows = %d, want exactly rel-1's two", n)
	}
	pending, err = st.PendingFixNotices(ctx, 100)
	if err != nil || len(pending) != 1 || pending[0].ReleaseID != "rel-3" {
		t.Errorf("pending after announce = %+v err=%v, want only rel-3", pending, err)
	}
	// A bounded listing.
	if p, err := st.PendingFixNotices(ctx, 0); err != nil || len(p) != 0 {
		t.Errorf("limit 0 = %+v err=%v", p, err)
	}
}

// The decision scope (EDR-SYNC-01): the scope and the source round-trip as Position inputs; a
// directly taken scoped Position is pending for the sweep until marked, a release-scoped or a
// propagated one never is; marking is idempotent and the index-backed listing is oldest-first.
func TestDecisionScopeRoundTripAndPendingQueue(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	decide := func(id string, at time.Time, terms domain.AcceptanceTerms) domain.Position {
		t.Helper()
		if err := st.Save(ctx, newFinding(t, id, "rel-"+id, "fl-scope", "CVE-2026-S"), true, 0, nil); err != nil {
			t.Fatal(err)
		}
		f, _, _ := load(t, st, domain.FindingID(id))
		prev := f.Version()
		p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceNotAffected, "built without the codec", at, value.TrustAsserted)
		_ = f.RaiseProposal(p)
		pos, err := f.AcceptProposalWith("p1", human, at, terms)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Save(ctx, f, false, prev, nil); err != nil {
			t.Fatal(err)
		}
		return pos
	}
	decide("plain", epoch, domain.AcceptanceTerms{})
	decide("later", epoch.Add(2*time.Hour), domain.AcceptanceTerms{Scope: domain.ScopeProject})
	decide("first", epoch.Add(time.Hour), domain.AcceptanceTerms{Scope: domain.ScopeProduct})
	decide("applied", epoch.Add(3*time.Hour), domain.AcceptanceTerms{Scope: domain.ScopeProduct, PropagatedFrom: domain.PropagationSource{FindingID: "first", Version: 1}})

	got, _, _ := load(t, st, "applied")
	pos, _ := got.CurrentPosition()
	if pos.Scope() != domain.ScopeProduct || pos.IsScopedSource() {
		t.Errorf("propagated = scope %q source %v", pos.Scope(), pos.IsScopedSource())
	}
	if src, ok := pos.PropagatedFrom(); !ok || src != (domain.PropagationSource{FindingID: "first", Version: 1}) {
		t.Errorf("propagated from = %+v %v", src, ok)
	}
	if plain, _, _ := load(t, st, "plain"); func() bool {
		p, _ := plain.CurrentPosition()
		return p.Scope() != domain.ScopeRelease || p.Inputs().Scope != ""
	}() {
		t.Error("a plain decision did not read back as release-scoped")
	}
	if n := count(t, pool, `SELECT count(*) FROM finding_positions WHERE finding_id = 'applied' AND scope_applied_at IS NOT NULL`); n != 1 {
		t.Errorf("a propagated Position is not born applied (%d)", n)
	}

	pending, err := st.PendingScopedPositions(ctx, 10)
	if err != nil || len(pending) != 2 || pending[0].FindingID != "first" || pending[1].FindingID != "later" || pending[0].Version != 1 {
		t.Fatalf("pending = %+v %v, want [first later] oldest first", pending, err)
	}
	if one, _ := st.PendingScopedPositions(ctx, 1); len(one) != 1 || one[0].FindingID != "first" {
		t.Errorf("limit = %+v", one)
	}
	if err := st.MarkScopeApplied(ctx, "first", 1); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkScopeApplied(ctx, "first", 1); err != nil {
		t.Fatal("second mark failed:", err)
	}
	if err := st.MarkScopeApplied(ctx, "ghost", 7); err != nil {
		t.Fatal("unknown row mark failed:", err)
	}
	if left, _ := st.PendingScopedPositions(ctx, 10); len(left) != 1 || left[0].FindingID != "later" {
		t.Errorf("after mark = %+v", left)
	}
}

// The decision copy (EDR-SYNC-01 revision 2): the picked targets round-trip as a Position input
// in the order given; a decision that names targets is pending for the sweep until marked, a
// plain one and a copy never are; marking is idempotent and the listing is oldest-first.
func TestDecisionCopyRoundTripAndPendingQueue(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	decide := func(id string, at time.Time, terms domain.AcceptanceTerms) {
		t.Helper()
		if err := st.Save(ctx, newFinding(t, id, "rel-"+id, "fl-copy", "CVE-2026-C"), true, 0, nil); err != nil {
			t.Fatal(err)
		}
		f, _, _ := load(t, st, domain.FindingID(id))
		prev := f.Version()
		p, _ := domain.NewGovernanceProposal("p1", human, domain.StanceNotAffected, "built without the codec", at, value.TrustAsserted)
		_ = f.RaiseProposal(p)
		if _, err := f.AcceptProposalWith("p1", human, at, terms); err != nil {
			t.Fatal(err)
		}
		if err := st.Save(ctx, f, false, prev, nil); err != nil {
			t.Fatal(err)
		}
	}
	decide("plain", epoch, domain.AcceptanceTerms{})
	decide("later", epoch.Add(2*time.Hour), domain.AcceptanceTerms{CopyTo: []domain.FindingID{"t9"}})
	decide("first", epoch.Add(time.Hour), domain.AcceptanceTerms{CopyTo: []domain.FindingID{"t2", "t1"}})
	decide("copy", epoch.Add(3*time.Hour), domain.AcceptanceTerms{PropagatedFrom: domain.PropagationSource{FindingID: "first", Version: 1}})

	got, _, _ := load(t, st, "first")
	pos, _ := got.CurrentPosition()
	if to := pos.CopyTo(); len(to) != 2 || to[0] != "t2" || to[1] != "t1" || !pos.IsCopySource() {
		t.Errorf("copy targets = %v, source %v", to, pos.IsCopySource())
	}
	for _, id := range []domain.FindingID{"plain", "copy"} {
		f, _, _ := load(t, st, id)
		if p, _ := f.CurrentPosition(); len(p.CopyTo()) != 0 || p.IsCopySource() {
			t.Errorf("%s reads back with copy targets %v", id, p.CopyTo())
		}
	}

	pending, err := st.PendingCopyPositions(ctx, 10)
	if err != nil || len(pending) != 2 || pending[0].FindingID != "first" || pending[1].FindingID != "later" || pending[0].Version != 1 {
		t.Fatalf("pending = %+v %v, want [first later] oldest first", pending, err)
	}
	if one, _ := st.PendingCopyPositions(ctx, 1); len(one) != 1 || one[0].FindingID != "first" {
		t.Errorf("limit = %+v", one)
	}
	if err := st.MarkCopyApplied(ctx, "first", 1); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkCopyApplied(ctx, "first", 1); err != nil {
		t.Fatal("second mark failed:", err)
	}
	if err := st.MarkCopyApplied(ctx, "ghost", 7); err != nil {
		t.Fatal("unknown row mark failed:", err)
	}
	if left, _ := st.PendingCopyPositions(ctx, 10); len(left) != 1 || left[0].FindingID != "later" {
		t.Errorf("after mark = %+v", left)
	}
	// the scope queue is a different queue: none of these is in it
	if scoped, _ := st.PendingScopedPositions(ctx, 10); len(scoped) != 0 {
		t.Errorf("copy decisions in the scope queue: %+v", scoped)
	}
}

// EDR-INCIDENT-01 D2: a Watch round-trips whole (identifiers in order, the recorded resolution,
// the notify flag), the list is newest first, and a delete removes it — twice is not found.
func TestWatchRoundTrip(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	w, err := domain.NewWatch("w-1", "wave", "alice", []string{"CVE-2026-0001", "RHSA-2026:0001"}, epoch)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveWatch(ctx, w); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetWatch(ctx, "w-1")
	if err != nil || got.Name() != "wave" || got.CreatedBy() != "alice" || !got.CreatedAt().Equal(epoch) ||
		len(got.Identifiers()) != 2 || got.Identifiers()[1] != "RHSA-2026:0001" || !got.ResolvedAt().IsZero() || len(got.ResolvedCVEs()) != 0 || got.Notify() {
		t.Fatalf("loaded = %+v err %v", got, err)
	}

	// Grow, resolve, flag; the upsert replaces the row.
	got.AddIdentifiers([]string{"CVE-2026-0002"})
	got.RecordResolution([]string{"CVE-2026-0002", "CVE-2026-0001"}, epoch.Add(time.Hour))
	got.SetNotify(true)
	if err := st.SaveWatch(ctx, got); err != nil {
		t.Fatal(err)
	}
	again, err := st.GetWatch(ctx, "w-1")
	if err != nil || len(again.Identifiers()) != 3 || again.Identifiers()[2] != "CVE-2026-0002" ||
		len(again.ResolvedCVEs()) != 2 || again.ResolvedCVEs()[0] != "CVE-2026-0001" || !again.ResolvedAt().Equal(epoch.Add(time.Hour)) || !again.Notify() {
		t.Fatalf("reloaded = %+v err %v", again, err)
	}

	w2, _ := domain.NewWatch("w-2", "later", "bob", []string{"CVE-2026-0009"}, epoch.Add(2*time.Hour))
	if err := st.SaveWatch(ctx, w2); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListWatches(ctx)
	if err != nil || len(list) != 2 || list[0].ID() != "w-2" || list[1].ID() != "w-1" {
		t.Fatalf("list = %+v err %v", list, err)
	}

	if _, err := st.GetWatch(ctx, "ghost"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("ghost get: %v", err)
	}
	if err := st.DeleteWatch(ctx, "w-2"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteWatch(ctx, "w-2"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if list, _ := st.ListWatches(ctx); len(list) != 1 {
		t.Errorf("after delete = %d", len(list))
	}
}

// EDR-REBUILD-01 step R1: the rebuild policy store. Nothing stored reads as not found; each
// change is the next version of its scope and one history row, in one transaction; the history
// reads newest first; one scope never shows in another.
func TestRebuildPolicyStore(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	if _, found, err := st.RebuildPolicy(ctx, app.RebuildScopeInstallation, ""); err != nil || found {
		t.Fatalf("empty: found=%v err=%v", found, err)
	}
	if hist, err := st.RebuildPolicyHistory(ctx, app.RebuildScopeInstallation, ""); err != nil || len(hist) != 0 {
		t.Fatalf("empty history = %+v %v", hist, err)
	}

	first := domain.DefaultRebuildPolicy()
	first.CoolDown = 90*time.Minute + 500*time.Millisecond // stored in whole seconds
	v1, err := st.PutRebuildPolicy(ctx, app.RebuildPolicyRecord{
		ScopeKind: app.RebuildScopeInstallation, Version: 99, Policy: first, UpdatedAt: epoch, UpdatedBy: "alice",
	})
	if err != nil || v1.Version != 1 || v1.Policy.CoolDown != 90*time.Minute {
		t.Fatalf("v1 = %+v %v", v1, err)
	}
	second := domain.RebuildPolicy{SeverityFloor: domain.SLABucketLow, Mode: domain.RebuildModeAuto}
	v2, err := st.PutRebuildPolicy(ctx, app.RebuildPolicyRecord{
		ScopeKind: app.RebuildScopeInstallation, Policy: second, UpdatedAt: epoch.Add(time.Hour), UpdatedBy: "bob",
	})
	if err != nil || v2.Version != 2 {
		t.Fatalf("v2 = %+v %v", v2, err)
	}
	// Another scope starts its own count and is not seen from the installation scope.
	other, err := st.PutRebuildPolicy(ctx, app.RebuildPolicyRecord{
		ScopeKind: "product", ScopeID: "prod-1", Policy: first, UpdatedAt: epoch, UpdatedBy: "alice",
	})
	if err != nil || other.Version != 1 {
		t.Fatalf("other scope = %+v %v", other, err)
	}

	cur, found, err := st.RebuildPolicy(ctx, app.RebuildScopeInstallation, "")
	if err != nil || !found || cur != v2 || cur.Policy != second || cur.UpdatedBy != "bob" || !cur.UpdatedAt.Equal(epoch.Add(time.Hour)) {
		t.Fatalf("current = %+v found=%v err=%v, want %+v", cur, found, err, v2)
	}
	hist, err := st.RebuildPolicyHistory(ctx, app.RebuildScopeInstallation, "")
	if err != nil || len(hist) != 2 || hist[0] != v2 || hist[1] != v1 {
		t.Fatalf("history = %+v %v", hist, err)
	}

	// The database refuses what the service would refuse, and a refused change leaves no trace.
	for name, bad := range map[string]app.RebuildPolicyRecord{
		"unknown mode":  {ScopeKind: app.RebuildScopeInstallation, Policy: domain.RebuildPolicy{SeverityFloor: domain.SLABucketHigh, Mode: "always"}, UpdatedAt: epoch, UpdatedBy: "alice"},
		"unknown floor": {ScopeKind: app.RebuildScopeInstallation, Policy: domain.RebuildPolicy{SeverityFloor: "severe", Mode: domain.RebuildModeAsk}, UpdatedAt: epoch, UpdatedBy: "alice"},
		"no actor":      {ScopeKind: app.RebuildScopeInstallation, Policy: domain.DefaultRebuildPolicy(), UpdatedAt: epoch},
	} {
		if _, err := st.PutRebuildPolicy(ctx, bad); err == nil {
			t.Errorf("%s: stored, want a refusal", name)
		}
	}
	if cur, _, _ := st.RebuildPolicy(ctx, app.RebuildScopeInstallation, ""); cur != v2 {
		t.Fatalf("after refusals current = %+v, want %+v", cur, v2)
	}
	if hist, _ := st.RebuildPolicyHistory(ctx, app.RebuildScopeInstallation, ""); len(hist) != 2 {
		t.Fatalf("after refusals history has %d rows, want 2", len(hist))
	}
}

// EDR-REBUILD-01 step R1a: Product and Release policies. Each scope has its own count; a
// removal leaves the table of policies in force, stays in the history as the next version, and
// the count goes on when the scope gets a policy again; the list reads installation, Products,
// Releases.
func TestRebuildPolicyStoreOverrides(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	p := domain.DefaultRebuildPolicy()
	put := func(kind, id, by string, at time.Time) app.RebuildPolicyRecord {
		t.Helper()
		rec, err := st.PutRebuildPolicy(ctx, app.RebuildPolicyRecord{ScopeKind: kind, ScopeID: id, Policy: p, UpdatedAt: at, UpdatedBy: by})
		if err != nil {
			t.Fatalf("put %s/%s: %v", kind, id, err)
		}
		return rec
	}

	if recs, err := st.RebuildPolicies(ctx); err != nil || len(recs) != 0 {
		t.Fatalf("empty list = %+v %v", recs, err)
	}
	if _, found, err := st.RemoveRebuildPolicy(ctx, app.RebuildScopeProduct, "prod-1", epoch, "alice"); err != nil || found {
		t.Fatalf("remove nothing: found=%v err=%v", found, err)
	}

	put(app.RebuildScopeRelease, "rel-1", "alice", epoch)
	put(app.RebuildScopeProduct, "prod-2", "alice", epoch)
	v1 := put(app.RebuildScopeProduct, "prod-1", "alice", epoch)
	put(app.RebuildScopeInstallation, "", "alice", epoch)
	recs, err := st.RebuildPolicies(ctx)
	if err != nil || len(recs) != 4 || recs[0].ScopeKind != app.RebuildScopeInstallation || recs[1].ScopeID != "prod-1" ||
		recs[2].ScopeID != "prod-2" || recs[3].ScopeKind != app.RebuildScopeRelease {
		t.Fatalf("list = %+v %v", recs, err)
	}

	removed, found, err := st.RemoveRebuildPolicy(ctx, app.RebuildScopeProduct, "prod-1", epoch.Add(time.Hour), "carol")
	if err != nil || !found || !removed.Removed || removed.Version != 2 || removed.UpdatedBy != "carol" ||
		!removed.UpdatedAt.Equal(epoch.Add(time.Hour)) || removed.Policy != p {
		t.Fatalf("removal = %+v found=%v err=%v", removed, found, err)
	}
	if _, found, _ := st.RebuildPolicy(ctx, app.RebuildScopeProduct, "prod-1"); found {
		t.Fatal("a removed policy is still in force")
	}
	if recs, _ := st.RebuildPolicies(ctx); len(recs) != 3 {
		t.Fatalf("list after removal has %d rows, want 3", len(recs))
	}
	// The scope's count goes on across the removal.
	v3 := put(app.RebuildScopeProduct, "prod-1", "alice", epoch.Add(2*time.Hour))
	if v3.Version != 3 || v3.Removed {
		t.Fatalf("put after removal = %+v, want version 3", v3)
	}
	hist, err := st.RebuildPolicyHistory(ctx, app.RebuildScopeProduct, "prod-1")
	if err != nil || len(hist) != 3 || hist[0] != v3 || hist[1] != removed || hist[2] != v1 {
		t.Fatalf("history = %+v %v", hist, err)
	}

	// The database refuses a scope it does not know, an override with no id, and an installation
	// policy with one.
	for name, bad := range map[string]app.RebuildPolicyRecord{
		"unknown kind":         {ScopeKind: "project", ScopeID: "proj-1", Policy: p, UpdatedAt: epoch, UpdatedBy: "alice"},
		"product without id":   {ScopeKind: app.RebuildScopeProduct, Policy: p, UpdatedAt: epoch, UpdatedBy: "alice"},
		"installation with id": {ScopeKind: app.RebuildScopeInstallation, ScopeID: "x", Policy: p, UpdatedAt: epoch, UpdatedBy: "alice"},
	} {
		if _, err := st.PutRebuildPolicy(ctx, bad); err == nil {
			t.Errorf("%s: stored, want a refusal", name)
		}
	}

	// Two changes of one scope at the same time get two consecutive versions; neither is lost.
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, err := st.PutRebuildPolicy(ctx, app.RebuildPolicyRecord{ScopeKind: app.RebuildScopeRelease, ScopeID: "rel-busy", Policy: p, UpdatedAt: epoch, UpdatedBy: "alice"})
			errs <- err
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent put: %v", err)
		}
	}
	if hist, _ := st.RebuildPolicyHistory(ctx, app.RebuildScopeRelease, "rel-busy"); len(hist) != 8 || hist[0].Version != 8 || hist[7].Version != 1 {
		t.Fatalf("concurrent history has %d rows", len(hist))
	}
}

// EDR-REBUILD-01 step R2 part 1: the facts the rebuild policy reads, for one Release — every
// Finding in id order with its stage, stance, the score priority reads (the owner-set one when
// set), the known-exploited signal, and its live components. A retired component is not served,
// another Release's Findings are not either, and an unknown Release is empty.
func TestRebuildFacts(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	if got, err := st.RebuildFacts(ctx, "rel-r"); err != nil || len(got) != 0 {
		t.Fatalf("empty release = %+v %v", got, err)
	}
	seed := func(id, rel, fl, cve string, comps ...domain.MatchedComponent) {
		t.Helper()
		f := newFinding(t, id, rel, fl, cve)
		for _, c := range comps {
			if _, err := f.AbsorbComponent(c); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	seed("r-a", "rel-r", "fl-a", "CVE-2026-0001",
		domain.MatchedComponent{PURL: "pkg:rpm/redhat/kernel@4.18.0-1.el8", Name: "kernel", Version: "4.18.0-1.el8", Ecosystem: "rpm", ClaimClass: "carrier", VerdictState: "open"},
		domain.MatchedComponent{PURL: "pkg:rpm/redhat/kernel-core@4.18.0-2.el8", Name: "kernel-core", Version: "4.18.0-2.el8", Ecosystem: "rpm", VerdictState: "cleared_vendor_fix"},
		domain.MatchedComponent{PURL: "app:kernel@4.18.0-1.el8", Name: "kernel", Version: "4.18.0-1.el8"})
	seed("r-b", "rel-r", "fl-b", "CVE-2026-0002")
	seed("r-z", "rel-other", "fl-a", "CVE-2026-0001",
		domain.MatchedComponent{PURL: "pkg:rpm/redhat/kernel@4.18.0-1.el8", Name: "kernel", Version: "4.18.0-1.el8", Ecosystem: "rpm"})
	for _, q := range []string{
		`UPDATE findings SET base_score = 80, signal_kev = true WHERE id = 'r-a'`,
		`UPDATE findings SET base_score = 95, owner_base_score = 20, current_stance = 'accepted_risk' WHERE id = 'r-b'`,
		`UPDATE finding_components SET retired_at = now() WHERE finding_id = 'r-a' AND purl LIKE 'app:%'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	got, err := st.RebuildFacts(ctx, "rel-r")
	if err != nil || len(got) != 2 {
		t.Fatalf("facts = %+v %v", got, err)
	}
	a, b := got[0], got[1]
	if a.FindingID != "r-a" || a.FaultlineID != "fl-a" || a.CVE != "CVE-2026-0001" || a.Stance != "" || a.BaseScore != 80 ||
		a.OwnerSet || !a.KnownExploited || a.Stage == "" || len(a.Components) != 2 {
		t.Fatalf("a = %+v", a)
	}
	if c := a.Components[0]; c.PURL != "pkg:rpm/redhat/kernel-core@4.18.0-2.el8" || c.VerdictIsOpen() || c.Version != "4.18.0-2.el8" {
		t.Errorf("cleared component = %+v", c)
	}
	if c := a.Components[1]; c.PURL != "pkg:rpm/redhat/kernel@4.18.0-1.el8" || !c.VerdictIsOpen() || c.ClaimClass != "carrier" || c.Ecosystem != "rpm" || c.Name != "kernel" {
		t.Errorf("open component = %+v", c)
	}
	if b.FindingID != "r-b" || b.Stance != domain.StanceAcceptedRisk || b.BaseScore != 20 || !b.OwnerSet || b.KnownExploited || len(b.Components) != 0 {
		t.Errorf("b = %+v", b)
	}
}

// EDR-EVIDENCE-01 D11 on the Governance side. A Finding whose every component was retired
// because its only document was withdrawn leaves the release's list, counts and clocks, and is
// kept with its history. A restore brings it back. A Finding retired only as a duplicate, or
// with no component rows at all, is untouched.
func TestWithdrawnFinding_LeavesTheListAndComesBack(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	const brotli = "pkg:rpm/redhat/brotli@1.0.6-4.el8_10"
	const httpd = "pkg:rpm/redhat/httpd@2.4.37"

	gone := newFinding(t, "fnd-w", "rel-w", "fl-w", "CVE-2026-111497")
	if _, err := gone.AbsorbComponent(domain.MatchedComponent{PURL: brotli, Name: "brotli", Ecosystem: "rpm", ClaimClass: "carrier"}); err != nil {
		t.Fatal(err)
	}
	dup := newFinding(t, "fnd-d", "rel-w", "fl-d", "CVE-2023-31122")
	if _, err := dup.AbsorbComponent(domain.MatchedComponent{PURL: httpd, Name: "httpd", Ecosystem: "rpm", ClaimClass: "carrier"}); err != nil {
		t.Fatal(err)
	}
	bare := newFinding(t, "fnd-b", "rel-w", "fl-b", "CVE-2020-0001")
	for _, f := range []domain.Finding{gone, dup, bare} {
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	now := time.Now().UTC()
	if err := st.RetireComponent(ctx, "rel-w", "fl-w", brotli, "evidence_withdrawn", now); err != nil {
		t.Fatal(err)
	}
	if err := st.RetireComponent(ctx, "rel-w", "fl-d", httpd, "duplicate_identity", now); err != nil {
		t.Fatal(err)
	}

	ids := func() map[string]bool {
		t.Helper()
		entries, err := st.ReleasePosture(ctx, "rel-w")
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, e := range entries {
			out[string(e.FindingID)] = true
		}
		return out
	}
	if got := ids(); got["fnd-w"] || !got["fnd-d"] || !got["fnd-b"] {
		t.Errorf("posture = %v, want the withdrawn Finding gone and the other two kept", got)
	}
	if rels, err := st.FaultlineBlastRadius(ctx, "fl-w"); err != nil || len(rels) != 0 {
		t.Errorf("blast radius = %v err=%v, want the withdrawn release gone", rels, err)
	}
	facts, err := st.SLAFactsForRelease(ctx, "rel-w")
	if err != nil || len(facts) != 2 {
		t.Errorf("SLA facts = %d err=%v, want 2 (the withdrawn Finding keeps no clock)", len(facts), err)
	}
	if _, err := st.GetByID(ctx, "fnd-w"); err != nil {
		t.Errorf("the withdrawn Finding must be kept: %v", err)
	}

	// The duplicate is never restored; the withdrawal is.
	if err := st.RestoreComponent(ctx, "rel-w", "fl-d", httpd); err != nil {
		t.Fatal(err)
	}
	if err := st.RestoreComponent(ctx, "rel-w", "fl-w", brotli); err != nil {
		t.Fatal(err)
	}
	var dupReason string
	if err := pool.QueryRow(ctx, "SELECT retired_reason FROM finding_components WHERE purl=$1", httpd).Scan(&dupReason); err != nil || dupReason != "duplicate_identity" {
		t.Errorf("duplicate reason = %q err=%v, want it kept", dupReason, err)
	}
	if got := ids(); !got["fnd-w"] {
		t.Errorf("posture = %v, want the restored Finding back", got)
	}
}

// A Finding whose every active carrier carries its vendor fix has left the queue
// (EDR-VERDICT-01 D7): no SLA clock for the release view, none for the breach sweep. One open
// carrier, or no carrier at all, keeps the clock; a withdrawn open copy never counts.
func TestMachineClearedFinding_HasNoSLAClock(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	const oldRuby = "pkg:rpm/redhat/ruby@2.5.9-114.module+el8.10.0"
	const ruby = "pkg:rpm/redhat/ruby@2.5.9-119.module+el8.10.0"
	const libs = "pkg:rpm/redhat/ruby-libs@2.5.9-119.module+el8.10.0"
	const irb = "pkg:rpm/redhat/ruby-irb@2.5.9-119.module+el8.10.0"

	add := func(f *domain.Finding, purl, class string) {
		t.Helper()
		if _, err := f.AbsorbComponent(domain.MatchedComponent{PURL: purl, Name: "ruby", Ecosystem: "rpm", ClaimClass: class}); err != nil {
			t.Fatal(err)
		}
	}
	cleared := newFinding(t, "fnd-c", "rel-m", "fl-c", "CVE-2026-97229")
	add(&cleared, oldRuby, "carrier")
	add(&cleared, ruby, "carrier")
	add(&cleared, irb, "scope")
	half := newFinding(t, "fnd-h", "rel-m", "fl-h", "CVE-2026-89078")
	add(&half, ruby, "carrier")
	add(&half, libs, "carrier")
	scopeOnly := newFinding(t, "fnd-s", "rel-m", "fl-s", "CVE-2026-42246")
	add(&scopeOnly, irb, "scope")
	for _, f := range []domain.Finding{cleared, half, scopeOnly} {
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	for _, fl := range []string{"fl-c", "fl-h", "fl-s"} {
		if err := st.SetBaseScore(ctx, fl, 95); err != nil {
			t.Fatal(err)
		}
	}
	clear := func(fl, purl string) {
		t.Helper()
		if err := st.SetComponentVerdict(ctx, "rel-m", fl, domain.MatchedComponent{PURL: purl, VerdictState: "cleared_vendor_fix"}); err != nil {
			t.Fatal(err)
		}
	}
	// The withdrawn old copy stays open; the live carrier is cleared; the scope row is ignored.
	if err := st.RetireComponent(ctx, "rel-m", "fl-c", oldRuby, "evidence_withdrawn", time.Now()); err != nil {
		t.Fatal(err)
	}
	clear("fl-c", ruby)
	clear("fl-h", ruby)
	clear("fl-s", irb)

	ids := func(facts []app.SLAFacts) map[string]bool {
		out := map[string]bool{}
		for _, f := range facts {
			out[string(f.FindingID)] = true
		}
		return out
	}
	facts, err := st.SLAFactsForRelease(ctx, "rel-m")
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(facts); got["fnd-c"] || !got["fnd-h"] || !got["fnd-s"] {
		t.Errorf("release facts = %v, want the cleared Finding without a clock and the other two kept", got)
	}
	running, err := st.RunningSLAFacts(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(running); got["fnd-c"] || !got["fnd-h"] || !got["fnd-s"] {
		t.Errorf("running = %v, want the cleared Finding out of the sweep", got)
	}

	// The last open carrier clears: that Finding leaves the sweep too.
	clear("fl-h", libs)
	running, _ = st.RunningSLAFacts(ctx, "", 10)
	if got := ids(running); got["fnd-h"] {
		t.Errorf("running = %v, want the now fully cleared Finding gone", got)
	}
}
