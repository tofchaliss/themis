//go:build integration

package store_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The harness of the EDR-PSIRT-02 D9 concurrency regression.
//
// Every case runs the REAL code paths — RecordMatch, Save, AdvanceInventory, EnsureFence,
// LowerFence — as two processes, each a Store over its own connections, against the embedded
// PostgreSQL. Nothing here re-implements a lock: a process is paused at a named point of the
// protocol, and the lock catalog is read to establish what is waiting for what.
//
// No case concludes anything from elapsed time. The catalog poll in proveWaiting is the only
// place a sleep appears, and a case that cannot establish the relationship fails.

// probe is what the regression reads from INSIDE a live transaction of the protocol, on that
// transaction's own connection.
type probe struct {
	pid int32
	// isolation is current_setting('transaction_isolation') and shown is SHOW
	// transaction_isolation: the level actually in force, not a Go constant.
	isolation, shown string
	// lockTimeout is the transaction's bounded wait; "0" would mean none.
	lockTimeout string
	// fence is the fence generation an unlocked read sees at this point; -1 when there is no row.
	fence int
	err   error
}

// stop is one point at which a process reports itself and, when it has a release channel,
// waits to be let go.
type stop struct {
	seen    chan probe
	release chan struct{}
	once    sync.Once
}

// resume lets a paused process continue. Safe to call more than once.
func (s *stop) resume() {
	s.once.Do(func() {
		if s.release != nil {
			close(s.release)
		}
	})
}

// wait returns the probe of the process once it has reached the point.
func (s *stop) wait(t *testing.T, what string) probe {
	t.Helper()
	select {
	case p := <-s.seen:
		if p.err != nil {
			t.Fatalf("%s: probe: %v", what, p.err)
		}
		return p
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: the process never reached the point", what)
		return probe{}
	}
}

// process is one Knowledge process: a Store at one judging generation, over its own pool.
type process struct {
	t     *testing.T
	st    *store.Store
	mu    sync.Mutex
	stops map[string]*stop
	hits  map[string]int
	each  map[string]func()
}

func (p *process) observe(ctx context.Context, point string, tx pgx.Tx) {
	p.mu.Lock()
	p.hits[point]++
	s := p.stops[point]
	delete(p.stops, point) // one shot: a retry of the same transaction is not stopped again
	fn := p.each[point]
	p.mu.Unlock()
	if fn != nil {
		fn()
	}
	if s == nil {
		return
	}
	pr := probe{fence: -1}
	pr.err = tx.QueryRow(ctx, `
		SELECT pg_backend_pid(), current_setting('transaction_isolation'), current_setting('lock_timeout'),
		       COALESCE((SELECT generation FROM active_verdict_generation WHERE id = 1), -1)`).
		Scan(&pr.pid, &pr.isolation, &pr.lockTimeout, &pr.fence)
	if pr.err == nil {
		pr.err = tx.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&pr.shown)
	}
	s.seen <- pr
	if s.release != nil {
		<-s.release
	}
}

func (p *process) stopAt(point string, pause bool) *stop {
	s := &stop{seen: make(chan probe, 1)}
	if pause {
		s.release = make(chan struct{})
	}
	p.mu.Lock()
	p.stops[point] = s
	p.mu.Unlock()
	p.t.Cleanup(s.resume) // a failed case must not leave a transaction open behind it
	return s
}

// pauseAt makes the process stop at the point, holding whatever it holds there, until resumed.
func (p *process) pauseAt(point string) *stop { return p.stopAt(point, true) }

// reportAt makes the process report itself at the point and carry on.
func (p *process) reportAt(point string) *stop { return p.stopAt(point, false) }

// onEach runs fn every time the process reaches the point.
func (p *process) onEach(point string, fn func()) {
	p.mu.Lock()
	p.each[point] = fn
	p.mu.Unlock()
}

// reached is how many times the process has reached the point.
func (p *process) reached(point string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hits[point]
}

// regression is one case's world: an observer pool for setup, the catalog and assertions.
type regression struct {
	t   *testing.T
	ctx context.Context
	obs *pgxpool.Pool
}

func newRegression(t *testing.T) *regression {
	t.Helper()
	return &regression{t: t, ctx: context.Background(), obs: newPool(t)}
}

// process starts a process implementing the given judging generation (0 = the binary's own).
// Its bounded waits are long, so that a paused holder is waited for and not timed out on; the
// cases about the bounds set their own.
func (r *regression) process(generation int) *process {
	r.t.Helper()
	cfg, err := pgxpool.ParseConfig(testDSN)
	if err != nil {
		r.t.Fatalf("pool config: %v", err)
	}
	cfg.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	if err != nil {
		r.t.Fatalf("pool: %v", err)
	}
	r.t.Cleanup(pool.Close)
	if generation == 0 {
		generation = domain.VerdictGeneration
	}
	p := &process{t: r.t, stops: map[string]*stop{}, hits: map[string]int{}, each: map[string]func(){}}
	p.st = store.New(pool).AsGeneration(generation).
		WithAssessmentBounds(20*time.Second, 20*time.Second).WithInputBackoff(5 * time.Millisecond).
		Observe(p.observe)
	return p
}

// setFence puts the estate on a judging generation, as an earlier process left it.
func (r *regression) setFence(generation int) {
	r.t.Helper()
	if _, err := r.obs.Exec(r.ctx, `
		INSERT INTO active_verdict_generation (id, generation, advanced_at) VALUES (1, $1, $2)`,
		generation, fenceEpoch); err != nil {
		r.t.Fatalf("set fence: %v", err)
	}
}

// fenceEpoch is when the fixtures' fence last moved: any later write of advanced_at shows.
var fenceEpoch = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)

type fenceRow struct {
	generation int
	pinned     bool
	advancedAt time.Time
	rows       int
}

func (r *regression) fence() fenceRow {
	r.t.Helper()
	var f fenceRow
	if err := r.obs.QueryRow(r.ctx, `SELECT count(*) FROM active_verdict_generation`).Scan(&f.rows); err != nil {
		r.t.Fatalf("fence rows: %v", err)
	}
	if f.rows == 1 {
		if err := r.obs.QueryRow(r.ctx, `SELECT generation, pinned, advanced_at FROM active_verdict_generation WHERE id = 1`).
			Scan(&f.generation, &f.pinned, &f.advancedAt); err != nil {
			r.t.Fatalf("fence: %v", err)
		}
		f.advancedAt = f.advancedAt.UTC()
	}
	return f
}

// fixture is one occurrence: a component of a release matched to a card.
type fixture struct {
	card domain.FaultlineID
	cve  string
	rel  string
	comp app.InventoryComponent
}

// patchable is an rpm whose build is the vendor's fixed build: against a card that states the
// fix bound it judges cleared, against one that does not it judges open. That is how a card
// write changes the verdict in the cases that judge for real.
var patchable = app.InventoryComponent{
	PURL: "pkg:rpm/distro/platform-python-setuptools@39.2.0-9.el8_10", Name: "platform-python-setuptools",
	Version: "39.2.0-9.el8_10", Ecosystem: "rpm", Source: "python-setuptools",
}

const (
	regressionCVE     = "CVE-2026-0900"
	regressionRelease = "rel-a"
)

func cleared() domain.OccurrenceVerdict {
	return domain.ClearedVendorFix(domain.VerdictGradeObserved, "vendor fix present")
}

// seed folds a card that states no fix yet and records one OPEN occurrence of it, by the
// given process.
func (r *regression) seed(by *process) fixture {
	r.t.Helper()
	f, _, err := r.folder(by).FoldProposal(r.ctx, cveID(r.t, regressionCVE), vulnFacts(r.t, "osv", value.SeverityHigh))
	if err != nil {
		r.t.Fatalf("seed card: %v", err)
	}
	fx := fixture{card: f.ID(), cve: regressionCVE, rel: regressionRelease, comp: patchable}
	if created, err := by.st.RecordMatch(r.ctx, r.capture(by, fx, domain.OpenVerdict())); err != nil || !created {
		r.t.Fatalf("seed occurrence: created=%v err=%v", created, err)
	}
	return fx
}

// folder is the card-folding service of a process: its card writer.
func (r *regression) folder(p *process) *app.FaultlineService {
	return app.NewFaultlineService(p.st, &seqIDs{}, realClock{}, domain.NewPrecedence("redhat", "nvd", "osv"), domain.NewTrustPolicy(nil))
}

// teachFix is a card write that changes the verdict of the fixture: the vendor's fix bound.
func (r *regression) teachFix(p *process) error {
	_, _, err := r.folder(p).FoldProposal(r.ctx, cveID(r.t, regressionCVE),
		vulnFactsFixedFor(r.t, "redhat", "python-setuptools", "0:39.2.0-9.el8_10"))
	return err
}

// capture is steps 1 and 2 of the commit protocol as a caller does them: read the two data
// stamps as they stand NOW and attach the verdict computed from them.
func (r *regression) capture(p *process, fx fixture, verdict domain.OccurrenceVerdict) app.Match {
	r.t.Helper()
	card, err := p.st.GetByID(r.ctx, fx.card)
	if err != nil {
		r.t.Fatalf("capture card: %v", err)
	}
	stamp, err := p.st.InventoryOf(r.ctx, fx.rel)
	if err != nil {
		r.t.Fatalf("capture inventory: %v", err)
	}
	return app.Match{
		ReleaseID: fx.rel, FaultlineID: fx.card, CVE: fx.cve, Component: fx.comp,
		Verdict: verdict, CardVersion: card.Version(), Inventory: stamp,
		DetectionOrigin: app.OriginDiscovery, OccurredAt: time.Now().UTC(),
	}
}

// recorded is an occurrence row as an observer reads it.
type recorded struct {
	State      string
	CardStamp  int64
	LogicGen   int
	Assessment int64
	Digest     string
	InvVersion int64
	Evidence   string
	Code       string
	// Writes identifies the row version: it changes on every write of the row, so two equal
	// values prove that nothing at all was written in between.
	Writes string
}

func (r *regression) row(fx fixture) recorded {
	r.t.Helper()
	var o recorded
	if err := r.obs.QueryRow(r.ctx, `
		SELECT verdict_state, verdict_card_version, verdict_generation, assessment_generation,
		       assessment_input_digest, verdict_inventory_version, verdict_evidence_id, verdict_reason_code,
		       xmin::text || '/' || ctid::text
		FROM faultline_matches WHERE release_id=$1 AND faultline_id=$2 AND component_purl=$3`,
		fx.rel, string(fx.card), fx.comp.PURL).
		Scan(&o.State, &o.CardStamp, &o.LogicGen, &o.Assessment, &o.Digest, &o.InvVersion, &o.Evidence, &o.Code, &o.Writes); err != nil {
		r.t.Fatalf("occurrence row: %v", err)
	}
	return o
}

func (r *regression) events(eventType string) int {
	r.t.Helper()
	return count(r.t, r.obs, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", eventType)
}

func (r *regression) cardVersion(fx fixture) int {
	r.t.Helper()
	return count(r.t, r.obs, "SELECT version FROM faultlines WHERE id=$1", string(fx.card))
}

// untouched asserts P7 for a discarded assessment: the row is the very row version it was — no
// verdict, no stamp, no generation — and no note reached the outbox.
func (r *regression) untouched(fx fixture, before recorded, notesBefore int, what string) {
	r.t.Helper()
	if after := r.row(fx); after != before {
		r.t.Errorf("%s: the occurrence was written:\n before %+v\n after  %+v", what, before, after)
	}
	if n := r.notes(); n != notesBefore {
		r.t.Errorf("%s: outbox notes %d -> %d, want none added", what, notesBefore, n)
	}
}

// notes is every note in the outbox about an occurrence verdict.
func (r *regression) notes() int {
	r.t.Helper()
	return count(r.t, r.obs, "SELECT count(*) FROM knowledge_outbox WHERE event_type = ANY($1)",
		[]string{app.EventComponentMatched, app.EventComponentVerdictChanged, app.EventFixPublished})
}

// outcome is the result of a call that ran beside the test.
type outcome[T any] struct {
	v   T
	err error
}

// run starts fn beside the test.
func run[T any](fn func() (T, error)) <-chan outcome[T] {
	ch := make(chan outcome[T], 1)
	go func() {
		v, err := fn()
		ch <- outcome[T]{v: v, err: err}
	}()
	return ch
}

// await returns the result of a call started with run.
func await[T any](t *testing.T, ch <-chan outcome[T], what string) (T, error) {
	t.Helper()
	select {
	case o := <-ch:
		return o.v, o.err
	case <-time.After(40 * time.Second):
		t.Fatalf("%s: never returned", what)
		var zero T
		return zero, nil
	}
}

// pending asserts that a call started with run has NOT returned. It is only ever called after
// proveWaiting, so it restates what the catalog already established rather than inferring
// anything from time.
func pending[T any](t *testing.T, ch <-chan outcome[T], what string) {
	t.Helper()
	select {
	case o := <-ch:
		t.Fatalf("%s: returned while it had to be waiting (err=%v)", what, o.err)
	default:
	}
}

// target names the row a wait is about. An empty where means there is no row yet (the seed
// race, where the wait is for the transaction inserting it).
type target struct {
	table string
	where string
	arg   any
}

func cardRow(fx fixture) target { return target{"faultlines", "id = $1", string(fx.card)} }
func inventoryRow(rel string) target {
	return target{"release_inventory_versions", "release_id = $1", rel}
}

var (
	fenceTarget = target{"active_verdict_generation", "id = $1", 1}
	fenceUnborn = target{table: "active_verdict_generation"}
)

// The statements a waiter is stopped in, as pg_stat_activity shows them.
const (
	stmtCardShared       = "SELECT version, stage FROM faultlines WHERE id = $1 FOR SHARE"
	stmtCardWrite        = "UPDATE faultlines SET stage=$1, version=$2, view=$3, updated_at=$4 WHERE id=$5 AND version=$6"
	stmtInventoryShared  = "FROM release_inventory_versions WHERE release_id = $1 FOR SHARE"
	stmtInventoryWrite   = "FROM release_inventory_versions WHERE release_id = $1 FOR UPDATE"
	stmtFenceShared      = "FROM active_verdict_generation WHERE id = 1 FOR SHARE"
	stmtFenceWrite       = "FROM active_verdict_generation WHERE id = 1 FOR UPDATE"
	stmtFenceSeed        = "INSERT INTO active_verdict_generation (id, generation, advanced_at)"
	stmtOccurrenceUpdate = "FROM faultline_matches WHERE release_id=$1 AND faultline_id=$2 AND component_purl=$3 FOR UPDATE"
)

// proveWaiting establishes from the lock catalog that the waiter is blocked by the holder on
// the intended row — the four parts EDR-PSIRT-02 D9 asks of every ordered case:
//
//  1. WHO HOLDS: the holder's backend has a transaction id, read from pg_stat_activity after
//     it took its row lock;
//  2. WHO WAITS: pg_blocking_pids(waiter) is exactly that holder;
//  3. THAT THE WAIT IS THE INTENDED ONE: the waiter's one ungranted lock is on the holder's
//     transaction id, the waiter holds the tuple lock of the target row (its relation, page and
//     tuple, read from the row itself), and the statement it is stopped in is the scenario's own;
//  4. RELEASE ONLY AFTERWARDS: this returns before the caller lets the holder go.
//
// A row-lock wait appears in pg_locks as a wait on the holder's transactionid, which by itself
// says only that the waiter waits for that transaction. The tuple lock is what names the row.
func (r *regression) proveWaiting(holder probe, waiterPID int32, row target, statement string) {
	r.t.Helper()
	var last string
	deadline := time.Now().Add(15 * time.Second)
	for {
		ok, state := r.waitingOn(holder.pid, waiterPID, row, statement)
		if ok {
			return
		}
		last = state
		if time.Now().After(deadline) {
			r.t.Fatalf("the catalog never showed backend %d waiting on backend %d for %s: %s", waiterPID, holder.pid, row.table, last)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *regression) waitingOn(holderPID, waiterPID int32, row target, statement string) (bool, string) {
	r.t.Helper()
	var holderXID string
	if err := r.obs.QueryRow(r.ctx, `SELECT COALESCE(backend_xid::text, '') FROM pg_stat_activity WHERE pid = $1`, holderPID).
		Scan(&holderXID); err != nil {
		return false, "holder not in pg_stat_activity: " + err.Error()
	}
	if holderXID == "" {
		return false, "the holder has no transaction id yet"
	}

	var blockers []int32
	if err := r.obs.QueryRow(r.ctx, `SELECT pg_blocking_pids($1)`, waiterPID).Scan(&blockers); err != nil {
		r.t.Fatalf("pg_blocking_pids: %v", err)
	}
	if len(blockers) != 1 || blockers[0] != holderPID {
		return false, fmt.Sprintf("blocking pids = %v, want exactly [%d]", blockers, holderPID)
	}

	rows, err := r.obs.Query(r.ctx, `SELECT locktype, COALESCE(transactionid::text, '') FROM pg_locks WHERE pid = $1 AND NOT granted`, waiterPID)
	if err != nil {
		r.t.Fatalf("pg_locks: %v", err)
	}
	var ungranted []string
	for rows.Next() {
		var kind, xid string
		if err := rows.Scan(&kind, &xid); err != nil {
			r.t.Fatalf("pg_locks: %v", err)
		}
		ungranted = append(ungranted, kind+":"+xid)
	}
	rows.Close()
	if len(ungranted) != 1 || ungranted[0] != "transactionid:"+holderXID {
		return false, fmt.Sprintf("ungranted locks = %v, want one on transactionid %s", ungranted, holderXID)
	}

	if row.where != "" {
		var page, tuple int
		if err := r.obs.QueryRow(r.ctx,
			`SELECT (ctid::text::point)[0]::int, (ctid::text::point)[1]::int FROM `+row.table+` WHERE `+row.where, row.arg).
			Scan(&page, &tuple); err != nil {
			r.t.Fatalf("target row of %s: %v", row.table, err)
		}
		if n := count(r.t, r.obs, `
			SELECT count(*) FROM pg_locks
			WHERE pid = $1 AND locktype = 'tuple' AND relation = $2::regclass AND page = $3 AND tuple = $4`,
			waiterPID, row.table, page, tuple); n == 0 {
			return false, fmt.Sprintf("the waiter holds no tuple lock on %s (%d,%d)", row.table, page, tuple)
		}
	}

	var waitType, query string
	if err := r.obs.QueryRow(r.ctx, `SELECT COALESCE(wait_event_type, ''), query FROM pg_stat_activity WHERE pid = $1`, waiterPID).
		Scan(&waitType, &query); err != nil {
		r.t.Fatalf("waiter in pg_stat_activity: %v", err)
	}
	if query = strings.Join(strings.Fields(query), " "); waitType != "Lock" || !strings.Contains(query, statement) {
		return false, fmt.Sprintf("the waiter is in %q (wait %q), want a lock wait in %q", query, waitType, statement)
	}
	return true, ""
}
