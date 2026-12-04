//go:build integration

package store_test

import (
	"context"
	"errors"
	"strings"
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

// What the assessment contract's store does OUTSIDE the ordered races of the D9 regression:
// the bounded waits running out, what an assessment records about itself, the inventory ledger,
// the fence row, and the migration that added them.

// A lock an assessment is not granted in time is a discard: nothing is written, and the caller
// recomputes. It is not queued behind the writer.
func TestAssessment_BoundedWaitDiscards(t *testing.T) {
	r := newRegression(t)
	a, w := r.process(0), r.process(0)
	fx := r.seed(a)
	m := r.capture(a, fx, cleared())
	before, notes := r.row(fx), r.notes()
	a.st.WithAssessmentBounds(150*time.Millisecond, 0)

	written := w.pauseAt(store.PointCardWritten)
	wres := run(func() (struct{}, error) { return struct{}{}, r.teachFix(w) })
	written.wait(t, "the card writer holding the card")

	_, err := a.st.RecordMatch(r.ctx, m)
	if !errors.Is(err, app.ErrAssessmentBusy) || !isDiscard(err) {
		t.Fatalf("err = %v, want ErrAssessmentBusy, a discard", err)
	}
	r.untouched(fx, before, notes, "an assessment that gave up")

	written.resume()
	if _, err := await(t, wres, "the card writer"); err != nil {
		t.Fatalf("the card writer: %v", err)
	}
}

// An input writer that cannot take its row asks again — the whole transaction — and after its
// last attempt reports ErrInputBusy naming what it could not advance, with nothing written:
// content is never committed without its stamp. Once the holder is gone it succeeds.
func TestInputWriter_GivesUpAndWritesNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		begin string
		write func(r *regression, w *process, fx fixture) error
		names string
		trace func(r *regression, fx fixture) int // what a commit of the writer would have changed
	}{
		{
			name: "card", begin: store.PointCardBegin,
			write: func(r *regression, w *process, _ fixture) error { return r.teachFix(w) },
			names: "card ",
			trace: func(r *regression, fx fixture) int {
				return r.cardVersion(fx)*1000 + count(r.t, r.obs, "SELECT count(*) FROM faultline_proposals")
			},
		},
		{
			name: "inventory", begin: store.PointInventoryBegin,
			write: func(r *regression, w *process, fx fixture) error {
				_, err := w.st.AdvanceInventory(r.ctx, fx.rel, "ev-9", time.Now().UTC())
				return err
			},
			names: "the inventory stamp of release " + regressionRelease + " for SBOM ev-9",
			trace: func(r *regression, fx fixture) int { return r.inventoryVersion(fx) },
		},
		{
			name: "fence at startup", begin: store.PointFenceBegin,
			write: func(r *regression, w *process, _ fixture) error {
				_, _, err := w.st.EnsureFence(r.ctx, domain.VerdictGeneration+1, time.Now().UTC())
				return err
			},
			names: "the verdict-generation fence at startup",
			trace: func(r *regression, _ fixture) int { return r.fence().generation },
		},
		{
			name: "fence lowered", begin: store.PointFenceBegin,
			write: func(r *regression, w *process, _ fixture) error {
				_, err := w.st.LowerFence(r.ctx, rollback(domain.VerdictGeneration, domain.VerdictGeneration-1), time.Now().UTC())
				return err
			},
			names: "the verdict-generation fence (lowered)",
			trace: func(r *regression, _ fixture) int {
				return r.fence().generation*1000 + count(r.t, r.obs, "SELECT count(*) FROM verdict_fence_audit")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegression(t)
			a, w := r.process(0), r.process(0)
			fx := r.seed(a)
			w.st.WithAssessmentBounds(0, 100*time.Millisecond)
			before := tc.trace(r, fx)

			// An assessment holds all three inputs shared.
			held := a.pauseAt(store.PointAssessmentHeld)
			res := r.assess(a, r.capture(a, fx, cleared()))
			held.wait(t, "the assessment holding its inputs")

			err := tc.write(r, w, fx)
			if !errors.Is(err, app.ErrInputBusy) || !strings.Contains(err.Error(), tc.names) {
				t.Fatalf("err = %v, want ErrInputBusy naming %q", err, tc.names)
			}
			if n := w.reached(tc.begin); n != store.InputLockAttempts {
				t.Errorf("the writer asked %d times, want %d", n, store.InputLockAttempts)
			}
			if got := tc.trace(r, fx); got != before {
				t.Errorf("a writer that gave up left a trace: %d -> %d", before, got)
			}

			held.resume()
			if _, err := await(t, res, "the assessment"); err != nil {
				t.Fatalf("the assessment: %v", err)
			}
			if err := tc.write(r, w, fx); err != nil {
				t.Fatalf("the writer, once the row is free: %v", err)
			}
			if got := tc.trace(r, fx); got == before {
				t.Error("the writer committed and changed nothing")
			}
		})
	}
}

// A writer told to stop while it is between attempts stops; it does not sit out its backoff.
func TestInputWriter_StopsWhenItsContextEnds(t *testing.T) {
	r := newRegression(t)
	a, w := r.process(0), r.process(0)
	fx := r.seed(a)
	w.st.WithAssessmentBounds(0, 50*time.Millisecond).WithInputBackoff(time.Hour)

	held := a.pauseAt(store.PointAssessmentHeld)
	res := r.assess(a, r.capture(a, fx, cleared()))
	held.wait(t, "the assessment holding its inputs")

	ctx, cancel := context.WithTimeout(r.ctx, time.Second)
	defer cancel()
	if _, err := w.st.AdvanceInventory(ctx, fx.rel, "ev-9", time.Now().UTC()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the context's deadline", err)
	}
	if n := w.reached(store.PointInventoryBegin); n != 1 {
		t.Errorf("the writer asked %d times before it was stopped, want 1", n)
	}
	held.resume()
	if _, err := await(t, res, "the assessment"); err != nil {
		t.Fatalf("the assessment: %v", err)
	}
}

// The inbox unit of work takes its release's occurrences first, in one order, and when any lock
// inside it is not granted in time the WHOLE unit of work fails as ErrInputBusy and rolls back,
// the claim included — so the bus redelivers it.
func TestInboxUnitOfWork_LockTimeoutRollsTheClaimBack(t *testing.T) {
	steps := map[string]struct {
		// hold makes another transaction hold a lock the step needs, and returns its release.
		hold func(r *regression, other *process, fx fixture) func()
		step func(ctx context.Context, r *regression, p *process, fx fixture) error
	}{
		"the occurrences of the release": {
			hold: func(r *regression, other *process, fx fixture) func() {
				held := other.pauseAt(store.PointAssessmentHeld)
				res := r.assess(other, r.capture(other, fx, cleared()))
				held.wait(r.t, "an assessment holding the occurrence")
				return func() { held.resume(); _, _ = await(r.t, res, "the assessment") }
			},
			step: func(ctx context.Context, _ *regression, p *process, fx fixture) error {
				return p.st.LockReleaseOccurrences(ctx, fx.rel)
			},
		},
		"a card write": {
			hold: func(r *regression, other *process, fx fixture) func() {
				held := other.pauseAt(store.PointAssessmentHeld)
				res := r.assess(other, r.capture(other, fx, cleared()))
				held.wait(r.t, "an assessment holding the card")
				return func() { held.resume(); _, _ = await(r.t, res, "the assessment") }
			},
			step: func(ctx context.Context, r *regression, p *process, _ fixture) error {
				_, _, err := r.folder(p).FoldProposal(ctx, cveID(r.t, regressionCVE), exploitSig(r.t, "epss", 0.42, false, false))
				return err
			},
		},
		"an assessment": {
			hold: func(r *regression, other *process, _ fixture) func() {
				locked := other.pauseAt(store.PointFenceLocked)
				res := r.start(other, domain.VerdictGeneration, time.Now().UTC())
				locked.wait(r.t, "a startup holding the fence")
				return func() { locked.resume(); _, _ = await(r.t, res, "the startup") }
			},
			step: func(ctx context.Context, r *regression, p *process, fx fixture) error {
				_, err := p.st.RecordMatch(ctx, r.capture(p, fx, cleared()))
				return err
			},
		},
	}
	for name, tc := range steps {
		t.Run(name, func(t *testing.T) {
			r := newRegression(t)
			p, other := r.process(0), r.process(0)
			fx := r.seed(p)
			before, notes := r.row(fx), r.notes()

			// Outside a unit of work there is nothing to take: each assessment is its own.
			if err := p.st.LockReleaseOccurrences(r.ctx, fx.rel); err != nil {
				t.Fatalf("outside a unit of work: %v", err)
			}

			inner := &recordingApply{fn: func(ctx context.Context) error { return tc.step(ctx, r, p, fx) }}
			inbox := store.NewInboxConsumer(r.obs, inner).WithLockTimeout(150 * time.Millisecond)
			env := event.Envelope{ID: "evt-busy", Type: "EvidenceRegistered"}

			release := tc.hold(r, other, fx)
			err := inbox.Handle(r.ctx, env)
			if !errors.Is(err, app.ErrInputBusy) || errors.Is(err, app.ErrAssessmentBusy) {
				t.Errorf("unit of work: err = %v, want ErrInputBusy", err)
			}
			if n := count(t, r.obs, "SELECT count(*) FROM processed_events"); n != 0 {
				t.Errorf("a failed unit of work kept its claim (%d)", n)
			}
			r.untouched(fx, before, notes, "a failed unit of work")
			release()

			// Redelivered, it applies.
			if err := inbox.Handle(r.ctx, env); err != nil {
				t.Fatalf("redelivery: %v", err)
			}
			if n := count(t, r.obs, "SELECT count(*) FROM processed_events"); n != 1 || inner.calls != 2 {
				t.Errorf("after the redelivery: claims = %d, applications = %d, want 1 and 2", n, inner.calls)
			}
		})
	}

	// A zero bound keeps the default: an unbounded unit of work is not offered.
	t.Run("an unbounded wait is not offered", func(t *testing.T) {
		r := newRegression(t)
		p := r.process(0)
		fx := r.seed(p)
		at := p.reportAt(store.PointAssessmentHeld)
		inner := &recordingApply{fn: func(ctx context.Context) error {
			_, err := p.st.RecordMatch(ctx, r.capture(p, fx, cleared()))
			return err
		}}
		if err := store.NewInboxConsumer(r.obs, inner).WithLockTimeout(0).Handle(r.ctx, event.Envelope{ID: "evt-default", Type: "EvidenceRegistered"}); err != nil {
			t.Fatalf("unit of work: %v", err)
		}
		bounded(t, at.wait(t, "assessment in the unit of work"), "the default unit of work", "5s")
	})
}

// Two assessments record the SAME new occurrence at once. The first to take the card decides;
// the second finds the row there and discards — one occurrence, one ComponentMatched.
func TestAssessment_ConcurrentFirstRecording(t *testing.T) {
	r := newRegression(t)
	a, b := r.process(0), r.process(0)
	fx := r.seed(a) // the card is already correlated: a further match does not move its version
	other := fx
	other.comp = app.InventoryComponent{PURL: "pkg:rpm/distro/python3-setuptools@39.2.0-9.el8_10", Name: "python3-setuptools",
		Version: "39.2.0-9.el8_10", Ecosystem: "rpm", Source: "python-setuptools"}
	matched := r.events(app.EventComponentMatched)

	held := a.pauseAt(store.PointAssessmentHeld)
	first := r.assess(a, r.capture(a, other, domain.OpenVerdict()))
	holder := held.wait(t, "the first recording holding the card")

	begun := b.reportAt(store.PointAssessmentBegin)
	second := r.assess(b, r.capture(b, other, cleared()))
	waiter := begun.wait(t, "the second recording")
	r.proveWaiting(holder, waiter.pid, cardRow(fx), "SELECT version, stage FROM faultlines WHERE id = $1 FOR UPDATE")

	held.resume()
	if created, err := await(t, first, "the first recording"); err != nil || !created {
		t.Fatalf("the first recording = %v, %v, want created", created, err)
	}
	if created, err := await(t, second, "the second recording"); !errors.Is(err, app.ErrAssessmentStale) || created ||
		!strings.Contains(err.Error(), "recorded by another assessment") {
		t.Fatalf("the second recording = %v, %v, want a stale discard naming the other assessment", created, err)
	}
	if got := r.row(other); got.State != string(domain.VerdictOpen) || got.Assessment != 1 {
		t.Errorf("the occurrence = %+v, want the first recording's, at generation 1", got)
	}
	if n := r.events(app.EventComponentMatched) - matched; n != 1 {
		t.Errorf("ComponentMatched notes for the occurrence = %d, want 1", n)
	}

	// An occurrence of a card that does not exist is not recordable.
	m := r.capture(a, other, domain.OpenVerdict())
	m.FaultlineID = "fl-ghost"
	if _, err := a.st.RecordMatch(r.ctx, m); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a match against a missing card: err = %v, want ErrNotFound", err)
	}
}

// What an assessment records about itself, and when it mints an assessment generation: for a
// new input set or a changed verdict, and for nothing else.
func TestAssessment_StampsAndGenerations(t *testing.T) {
	r := newRegression(t)
	p := r.process(0)
	fx := r.seed(p)
	origin := func() string {
		var o string
		if err := r.obs.QueryRow(r.ctx, `SELECT detection_origin FROM faultline_matches WHERE release_id=$1 AND component_purl=$2`,
			fx.rel, fx.comp.PURL).Scan(&o); err != nil {
			t.Fatalf("origin: %v", err)
		}
		return o
	}
	record := func(m app.Match) recorded {
		t.Helper()
		if _, err := p.st.RecordMatch(r.ctx, m); err != nil {
			t.Fatalf("record: %v", err)
		}
		return r.row(fx)
	}

	// A new occurrence: generation 1, the digest of its inputs, the stamps it was judged under.
	first := r.row(fx)
	if first.Assessment != 1 || first.Digest == "" || first.LogicGen != domain.VerdictGeneration ||
		first.CardStamp != int64(r.cardVersion(fx)) || first.InvVersion != 0 || first.Evidence != "" || origin() != app.OriginDiscovery {
		t.Fatalf("a new occurrence = %+v (origin %q), want generation 1 with its stamps", first, origin())
	}
	if len(first.Digest) != 64 {
		t.Errorf("digest = %q, want a sha256 in hex", first.Digest)
	}

	// The unchanged recalculation writes NOTHING: the row version itself is the same.
	open := r.capture(p, fx, domain.OpenVerdict())
	if got := record(open); got != first {
		t.Errorf("an unchanged recalculation wrote the row:\n before %+v\n after  %+v", first, got)
	}

	// A reason code alone is recorded and announced to nobody: a catch-up that fills codes in
	// must not storm the consumers of verdict changes.
	notes := r.notes()
	coded := open
	coded.Verdict.Code = domain.ReasonSourceMatched
	withCode := record(coded)
	if withCode.Code != string(domain.ReasonSourceMatched) || withCode.Assessment != first.Assessment || withCode.Writes == first.Writes {
		t.Errorf("a code-only change = %+v, want the code written and no new generation", withCode)
	}
	if n := r.notes(); n != notes {
		t.Errorf("a code-only change announced %d notes, want 0", n-notes)
	}

	// New inputs, same conclusion: a new generation and a new digest, and still no note.
	r.newSBOM(p, fx, "ev-1")
	coded = r.capture(p, fx, coded.Verdict)
	second := record(coded)
	if second.Assessment != 2 || second.Digest == first.Digest || second.InvVersion != 1 || second.Evidence != "ev-1" {
		t.Errorf("after a new SBOM = %+v, want generation 2 with a new digest, stamped 1/ev-1", second)
	}
	if n := r.notes(); n != notes {
		t.Errorf("a same-state re-judgement announced %d notes, want 0", n-notes)
	}

	// Open -> cleared -> open on the SAME inputs: the digest repeats, the generation never does.
	clearedVerdict := r.capture(p, fx, cleared())
	third := record(clearedVerdict)
	fourth := record(coded)
	if third.Assessment != 3 || fourth.Assessment != 4 || third.Digest != second.Digest || fourth.Digest != second.Digest {
		t.Errorf("A->B->A = generations %d, %d with digests repeating: %t, want 3 and 4 over one digest",
			third.Assessment, fourth.Assessment, third.Digest == second.Digest && fourth.Digest == second.Digest)
	}
	if n := r.events(app.EventComponentVerdictChanged); n != 2 {
		t.Errorf("ComponentVerdictChanged notes = %d, want 2 (cleared, re-opened)", n)
	}

	// A corrected component detail resets the stamps and the digest and mints nothing: the
	// verdict in hand was computed for the component as observed, so the sweep is invited.
	corrected := coded
	corrected.Component.Source = "python3-setuptools"
	fifth := record(corrected)
	if fifth.CardStamp != 0 || fifth.LogicGen != 0 || fifth.Digest != "" || fifth.Assessment != fourth.Assessment {
		t.Errorf("after a corrected detail = %+v, want the stamps and the digest reset and generation %d kept", fifth, fourth.Assessment)
	}
	if !r.staleNow(p, fx) {
		t.Error("a row with a corrected detail must be queued for re-judgement")
	}
	// The sweep's re-judgement finds no digest and mints.
	fx.comp = corrected.Component
	sixth := record(r.capture(p, fx, coded.Verdict))
	if sixth.Assessment != fourth.Assessment+1 || sixth.Digest == "" || sixth.Digest == second.Digest || sixth.LogicGen != domain.VerdictGeneration {
		t.Errorf("the re-judgement after the correction = %+v, want generation %d with the digest of the corrected component", sixth, fourth.Assessment+1)
	}

	// The origin is who FIRST named the occurrence: an empty one is filled, a recorded one kept.
	if _, err := r.obs.Exec(r.ctx, `UPDATE faultline_matches SET detection_origin='' WHERE release_id=$1`, fx.rel); err != nil {
		t.Fatal(err)
	}
	scanner := r.capture(p, fx, coded.Verdict)
	scanner.DetectionOrigin = " scanner/alpha "
	if got := record(scanner); origin() != "scanner/alpha" || got.Assessment != sixth.Assessment {
		t.Errorf("origin backfill = %q at generation %d, want scanner/alpha and no new generation", origin(), got.Assessment)
	}
	if record(r.capture(p, fx, coded.Verdict)); origin() != "scanner/alpha" {
		t.Errorf("a later observer replaced the origin with %q", origin())
	}
}

// The inventory ledger: one row per release, a stamp that advances by one when a DIFFERENT SBOM
// becomes the release's inventory and never otherwise.
func TestInventoryLedger(t *testing.T) {
	r := newRegression(t)
	p, q := r.process(0), r.process(0)
	now := time.Now().UTC()

	if stamp, err := p.st.InventoryOf(r.ctx, "rel-new"); err != nil || stamp != (domain.InventoryStamp{}) {
		t.Fatalf("a release nobody stamped = %+v, %v, want the zero stamp", stamp, err)
	}
	// No SBOM to judge from: nothing advances, and no row appears.
	if stamp, err := p.st.AdvanceInventory(r.ctx, "rel-new", "", now); err != nil || stamp != (domain.InventoryStamp{}) {
		t.Fatalf("advance to no SBOM = %+v, %v, want the zero stamp", stamp, err)
	}
	if n := count(t, r.obs, "SELECT count(*) FROM release_inventory_versions"); n != 0 {
		t.Fatalf("advance to no SBOM left %d rows", n)
	}

	one, err := p.st.AdvanceInventory(r.ctx, "rel-new", "ev-1", now)
	if err != nil || one != (domain.InventoryStamp{Version: 1, EvidenceID: "ev-1"}) {
		t.Fatalf("first SBOM = %+v, %v, want 1/ev-1", one, err)
	}
	// The same SBOM again — the usual re-correlation — takes no lock and writes nothing.
	asked := p.reached(store.PointInventoryBegin)
	if again, err := p.st.AdvanceInventory(r.ctx, "rel-new", "ev-1", now.Add(time.Hour)); err != nil || again != one {
		t.Fatalf("the same SBOM again = %+v, %v, want %+v", again, err, one)
	}
	if p.reached(store.PointInventoryBegin) != asked {
		t.Error("a re-correlation of the SBOM on record opened a writer's transaction")
	}
	if two, err := p.st.AdvanceInventory(r.ctx, "rel-new", "ev-2", now); err != nil || two != (domain.InventoryStamp{Version: 2, EvidenceID: "ev-2"}) {
		t.Fatalf("second SBOM = %+v, %v, want 2/ev-2", two, err)
	}
	if stamp, err := q.st.InventoryOf(r.ctx, "rel-new"); err != nil || stamp.Version != 2 || stamp.EvidenceID != "ev-2" {
		t.Errorf("the stamp as another process reads it = %+v, %v", stamp, err)
	}

	// Two writers bring the SAME new SBOM at once: the stamp advances once, and both report it.
	written := p.pauseAt(store.PointInventoryDone)
	first := run(func() (domain.InventoryStamp, error) { return p.st.AdvanceInventory(r.ctx, "rel-new", "ev-3", now) })
	holder := written.wait(t, "the first writer")
	begun := q.reportAt(store.PointInventoryBegin)
	second := run(func() (domain.InventoryStamp, error) { return q.st.AdvanceInventory(r.ctx, "rel-new", "ev-3", now) })
	waiter := begun.wait(t, "the second writer")
	// The first writer has UPDATED the row, so the second already waits where it makes sure the
	// row exists: the wait is for that transaction, and it holds no row yet.
	r.proveWaiting(holder, waiter.pid, target{table: "release_inventory_versions"}, "INSERT INTO release_inventory_versions")
	written.resume()
	s1, err1 := await(t, first, "the first writer")
	s2, err2 := await(t, second, "the second writer")
	want := domain.InventoryStamp{Version: 3, EvidenceID: "ev-3"}
	if err1 != nil || err2 != nil || s1 != want || s2 != want {
		t.Errorf("two writers of one SBOM = %+v (%v) and %+v (%v), want both %+v", s1, err1, s2, err2, want)
	}
}

// The fence row outside a race: unseeded, seeded, lowered, unpinned, and what each leaves in
// the row and in the audit.
func TestFenceStore_Lifecycle(t *testing.T) {
	r := newRegression(t)
	p := r.process(12)
	at := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)

	if rec, found, err := p.st.FenceState(r.ctx); err != nil || found || rec != (app.FenceRecord{}) {
		t.Fatalf("an unseeded fence = %+v, %v, %v, want not found", rec, found, err)
	}
	// There is no generation to expect on a database no process has started on.
	if _, err := p.st.LowerFence(r.ctx, rollback(12, 11), at); !errors.Is(err, domain.ErrFenceExpectation) {
		t.Errorf("lowering an empty fence: err = %v, want ErrFenceExpectation", err)
	}
	if _, err := p.st.UnpinFence(r.ctx, rollback(12, 0), at); !errors.Is(err, domain.ErrFenceExpectation) {
		t.Errorf("unpinning an empty fence: err = %v, want ErrFenceExpectation", err)
	}
	if audit, err := p.st.FenceAudit(r.ctx, 10); err != nil || len(audit) != 0 {
		t.Errorf("audit of an empty fence = %+v, %v", audit, err)
	}

	rec, action, err := p.st.EnsureFence(r.ctx, 12, at)
	if err != nil || action != domain.FenceAssess || rec.Generation != 12 || rec.Pinned || !rec.AdvancedAt.Equal(at) {
		t.Fatalf("seed = %+v, %q, %v, want 12, assess", rec, action, err)
	}
	if rec, found, err := p.st.FenceState(r.ctx); err != nil || !found || rec.Generation != 12 || !rec.PinnedAt.IsZero() || rec.PinnedBy != "" {
		t.Fatalf("the seeded fence = %+v, %v, %v", rec, found, err)
	}

	// Pinning the estate where it is: the generation does not move, so neither does advanced_at.
	pinAt := at.Add(time.Hour)
	rec, err = p.st.LowerFence(r.ctx, rollback(12, 12), pinAt)
	if err != nil || rec.Generation != 12 || !rec.Pinned || !rec.AdvancedAt.Equal(at) || !rec.PinnedAt.Equal(pinAt) ||
		rec.PinnedBy != "key:k-admin" || rec.PinnedReason == "" {
		t.Fatalf("pin in place = %+v, %v", rec, err)
	}
	// Lowering it: the generation moves, and advanced_at with it.
	lowerAt := at.Add(2 * time.Hour)
	rec, err = p.st.LowerFence(r.ctx, rollback(12, 11), lowerAt)
	if err != nil || rec.Generation != 11 || !rec.Pinned || !rec.AdvancedAt.Equal(lowerAt) || !rec.PinnedAt.Equal(lowerAt) {
		t.Fatalf("lowering = %+v, %v", rec, err)
	}
	// Clearing the pin leaves the generation where it is and who pinned it nowhere.
	unpinAt := at.Add(3 * time.Hour)
	change := rollback(11, 0)
	change.Reason = "fixed in the next generation"
	rec, err = p.st.UnpinFence(r.ctx, change, unpinAt)
	if err != nil || rec.Generation != 11 || rec.Pinned || !rec.AdvancedAt.Equal(lowerAt) || !rec.PinnedAt.IsZero() ||
		rec.PinnedBy != "" || rec.PinnedReason != "" {
		t.Fatalf("unpin = %+v, %v", rec, err)
	}

	audit, err := p.st.FenceAudit(r.ctx, 10)
	if err != nil || len(audit) != 3 {
		t.Fatalf("audit = %+v, %v, want 3 rows", audit, err)
	}
	newest, oldest := audit[0], audit[2]
	if newest.Action != app.FenceUnpinned || newest.FromGeneration != 11 || newest.ToGeneration != 11 || newest.Pinned ||
		newest.Reason != "fixed in the next generation" || !newest.At.Equal(unpinAt) || newest.ActorID != "key:k-admin" {
		t.Errorf("newest audit row = %+v, want the unpinning", newest)
	}
	if audit[1].Action != app.FenceLowered || audit[1].FromGeneration != 12 || audit[1].ToGeneration != 11 || !audit[1].Pinned {
		t.Errorf("middle audit row = %+v, want the lowering 12 -> 11", audit[1])
	}
	if oldest.Action != app.FenceLowered || oldest.FromGeneration != 12 || oldest.ToGeneration != 12 || oldest.ID >= newest.ID {
		t.Errorf("oldest audit row = %+v, want the pin in place", oldest)
	}
	if page, err := p.st.FenceAudit(r.ctx, 1); err != nil || len(page) != 1 || page[0].ID != newest.ID {
		t.Errorf("audit page of 1 = %+v, %v, want the newest row", page, err)
	}

	// With the pin gone, the next start of a newer binary resumes roll-forward.
	if rec, action, err := p.st.EnsureFence(r.ctx, 13, unpinAt.Add(time.Hour)); err != nil || action != domain.FenceAdvance || rec.Generation != 13 {
		t.Errorf("start of a newer binary after the unpin = %+v, %q, %v, want advance to 13", rec, action, err)
	}

	// A store that is gone answers with its error on every act.
	gone := cancelledCtx()
	if _, _, err := p.st.FenceState(gone); err == nil {
		t.Error("FenceState on a cancelled context must fail")
	}
	if _, err := p.st.FenceAudit(gone, 1); err == nil {
		t.Error("FenceAudit on a cancelled context must fail")
	}
	if _, _, err := p.st.EnsureFence(gone, 13, at); err == nil {
		t.Error("EnsureFence on a cancelled context must fail")
	}
	if _, err := p.st.LowerFence(gone, rollback(13, 12), at); err == nil {
		t.Error("LowerFence on a cancelled context must fail")
	}
	if _, err := p.st.InventoryOf(gone, "rel-new"); err == nil {
		t.Error("InventoryOf on a cancelled context must fail")
	}
	if _, err := p.st.AdvanceInventory(gone, "rel-new", "ev-1", at); err == nil {
		t.Error("AdvanceInventory on a cancelled context must fail")
	}
	if err := p.st.LockReleaseOccurrences(gone, "rel-new"); err != nil {
		t.Errorf("LockReleaseOccurrences outside a unit of work is a no-op, got %v", err)
	}
}

// Migration 18 is reversible, and going up again seeds the inventory ledger from the
// re-discovery ledger: a release with an SBOM starts at ordinal 1, one without at 0.
func TestMigration_AssessmentContract(t *testing.T) {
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

	f, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2026-0918"), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordCurrent(ctx, st, app.Match{ReleaseID: "rel-a", FaultlineID: f.ID(), CVE: "CVE-2026-0918",
		Component: patchable, Verdict: domain.OpenVerdict(), OccurredAt: at}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCorrelatedRelease(ctx, "rel-a", "ev-1", at); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCorrelatedRelease(ctx, "rel-scan", "", at); err != nil {
		t.Fatal(err)
	}

	if err := m.Migrate(17); err != nil {
		t.Fatalf("down to 17: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.tables
		WHERE table_name IN ('release_inventory_versions', 'active_verdict_generation', 'verdict_fence_audit')`); n != 0 {
		t.Fatalf("down leaves %d of the three tables", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.columns WHERE table_name = 'faultline_matches' AND column_name IN
		('assessment_generation', 'assessment_input_digest', 'verdict_inventory_version', 'verdict_evidence_id', 'verdict_reason_code', 'detection_origin')`); n != 0 {
		t.Fatalf("down leaves %d of the six columns", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM faultline_matches"); n != 1 {
		t.Fatalf("down lost the occurrence (%d rows)", n)
	}

	if err := m.Migrate(18); err != nil {
		t.Fatalf("up to 18: %v", err)
	}
	// A fresh pool: the statements the first one prepared describe columns that were dropped.
	fresh, err := pgxpool.New(ctx, testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	var version int64
	var evidence string
	if err := fresh.QueryRow(ctx, `SELECT inventory_version, evidence_id FROM release_inventory_versions WHERE release_id='rel-a'`).
		Scan(&version, &evidence); err != nil || version != 1 || evidence != "ev-1" {
		t.Errorf("a correlated release starts at %d/%q (%v), want 1/ev-1", version, evidence, err)
	}
	if err := fresh.QueryRow(ctx, `SELECT inventory_version, evidence_id FROM release_inventory_versions WHERE release_id='rel-scan'`).
		Scan(&version, &evidence); err != nil || version != 0 || evidence != "" {
		t.Errorf("a release without an SBOM starts at %d/%q (%v), want 0 and none", version, evidence, err)
	}
	if n := count(t, fresh, "SELECT count(*) FROM active_verdict_generation"); n != 0 {
		t.Errorf("the migration seeded the fence (%d rows): seeding is a starting process's act", n)
	}
	if n := count(t, fresh, `SELECT count(*) FROM faultline_matches WHERE assessment_generation = 0 AND assessment_input_digest = ''
		AND verdict_inventory_version = 0 AND verdict_evidence_id = '' AND verdict_reason_code = '' AND detection_origin = ''`); n != 1 {
		t.Errorf("the occurrence after the migration has unexpected defaults (%d rows match)", n)
	}
	// Such a row is behind its release's inventory, so the sweep finds it and fills it in.
	stale, err := store.New(fresh).StaleVerdictOccurrences(ctx, domain.VerdictGeneration, 10)
	if err != nil || len(stale) != 1 || stale[0].ReleaseID != "rel-a" || stale[0].Origin != "" {
		t.Errorf("stale after the migration = %+v, %v, want the one pre-contract row", stale, err)
	}
}
