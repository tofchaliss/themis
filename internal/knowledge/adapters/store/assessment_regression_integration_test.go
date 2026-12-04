//go:build integration

package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/kernel/event"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The concurrency regression of EDR-PSIRT-02 D9 (gate F4): thirteen scenarios, twenty-four
// cases, each named for the scenario it is. The one rule under test is that whichever
// transaction takes a contested row first decides, and a transaction that waits is invisible
// to the one that holds. Every ordered case establishes its order from the lock catalog
// (proveWaiting) before it lets the holder go, and every discarded assessment is checked for
// P7: nothing written, nothing minted, nothing announced.

// assess starts one assessment beside the test.
func (r *regression) assess(p *process, m app.Match) <-chan outcome[bool] {
	return run(func() (bool, error) { return p.st.RecordMatch(r.ctx, m) })
}

// start runs the startup act of a binary implementing `implemented`, beside the test.
func (r *regression) start(p *process, implemented int, at time.Time) <-chan outcome[domain.FenceAction] {
	return run(func() (domain.FenceAction, error) {
		_, action, err := p.st.EnsureFence(r.ctx, implemented, at)
		return action, err
	})
}

// lower runs a person's lowering beside the test.
func (r *regression) lower(p *process, expected, to int) <-chan outcome[app.FenceRecord] {
	return run(func() (app.FenceRecord, error) {
		return p.st.LowerFence(r.ctx, rollback(expected, to), time.Now().UTC())
	})
}

func rollback(expected, to int) domain.FenceChange {
	return domain.FenceChange{Expected: expected, To: to, ActorID: "key:k-admin", Reason: "the newer generation clears too much"}
}

// isDiscard reports whether err is one a caller answers by recomputing.
func isDiscard(err error) bool {
	return errors.Is(err, app.ErrAssessmentStale) || errors.Is(err, app.ErrAssessmentBusy)
}

// wantFenced asserts an assessment was refused by the fence — which is not a discard.
func wantFenced(t *testing.T, err error, what string) {
	t.Helper()
	if !errors.Is(err, app.ErrAssessmentFenced) || isDiscard(err) {
		t.Errorf("%s: err = %v, want ErrAssessmentFenced and not a discard", what, err)
	}
}

// staleNow reports whether the re-judge queue lists the fixture.
func (r *regression) staleNow(p *process, fx fixture) bool {
	r.t.Helper()
	rows, err := p.st.StaleVerdictOccurrences(r.ctx, domain.VerdictGeneration, 50)
	if err != nil {
		r.t.Fatalf("stale occurrences: %v", err)
	}
	for _, row := range rows {
		if row.ReleaseID == fx.rel && row.FaultlineID == fx.card && row.Component.PURL == fx.comp.PURL {
			return true
		}
	}
	return false
}

// inventoryVersion is the release's inventory stamp as an observer reads it.
func (r *regression) inventoryVersion(fx fixture) int {
	r.t.Helper()
	return count(r.t, r.obs, "SELECT inventory_version FROM release_inventory_versions WHERE release_id=$1", fx.rel)
}

// newSBOM makes evidenceID the SBOM the fixture's release is judged from.
func (r *regression) newSBOM(p *process, fx fixture, evidenceID string) domain.InventoryStamp {
	r.t.Helper()
	stamp, err := p.st.AdvanceInventory(r.ctx, fx.rel, evidenceID, time.Now().UTC())
	if err != nil {
		r.t.Fatalf("advance inventory to %s: %v", evidenceID, err)
	}
	return stamp
}

// sweeper is the real re-judge sweep of a process, judging with the real engine.
func sweeper(p *process, maxDiscards int) *app.ReverdictService {
	return app.NewReverdictService(p.st, p.st, p.st,
		stubInventory{inv: app.Inventory{Components: []app.InventoryComponent{patchable}}},
		p.st, p.st, realClock{}, 0).WithAssessment(p.st, maxDiscards)
}

// engineJudged makes the fixture's row one the real engine wrote: the release gets an SBOM and
// the sweep judges the row from it. The seed records a verdict with no premise, and the first
// real judgement of such a row announces its premise — which is correct, and not what the
// cases that count announcements are about.
func (r *regression) engineJudged(p *process, fx fixture) {
	r.t.Helper()
	r.newSBOM(p, fx, "ev-0")
	if report, err := sweeper(p, 3).SweepBatch(r.ctx); err != nil || report != (app.SweepReport{Rejudged: 1}) {
		r.t.Fatalf("the first real judgement = %+v, %v, want 1 re-judged", report, err)
	}
}

// contested is one of the two data inputs, and its writer.
type contested struct {
	name string
	// write is the real input writer: it changes the input and advances its stamp.
	write func(r *regression, w *process, fx fixture) error
	// begin is where the writer's transaction is open; written is where content and stamp are
	// both written and nothing is committed.
	begin, written string
	row            func(fx fixture) target
	// writeStmt is the statement a writer waits in; sharedStmt the one an assessment waits in.
	writeStmt, sharedStmt string
	stamp                 func(r *regression, fx fixture) int
}

var contestedInputs = []contested{
	{
		name:  "card",
		write: func(r *regression, w *process, _ fixture) error { return r.teachFix(w) },
		begin: store.PointCardBegin, written: store.PointCardWritten,
		row:       cardRow,
		writeStmt: stmtCardWrite, sharedStmt: stmtCardShared,
		stamp: func(r *regression, fx fixture) int { return r.cardVersion(fx) },
	},
	{
		name: "inventory",
		write: func(r *regression, w *process, fx fixture) error {
			_, err := w.st.AdvanceInventory(r.ctx, fx.rel, "ev-next", time.Now().UTC())
			return err
		},
		begin: store.PointInventoryBegin, written: store.PointInventoryDone,
		row:       func(fx fixture) target { return inventoryRow(fx.rel) },
		writeStmt: stmtInventoryWrite, sharedStmt: stmtInventoryShared,
		stamp: func(r *regression, fx fixture) int { return r.inventoryVersion(fx) },
	},
}

// S1 — an assessment computed from inputs that have since moved is discarded, however late it
// arrives, and cannot overwrite the verdict computed from the current ones.
func TestAssessment_S1_StaleAssessmentIsDiscarded(t *testing.T) {
	r := newRegression(t)
	a, b := r.process(0), r.process(0)
	fx := r.seed(a)
	r.newSBOM(a, fx, "ev-1")

	// A reads its inputs and judges OPEN, then is slow.
	slow := r.capture(a, fx, domain.OpenVerdict())
	begun := a.pauseAt(store.PointAssessmentBegin)
	res := r.assess(a, slow)
	begun.wait(t, "the slow assessment")

	// Meanwhile the release gets a new SBOM, and B judges it CLEARED from that one.
	r.newSBOM(b, fx, "ev-2")
	if _, err := b.st.RecordMatch(r.ctx, r.capture(b, fx, cleared())); err != nil {
		t.Fatalf("the current assessment: %v", err)
	}
	after, notes := r.row(fx), r.notes()
	if after.State != string(cleared().State) || after.Evidence != "ev-2" || after.InvVersion != 2 {
		t.Fatalf("the current assessment recorded %+v, want cleared from ev-2 at inventory 2", after)
	}

	begun.resume()
	if _, err := await(t, res, "the slow assessment"); !errors.Is(err, app.ErrAssessmentStale) {
		t.Fatalf("the slow assessment: err = %v, want ErrAssessmentStale", err)
	}
	r.untouched(fx, after, notes, "S1")
}

// S2 case 2a — the assessment takes the input first: the writer waits, the assessment commits
// a verdict that is valid for the stamps it held, and the writer's commit afterwards is what
// makes the next assessment necessary.
func TestAssessment_S2a_AssessmentFirstThenWriter(t *testing.T) {
	for _, in := range contestedInputs {
		t.Run(in.name, func(t *testing.T) {
			r := newRegression(t)
			a, w := r.process(0), r.process(0)
			fx := r.seed(a)
			before, stampBefore := r.row(fx), in.stamp(r, fx)
			m := r.capture(a, fx, cleared())

			held := a.pauseAt(store.PointAssessmentHeld)
			res := r.assess(a, m)
			holder := held.wait(t, "the assessment holding its inputs")

			begun := w.reportAt(in.begin)
			wres := run(func() (struct{}, error) { return struct{}{}, in.write(r, w, fx) })
			waiter := begun.wait(t, "the input writer")
			r.proveWaiting(holder, waiter.pid, in.row(fx), in.writeStmt)
			pending(t, wres, "the input writer")
			if got := in.stamp(r, fx); got != stampBefore {
				t.Errorf("the stamp moved to %d while its writer was waiting", got)
			}

			held.resume()
			if _, err := await(t, res, "the assessment"); err != nil {
				t.Fatalf("the assessment that held first must commit: %v", err)
			}
			if _, err := await(t, wres, "the input writer"); err != nil {
				t.Fatalf("the writer must commit once the assessment has: %v", err)
			}

			got := r.row(fx)
			if got.State != string(cleared().State) || got.CardStamp != int64(m.CardVersion) ||
				got.InvVersion != m.Inventory.Version || got.Assessment != before.Assessment+1 {
				t.Errorf("the committed verdict = %+v, want cleared, stamped card %d / inventory %d, generation %d",
					got, m.CardVersion, m.Inventory.Version, before.Assessment+1)
			}
			if n := r.events(app.EventComponentVerdictChanged); n != 1 {
				t.Errorf("ComponentVerdictChanged notes = %d, want 1", n)
			}
			if got := in.stamp(r, fx); got != stampBefore+1 {
				t.Errorf("the stamp after the writer = %d, want %d", got, stampBefore+1)
			}
			if !r.staleNow(a, fx) {
				t.Error("the verdict is behind the input now and must be queued for re-judgement")
			}
		})
	}
}

// S2 case 2b — the writer takes the input first: the assessment waits, reads the new stamp
// when the writer commits, and discards without writing anything.
func TestAssessment_S2b_WriterFirstThenAssessment(t *testing.T) {
	for _, in := range contestedInputs {
		t.Run(in.name, func(t *testing.T) {
			r := newRegression(t)
			a, w := r.process(0), r.process(0)
			fx := r.seed(a)
			m := r.capture(a, fx, cleared()) // computed from the inputs as they were
			before, notes, stampBefore := r.row(fx), r.notes(), in.stamp(r, fx)

			written := w.pauseAt(in.written)
			wres := run(func() (struct{}, error) { return struct{}{}, in.write(r, w, fx) })
			holder := written.wait(t, "the input writer holding its row")

			begun := a.reportAt(store.PointAssessmentBegin)
			res := r.assess(a, m)
			waiter := begun.wait(t, "the assessment")
			r.proveWaiting(holder, waiter.pid, in.row(fx), in.sharedStmt)
			pending(t, res, "the assessment")

			written.resume()
			if _, err := await(t, wres, "the input writer"); err != nil {
				t.Fatalf("the writer that held first must commit: %v", err)
			}
			_, err := await(t, res, "the assessment")
			if !errors.Is(err, app.ErrAssessmentStale) {
				t.Fatalf("the assessment: err = %v, want ErrAssessmentStale", err)
			}
			// It read the stamp the writer committed, not the one it had waited behind.
			if want := fmt.Sprintf("is at %d", stampBefore+1); !strings.Contains(err.Error(), want) {
				t.Errorf("the discard says %q, want it to name the new stamp (%q)", err, want)
			}
			r.untouched(fx, before, notes, "S2 2b "+in.name)
		})
	}
}

// S3 — content and stamp change together. While the writer's transaction is open no reader
// sees either half, an assessment that asks waits for it, and after the commit both are new.
func TestAssessment_S3_ContentAndStampCommitTogether(t *testing.T) {
	t.Run("inventory", func(t *testing.T) {
		r := newRegression(t)
		a, w := r.process(0), r.process(0)
		fx := r.seed(a)
		r.newSBOM(a, fx, "ev-1")
		m := r.capture(a, fx, cleared())
		before, notes := r.row(fx), r.notes()
		pair := func() string {
			var version int64
			var evidence string
			if err := r.obs.QueryRow(r.ctx, `SELECT inventory_version, evidence_id FROM release_inventory_versions WHERE release_id=$1`,
				fx.rel).Scan(&version, &evidence); err != nil {
				t.Fatalf("read the inventory pair: %v", err)
			}
			return fmt.Sprintf("%d/%s", version, evidence)
		}

		locked, written := w.pauseAt(store.PointInventoryLocked), w.pauseAt(store.PointInventoryDone)
		wres := run(func() (domain.InventoryStamp, error) {
			return w.st.AdvanceInventory(r.ctx, fx.rel, "ev-2", time.Now().UTC())
		})
		holder := locked.wait(t, "the inventory writer holding its row")
		if got := pair(); got != "1/ev-1" {
			t.Errorf("with the row locked and nothing written a reader sees %s, want 1/ev-1", got)
		}

		begun := a.reportAt(store.PointAssessmentBegin)
		res := r.assess(a, m)
		waiter := begun.wait(t, "the assessment")
		r.proveWaiting(holder, waiter.pid, inventoryRow(fx.rel), stmtInventoryShared)

		// The writer writes both halves; nothing is committed, so nobody sees either.
		locked.resume()
		holder = written.wait(t, "the inventory writer after its write")
		if got := pair(); got != "1/ev-1" {
			t.Errorf("before the commit a reader sees %s, want the old pair 1/ev-1", got)
		}
		r.proveWaiting(holder, waiter.pid, inventoryRow(fx.rel), stmtInventoryShared)
		pending(t, res, "the assessment")

		written.resume()
		if stamp, err := await(t, wres, "the inventory writer"); err != nil || stamp != (domain.InventoryStamp{Version: 2, EvidenceID: "ev-2"}) {
			t.Fatalf("the writer = %+v, %v, want version 2 of ev-2", stamp, err)
		}
		if got := pair(); got != "2/ev-2" {
			t.Errorf("after the commit a reader sees %s, want the whole new pair 2/ev-2", got)
		}
		if _, err := await(t, res, "the assessment"); !errors.Is(err, app.ErrAssessmentStale) {
			t.Fatalf("the assessment: err = %v, want ErrAssessmentStale", err)
		}
		r.untouched(fx, before, notes, "S3 inventory")

		// Recomputed from the new pair, it commits and says which pair it was computed from.
		if _, err := a.st.RecordMatch(r.ctx, r.capture(a, fx, cleared())); err != nil {
			t.Fatalf("the recomputed assessment: %v", err)
		}
		if got := r.row(fx); got.InvVersion != 2 || got.Evidence != "ev-2" {
			t.Errorf("the recomputed verdict is stamped %d/%s, want 2/ev-2", got.InvVersion, got.Evidence)
		}
	})

	t.Run("card", func(t *testing.T) {
		r := newRegression(t)
		a, w := r.process(0), r.process(0)
		fx := r.seed(a)
		m := r.capture(a, fx, cleared())
		before, notes := r.row(fx), r.notes()
		pair := func() (version int, content string) {
			if err := r.obs.QueryRow(r.ctx, `SELECT version, md5(view::text) FROM faultlines WHERE id=$1`, string(fx.card)).
				Scan(&version, &content); err != nil {
				t.Fatalf("read the card pair: %v", err)
			}
			return version, content
		}
		oldVersion, oldContent := pair()

		written := w.pauseAt(store.PointCardWritten)
		wres := run(func() (struct{}, error) { return struct{}{}, r.teachFix(w) })
		holder := written.wait(t, "the card writer after its write")
		if v, c := pair(); v != oldVersion || c != oldContent {
			t.Errorf("before the commit a reader sees card %d/%s, want the old pair %d/%s", v, c, oldVersion, oldContent)
		}

		begun := a.reportAt(store.PointAssessmentBegin)
		res := r.assess(a, m)
		waiter := begun.wait(t, "the assessment")
		r.proveWaiting(holder, waiter.pid, cardRow(fx), stmtCardShared)
		pending(t, res, "the assessment")

		written.resume()
		if _, err := await(t, wres, "the card writer"); err != nil {
			t.Fatalf("the card writer: %v", err)
		}
		newVersion, newContent := pair()
		if newVersion != oldVersion+1 || newContent == oldContent {
			t.Errorf("after the commit the card is %d (content changed: %t), want version %d with new content",
				newVersion, newContent != oldContent, oldVersion+1)
		}
		if _, err := await(t, res, "the assessment"); !errors.Is(err, app.ErrAssessmentStale) {
			t.Fatalf("the assessment: err = %v, want ErrAssessmentStale", err)
		}
		r.untouched(fx, before, notes, "S3 card")

		if _, err := a.st.RecordMatch(r.ctx, r.capture(a, fx, cleared())); err != nil {
			t.Fatalf("the recomputed assessment: %v", err)
		}
		if got := r.row(fx); got.CardStamp != int64(newVersion) {
			t.Errorf("the recomputed verdict is stamped card %d, want %d", got.CardStamp, newVersion)
		}
	})
}

// S4 case 4a — the real sweep meets a card writer that got there first: one discard, one
// recomputation from the card the writer committed, ONE assessment generation and ONE note.
func TestAssessment_S4a_SweepBehindACardWriter(t *testing.T) {
	r := newRegression(t)
	a, w := r.process(0), r.process(0)
	fx := r.seed(a)
	r.engineJudged(a, fx)
	r.newSBOM(a, fx, "ev-1") // the release has a new SBOM: the row is queued
	before, changes, assessed := r.row(fx), r.events(app.EventComponentVerdictChanged), a.reached(store.PointAssessmentBegin)

	written := w.pauseAt(store.PointCardWritten)
	wres := run(func() (struct{}, error) { return struct{}{}, r.teachFix(w) })
	holder := written.wait(t, "the card writer holding the card")

	begun := a.reportAt(store.PointAssessmentBegin)
	sres := run(func() (app.SweepReport, error) { return sweeper(a, 3).SweepBatch(r.ctx) })
	waiter := begun.wait(t, "the sweep's assessment")
	r.proveWaiting(holder, waiter.pid, cardRow(fx), stmtCardShared)
	pending(t, sres, "the sweep")

	written.resume()
	if _, err := await(t, wres, "the card writer"); err != nil {
		t.Fatalf("the card writer: %v", err)
	}
	report, err := await(t, sres, "the sweep")
	if err != nil || report != (app.SweepReport{Rejudged: 1, Changed: 1}) {
		t.Fatalf("sweep = %+v, %v, want 1 re-judged, 1 changed, none discarded", report, err)
	}
	if n := a.reached(store.PointAssessmentBegin) - assessed; n != 2 {
		t.Errorf("the sweep assessed %d times, want 2 (one discarded, one committed)", n)
	}
	got := r.row(fx)
	if got.State != string(cleared().State) || got.Assessment != before.Assessment+1 ||
		got.CardStamp != int64(r.cardVersion(fx)) || got.InvVersion != 2 || got.Evidence != "ev-1" {
		t.Errorf("row after the sweep = %+v, want cleared, ONE new generation (%d), stamped current", got, before.Assessment+1)
	}
	if n := r.events(app.EventComponentVerdictChanged) - changes; n != 1 {
		t.Errorf("ComponentVerdictChanged notes = %d, want exactly 1", n)
	}
}

// S4 case 4b — the sweep's assessment holds the card first: it commits a verdict that is valid
// for the card it held, the writer commits after it, and the NEXT sweep is what turns the
// card's news into a change — announced once.
func TestAssessment_S4b_SweepAheadOfACardWriter(t *testing.T) {
	r := newRegression(t)
	a, w := r.process(0), r.process(0)
	fx := r.seed(a)
	r.engineJudged(a, fx)
	r.newSBOM(a, fx, "ev-1")
	before, changes := r.row(fx), r.events(app.EventComponentVerdictChanged)
	sweep := sweeper(a, 3)

	held := a.pauseAt(store.PointAssessmentHeld)
	sres := run(func() (app.SweepReport, error) { return sweep.SweepBatch(r.ctx) })
	holder := held.wait(t, "the sweep's assessment holding the card")

	begun := w.reportAt(store.PointCardBegin)
	wres := run(func() (struct{}, error) { return struct{}{}, r.teachFix(w) })
	waiter := begun.wait(t, "the card writer")
	r.proveWaiting(holder, waiter.pid, cardRow(fx), stmtCardWrite)
	pending(t, wres, "the card writer")

	held.resume()
	report, err := await(t, sres, "the first sweep")
	if err != nil || report != (app.SweepReport{Rejudged: 1}) {
		t.Fatalf("first sweep = %+v, %v, want 1 re-judged, none changed", report, err)
	}
	if _, err := await(t, wres, "the card writer"); err != nil {
		t.Fatalf("the card writer: %v", err)
	}
	first := r.row(fx)
	if first.State != before.State || first.Assessment != before.Assessment+1 || first.Evidence != "ev-1" {
		t.Errorf("row after the first sweep = %+v, want still open, a new generation for the new SBOM", first)
	}
	if n := r.events(app.EventComponentVerdictChanged) - changes; n != 0 {
		t.Errorf("a same-state re-judgement announced %d changes, want 0", n)
	}

	// The card's news is the next sweep's.
	if report, err := sweep.SweepBatch(r.ctx); err != nil || report != (app.SweepReport{Rejudged: 1, Changed: 1}) {
		t.Fatalf("second sweep = %+v, %v, want 1 re-judged, 1 changed", report, err)
	}
	second := r.row(fx)
	if second.State != string(cleared().State) || second.Assessment != first.Assessment+1 {
		t.Errorf("row after the second sweep = %+v, want cleared at generation %d", second, first.Assessment+1)
	}

	// A card write that changes nothing about this verdict re-judges it and announces nothing.
	version := r.cardVersion(fx)
	if _, _, err := r.folder(w).FoldProposal(r.ctx, cveID(t, regressionCVE), exploitSig(t, "epss", 0.42, false, false)); err != nil {
		t.Fatalf("unrelated card write: %v", err)
	}
	if got := r.cardVersion(fx); got != version+1 {
		t.Fatalf("the unrelated write left the card at %d, want %d", got, version+1)
	}
	if report, err := sweep.SweepBatch(r.ctx); err != nil || report != (app.SweepReport{Rejudged: 1}) {
		t.Fatalf("third sweep = %+v, %v, want 1 re-judged, none changed", report, err)
	}
	if n := r.events(app.EventComponentVerdictChanged) - changes; n != 1 {
		t.Errorf("ComponentVerdictChanged notes = %d, want exactly 1 over the whole history", n)
	}
	if report, err := sweep.SweepBatch(r.ctx); err != nil || report != (app.SweepReport{}) {
		t.Errorf("final sweep = %+v, %v, want nothing left to judge", report, err)
	}
}

// S5 case 5a — a deployment starts while an assessment of the older generation holds the
// fence: the advance waits, the assessment commits under the generation it held, and from the
// advance's commit on the older binary is fenced out.
func TestAssessment_S5a_AssessmentFirstThenAdvance(t *testing.T) {
	r := newRegression(t)
	r.setFence(11)
	old, newer := r.process(11), r.process(12)
	fx := r.seed(old)
	m := r.capture(old, fx, cleared())

	held := old.pauseAt(store.PointAssessmentHeld)
	res := r.assess(old, m)
	holder := held.wait(t, "the older generation's assessment holding the fence")

	begun := newer.reportAt(store.PointFenceBegin)
	adv := r.start(newer, 12, time.Now().UTC())
	waiter := begun.wait(t, "the newer binary's startup")
	r.proveWaiting(holder, waiter.pid, fenceTarget, stmtFenceWrite)
	pending(t, adv, "the advance")

	held.resume()
	if _, err := await(t, res, "the assessment"); err != nil {
		t.Fatalf("the assessment that held the fence first must commit: %v", err)
	}
	if action, err := await(t, adv, "the advance"); err != nil || action != domain.FenceAdvance {
		t.Fatalf("the newer binary's startup = %q, %v, want advance", action, err)
	}
	got := r.row(fx)
	if got.State != string(cleared().State) || got.LogicGen != 11 {
		t.Errorf("the committed verdict = %+v, want cleared under generation 11", got)
	}
	if n := r.events(app.EventComponentVerdictChanged); n != 1 {
		t.Errorf("ComponentVerdictChanged notes = %d, want 1", n)
	}
	if f := r.fence(); f.generation != 12 || f.pinned {
		t.Errorf("fence = %+v, want generation 12, not pinned", f)
	}

	notes := r.notes()
	_, err := old.st.RecordMatch(r.ctx, r.capture(old, fx, domain.OpenVerdict()))
	wantFenced(t, err, "the older binary after the advance")
	r.untouched(fx, got, notes, "S5 5a")
}

// S5 case 5b — the advance takes the fence first: the older generation's assessment waits,
// reads the advanced fence and stops. It is superseded, not discarded: it does not recompute.
func TestAssessment_S5b_AdvanceFirstThenAssessment(t *testing.T) {
	r := newRegression(t)
	r.setFence(11)
	old, newer := r.process(11), r.process(12)
	fx := r.seed(old)
	m := r.capture(old, fx, cleared())
	before, notes := r.row(fx), r.notes()

	locked := newer.pauseAt(store.PointFenceLocked)
	adv := r.start(newer, 12, time.Now().UTC())
	holder := locked.wait(t, "the newer binary's startup holding the fence")

	begun := old.reportAt(store.PointAssessmentBegin)
	res := r.assess(old, m)
	waiter := begun.wait(t, "the older generation's assessment")
	r.proveWaiting(holder, waiter.pid, fenceTarget, stmtFenceShared)
	pending(t, res, "the assessment")

	locked.resume()
	if action, err := await(t, adv, "the advance"); err != nil || action != domain.FenceAdvance {
		t.Fatalf("the newer binary's startup = %q, %v, want advance", action, err)
	}
	_, err := await(t, res, "the assessment")
	wantFenced(t, err, "the older generation's assessment")
	r.untouched(fx, before, notes, "S5 5b")
	if f := r.fence(); f.generation != 12 {
		t.Errorf("fence = %+v, want generation 12", f)
	}
}

// S6 — a binary below the fence starts, serves reads and runs no assessment worker; anything
// that reaches the store anyway is refused there, and the fence is not touched.
func TestAssessment_S6_OlderBinaryStartsAndDoesNotAssess(t *testing.T) {
	r := newRegression(t)
	r.setFence(12)
	current, old := r.process(12), r.process(11)
	fx := r.seed(current)
	before, notes := r.row(fx), r.notes()

	fence := app.NewFenceService(old.st, realClock{}, 11)
	if fence.Assesses() {
		t.Error("a process must not assess before its startup decision")
	}
	status, err := fence.Startup(r.ctx)
	if err != nil || status.Startup != domain.FenceRefuse || status.Assesses || fence.Assesses() {
		t.Fatalf("startup = %+v, %v, want refuse and no assessment worker", status, err)
	}
	if status.Fence.Generation != 12 || status.Implemented != 11 {
		t.Errorf("status = %+v, want the fence at 12 and this binary at 11", status)
	}

	// It still serves reads.
	if card, err := old.st.GetByID(r.ctx, fx.card); err != nil || card.ID() != fx.card {
		t.Errorf("read of the card on the fenced-out binary: %v", err)
	}
	if read, err := fence.Status(r.ctx); err != nil || !read.Seeded || read.Fence.Generation != 12 {
		t.Errorf("read of the fence on the fenced-out binary = %+v, %v", read, err)
	}

	_, err = old.st.RecordMatch(r.ctx, r.capture(old, fx, cleared()))
	wantFenced(t, err, "an assessment by the fenced-out binary")
	r.untouched(fx, before, notes, "S6")
	if f := r.fence(); f.generation != 12 || f.pinned || !f.advancedAt.Equal(fenceEpoch) || f.rows != 1 {
		t.Errorf("fence = %+v, want untouched at 12", f)
	}
}

// The two instants of a startup race, so that which process wrote advanced_at can be told.
var (
	raceFirstAt  = time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	raceSecondAt = time.Date(2026, 11, 2, 9, 0, 5, 0, time.UTC)
)

// startRace starts two binaries at once: `first` takes the fence and is held there undecided,
// `second` is shown to wait behind it — having seen `seen` in the read it made before the lock
// — and only then is `first` let go. It returns what each decided.
func (r *regression) startRace(first, second, seen int, row target, statement string) (domain.FenceAction, domain.FenceAction) {
	r.t.Helper()
	one, two := r.process(first), r.process(second)

	locked := one.pauseAt(store.PointFenceLocked)
	res1 := r.start(one, first, raceFirstAt)
	holder := locked.wait(r.t, "the first startup holding the fence")

	begun := two.reportAt(store.PointFenceBegin)
	res2 := r.start(two, second, raceSecondAt)
	waiter := begun.wait(r.t, "the second startup")
	if waiter.fence != seen {
		r.t.Errorf("the second startup's unlocked read saw generation %d, want %d", waiter.fence, seen)
	}
	r.proveWaiting(holder, waiter.pid, row, statement)
	pending(r.t, res2, "the second startup")

	locked.resume()
	a1, err := await(r.t, res1, "the first startup")
	if err != nil {
		r.t.Fatalf("the first startup: %v", err)
	}
	a2, err := await(r.t, res2, "the second startup")
	if err != nil {
		r.t.Fatalf("the second startup: %v", err)
	}
	return a1, a2
}

// S6b — two binaries of different generations start at once on a fence behind both. Each read
// the same fence before the lock; the decision is made from the value read UNDER it, so the
// fence ends at the higher generation whichever takes the row first, and never goes back.
func TestAssessment_S6b_ConcurrentStartups(t *testing.T) {
	t.Run("i: the newer takes the fence first", func(t *testing.T) {
		r := newRegression(t)
		r.setFence(10)
		first, second := r.startRace(12, 11, 10, fenceTarget, stmtFenceWrite)
		if first != domain.FenceAdvance || second != domain.FenceRefuse {
			t.Errorf("startups = %q then %q, want advance then refuse", first, second)
		}
		if f := r.fence(); f.generation != 12 || !f.advancedAt.Equal(raceFirstAt) || f.rows != 1 {
			t.Errorf("fence = %+v, want 12, advanced by the first", f)
		}
	})
	t.Run("ii: the older takes the fence first", func(t *testing.T) {
		r := newRegression(t)
		r.setFence(10)
		first, second := r.startRace(11, 12, 10, fenceTarget, stmtFenceWrite)
		if first != domain.FenceAdvance || second != domain.FenceAdvance {
			t.Errorf("startups = %q then %q, want advance then advance", first, second)
		}
		if f := r.fence(); f.generation != 12 || !f.advancedAt.Equal(raceSecondAt) || f.rows != 1 {
			t.Errorf("fence = %+v, want 12, advanced last by the second", f)
		}
	})
}

// S6c — two binaries start at once on an EMPTY fence. The seed has no logic of its own: the
// loser of the key waits for the winner's row and takes the ordinary decision from it.
func TestAssessment_S6c_ConcurrentSeeds(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second int
		wantSecond    domain.FenceAction
		wantFence     int
		advancedAt    time.Time
	}{
		{"i: the newer seeds, the older refuses", 12, 11, domain.FenceRefuse, 12, raceFirstAt},
		{"ii: the older seeds, the newer advances", 11, 12, domain.FenceAdvance, 12, raceSecondAt},
		{"iii: two of one generation, the second changes nothing", 12, 12, domain.FenceAssess, 12, raceFirstAt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegression(t)
			first, second := r.startRace(tc.first, tc.second, -1, fenceUnborn, stmtFenceSeed)
			if first != domain.FenceAssess || second != tc.wantSecond {
				t.Errorf("startups = %q then %q, want assess then %q", first, second, tc.wantSecond)
			}
			if f := r.fence(); f.generation != tc.wantFence || f.pinned || !f.advancedAt.Equal(tc.advancedAt) || f.rows != 1 {
				t.Errorf("fence = %+v, want one row at %d, advanced_at %s", f, tc.wantFence, tc.advancedAt)
			}
		})
	}
}

// S6d — after a deliberate rollback the estate is HELD at the lower generation: the binary of
// that generation assesses and advances nothing, the newer one is held out although it is
// above the fence, and an older one is below it as always.
func TestAssessment_S6d_PinnedFence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		implemented int
		want        domain.FenceAction
	}{
		{"i: the newer binary is held out", 12, domain.FenceRefuse},
		{"ii: the rollback target assesses", 11, domain.FenceAssess},
		{"iii: an older binary is below the fence", 10, domain.FenceRefuse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegression(t)
			r.setFence(12)
			current := r.process(12)
			fx := r.seed(current)
			if _, err := current.st.LowerFence(r.ctx, rollback(12, 11), time.Now().UTC()); err != nil {
				t.Fatalf("lower the fence: %v", err)
			}
			pinned := r.fence()
			if pinned.generation != 11 || !pinned.pinned {
				t.Fatalf("fence after the rollback = %+v, want 11, pinned", pinned)
			}
			before, notes := r.row(fx), r.notes()

			p := r.process(tc.implemented)
			action, err := await(t, r.start(p, tc.implemented, time.Now().UTC()), "startup")
			if err != nil || action != tc.want {
				t.Fatalf("startup of generation %d = %q, %v, want %q", tc.implemented, action, err, tc.want)
			}
			if f := r.fence(); f != pinned {
				t.Errorf("a startup under a pinned fence changed it: %+v -> %+v", pinned, f)
			}

			_, err = p.st.RecordMatch(r.ctx, r.capture(p, fx, cleared()))
			if tc.want == domain.FenceAssess {
				if err != nil {
					t.Fatalf("the rollback target's assessment: %v", err)
				}
				if got := r.row(fx); got.State != string(cleared().State) || got.LogicGen != 11 {
					t.Errorf("the committed verdict = %+v, want cleared under generation 11", got)
				}
				return
			}
			wantFenced(t, err, "an assessment by a held-out binary")
			r.untouched(fx, before, notes, "S6d "+tc.name)
		})
	}
}

// S6e case i — an assessment of the generation being rolled back holds the fence first: the
// lowering waits, the assessment's verdict stands, and from the lowering's commit on that
// generation is held out.
func TestAssessment_S6e_i_AssessmentFirstThenLowering(t *testing.T) {
	r := newRegression(t)
	r.setFence(12)
	current, admin := r.process(12), r.process(12)
	fx := r.seed(current)
	m := r.capture(current, fx, cleared())

	held := current.pauseAt(store.PointAssessmentHeld)
	res := r.assess(current, m)
	holder := held.wait(t, "the assessment holding the fence")

	begun := admin.reportAt(store.PointFenceBegin)
	lres := r.lower(admin, 12, 11)
	waiter := begun.wait(t, "the lowering")
	r.proveWaiting(holder, waiter.pid, fenceTarget, stmtFenceWrite)
	pending(t, lres, "the lowering")

	held.resume()
	if _, err := await(t, res, "the assessment"); err != nil {
		t.Fatalf("the assessment that held the fence first must commit: %v", err)
	}
	rec, err := await(t, lres, "the lowering")
	if err != nil || rec.Generation != 11 || !rec.Pinned || rec.PinnedBy != "key:k-admin" {
		t.Fatalf("the lowering = %+v, %v, want 11, pinned by the admin key", rec, err)
	}
	stood := r.row(fx)
	if stood.State != string(cleared().State) || stood.LogicGen != 12 {
		t.Errorf("the verdict committed before the rollback = %+v, want it to stand, cleared under 12", stood)
	}
	if n := count(t, r.obs, "SELECT count(*) FROM verdict_fence_audit WHERE action='lowered' AND from_generation=12 AND to_generation=11 AND pinned"); n != 1 {
		t.Errorf("audit rows of the lowering = %d, want 1", n)
	}

	if action, err := await(t, r.start(current, 12, time.Now().UTC()), "restart of the newer binary"); err != nil || action != domain.FenceRefuse {
		t.Errorf("restart of generation 12 = %q, %v, want refuse", action, err)
	}
	notes := r.notes()
	_, err = current.st.RecordMatch(r.ctx, r.capture(current, fx, domain.OpenVerdict()))
	wantFenced(t, err, "generation 12 after the rollback")
	r.untouched(fx, stood, notes, "S6e i")
}

// S6e case ii — the lowering takes the fence first: the assessment of the generation being
// rolled back waits, reads the lowered fence and writes nothing; the rollback target commits.
func TestAssessment_S6e_ii_LoweringFirstThenAssessment(t *testing.T) {
	r := newRegression(t)
	r.setFence(12)
	current, admin := r.process(12), r.process(12)
	fx := r.seed(current)
	m := r.capture(current, fx, cleared())
	before, notes := r.row(fx), r.notes()

	locked := admin.pauseAt(store.PointFenceLocked)
	lres := r.lower(admin, 12, 11)
	holder := locked.wait(t, "the lowering holding the fence")

	begun := current.reportAt(store.PointAssessmentBegin)
	res := r.assess(current, m)
	waiter := begun.wait(t, "the assessment")
	r.proveWaiting(holder, waiter.pid, fenceTarget, stmtFenceShared)
	pending(t, res, "the assessment")

	locked.resume()
	if rec, err := await(t, lres, "the lowering"); err != nil || rec.Generation != 11 || !rec.Pinned {
		t.Fatalf("the lowering = %+v, %v, want 11, pinned", rec, err)
	}
	_, err := await(t, res, "the assessment")
	wantFenced(t, err, "the assessment that asked after the rollback")
	r.untouched(fx, before, notes, "S6e ii")

	target := r.process(11)
	if _, err := target.st.RecordMatch(r.ctx, r.capture(target, fx, cleared())); err != nil {
		t.Fatalf("the rollback target's assessment: %v", err)
	}
	if got := r.row(fx); got.State != string(cleared().State) || got.LogicGen != 11 {
		t.Errorf("the committed verdict = %+v, want cleared under generation 11", got)
	}
}

// S6f — a deliberate change that is refused writes nothing: not the fence, not the audit.
func TestAssessment_S6f_RefusedFenceChanges(t *testing.T) {
	type refusal struct {
		name string
		do   func(ctx context.Context, st *store.Store) error
		want error
	}
	lower := func(c domain.FenceChange) func(context.Context, *store.Store) error {
		return func(ctx context.Context, st *store.Store) error {
			_, err := st.LowerFence(ctx, c, time.Now().UTC())
			return err
		}
	}
	unpin := func(c domain.FenceChange) func(context.Context, *store.Store) error {
		return func(ctx context.Context, st *store.Store) error {
			_, err := st.UnpinFence(ctx, c, time.Now().UTC())
			return err
		}
	}
	nobody := rollback(12, 11)
	nobody.ActorID = " "
	nowhere := rollback(12, 0)

	for name, cases := range map[string][]refusal{
		"i: the fence is not where the operator saw it": {
			{"lower from a generation it is not at", lower(rollback(13, 11)), domain.ErrFenceExpectation},
			{"lower from one it has left", lower(rollback(11, 10)), domain.ErrFenceExpectation},
			{"unpin at a generation it is not at", unpin(rollback(13, 0)), domain.ErrFenceExpectation},
		},
		"ii: the change is not one a person may make": {
			{"a lowering that would raise", lower(rollback(12, 13)), domain.ErrFenceRaise},
			{"a lowering by nobody", lower(nobody), domain.ErrFenceInvalid},
			{"a lowering to no generation", lower(nowhere), domain.ErrFenceInvalid},
			{"clearing a pin that is not there", unpin(rollback(12, 0)), domain.ErrFenceNotPinned},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRegression(t)
			r.setFence(12)
			p := r.process(12)
			for _, tc := range cases {
				if err := tc.do(r.ctx, p.st); !errors.Is(err, tc.want) {
					t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
				}
				if f := r.fence(); f.generation != 12 || f.pinned || !f.advancedAt.Equal(fenceEpoch) || f.rows != 1 {
					t.Errorf("%s: the refused change moved the fence: %+v", tc.name, f)
				}
				if n := count(t, r.obs, "SELECT count(*) FROM verdict_fence_audit"); n != 0 {
					t.Errorf("%s: the refused change left %d audit rows", tc.name, n)
				}
			}
		})
	}
}

// S8 — an occurrence whose inputs move faster than it can be judged is discarded a bounded
// number of times and then left, stale and untouched, for the next sweep. The bound is the
// configured one, not a constant of the test.
func TestAssessment_S8_DiscardsAreBounded(t *testing.T) {
	for _, bound := range []int{1, 2, 4} {
		t.Run(fmt.Sprintf("bound %d", bound), func(t *testing.T) {
			r := newRegression(t)
			a := r.process(0)
			fx := r.seed(a)
			r.newSBOM(a, fx, "ev-1")
			before, notes, assessed := r.row(fx), r.notes(), a.reached(store.PointAssessmentBegin)
			sweep := sweeper(a, bound)

			// The card moves every time an assessment of it begins.
			a.onEach(store.PointAssessmentBegin, func() {
				if _, err := r.obs.Exec(r.ctx, "UPDATE faultlines SET version = version + 1 WHERE id=$1", string(fx.card)); err != nil {
					t.Errorf("move the card: %v", err)
				}
			})
			report, err := sweep.SweepBatch(r.ctx)
			if err != nil || report != (app.SweepReport{Discarded: 1}) {
				t.Fatalf("sweep under churn = %+v, %v, want the one row discarded", report, err)
			}
			if n := a.reached(store.PointAssessmentBegin) - assessed; n != bound {
				t.Errorf("the sweep assessed %d times, want exactly the bound (%d)", n, bound)
			}
			r.untouched(fx, before, notes, "S8")
			if !r.staleNow(a, fx) {
				t.Error("a row given up on must stay queued")
			}

			// The churn stops: the next sweep judges it against what is current then.
			a.onEach(store.PointAssessmentBegin, nil)
			if report, err := sweep.SweepBatch(r.ctx); err != nil || report != (app.SweepReport{Rejudged: 1}) {
				t.Fatalf("sweep after the churn = %+v, %v, want 1 re-judged", report, err)
			}
			if r.staleNow(a, fx) {
				t.Error("the re-judged row is still queued")
			}
		})
	}
}

// bounded asserts what S9 is about, from inside a live transaction of the protocol: the
// isolation level actually in force, read both ways, and a bounded lock wait.
func bounded(t *testing.T, pr probe, what, wantTimeout string) {
	t.Helper()
	if pr.isolation != "read committed" || pr.shown != "read committed" {
		t.Errorf("%s runs at %q (SHOW: %q), want read committed", what, pr.isolation, pr.shown)
	}
	if pr.lockTimeout == "0" || pr.lockTimeout != wantTimeout {
		t.Errorf("%s has lock_timeout %q, want %q", what, pr.lockTimeout, wantTimeout)
	}
}

// production is a process as a node builds it: no bounds set, so the shipped defaults apply.
func (r *regression) production() *process {
	p := &process{t: r.t, stops: map[string]*stop{}, hits: map[string]int{}, each: map[string]func(){}}
	p.st = store.New(r.obs).Observe(p.observe)
	return p
}

// S9 case i — the assessment transaction runs at READ COMMITTED with a bounded wait: read from
// inside the live transaction, on its own connection, under the bounds a node ships with — in
// a transaction of its own, and as part of the inbox unit of work.
func TestAssessment_S9_i_AssessmentTransaction(t *testing.T) {
	r := newRegression(t)
	p := r.production()
	assessment, input := p.st.AssessmentBounds()
	if assessment != store.DefaultAssessmentLockTimeout || input != store.DefaultInputLockTimeout {
		t.Fatalf("default bounds = %s / %s", assessment, input)
	}
	fx := r.seed(p)

	at := p.reportAt(store.PointAssessmentHeld)
	if _, err := p.st.RecordMatch(r.ctx, r.capture(p, fx, cleared())); err != nil {
		t.Fatalf("assessment: %v", err)
	}
	bounded(t, at.wait(t, "assessment"), "an assessment", "2s")

	// Inside the unit of work it is that transaction, under the input writer's bound.
	held, written := p.reportAt(store.PointAssessmentHeld), p.reportAt(store.PointCardWritten)
	inner := &recordingApply{fn: func(ctx context.Context) error {
		if err := p.st.LockReleaseOccurrences(ctx, fx.rel); err != nil {
			return err
		}
		if _, _, err := r.folder(p).FoldProposal(ctx, cveID(t, regressionCVE), exploitSig(t, "epss", 0.42, false, false)); err != nil {
			return err
		}
		card, err := p.st.GetByID(ctx, fx.card)
		if err != nil {
			return err
		}
		m := r.capture(p, fx, domain.OpenVerdict())
		m.CardVersion = card.Version() // the unit of work's own write
		_, err = p.st.RecordMatch(ctx, m)
		return err
	}}
	inbox := store.NewInboxConsumer(r.obs, inner).WithLockTimeout(7 * time.Second)
	if err := inbox.Handle(r.ctx, event.Envelope{ID: "evt-s9", Type: "EvidenceRegistered"}); err != nil {
		t.Fatalf("unit of work: %v", err)
	}
	inAssessment, inCardWrite := held.wait(t, "assessment in the unit of work"), written.wait(t, "card write in the unit of work")
	bounded(t, inAssessment, "an assessment inside the unit of work", "7s")
	bounded(t, inCardWrite, "a card write inside the unit of work", "7s")
	if inAssessment.pid != inCardWrite.pid {
		t.Errorf("the card write (backend %d) and the assessment (backend %d) must be one transaction", inCardWrite.pid, inAssessment.pid)
	}
	if got := r.row(fx); got.State != string(domain.VerdictOpen) || got.CardStamp != int64(r.cardVersion(fx)) {
		t.Errorf("the unit of work recorded %+v, want re-opened against the card it wrote", got)
	}
	if n := count(t, r.obs, "SELECT count(*) FROM processed_events"); n != 1 {
		t.Errorf("claims = %d, want 1", n)
	}
}

// S9 case ii — every input writer's transaction, the same way: the card, the inventory, the
// startup act and the lowering.
func TestAssessment_S9_ii_InputWriterTransactions(t *testing.T) {
	r := newRegression(t)
	p := r.production()
	fx := r.seed(p)

	at := p.reportAt(store.PointCardWritten)
	if err := r.teachFix(p); err != nil {
		t.Fatalf("card write: %v", err)
	}
	bounded(t, at.wait(t, "card writer"), "a card writer", "5s")

	at = p.reportAt(store.PointInventoryLocked)
	r.newSBOM(p, fx, "ev-1")
	bounded(t, at.wait(t, "inventory writer"), "an inventory writer", "5s")

	at = p.reportAt(store.PointFenceLocked)
	if _, _, err := p.st.EnsureFence(r.ctx, domain.VerdictGeneration, time.Now().UTC()); err != nil {
		t.Fatalf("startup: %v", err)
	}
	bounded(t, at.wait(t, "startup"), "the startup act", "5s")

	at = p.reportAt(store.PointFenceLocked)
	if _, err := p.st.LowerFence(r.ctx, rollback(domain.VerdictGeneration, domain.VerdictGeneration), time.Now().UTC()); err != nil {
		t.Fatalf("lowering: %v", err)
	}
	bounded(t, at.wait(t, "lowering"), "a lowering", "5s")

	// The setters refuse "wait forever".
	if a, i := store.New(r.obs).WithAssessmentBounds(0, -time.Second).AssessmentBounds(); a != store.DefaultAssessmentLockTimeout || i != store.DefaultInputLockTimeout {
		t.Errorf("a zero or negative bound must keep the default, got %s / %s", a, i)
	}
}
