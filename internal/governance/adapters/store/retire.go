package store

import (
	"context"
	"time"
)

// RetireComponent marks one mirrored component row retired (KN-SCAN-4(b)).
//
// Like SetComponentVerdict it is denormalized read-data Knowledge owns — independent of the
// aggregate version — so it does not load, mutate or re-save the Finding. That is deliberate and
// it is the whole reason this needs no domain change: **a Position belongs to a Finding, not to a
// component**, so retiring a duplicate component retracts no security decision, and queue state
// re-derives from the components that remain.
//
// MARKED, never deleted. The row stays, so the audit trail keeps every observation Themis
// recorded and "we retired this" stays distinguishable from "this never happened" — the same
// reasoning that makes a cleared verdict recorded state rather than a deleted row, and that
// rejected DELETE for the 2026-09-10 repair.
//
// Idempotent, as the event contract requires: guarded on `retired_at IS NULL`, so re-delivery
// re-asserts the same state and changes nothing. A zero-row update is a NO-OP, not an error —
// the row may legitimately not exist yet (events can arrive out of order) or already be retired.
func (s *Store) RetireComponent(ctx context.Context, releaseID, faultlineID, purl, reason string, at time.Time) error {
	_, err := s.exec(ctx).Exec(ctx, `
		UPDATE finding_components c
		SET retired_at = $5, retired_reason = $4
		FROM findings f
		WHERE c.finding_id = f.id AND f.release_id = $1 AND f.faultline_id = $2
		  AND c.purl = $3 AND c.retired_at IS NULL`,
		releaseID, faultlineID, purl, reason, at.UTC())
	return err
}

// notWithdrawn is the SQL test that a Finding still names something its release carries
// (EDR-EVIDENCE-01 D11). A Finding whose every component was retired, at least one of them
// because its only document was withdrawn, is about an upload that does not describe the
// release: it leaves the release's lists, counts and clocks, and keeps its history and
// Positions. One active component brings it back; a Finding with no component rows at all
// (older data) or retired only as duplicates is untouched — missing evidence clears nothing.
// alias is the findings table's alias in the query, or "findings".
func notWithdrawn(alias string) string {
	return `(EXISTS (SELECT 1 FROM finding_components wc WHERE wc.finding_id = ` + alias + `.id AND wc.retired_at IS NULL)
	      OR NOT EXISTS (SELECT 1 FROM finding_components wc WHERE wc.finding_id = ` + alias + `.id AND wc.retired_reason = '` + restorableReason + `'))`
}

// notMachineCleared is the SQL test that a Finding is still in the queue as far as the
// machine knows (EDR-VERDICT-01 D1/D7): it has no active carrier component, or at least one
// active carrier component whose verdict is not `cleared_vendor_fix`. A Finding whose every
// active carrier provably carries its vendor fix has left the queue, so its SLA clock does not
// run and it raises no breach (EDR-REMEDIATION-01 D1 read with EDR-VERDICT-01 D7). No carrier
// at all (scope-only or no rows) stays in: a gap in attribution never clears anything, the
// same fail-safe direction as the GUI's cleared tile.
// alias is the findings table's alias in the query.
func notMachineCleared(alias string) string {
	return `(NOT EXISTS (SELECT 1 FROM finding_components mc WHERE mc.finding_id = ` + alias + `.id AND mc.retired_at IS NULL AND mc.claim_class <> 'scope')
	      OR EXISTS (SELECT 1 FROM finding_components mc WHERE mc.finding_id = ` + alias + `.id AND mc.retired_at IS NULL AND mc.claim_class <> 'scope' AND mc.verdict_state <> 'cleared_vendor_fix'))`
}

// restorableReason is the one retirement reason a restore undoes (EDR-EVIDENCE-01 D11): the
// component's only document was withdrawn, and a document in force now names it again. It is
// Knowledge's closed code, spelled here because Governance never imports Knowledge.
const restorableReason = "evidence_withdrawn"

// RestoreComponent returns a component retired by a withdrawal to the active projection. Guarded
// on the reason, so a duplicate-identity retirement is never undone, and idempotent: a component
// that is active, missing or retired for another reason is a no-op.
func (s *Store) RestoreComponent(ctx context.Context, releaseID, faultlineID, purl string) error {
	_, err := s.exec(ctx).Exec(ctx, `
		UPDATE finding_components c
		SET retired_at = NULL, retired_reason = ''
		FROM findings f
		WHERE c.finding_id = f.id AND f.release_id = $1 AND f.faultline_id = $2
		  AND c.purl = $3 AND c.retired_reason = $4`,
		releaseID, faultlineID, purl, restorableReason)
	return err
}
