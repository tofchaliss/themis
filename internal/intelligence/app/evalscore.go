package app

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/themis-project/themis/internal/intelligence/domain"
)

// The Δ4a eval's scoring rule (EDR-INTELLIGENCE-01 D-Δ4a-2): an answer passes when it is the
// EXPECTED one, not merely when it is well-behaved.
//
// It used to look at the terminal reason alone and pass every honest decline, so a model that
// answered "insufficient" to every case scored 100% — and so did one that proposed the wrong
// stance every time. The expectation frozen at promotion was stored and never read.
//
// It lives here rather than in cmd/intelligence-eval because that command is `llm`-tagged and
// no gate executes its tests; a scoring rule nothing runs is how the defect stayed unseen.

// EvalExpectation is the answer a golden case is scored against (golden_entries.expected_json).
type EvalExpectation struct {
	Reason       string `json:"reason"`
	DeclineClass string `json:"decline_class,omitempty"` // provenance; not compared
	// Stance is the expected recommendation of a Decision capability. Empty on an entry promoted
	// before stances were recorded, which therefore cannot be scored when the model answers.
	Stance string `json:"stance,omitempty"`
}

// EvalVerdict is one case's score.
type EvalVerdict string

const (
	EvalPass EvalVerdict = "PASS"
	EvalFail EvalVerdict = "FAIL"
	// EvalUnscored — the case records no usable expected answer, so neither pass nor fail would
	// be true. It never counts as a pass.
	EvalUnscored EvalVerdict = "UNSCORED"
)

// ErrNotReplayable refuses promotion of an invocation that ended before any grounding was
// assembled: replaying it asks no model anything, so it would only pad the score.
var ErrNotReplayable = errors.New("eval: the invocation captured no grounding, so there is nothing to replay")

// NewEvalExpectation freezes the expected answer of an invocation being promoted. override is the
// human's correction ("" = the recorded answer was right): a stance, or `insufficient`. It is
// REQUIRED for a Decision whose recorded run did not end in an answer or a decline, because
// "fail again the same way" is not an expectation.
func NewEvalExpectation(capb domain.Capability, reason, declineClass string, output []byte, override string) (EvalExpectation, error) {
	switch reason {
	case ReasonNoGrounding, ReasonUnauthorized, ReasonSelectionMismatch, ReasonUnknownCap:
		return EvalExpectation{}, fmt.Errorf("%w (reason %s)", ErrNotReplayable, reason)
	}
	if capb.Output != domain.OutputDecision {
		if override != "" {
			return EvalExpectation{}, fmt.Errorf("eval: %s answers in prose and has no expected stance", capb.ID)
		}
		// Prose has no single right answer (D-Δ4a-2): what is expected is a grounded, well-formed one.
		return EvalExpectation{Reason: ReasonOK}, nil
	}
	if override != "" {
		if override == string(domain.StanceInsufficient) {
			return EvalExpectation{Reason: ReasonInsufficient}, nil
		}
		if !allowsStance(capb, override) {
			return EvalExpectation{}, fmt.Errorf("eval: %q is not a stance %s may propose", override, capb.ID)
		}
		return EvalExpectation{Reason: ReasonOK, Stance: override}, nil
	}
	switch reason {
	case ReasonInsufficient, ReasonNoSubject:
		return EvalExpectation{Reason: reason, DeclineClass: declineClass}, nil
	case ReasonOK:
		out, err := domain.ParseOutput(output)
		if err != nil || !allowsStance(capb, out.RecommendedStance) {
			return EvalExpectation{}, errors.New("eval: the logged answer holds no readable stance; state the expected one with --expect")
		}
		return EvalExpectation{Reason: ReasonOK, Stance: out.RecommendedStance}, nil
	default:
		return EvalExpectation{}, fmt.Errorf("eval: the logged run ended as %s, which is not an answer; state the expected one with --expect", reason)
	}
}

// ParseEvalExpectation reads a stored expectation.
func ParseEvalExpectation(raw []byte) (EvalExpectation, error) {
	var exp EvalExpectation
	if err := json.Unmarshal(raw, &exp); err != nil {
		return EvalExpectation{}, fmt.Errorf("eval: read expectation: %w", err)
	}
	return exp, nil
}

// ScoreEval compares one replayed outcome with its expectation and says why it did not pass.
// stance is the proposed one; it is read only when the outcome is a Decision's `ok`.
func ScoreEval(capb domain.Capability, exp EvalExpectation, oc Outcome, stance string) (EvalVerdict, string) {
	// The gate refused to ask a model at all (EDR-ATTRIBUTION-01 D12), so the run is not
	// penalised for the case, whatever it expected.
	if oc.Reason == ReasonNoSubject {
		return EvalPass, ""
	}
	if capb.Output != domain.OutputDecision {
		if oc.Reason == ReasonOK {
			return EvalPass, ""
		}
		return EvalFail, "expected a grounded answer, got " + oc.Reason
	}

	want := exp.Stance
	switch exp.Reason {
	case ReasonOK:
		if want == "" {
			want = "a stance"
		}
	case ReasonInsufficient, ReasonNoSubject:
		want = string(domain.StanceInsufficient)
	default:
		return EvalUnscored, "no usable expected answer recorded (" + exp.Reason + "); promote the case again with --expect"
	}
	got := oc.Reason
	if oc.Reason == ReasonOK {
		got = stance
		if exp.Reason == ReasonOK && exp.Stance == "" {
			return EvalUnscored, "the expected stance was not recorded; promote the case again with --expect"
		}
	}
	if got == want {
		return EvalPass, ""
	}
	return EvalFail, "expected " + want + ", got " + got
}

func allowsStance(capb domain.Capability, stance string) bool {
	for _, s := range capb.AllowedStances {
		if string(s) == stance {
			return true
		}
	}
	return false
}
