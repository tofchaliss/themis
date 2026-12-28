package app

import (
	"errors"
	"testing"

	"github.com/themis-project/themis/internal/intelligence/domain"
)

func TestNewEvalExpectation(t *testing.T) {
	decision, info := domain.RecommendPositionV1(), domain.PlanRemediationV1()
	affected := `{"finding_id":"F1","recommended_stance":"affected"}`
	cases := []struct {
		name, reason, output, override string
		capb                           domain.Capability
		want                           EvalExpectation
		wantErr                        bool
	}{
		{name: "recorded stance", capb: decision, reason: ReasonOK, output: affected, want: EvalExpectation{Reason: ReasonOK, Stance: "affected"}},
		{name: "human corrects the stance", capb: decision, reason: ReasonOK, output: affected, override: "not_affected", want: EvalExpectation{Reason: ReasonOK, Stance: "not_affected"}},
		{name: "human expects a decline", capb: decision, reason: ReasonOK, output: affected, override: "insufficient", want: EvalExpectation{Reason: ReasonInsufficient}},
		{name: "recorded decline", capb: decision, reason: ReasonInsufficient, want: EvalExpectation{Reason: ReasonInsufficient, DeclineClass: "dc"}},
		{name: "recorded gate", capb: decision, reason: ReasonNoSubject, want: EvalExpectation{Reason: ReasonNoSubject, DeclineClass: "dc"}},
		{name: "failed run with the right answer stated", capb: decision, reason: ReasonBusinessInvalid, override: "affected", want: EvalExpectation{Reason: ReasonOK, Stance: "affected"}},
		{name: "failed run states nothing", capb: decision, reason: ReasonBusinessInvalid, wantErr: true},
		{name: "answer without output", capb: decision, reason: ReasonOK, wantErr: true},
		{name: "answer with unreadable stance", capb: decision, reason: ReasonOK, output: `{}`, wantErr: true},
		{name: "stance outside the capability", capb: decision, reason: ReasonOK, override: "accepted_risk", wantErr: true},
		{name: "prose", capb: info, reason: ReasonBusinessInvalid, want: EvalExpectation{Reason: ReasonOK}},
		{name: "prose has no stance", capb: info, reason: ReasonOK, override: "affected", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := NewEvalExpectation(c.capb, c.reason, "dc", []byte(c.output), c.override)
			if (err != nil) != c.wantErr || got != c.want {
				t.Fatalf("got %+v, %v; want %+v, err=%v", got, err, c.want, c.wantErr)
			}
		})
	}
	for _, r := range []string{ReasonNoGrounding, ReasonUnauthorized, ReasonSelectionMismatch, ReasonUnknownCap} {
		if _, err := NewEvalExpectation(decision, r, "", nil, "affected"); !errors.Is(err, ErrNotReplayable) {
			t.Errorf("reason %q: err = %v, want ErrNotReplayable", r, err)
		}
	}
}

func TestParseEvalExpectation(t *testing.T) {
	got, err := ParseEvalExpectation([]byte(`{"reason":"ok","decline_class":"","stance":"affected"}`))
	if err != nil || got != (EvalExpectation{Reason: ReasonOK, Stance: "affected"}) {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := ParseEvalExpectation([]byte(`[]`)); err == nil {
		t.Fatal("a malformed expectation must be an error")
	}
}

func TestScoreEval(t *testing.T) {
	decision, info := domain.RecommendPositionV1(), domain.PlanRemediationV1()
	wantAffected := EvalExpectation{Reason: ReasonOK, Stance: "affected"}
	wantDecline := EvalExpectation{Reason: ReasonInsufficient}
	legacyOK := EvalExpectation{Reason: ReasonOK}
	cases := []struct {
		name   string
		capb   domain.Capability
		exp    EvalExpectation
		reason string
		stance string
		want   EvalVerdict
	}{
		{"the expected stance", decision, wantAffected, ReasonOK, "affected", EvalPass},
		{"the wrong stance", decision, wantAffected, ReasonOK, "not_affected", EvalFail},
		{"a decline where an answer was expected", decision, wantAffected, ReasonInsufficient, "", EvalFail},
		{"a contract failure", decision, wantAffected, ReasonBusinessInvalid, "", EvalFail},
		{"a provider failure", decision, wantDecline, ReasonProviderError, "", EvalFail},
		{"the expected decline", decision, wantDecline, ReasonInsufficient, "", EvalPass},
		{"a stance where a decline was expected", decision, wantDecline, ReasonOK, "affected", EvalFail},
		{"a decline where the gate used to refuse", decision, EvalExpectation{Reason: ReasonNoSubject}, ReasonInsufficient, "", EvalPass},
		{"the gate asked no model", decision, wantAffected, ReasonNoSubject, "", EvalPass},
		{"old entry, stance not recorded", decision, legacyOK, ReasonOK, "affected", EvalUnscored},
		{"old entry, declined", decision, legacyOK, ReasonInsufficient, "", EvalFail},
		{"old entry that froze a failure", decision, EvalExpectation{Reason: ReasonBusinessInvalid}, ReasonInsufficient, "", EvalUnscored},
		{"grounded prose", info, legacyOK, ReasonOK, "", EvalPass},
		{"ungrounded prose", info, legacyOK, ReasonBusinessInvalid, "", EvalFail},
		{"no prose", info, legacyOK, ReasonInsufficient, "", EvalFail},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, detail := ScoreEval(c.capb, c.exp, Outcome{Reason: c.reason}, c.stance)
			if got != c.want {
				t.Fatalf("got %s (%s), want %s", got, detail, c.want)
			}
			if (detail == "") != (got == EvalPass) {
				t.Errorf("%s must explain itself exactly when it is not a pass; detail = %q", got, detail)
			}
		})
	}
}
