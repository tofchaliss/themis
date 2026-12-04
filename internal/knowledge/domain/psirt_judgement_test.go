package domain_test

import (
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// Which rungs fetch the card by themselves (EDR-PSIRT-02 D5 item 2, O3): the same package and
// a confirmed name do, the engine's own match needs none, and a name that only looks alike
// waits for a person.
func TestRungGathers(t *testing.T) {
	for rung, want := range map[int]bool{
		domain.RungMatch: false, domain.RungIdentity: true, domain.RungAlias: true, domain.RungName: false, 0: false,
	} {
		if got := domain.RungGathers(rung); got != want {
			t.Errorf("RungGathers(%d) = %t, want %t", rung, got, want)
		}
	}
}

// The engine is asked about a tie in force that is not its own match: by itself on rungs 2 and
// 3, on rung 4 only after a person asked.
func TestAssociationJudgeable(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	tie := func(rung int, requested, retired bool) domain.Association {
		a := domain.Association{Evidence: domain.Evidence{Rung: rung}}
		if requested {
			a.CheckRequestedAt, a.CheckRequestedBy = at, "key:k1"
		}
		if retired {
			a.RetiredAt = at
		}
		return a
	}
	for name, c := range map[string]struct {
		a    domain.Association
		want bool
	}{
		"the engine's own match":        {tie(domain.RungMatch, false, false), false},
		"the engine's match, requested": {tie(domain.RungMatch, true, false), false},
		"same package":                  {tie(domain.RungIdentity, false, false), true},
		"confirmed name":                {tie(domain.RungAlias, false, false), true},
		"name only":                     {tie(domain.RungName, false, false), false},
		"name only, a person asked":     {tie(domain.RungName, true, false), true},
		"same package, retired":         {tie(domain.RungIdentity, false, true), false},
		"name only, asked, retired":     {tie(domain.RungName, true, true), false},
	} {
		if got := c.a.Judgeable(); got != c.want {
			t.Errorf("%s: Judgeable = %t, want %t", name, got, c.want)
		}
	}
}

// What a page states about the version of a tie: the engine's own code on rung 1, the stored
// answer where the engine is asked, "waits for a person" on an unasked rung 4, and nothing for
// a retired tie. An answer kept from an earlier rung is not shown on a rung-4 tie.
func TestAssociationAnswer(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	stored := domain.AssociationJudgement{Code: domain.ReasonOutOfRange, JudgedAt: at}
	for name, c := range map[string]struct {
		a       domain.Association
		code    domain.VerdictReasonCode
		pending string
	}{
		"rung 1 reads the match": {
			domain.Association{Evidence: domain.Evidence{Rung: domain.RungMatch}, EngineCode: domain.ReasonInRange, Judgement: stored},
			domain.ReasonInRange, ""},
		"rung 1 with no code yet": {
			domain.Association{Evidence: domain.Evidence{Rung: domain.RungMatch}}, "", ""},
		"rung 2 reads its answer": {
			domain.Association{Evidence: domain.Evidence{Rung: domain.RungIdentity}, Judgement: stored},
			domain.ReasonOutOfRange, ""},
		"rung 3 waits for the card": {
			domain.Association{Evidence: domain.Evidence{Rung: domain.RungAlias}, Judgement: domain.Waiting(domain.PendingCardNotFound)},
			"", domain.PendingCardNotFound},
		"rung 4 nobody asked": {
			domain.Association{Evidence: domain.Evidence{Rung: domain.RungName}, Judgement: stored},
			"", domain.PendingPerson},
		"rung 4 a person asked": {
			domain.Association{Evidence: domain.Evidence{Rung: domain.RungName}, CheckRequestedAt: at, Judgement: stored},
			domain.ReasonOutOfRange, ""},
		"retired": {
			domain.Association{Evidence: domain.Evidence{Rung: domain.RungName}, RetiredAt: at, Judgement: stored},
			"", ""},
	} {
		code, pending := c.a.Answer()
		if code != c.code || pending != c.pending {
			t.Errorf("%s: Answer = %q, %q; want %q, %q", name, code, pending, c.code, c.pending)
		}
	}
}

// Affected and cannot tell are recorded as an occurrence; not affected and no answer are not
// (D5 item 3).
func TestJudgementOpensOccurrence(t *testing.T) {
	for code, want := range map[domain.VerdictReasonCode]bool{
		domain.ReasonInRange: true, domain.ReasonBelowVendorFix: true, domain.ReasonSourceMatched: true,
		domain.ReasonVersionUnreadable: true, domain.ReasonNoRange: true, domain.ReasonNoRangeForWorld: true,
		domain.ReasonOutOfRange: false, domain.ReasonVendorFixPresent: false, "": false,
	} {
		j := domain.AssociationJudgement{Code: code}
		if got := j.OpensOccurrence(); got != want {
			t.Errorf("%q: OpensOccurrence = %t, want %t", code, got, want)
		}
		if j.Status() != code.Status() {
			t.Errorf("%q: the status is not read from the code", code)
		}
	}
	w := domain.Waiting(domain.PendingInventory)
	if w.Pending != domain.PendingInventory || w.Code != "" || !w.JudgedAt.IsZero() || w.Status() != domain.VersionUnknown || w.OpensOccurrence() {
		t.Errorf("a waiting tie carries no answer: %+v", w)
	}
}

// The record of fetching one CVE's card: the count and the first attempt are kept, a found
// card is never asked again, and the wait doubles up to its limit.
func TestCardGather(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.FixedZone("x", 3600))
	var never domain.CardGather
	if !never.Due(t0) || never.Pending() != "" {
		t.Errorf("a CVE never asked is due and waits for nothing on record: %+v", never)
	}

	g := domain.CardGather{CVE: "CVE-2026-0900"}.Attempted(domain.GatherNotFound, "", domain.GatherActorPass, t0)
	if g.Attempts != 1 || !g.FirstAttempt.Equal(t0) || g.FirstAttempt.Location() != time.UTC || !g.LastAttempt.Equal(t0) ||
		!g.NextAttempt.Equal(t0.Add(12*time.Hour)) || g.LastRequester != domain.GatherActorPass || g.Pending() != domain.PendingCardNotFound {
		t.Errorf("first not found = %+v", g)
	}
	if g.Due(t0.Add(11*time.Hour)) || !g.Due(t0.Add(12*time.Hour)) {
		t.Error("not found is due after its wait and not before")
	}

	t1 := t0.Add(13 * time.Hour)
	g = g.Attempted(domain.GatherFailed, "nvd: status 503", "key:k1", t1)
	if g.Attempts != 2 || !g.FirstAttempt.Equal(t0) || !g.LastAttempt.Equal(t1) || !g.NextAttempt.Equal(t1.Add(30*time.Minute)) ||
		g.LastError != "nvd: status 503" || g.LastRequester != "key:k1" || g.Pending() != domain.PendingCardFailed {
		t.Errorf("second attempt, failed = %+v", g)
	}

	// The waits double and stop at their limits.
	failed, missing := domain.CardGather{}, domain.CardGather{}
	for i := 0; i < 12; i++ {
		failed = failed.Attempted(domain.GatherFailed, "x", domain.GatherActorPass, t0)
		missing = missing.Attempted(domain.GatherNotFound, "", domain.GatherActorPass, t0)
	}
	if !failed.NextAttempt.Equal(t0.Add(12*time.Hour)) || !missing.NextAttempt.Equal(t0.Add(7*24*time.Hour)) {
		t.Errorf("limits: failed %s, not found %s", failed.NextAttempt.Sub(t0), missing.NextAttempt.Sub(t0))
	}

	found := g.Attempted(domain.GatherFound, "", domain.GatherActorPass, t1)
	if found.Attempts != 3 || !found.NextAttempt.IsZero() || found.Due(t1.Add(1000*time.Hour)) || found.Pending() != "" || found.LastError != "" {
		t.Errorf("found = %+v", found)
	}
}
