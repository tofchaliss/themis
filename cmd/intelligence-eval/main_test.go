//go:build llm

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/intelligence/adapters/engine"
	"github.com/themis-project/themis/internal/intelligence/adapters/provider"
	"github.com/themis-project/themis/internal/intelligence/adapters/store"
	"github.com/themis-project/themis/internal/intelligence/app"
	"github.com/themis-project/themis/internal/intelligence/domain"
)

// A model is replayed through the real Gateway and prompt with a canned reply, so these prove the
// whole scoring path without a live model. The rule itself is tested in app (TestScoreEval).
func replayWith(t *testing.T, prov app.Provider, golden ...store.GoldenEntry) summary {
	t.Helper()
	pr, err := engine.NewPromptRenderer()
	if err != nil {
		t.Fatal(err)
	}
	llm := engine.NewLLMEngine(provider.NewTieredRouter(prov, nil, nil))
	results := make([]entryResult, 0, len(golden))
	for _, g := range golden {
		r, err := replay(context.Background(), g, pr, llm, time.Minute, 0)
		if err != nil {
			t.Fatal(err)
		}
		results = append(results, r)
	}
	return summarize(results)
}

func goldenFinding(t *testing.T, expected string) store.GoldenEntry {
	t.Helper()
	ac, err := json.Marshal(domain.AssembledContext{
		Projection: domain.FindingAssessment{
			Finding:   domain.FindingView{ID: "F1", ReleaseID: "R1", FaultlineID: "FL1", CVE: "CVE-2026-1", Components: []string{"pkg:rpm/alpha@1.0"}},
			Knowledge: domain.FaultlineView{ID: "FL1", CVE: "CVE-2026-1", FixedVersions: []string{"1.1"}},
		},
		Precedents: []domain.PrecedentPosition{{ReleaseID: "R0", Stance: "affected", Rationale: "frozen precedent"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return store.GoldenEntry{ID: "g", Capability: "recommend_position", ContextJSON: ac, ExpectedJSON: []byte(expected)}
}

func reply(stance string) string {
	return `{"finding_id":"F1","recommended_stance":"` + stance + `","confidence":0.5,"evidence":[{"kind":"cve","ref":"CVE-2026-1"}],"reasoning":"r"}`
}

// The defect this guards: a model that never helps used to pass every case.
func TestEvalTellsAGoodModelFromAUselessOne(t *testing.T) {
	golden := []store.GoldenEntry{
		goldenFinding(t, `{"reason":"ok","stance":"affected"}`),
		goldenFinding(t, `{"reason":"ok","stance":"affected"}`),
		goldenFinding(t, `{"reason":"insufficient"}`),
		goldenFinding(t, `{"reason":"ok","decline_class":""}`), // promoted before stances were recorded
	}
	for stance, want := range map[string]summary{
		"insufficient": {Passed: 1, Scored: 4, AlwaysDecline: 1},
		"not_affected": {Passed: 0, Scored: 3, Unscored: 1, AlwaysDecline: 1},
		"affected":     {Passed: 2, Scored: 3, Unscored: 1, AlwaysDecline: 1},
	} {
		if got := replayWith(t, provider.NewFakeProvider(reply(stance)), golden...); got != want {
			t.Errorf("always %q: got %+v, want %+v", stance, got, want)
		}
	}
}

// slowProvider answers only after the deadline it is given.
type slowProvider struct{ *provider.FakeProvider }

func (slowProvider) Complete(ctx context.Context, _ app.CompletionRequest) (app.CompletionResult, error) {
	<-ctx.Done()
	return app.CompletionResult{}, ctx.Err()
}

// A case that does not pass says why: the model's reasoning, or the deadline that ended it.
func TestReplayExplainsAFailure(t *testing.T) {
	pr, err := engine.NewPromptRenderer()
	if err != nil {
		t.Fatal(err)
	}
	g := goldenFinding(t, `{"reason":"ok","stance":"not_affected"}`)
	for want, prov := range map[string]app.Provider{
		"model: r":                   provider.NewFakeProvider(reply("affected")),
		"did not answer within 20ms": slowProvider{provider.NewFakeProvider("")},
	} {
		res, err := replay(context.Background(), g, pr, engine.NewLLMEngine(provider.NewTieredRouter(prov, nil, nil)), 20*time.Millisecond, 0)
		if err != nil || res.Pass || !strings.Contains(res.Why, want) {
			t.Errorf("why = %q (err %v), want it to contain %q", res.Why, err, want)
		}
	}
}

func TestLLMTimeout(t *testing.T) {
	for in, want := range map[string]time.Duration{"": time.Minute, "300s": 5 * time.Minute, "300": 0, "-1s": 0} {
		t.Setenv("THEMIS_LLM_TIMEOUT", in)
		if got, err := llmTimeout(); got != want || (err != nil) != (want == 0) {
			t.Errorf("%q: got %v, %v", in, got, err)
		}
	}
}

func TestMatchingIgnoresCase(t *testing.T) {
	got := matching([]store.GoldenEntry{{Label: "PyYAML: a"}, {Label: "perl: b"}}, "pyyaml")
	if len(got) != 1 || got[0].Label != "PyYAML: a" {
		t.Errorf("got %+v", got)
	}
}

type promptSpy struct {
	*provider.FakeProvider
	prompt string
}

func (p *promptSpy) Complete(ctx context.Context, req app.CompletionRequest) (app.CompletionResult, error) {
	p.prompt = req.Prompt
	return p.FakeProvider.Complete(ctx, req)
}

// The replayed prompt carries the precedents the recorded answer was given.
func TestReplayKeepsFrozenPrecedents(t *testing.T) {
	spy := &promptSpy{FakeProvider: provider.NewFakeProvider(reply("affected"))}
	replayWith(t, spy, goldenFinding(t, `{"reason":"ok","stance":"affected"}`))
	if !strings.Contains(spy.prompt, "frozen precedent") {
		t.Errorf("the replayed prompt lost its precedents:\n%s", spy.prompt)
	}
}

// The minimum similarity leaves the case's own CVE and the exact-CVE lookup's results alone, and
// does not change the stored case.
func TestFrozenAbove(t *testing.T) {
	ac := domain.AssembledContext{
		Projection: domain.FindingAssessment{Finding: domain.FindingView{CVE: "CVE-1"}},
		Precedents: []domain.PrecedentPosition{
			{SourceCVE: "CVE-1", Score: 0.5}, {SourceCVE: "CVE-2", Score: 0.96}, {SourceCVE: "CVE-3", Score: 0.9}, {ReleaseID: "exact"},
		},
	}
	if got := frozenAbove(ac, 0.95); len(got) != 3 || got[1].SourceCVE != "CVE-2" || got[2].ReleaseID != "exact" {
		t.Errorf("got %+v", got)
	}
	if got := frozenAbove(ac, 0); len(got) != 4 || ac.Precedents[3].ExactCVE {
		t.Errorf("without a minimum: %+v, stored %+v", got, ac.Precedents)
	}
}

func TestReplayReportsUnusableEntries(t *testing.T) {
	bad := goldenFinding(t, `[]`)
	if got := replayWith(t, provider.NewFakeProvider(reply("affected")), bad); got != (summary{Unscored: 1}) {
		t.Errorf("unreadable expectation: %+v", got)
	}
	noCtx := goldenFinding(t, `{"reason":"ok","stance":"affected"}`)
	noCtx.ContextJSON = []byte("{")
	unknown := goldenFinding(t, `{"reason":"ok"}`)
	unknown.Capability = "gone"
	if got := replayWith(t, provider.NewFakeProvider(reply("affected")), noCtx, unknown); got != (summary{Scored: 2}) {
		t.Errorf("unreplayable entries: %+v", got)
	}
}

// selectionFor rebuilds the right Selection kind from the frozen context.
func TestSelectionFor(t *testing.T) {
	cmp := domain.AssembledContext{Comparison: domain.ReleaseComparison{BaselineID: "a", CandidateID: "b"}}
	if s := selectionFor("compare_releases", cmp); s.Type != domain.SelectionRelease || len(s.IDs) != 2 {
		t.Errorf("comparison selection = %+v", s)
	}
	rel := domain.AssembledContext{Release: domain.ReleasePosture{ReleaseID: "rel-1"}}
	if s := selectionFor("plan_remediation", rel); s.Type != domain.SelectionRelease || s.First() != "rel-1" {
		t.Errorf("release selection = %+v", s)
	}
	fnd := domain.AssembledContext{Projection: domain.FindingAssessment{Finding: domain.FindingView{ID: "F1"}}}
	if s := selectionFor("recommend_position", fnd); s.Type != domain.SelectionFinding || s.First() != "F1" {
		t.Errorf("finding selection = %+v", s)
	}
}

// replayProjection serves the frozen context's three sub-parts — the eval's whole reason it can
// re-run a capability without a live Governance read.
func TestReplayProjectionServesFrozenContext(t *testing.T) {
	ac := domain.AssembledContext{
		Projection: domain.FindingAssessment{Finding: domain.FindingView{ID: "F1"}},
		Release:    domain.ReleasePosture{ReleaseID: "rel-1"},
		Comparison: domain.ReleaseComparison{CandidateID: "cand"},
	}
	p := replayProjection{ac: ac}
	if a, _ := p.GetAssessment(nil, "x"); a.Finding.ID != "F1" {
		t.Error("assessment not served from frozen context")
	}
	if r, _ := p.GetReleasePosture(nil, "x"); r.ReleaseID != "rel-1" {
		t.Error("posture not served")
	}
	if c, _ := p.GetReleaseComparison(nil, "x", "y"); c.CandidateID != "cand" {
		t.Error("comparison not served")
	}
}
