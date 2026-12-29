//go:build llm

// Command intelligence-eval is the Δ4a LLMOps replay harness (EDR-INTELLIGENCE-01 § Δ4a,
// D-Δ4a-6): an OFFLINE, ON-DEMAND, LIVE-MODEL evaluation of the Intelligence Gateway against a
// human-curated golden set. It is the `e2e-llm`-shaped counterpart with scoring and history —
// run it post-deploy or pre-promotion, read the report, decide.
//
// It replays each golden entry's FROZEN assembled context through the real Gateway (real
// provider calls), then compares the result with the entry's expected answer (app.ScoreEval):
// the expected stance, or a decline where a decline was expected, PASSES; anything else FAILS,
// and an entry with no usable expected answer is UNSCORED. For Information capabilities the
// expectation is groundedness + well-formedness, NOT answer quality (D-Δ4a-2) — the report
// header says so.
//
// It is LIVE-ONLY by decision (no static/model-less mode): the eval is about model behavior, and
// a contract check must never be mistaken for a quality check. There is no CI net — running this
// is a human's job (D-Δ4a-6).
//
// Subcommands:
//
//	intelligence-eval run                     — replay the golden set, score, store + print a report
//	intelligence-eval run --only <text> [--show-prompt] — replay the cases whose label contains the
//	                                            text; a partial run is printed, never stored
//	intelligence-eval promote <corr> --label [--expect] — copy a logged invocation into the
//	                                            durable golden set, with its expected answer
//	intelligence-eval search [--k 5]          — score the past-decision search on the node's own
//	                                            decisions; asks no model and writes nothing
//	intelligence-eval search --open 100       — measure what it shows for CVEs still open
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/intelligence/adapters/engine"
	"github.com/themis-project/themis/internal/intelligence/adapters/provider"
	"github.com/themis-project/themis/internal/intelligence/adapters/store"
	"github.com/themis-project/themis/internal/intelligence/app"
	"github.com/themis-project/themis/internal/intelligence/domain"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: intelligence-eval <run|promote|search> [args]")
		os.Exit(2)
	}
	dsn := os.Getenv("THEMIS_DATABASE_DSN")
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "THEMIS_DATABASE_DSN is required (the intelligence store)")
		os.Exit(2)
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pool: %v\n", err)
		os.Exit(1)
	}
	defer pool.Close()
	st := store.New(pool)

	switch os.Args[1] {
	case "run":
		if err := runEval(ctx, st, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "eval: %v\n", err)
			os.Exit(1)
		}
	case "promote":
		if err := promote(ctx, st, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "promote: %v\n", err)
			os.Exit(1)
		}
	case "search":
		if err := searchEval(ctx, st, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "search: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}

// replayProjection serves ONE golden entry's frozen AssembledContext to the Gateway. Its three
// reads return the sub-parts of the frozen context, so the Gateway replays the exact grounding
// the entry was captured with — no live Governance/Knowledge read.
type replayProjection struct{ ac domain.AssembledContext }

func (p replayProjection) GetAssessment(context.Context, string) (domain.FindingAssessment, error) {
	return p.ac.Projection, nil
}
func (p replayProjection) GetReleasePosture(context.Context, string) (domain.ReleasePosture, error) {
	return p.ac.Release, nil
}
func (p replayProjection) GetReleaseComparison(context.Context, string, string) (domain.ReleaseComparison, error) {
	return p.ac.Comparison, nil
}

// frozenPrecedents hands the Gateway the precedents the entry was captured with. Without it the
// replayed prompt lacks grounding the recorded answer had, and comparing the two is unfair.
type frozenPrecedents []domain.PrecedentPosition

func (p frozenPrecedents) GetPrecedents(context.Context, string, string) ([]domain.PrecedentPosition, error) {
	return p, nil
}

// frozenAbove applies the search's minimum similarity to a case's frozen precedents, so a setting
// can be judged by the answers before the node uses it. An entry with no source CVE came from the
// exact-CVE lookup, before that was flagged.
func frozenAbove(ac domain.AssembledContext, minScore float64) frozenPrecedents {
	in := append([]domain.PrecedentPosition(nil), ac.Precedents...)
	for i := range in {
		in[i].ExactCVE = in[i].ExactCVE || in[i].SourceCVE == ""
	}
	return app.KeepSimilar(in, ac.Projection.Finding.CVE, minScore)
}

// entryResult is one golden entry's scored outcome.
type entryResult struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	Capability    string `json:"capability"`
	PromptVersion string `json:"prompt_version"`
	Model         string `json:"model"`
	Pass          bool   `json:"pass"`
	Reason        string `json:"reason"`

	Verdict  app.EvalVerdict `json:"verdict"`
	Expected string          `json:"expected,omitempty"`
	Stance   string          `json:"stance,omitempty"`
	Detail   string          `json:"detail,omitempty"`
	// Why is what a person needs to diagnose a case that did not pass: the Gateway's own detail
	// and the model's reasoning.
	Why     string  `json:"why,omitempty"`
	Seconds float64 `json:"seconds"`
	// DeclinePasses: an always-declining model would pass this case too.
	DeclinePasses bool `json:"decline_passes"`
}

func runEval(ctx context.Context, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	only := fs.String("only", "", "replay only the cases whose label contains this text; the report is not stored")
	showPrompt := fs.Bool("show-prompt", false, "print each case's prompt as the model receives it")
	minFlag := fs.String("min", os.Getenv(minScoreEnv), minScoreUsage)
	_ = fs.Parse(args)
	minScore, err := parseMinScore(*minFlag)
	if err != nil {
		return err
	}
	timeout, err := llmTimeout()
	if err != nil {
		return err
	}
	golden, err := st.ListGolden(ctx)
	if err != nil {
		return err
	}
	if *only != "" {
		if golden = matching(golden, *only); len(golden) == 0 {
			return fmt.Errorf("no golden case has %q in its label", *only)
		}
	}
	if len(golden) == 0 {
		fmt.Println("golden set is empty — promote some invocations first (intelligence-eval promote <corr> --label ...)")
		return nil
	}

	// The provider + engine, built directly (not through wiring) so each entry's Gateway can be
	// handed the frozen-context replay projection. THEMIS_INTELLIGENCE_PROVIDER=fake exercises
	// the harness itself without a model; a real run needs Ollama at THEMIS_LLM_URL.
	var prov app.Provider
	if os.Getenv("THEMIS_INTELLIGENCE_PROVIDER") == "fake" {
		prov = provider.NewFakeProvider(`{"finding_id":"fake","recommended_stance":"insufficient","confidence":0,"evidence":[],"reasoning":"fake"}`)
	} else {
		prov = provider.NewOllamaProvider(envDefault("THEMIS_LLM_URL", "http://localhost:11434"),
			envDefault("THEMIS_LLM_MODEL", "llama3.1:8b"), nil).
			WithAPIKey(os.Getenv("THEMIS_LLM_API_KEY")).WithResponseFormat(os.Getenv("THEMIS_LLM_RESPONSE_FORMAT"))
	}
	pr, err := engine.NewPromptRenderer()
	if err != nil {
		return err
	}
	llm := engine.NewLLMEngine(provider.NewTieredRouter(prov, nil, nil))

	results := make([]entryResult, 0, len(golden))
	for _, g := range golden {
		if *showPrompt {
			printPrompt(g, pr, minScore)
		}
		res, rerr := replay(ctx, g, pr, llm, timeout, minScore)
		if rerr != nil {
			return rerr
		}
		results = append(results, res)
	}
	sum := summarize(results)

	printMinScore(os.Stdout, minScore)
	if *only != "" {
		printTable(results, sum)
		return nil // a partial run in the history would read as a full one
	}
	report := map[string]any{
		"note":           "Decision capabilities score the answer against the expected one. Information capabilities score groundedness/well-formedness, NOT answer quality (D-Δ4a-2). Live-model eval; run-it-yourself.",
		"summary":        sum,
		"min_similarity": minScore,
		"entries":        results,
	}
	blob, _ := json.MarshalIndent(report, "", "  ")
	if err := st.WriteEvalReport(ctx, uuid.NewString(), os.Getenv("THEMIS_EVAL_FINGERPRINT"), len(golden), sum.Passed, blob); err != nil {
		fmt.Fprintf(os.Stderr, "eval: the report was not stored: %v\n", err)
	}

	printTable(results, sum)
	return nil
}

// replay runs one golden entry through the real Gateway and scores it against its expectation.
func replay(ctx context.Context, g store.GoldenEntry, pr app.PromptRenderer, llm app.Engine, timeout time.Duration, minScore float64) (entryResult, error) {
	res := entryResult{ID: g.ID, Label: g.Label, Capability: g.Capability, Verdict: app.EvalFail}
	reg := domain.DefaultRegistry()
	capb, ok := reg.Lookup(g.Capability)
	if !ok {
		res.Reason = app.ReasonUnknownCap
		return res, nil
	}
	var ac domain.AssembledContext
	if err := json.Unmarshal(g.ContextJSON, &ac); err != nil {
		res.Reason, res.Detail = "unreplayable_context", err.Error()
		return res, nil
	}
	exp, err := app.ParseEvalExpectation(g.ExpectedJSON)
	if err != nil {
		res.Verdict, res.Reason, res.Detail = app.EvalUnscored, "unreadable_expectation", err.Error()
		return res, nil
	}
	gw, err := app.NewGateway(app.GatewayConfig{
		Registry:   reg,
		Projection: replayProjection{ac: ac},
		Precedents: app.NewPrecedentService(nil, nil, frozenAbove(ac, minScore), 0),
		Prompt:     pr,
		Engines:    []app.Engine{llm},
		// The node's own deadline: a case the node would have answered must not fail here.
		ProviderTimeout: timeout,
	})
	if err != nil {
		return res, err
	}
	prop, oc := gw.Invoke(ctx, g.Capability, selectionFor(g.Capability, ac), "eval-"+g.ID)
	res.PromptVersion, res.Model, res.Reason = oc.PromptVersion, oc.Model, oc.Reason
	res.Stance = string(prop.Recommendation.Stance)
	res.Expected = exp.Reason
	if exp.Stance != "" {
		res.Expected = exp.Stance
	}
	res.Verdict, res.Detail = app.ScoreEval(capb, exp, oc, res.Stance)
	res.Pass = res.Verdict == app.EvalPass
	res.Seconds = oc.Duration.Seconds()
	if !res.Pass {
		res.Why = why(oc)
	}

	decline := app.Outcome{Reason: app.ReasonInsufficient}
	if oc.Reason == app.ReasonNoSubject {
		decline = oc // no model is asked, so an always-declining one gets the same result
	}
	dv, _ := app.ScoreEval(capb, exp, decline, "")
	res.DeclinePasses = dv == app.EvalPass
	return res, nil
}

// why joins the Gateway's detail with the reasoning in the model's last reply.
func why(oc app.Outcome) string {
	parts := make([]string, 0, 2)
	if oc.Detail != "" {
		parts = append(parts, oc.Detail)
	}
	if out, err := domain.ParseOutput([]byte(oc.Output)); err == nil && out.Reasoning != "" {
		parts = append(parts, "model: "+out.Reasoning)
	}
	return strings.Join(parts, " | ")
}

// matching keeps the entries whose label contains text, ignoring case.
func matching(golden []store.GoldenEntry, text string) []store.GoldenEntry {
	var out []store.GoldenEntry
	for _, g := range golden {
		if strings.Contains(strings.ToLower(g.Label), strings.ToLower(text)) {
			out = append(out, g)
		}
	}
	return out
}

func printPrompt(g store.GoldenEntry, pr app.PromptRenderer, minScore float64) {
	var ac domain.AssembledContext
	if err := json.Unmarshal(g.ContextJSON, &ac); err != nil {
		return // replay reports it
	}
	ac.Precedents = frozenAbove(ac, minScore)
	text, err := pr.Render(g.Capability, ac)
	if err != nil {
		text = err.Error()
	}
	fmt.Printf("\n===== prompt: %s\n%s\n===== end of prompt\n", g.Label, text)
}

// llmTimeout reads THEMIS_LLM_TIMEOUT, the node's own setting (default 60s).
func llmTimeout() (time.Duration, error) {
	v := envDefault("THEMIS_LLM_TIMEOUT", "60s")
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("THEMIS_LLM_TIMEOUT %q is not a positive duration such as 300s", v)
	}
	return d, nil
}

// summary is the run's aggregate. AlwaysDecline is what a model that never helps would score on
// the same cases: a golden set made mostly of expected declines cannot tell a good model from it.
type summary struct {
	Passed        int `json:"passed"`
	Scored        int `json:"scored"`
	Unscored      int `json:"unscored"`
	AlwaysDecline int `json:"always_decline_would_pass"`
}

func summarize(results []entryResult) summary {
	var s summary
	for _, r := range results {
		if r.Verdict == app.EvalUnscored {
			s.Unscored++
			continue
		}
		s.Scored++
		if r.Pass {
			s.Passed++
		}
		if r.DeclinePasses {
			s.AlwaysDecline++
		}
	}
	return s
}

// selectionFor rebuilds the Selection the capability needs from the frozen context.
func selectionFor(capability string, ac domain.AssembledContext) domain.Selection {
	switch {
	case ac.Comparison.CandidateID != "":
		return domain.NewSelection(domain.SelectionRelease, ac.Comparison.BaselineID, ac.Comparison.CandidateID)
	case ac.Release.ReleaseID != "":
		return domain.NewSelection(domain.SelectionRelease, ac.Release.ReleaseID)
	default:
		return domain.NewSelection(domain.SelectionFinding, ac.Projection.Finding.ID)
	}
}

func promote(ctx context.Context, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("promote", flag.ExitOnError)
	label := fs.String("label", "", "a human label for the case (required)")
	expect := fs.String("expect", "", "the right answer, when the logged one was wrong or missing: affected|not_affected|mitigated|insufficient")
	// Go's flag package stops at the first POSITIONAL arg, so `promote <corr> --label X` would
	// leave --label unparsed. Pull the correlation id (the first non-flag arg) out first, then
	// parse the rest — so flag order does not matter (measured live 2026-08-26).
	var corr string
	var flagArgs []string
	for _, a := range args {
		if corr == "" && !strings.HasPrefix(a, "-") {
			corr = a
			continue
		}
		flagArgs = append(flagArgs, a)
	}
	_ = fs.Parse(flagArgs)
	if corr == "" || *label == "" {
		return fmt.Errorf("usage: intelligence-eval promote <correlation_id> --label \"<case>\" [--expect <answer>]")
	}
	in, ok, err := st.GetInvocation(ctx, corr)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("no logged invocation %q (it may have been pruned)", corr)
	}
	// The frozen expectation is the ANSWER the eval will score against: the logged one, unless the
	// human promoting the case states a different one.
	capb, ok := domain.DefaultRegistry().Lookup(in.Capability)
	if !ok {
		return fmt.Errorf("unknown capability %q", in.Capability)
	}
	exp, err := app.NewEvalExpectation(capb, in.Reason, in.DeclineClass, in.OutputJSON, *expect)
	if err != nil {
		return err
	}
	expected, _ := json.Marshal(exp)
	err = st.PromoteGolden(ctx, store.GoldenEntry{
		ID: uuid.NewString(), Label: *label, Capability: in.Capability,
		SourceCorrelationID: corr, ContextJSON: in.ContextJSON, ExpectedJSON: expected,
	})
	if err != nil {
		return err
	}
	fmt.Printf("promoted %s (%s) → golden set\n", corr, in.Capability)
	return nil
}

func printTable(results []entryResult, sum summary) {
	fmt.Printf("\nIntelligence eval — %d/%d passed, %d not scored  (%s)\n", sum.Passed, sum.Scored, sum.Unscored, time.Now().Format(time.RFC3339))
	fmt.Printf("A model that always declines would pass %d/%d of these cases.\n", sum.AlwaysDecline, sum.Scored)
	fmt.Println("Information capabilities: groundedness/well-formedness, NOT answer quality.")
	fmt.Println("---------------------------------------------------------------")
	for _, r := range results {
		fmt.Printf("  %-8s  %-22s  %-14s  %4.0fs  %s\n", r.Verdict, r.Capability, r.Reason, r.Seconds, r.Label)
		if r.Detail != "" {
			fmt.Printf("            %s\n", r.Detail)
		}
		if r.Why != "" {
			fmt.Printf("            why: %s\n", r.Why)
		}
	}
}

func envDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
