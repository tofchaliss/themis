//go:build llm

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/themis-project/themis/internal/intelligence/adapters/embed"
	"github.com/themis-project/themis/internal/intelligence/adapters/index"
	"github.com/themis-project/themis/internal/intelligence/adapters/readapi"
	"github.com/themis-project/themis/internal/intelligence/adapters/store"
	"github.com/themis-project/themis/internal/intelligence/app"
	"github.com/themis-project/themis/internal/intelligence/domain"
)

// searchCutoffs are the minimum similarities the report tries.
var searchCutoffs = []float64{0.80, 0.85, 0.90, 0.92, 0.93, 0.94, 0.95, 0.96, 0.97, 0.98}

// openEval measures what the search shows for up to n CVEs that are still open. It reads
// Governance and calls the embedding model once per CVE; it calls no language model and writes
// nothing.
func openEval(ctx context.Context, records []store.EmbeddingRecord, n, k int, minScore float64) error {
	gov := os.Getenv("THEMIS_GOVERNANCE_URL")
	if gov == "" {
		return errors.New("--open needs THEMIS_GOVERNANCE_URL")
	}
	hc := &http.Client{Timeout: 60 * time.Second}
	reader := readapi.NewAssessmentClient(gov, hc).WithAPIKey(os.Getenv("THEMIS_API_KEY"))
	emb := embed.NewOllamaEmbedder(envDefault("THEMIS_OLLAMA_URL", "http://localhost:11434"),
		envDefault("THEMIS_INTELLIGENCE_EMBED_MODEL", "nomic-embed-text"), hc).WithAPIKey(os.Getenv("THEMIS_LLM_API_KEY"))

	run, err := measureOpen(ctx, records, reader, emb, n, k, minScore)
	if err != nil {
		return err
	}
	printMinScore(os.Stdout, minScore)
	printOpen(os.Stdout, run, k)
	return nil
}

// openRun is one measurement and what it could not cover.
type openRun struct {
	report   app.OpenSearchReport
	openCVEs int // open CVEs found, of which report.Findings were asked about
	releases int
	unread   int // releases or Findings Governance did not return
}

type decisionKey struct{ release, cve string }

func measureOpen(ctx context.Context, records []store.EmbeddingRecord, reader app.ProjectionReader, emb app.Embedder, n, k int, minScore float64) (openRun, error) {
	var run openRun
	seen := map[string]bool{}
	components := map[decisionKey][]domain.PostureComponent{}
	open := map[string]domain.PostureEntry{} // one Finding per CVE, the most urgent
	for _, r := range records {
		if seen[r.ReleaseID] {
			continue
		}
		seen[r.ReleaseID] = true
		posture, err := reader.GetReleasePosture(ctx, r.ReleaseID)
		if err != nil {
			run.unread++
			fmt.Fprintf(os.Stderr, "search: %v\n", err)
			continue
		}
		run.releases++
		for _, e := range posture.Entries {
			components[decisionKey{r.ReleaseID, e.CVE}] = e.Components
			if e.Stance != "" || !hasOpenComponent(e) {
				continue
			}
			if best, ok := open[e.CVE]; !ok || e.EffectivePriority > best.EffectivePriority {
				open[e.CVE] = e
			}
		}
	}
	run.openCVEs = len(open)

	idx := index.NewMemory()
	idx.Load(records)
	strict := &strictEmbedder{next: emb}
	svc := app.NewPrecedentService(strict, idx, indexedPositions(records), k).WithProjection(reader).WithMinScore(minScore)
	var shown [][]app.ShownDecision
	for _, e := range spread(open, n) {
		found, err := svc.RetrieveForFinding(ctx, e.FindingID, k, false)
		if strict.err != nil {
			// The service hides this on purpose; here it would be measured as a search result.
			return run, fmt.Errorf("the embedding model did not answer: %w", strict.err)
		}
		if err != nil {
			run.unread++
			continue
		}
		results := make([]app.ShownDecision, 0, len(found))
		for _, p := range found {
			results = append(results, app.ShownDecision{
				Score:         p.Score,
				SameCVE:       p.ExactCVE || p.SourceCVE == e.CVE,
				SharesPackage: app.SharePackage(e.Components, components[decisionKey{p.ReleaseID, p.SourceCVE}]),
			})
		}
		shown = append(shown, results)
	}
	run.report = app.MeasureOpenSearch(shown, searchCutoffs)
	return run, nil
}

// hasOpenComponent leaves out Findings the AI is not asked about: every copy already fixed, or
// only named by an advisory's rebuild set.
func hasOpenComponent(e domain.PostureEntry) bool {
	for _, c := range e.Components {
		if c.ClaimClass != "scope" && c.VerdictState != "cleared_vendor_fix" {
			return true
		}
	}
	return false
}

// spread picks n Findings evenly from the most to the least urgent, the same ones every run.
func spread(open map[string]domain.PostureEntry, n int) []domain.PostureEntry {
	all := make([]domain.PostureEntry, 0, len(open))
	for _, e := range open {
		all = append(all, e)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].EffectivePriority != all[j].EffectivePriority {
			return all[i].EffectivePriority > all[j].EffectivePriority
		}
		return all[i].CVE < all[j].CVE
	})
	if len(all) <= n {
		return all
	}
	out := make([]domain.PostureEntry, 0, n)
	for i := range n {
		out = append(out, all[i*len(all)/n])
	}
	return out
}

// strictEmbedder remembers a failure the service would swallow.
type strictEmbedder struct {
	next app.Embedder
	err  error
}

func (s *strictEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	v, err := s.next.Embed(ctx, text)
	if err != nil {
		s.err = err
	}
	return v, err
}

func (s *strictEmbedder) Model() string { return s.next.Model() }

func printOpen(w io.Writer, run openRun, k int) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	r := run.report
	p("\nPast decisions shown for open CVEs: asked about %d of %d open CVEs in %d releases, top %d  (%s)\n",
		r.Findings, run.openCVEs, run.releases, k, time.Now().Format(time.RFC3339))
	if run.unread > 0 {
		p("NOTE: %d releases or findings could not be read and are left out.\n", run.unread)
	}
	if r.Shown == 0 {
		p("Nothing was shown, so there is nothing to measure.\n")
		return
	}
	p("\nOf %d past decisions shown\n", r.Shown)
	p("  %-34s %s\n", "about the same CVE", share(r.SameCVE, r.Shown))
	p("  %-34s %s\n", "another CVE, same package", share(r.SharesPackage, r.Shown))
	p("  %-34s %s\n", "no package in common", share(r.Unrelated, r.Shown))
	p("  %-34s %s\n", "CVEs shown only unrelated ones", share(r.OnlyUnrelated, r.Findings))
	p("\nIf a minimum similarity were set (the same CVE is always kept)\n")
	p("  %-8s %-16s %-16s %s\n", "minimum", "related kept", "unrelated kept", "CVEs shown nothing")
	for _, c := range r.Cutoffs {
		p("  %-8.2f %-16s %-16s %d/%d\n", c.Min, fmt.Sprintf("%d/%d", c.Related, r.SameCVE+r.SharesPackage),
			fmt.Sprintf("%d/%d", c.Unrelated, r.Unrelated), c.Bare, r.Findings)
	}
	p("\n\"Related\" means the same CVE or a package in common. It does not say the decision was useful.\n")
}
