//go:build llm

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/themis-project/themis/internal/intelligence/adapters/index"
	"github.com/themis-project/themis/internal/intelligence/adapters/readapi"
	"github.com/themis-project/themis/internal/intelligence/adapters/store"
	"github.com/themis-project/themis/internal/intelligence/app"
	"github.com/themis-project/themis/internal/intelligence/domain"
)

// searchEval scores precedent retrieval on the node's own past decisions. It reads the index and,
// when THEMIS_GOVERNANCE_URL is set, the release comparisons the live ranking uses. It calls no
// model (each decision is asked with its stored vector) and writes nothing.
func searchEval(ctx context.Context, st *store.Store, args []string) error {
	defK, err := strconv.Atoi(envDefault("THEMIS_INTELLIGENCE_PRECEDENT_TOPK", "5"))
	if err != nil || defK < 1 {
		return errors.New("THEMIS_INTELLIGENCE_PRECEDENT_TOPK is not a positive number")
	}
	fs := flag.NewFlagSet("search", flag.ExitOnError)
	k := fs.Int("k", defK, "how many past decisions the search may return")
	worst := fs.Int("worst", 15, "how many of the worst CVEs to list")
	open := fs.Int("open", 0, "instead, measure what the search shows for this many CVEs that are still open")
	minFlag := fs.String("min", os.Getenv(minScoreEnv), minScoreUsage)
	_ = fs.Parse(args)
	minScore, err := parseMinScore(*minFlag)
	if err != nil {
		return err
	}
	if *k < 1 {
		return errors.New("--k must be at least 1")
	}

	records, err := st.LoadAll(ctx)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Println("the past-decision index is empty — nothing to measure")
		return nil
	}
	if *open > 0 {
		return openEval(ctx, records, *open, *k, minScore)
	}
	var cmp *countedComparisons
	if u := os.Getenv("THEMIS_GOVERNANCE_URL"); u != "" {
		client := readapi.NewAssessmentClient(u, &http.Client{Timeout: 30 * time.Second}).WithAPIKey(os.Getenv("THEMIS_API_KEY"))
		cmp = &countedComparisons{next: client, seen: map[[2]string]comparison{}}
	}
	printMinScore(os.Stdout, minScore)
	printSearch(os.Stdout, measureIndex(ctx, records, cmp, *k, minScore), cmp, *k, *worst)
	return nil
}

const (
	minScoreEnv   = "THEMIS_INTELLIGENCE_PRECEDENT_MIN_SCORE"
	minScoreUsage = "least similarity a past decision on another CVE needs (between 0 and 1; 0 = none)"
)

// parseMinScore refuses what the node would silently read as "no minimum": a typo here would
// otherwise be measured as the setting.
func parseMinScore(v string) (float64, error) {
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 || f >= 1 {
		return 0, fmt.Errorf("the minimum similarity %q is not a number from 0 up to 1, such as 0.95", v)
	}
	return f, nil
}

func printMinScore(w io.Writer, minScore float64) {
	if minScore > 0 {
		_, _ = fmt.Fprintf(w, "\nMinimum similarity: %g (the same CVE is always kept)\n", minScore)
	}
}

// measureIndex runs the production PrecedentService over an index loaded from records, so a change
// to how the service retrieves or ranks shows up in the score.
func measureIndex(ctx context.Context, records []store.EmbeddingRecord, cmp *countedComparisons, k int, minScore float64) app.SearchReport {
	idx := index.NewMemory()
	idx.Load(records)
	stored := make(storedVectors, len(records))
	decisions := make([]app.PastDecision, 0, len(records))
	for _, r := range records {
		stored[r.FindingID] = r.Vector
		decisions = append(decisions, app.PastDecision{
			FindingID: r.FindingID, FaultlineID: r.FaultlineID, ReleaseID: r.ReleaseID,
			CVE: r.CVE, Component: r.Component, Stance: r.Stance, TextHash: r.TextHash,
		})
	}
	svc := app.NewPrecedentService(stored, idx, indexedPositions(records), k).WithMinScore(minScore)
	if cmp != nil {
		svc = svc.WithComparisons(cmp)
	}
	return app.MeasureSearch(decisions, func(d app.PastDecision) []domain.PrecedentPosition {
		// The Finding id stands in for the subject text: storedVectors answers it with the vector
		// the live node embedded from the real text.
		return svc.Retrieve(ctx, app.PrecedentQuery{
			Components: []string{d.FindingID}, CVE: d.CVE, FaultlineID: d.FaultlineID, ReleaseID: d.ReleaseID, TopK: k,
		})
	})
}

// storedVectors is an Embedder that returns the vector already stored for a Finding id.
type storedVectors map[string][]float32

func (s storedVectors) Embed(_ context.Context, findingID string) ([]float32, error) {
	v, ok := s[findingID]
	if !ok {
		return nil, fmt.Errorf("no stored vector for %q", findingID)
	}
	return v, nil
}

func (storedVectors) Model() string { return "stored" }

// indexedPositions answers the exact-CVE lookup from the index, which holds every Position the
// live lookup would accept as precedent.
type indexedPositions []store.EmbeddingRecord

func (p indexedPositions) GetPrecedents(_ context.Context, faultlineID, excludeReleaseID string) ([]domain.PrecedentPosition, error) {
	var out []domain.PrecedentPosition
	for _, r := range p {
		if r.FaultlineID == faultlineID && r.ReleaseID != excludeReleaseID {
			out = append(out, domain.PrecedentPosition{
				ReleaseID: r.ReleaseID, Stance: r.Stance, Rationale: r.Rationale, SourceCVE: r.CVE, Component: r.Component, ExactCVE: true,
			})
		}
	}
	return out, nil
}

type comparison struct {
	c   domain.ReleaseComparison
	err error
}

// countedComparisons reads each pair of releases once, and counts the failures the service hides
// on purpose: a run ranked without them is not the live ranking.
type countedComparisons struct {
	next   app.ComparisonReader
	seen   map[[2]string]comparison
	failed int
}

func (c *countedComparisons) GetReleaseComparison(ctx context.Context, baselineID, candidateID string) (domain.ReleaseComparison, error) {
	key := [2]string{baselineID, candidateID}
	if got, ok := c.seen[key]; ok {
		return got.c, got.err
	}
	cmp, err := c.next.GetReleaseComparison(ctx, baselineID, candidateID)
	if err != nil {
		c.failed++
	}
	c.seen[key] = comparison{cmp, err}
	return cmp, err
}

func printSearch(w io.Writer, r app.SearchReport, cmp *countedComparisons, k, worst int) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	p("\nPast-decision search: %d decisions, %d CVEs, %d releases, top %d  (%s)\n",
		r.Decisions, r.CVEs, r.Releases, k, time.Now().Format(time.RFC3339))
	switch {
	case cmp == nil:
		p("NOTE: THEMIS_GOVERNANCE_URL is not set, so results are ranked without release similarity.\n")
	case cmp.failed > 0:
		p("NOTE: %d of %d release comparisons could not be read; \"comes first\" may differ from the live ranking.\n", cmp.failed, len(cmp.seen))
	}

	p("\nSame CVE decided in another release: %d decisions on %d CVEs\n", r.Asked, len(r.ByCVE))
	if r.Asked > 0 {
		p("  %-34s %-18s %s\n", "", "all decisions", "each CVE once")
		p("  %-34s %-18s %.0f%%\n", fmt.Sprintf("such a decision is in the top %d", k), share(r.Found, r.Asked), 100*r.FoundPerCVE())
		p("  %-34s %-18s %.0f%%\n", "such a decision comes first", share(r.First, r.Asked), 100*r.FirstPerCVE())
	}
	p("\nAcross all decisions\n")
	p("  %-34s %s\n", "results disagree on the answer", share(r.Mixed, r.Decisions))
	p("  %-34s %s\n", "search text same as another CVE's", share(r.SharedText, r.Decisions))
	p("  %-34s %s\n", "nothing returned", share(r.Empty, r.Decisions))

	shown := 0
	for _, c := range r.ByCVE {
		if c.Found == c.Asked || shown == worst {
			break // worst first, so the rest were always found
		}
		if shown == 0 {
			p("\nCVEs whose same-CVE decision was missed (found/asked)\n")
		}
		p("  %3d/%-3d  %-18s  %s\n", c.Found, c.Asked, c.CVE, c.Component)
		shown++
	}
	p("\nThis does not judge past decisions on a DIFFERENT CVE: only a person can say if those help.\n")
}

func share(n, of int) string {
	return fmt.Sprintf("%d/%d (%.0f%%)", n, of, 100*float64(n)/float64(of))
}
