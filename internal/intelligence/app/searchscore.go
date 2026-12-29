package app

import (
	"sort"

	"github.com/themis-project/themis/internal/intelligence/domain"
)

// The search half of the Δ4a eval: does precedent retrieval find the past decisions it should?
// ScoreEval scores the model's ANSWER, which cannot say whether a wrong answer was reasoned from
// the wrong precedent.
//
// The truth used here needs no human labels: when the same CVE was decided in another release,
// that decision is a right one to show. It says nothing about precedent on a DIFFERENT CVE, whose
// relevance only a person can judge.
//
// It lives here for the reason evalscore.go does: the command is `llm`-tagged and no gate runs
// its tests.

// PastDecision is one indexed Enterprise Position, asked back to the search as if it were open.
type PastDecision struct {
	FindingID   string
	FaultlineID string
	ReleaseID   string
	CVE         string
	Component   string
	Stance      string
	// TextHash identifies the embedded text. Decisions that share it are the same point to the
	// search, so nothing but the tie-break orders them.
	TextHash string
}

// CVESearch is one CVE's result over the decisions that have a same-CVE decision to find.
type CVESearch struct {
	CVE       string
	Component string
	Asked     int
	Found     int // a same-CVE decision was among the results
	First     int // a same-CVE decision was the first result
}

// SearchReport is what one measurement found.
type SearchReport struct {
	Decisions int
	CVEs      int
	Releases  int

	Asked int // decisions whose CVE was also decided in another release
	Found int
	First int
	// ByCVE holds the CVEs asked about, worst first. One CVE decided on forty releases would
	// otherwise be most of the score.
	ByCVE []CVESearch

	SharedText int // decisions whose search text is identical to that of a different CVE
	Mixed      int // decisions whose results hold more than one stance
	Empty      int // decisions for which the search returned nothing
}

// FoundPerCVE is the share of asks that found a same-CVE decision, each CVE counting once.
func (r SearchReport) FoundPerCVE() float64 {
	return r.perCVE(func(c CVESearch) int { return c.Found })
}

// FirstPerCVE is the share of asks a same-CVE decision came first in, each CVE counting once.
func (r SearchReport) FirstPerCVE() float64 {
	return r.perCVE(func(c CVESearch) int { return c.First })
}

func (r SearchReport) perCVE(hits func(CVESearch) int) float64 {
	if len(r.ByCVE) == 0 {
		return 0
	}
	var sum float64
	for _, c := range r.ByCVE {
		sum += float64(hits(c)) / float64(c.Asked)
	}
	return sum / float64(len(r.ByCVE))
}

// MeasureSearch asks retrieve about every past decision and scores what comes back. retrieve must
// leave out the decision's own release, as the live search does.
func MeasureSearch(decisions []PastDecision, retrieve func(PastDecision) []domain.PrecedentPosition) SearchReport {
	cveReleases := map[string]map[string]bool{}
	textCVEs := map[string]map[string]bool{}
	releases := map[string]bool{}
	for _, d := range decisions {
		addTo(cveReleases, d.CVE, d.ReleaseID)
		addTo(textCVEs, d.TextHash, d.CVE)
		releases[d.ReleaseID] = true
	}

	r := SearchReport{Decisions: len(decisions), CVEs: len(cveReleases), Releases: len(releases)}
	byCVE := map[string]*CVESearch{}
	for _, d := range decisions {
		if len(textCVEs[d.TextHash]) > 1 {
			r.SharedText++
		}
		results := retrieve(d)
		stances := map[string]bool{}
		found := false
		for _, p := range results {
			stances[p.Stance] = true
			found = found || sameCVE(d, p)
		}
		if len(results) == 0 {
			r.Empty++
		}
		if len(stances) > 1 {
			r.Mixed++
		}
		if len(cveReleases[d.CVE]) < 2 {
			continue // no same-CVE decision exists elsewhere, so there is none to miss
		}
		c := byCVE[d.CVE]
		if c == nil {
			c = &CVESearch{CVE: d.CVE, Component: d.Component}
			byCVE[d.CVE] = c
		}
		r.Asked++
		c.Asked++
		if found {
			r.Found++
			c.Found++
		}
		if len(results) > 0 && sameCVE(d, results[0]) {
			r.First++
			c.First++
		}
	}

	for _, c := range byCVE {
		r.ByCVE = append(r.ByCVE, *c)
	}
	sort.Slice(r.ByCVE, func(i, j int) bool {
		a, b := r.ByCVE[i], r.ByCVE[j]
		if x, y := a.Found*b.Asked, b.Found*a.Asked; x != y {
			return x < y
		}
		if a.Asked != b.Asked {
			return a.Asked > b.Asked
		}
		return a.CVE < b.CVE
	})
	return r
}

// sameCVE also accepts the exact-CVE lookup's results, which carry the flag and not the CVE.
func sameCVE(d PastDecision, p domain.PrecedentPosition) bool {
	return p.ExactCVE || p.SourceCVE == d.CVE
}

func addTo(m map[string]map[string]bool, key, value string) {
	if m[key] == nil {
		m[key] = map[string]bool{}
	}
	m[key][value] = true
}
