package app

import (
	"strings"

	"github.com/themis-project/themis/internal/intelligence/domain"
)

// The other half of the search score: what a person or the model is shown for a Finding nobody
// has decided. The search always returns its top k, however far away they are, so a CVE unlike
// anything decided before is shown k decisions about something else.
//
// "Shares a package" stands in for relevance. It is a fact, not a person's judgement: a decision
// on the same package can still be useless, and one on another package can occasionally help.

// ShownDecision is one past decision the search returned for an open Finding.
type ShownDecision struct {
	Score         float64
	SameCVE       bool
	SharesPackage bool
}

func (s ShownDecision) related() bool { return s.SameCVE || s.SharesPackage }

// CutoffEffect is what a minimum similarity would leave. The same CVE is always kept, because it
// is matched by identity and not by similarity.
type CutoffEffect struct {
	Min       float64
	Related   int // related decisions still shown
	Unrelated int // unrelated decisions still shown
	Bare      int // Findings left with no past decision
}

// OpenSearchReport is what the search showed for a set of open Findings.
type OpenSearchReport struct {
	Findings      int
	Shown         int
	SameCVE       int
	SharesPackage int // another CVE, a package in common
	Unrelated     int
	OnlyUnrelated int // Findings shown unrelated decisions and nothing else
	Cutoffs       []CutoffEffect
}

// MeasureOpenSearch counts what was shown, one slice per Finding, and what each cutoff would leave.
func MeasureOpenSearch(shown [][]ShownDecision, cutoffs []float64) OpenSearchReport {
	r := OpenSearchReport{Findings: len(shown)}
	for _, results := range shown {
		related := 0
		for _, s := range results {
			r.Shown++
			switch {
			case s.SameCVE:
				r.SameCVE++
			case s.SharesPackage:
				r.SharesPackage++
			default:
				r.Unrelated++
			}
			if s.related() {
				related++
			}
		}
		if len(results) > 0 && related == 0 {
			r.OnlyUnrelated++
		}
	}
	for _, minScore := range cutoffs {
		e := CutoffEffect{Min: minScore}
		for _, results := range shown {
			kept := 0
			for _, s := range results {
				if !s.SameCVE && s.Score < minScore {
					continue
				}
				kept++
				if s.related() {
					e.Related++
				} else {
					e.Unrelated++
				}
			}
			if kept == 0 {
				e.Bare++
			}
		}
		r.Cutoffs = append(r.Cutoffs, e)
	}
	return r
}

// SharePackage reports whether two Findings have a package in common, by its own name or by the
// source package it is built from: perl-libs and perl are one package here.
func SharePackage(a, b []domain.PostureComponent) bool {
	names := map[string]bool{}
	for _, c := range a {
		names[strings.ToLower(c.Name)] = true
		names[strings.ToLower(c.Source)] = true
	}
	delete(names, "")
	for _, c := range b {
		if names[strings.ToLower(c.Name)] || names[strings.ToLower(c.Source)] {
			return true
		}
	}
	return false
}
