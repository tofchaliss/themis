package app

import (
	"context"
	"fmt"

	"github.com/themis-project/themis/internal/governance/domain"
)

// The Governance half of the PSIRT Overview (EDR-PSIRT-02 D8, step I6). The Overview is a
// projection: this read answers stored rows about the CVEs a page shows and decides nothing.
// It states the authorised Position of each Finding and never the engine's version verdict:
// the two are different answers and the page keeps them apart.

// OverviewMaxCVEs bounds one read: a page asks for the rows it shows, never for the world.
const OverviewMaxCVEs = 200

// OverviewCase is the case of one issue as the Overview names it.
type OverviewCase struct {
	CVE   string
	ID    domain.CaseID
	State domain.CaseState
}

// OverviewFinding is one Finding of a CVE: its release, its stage and the stance of the
// Position in force ("" while nobody has decided).
type OverviewFinding struct {
	CVE       string
	FindingID domain.FindingID
	ReleaseID string
	Stage     domain.Stage
	Stance    string
}

// OverviewCounters are the case counters, each its own measure (D8).
type OverviewCounters struct {
	OpenCases                 int
	IssuesWithOpenCase        int
	InRemediationCoordination int
}

// OverviewIssue is everything Governance holds about one CVE of the Overview.
type OverviewIssue struct {
	CVE      string
	Triage   domain.Triage
	Case     *OverviewCase
	Findings []OverviewFinding
}

// Overview is the answer of one read.
type Overview struct {
	Issues   []OverviewIssue
	Counters OverviewCounters
}

// Overview reads what Governance holds about the CVEs asked: one row for each, in the order
// asked (a CVE named twice is answered once), with the case counters beside them. With no CVE
// only the counters are read.
func (s *CaseService) Overview(ctx context.Context, cves []string) (Overview, error) {
	if len(cves) > OverviewMaxCVEs {
		return Overview{}, fmt.Errorf("%w: the overview reads at most %d CVEs at once", domain.ErrCaseInvalid, OverviewMaxCVEs)
	}
	keys := make([]string, 0, len(cves))
	seen := map[string]bool{}
	for _, cve := range cves {
		issue, err := domain.CVEIssue(cve)
		if err != nil {
			return Overview{}, err
		}
		if !seen[issue.Key] {
			seen[issue.Key] = true
			keys = append(keys, issue.Key)
		}
	}
	counters, err := s.store.OverviewCounters(ctx)
	if err != nil {
		return Overview{}, err
	}
	out := Overview{Issues: make([]OverviewIssue, 0, len(keys)), Counters: counters}
	if len(keys) == 0 {
		return out, nil
	}
	triage, err := s.Triage(ctx, keys)
	if err != nil {
		return Overview{}, err
	}
	cases, err := s.store.OverviewCases(ctx, keys)
	if err != nil {
		return Overview{}, err
	}
	findings, err := s.store.OverviewFindings(ctx, keys)
	if err != nil {
		return Overview{}, err
	}
	caseOf := make(map[string]OverviewCase, len(cases))
	for _, c := range cases {
		caseOf[c.CVE] = c
	}
	findingsOf := map[string][]OverviewFinding{}
	for _, f := range findings {
		findingsOf[f.CVE] = append(findingsOf[f.CVE], f)
	}
	// Triage answers one row for each key, in the order asked.
	for i, key := range keys {
		issue := OverviewIssue{CVE: key, Triage: triage[i], Findings: findingsOf[key]}
		if c, ok := caseOf[key]; ok {
			issue.Case = &c
		}
		out.Issues = append(out.Issues, issue)
	}
	return out, nil
}
