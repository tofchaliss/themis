package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
)

var issueAt = time.Date(2026, 12, 8, 10, 0, 0, 0, time.FixedZone("x", 3600))

// EDR-PSIRT-02 D11: an issue a case is opened on is founded on its CVE, in its canonical
// spelling; the founding identifier is not a join.
func TestNewIssueFromCVE(t *testing.T) {
	i, err := domain.NewIssueFromCVE("iss-1", " cve-2026-0001 ", "key:a", issueAt)
	if err != nil {
		t.Fatal(err)
	}
	if i.ID != "iss-1" || i.CreatedBy != "key:a" || !i.CreatedAt.Equal(issueAt) || i.CreatedAt.Location() != time.UTC || len(i.Identifiers) != 1 {
		t.Fatalf("issue = %+v", i)
	}
	f := i.Identifiers[0]
	if f.Kind != domain.IdentifierCVE || f.Key != "CVE-2026-0001" || f.Source != domain.IdentifierSourceCase || !f.Founding ||
		f.JoinedBy != "key:a" || f.Reason != "" || !f.InForce() || f.Statement == "" {
		t.Fatalf("founding = %+v", f)
	}
	if got := i.CVEs(); len(got) != 1 || got[0] != "CVE-2026-0001" {
		t.Fatalf("CVEs = %v", got)
	}
	for name, try := range map[string]func() error{
		"no id":    func() error { _, err := domain.NewIssueFromCVE(" ", "CVE-2026-0001", "key:a", issueAt); return err },
		"no actor": func() error { _, err := domain.NewIssueFromCVE("i", "CVE-2026-0001", " ", issueAt); return err },
		"no time":  func() error { _, err := domain.NewIssueFromCVE("i", "CVE-2026-0001", "key:a", time.Time{}); return err },
		"bad cve":  func() error { _, err := domain.NewIssueFromCVE("i", "libfoo", "key:a", issueAt); return err },
	} {
		if err := try(); !errors.Is(err, domain.ErrIssueInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNormalizeIdentifier(t *testing.T) {
	if k, err := domain.NormalizeIdentifier(domain.IdentifierAdvisory, " RHSA-2026:0001 "); err != nil || k != "RHSA-2026:0001" {
		t.Errorf("advisory = %q %v", k, err)
	}
	for _, bad := range [][2]string{{domain.IdentifierAdvisory, " "}, {domain.IdentifierReport, " "}, {"ticket", "R-1"}, {domain.IdentifierCVE, "nope"}} {
		if _, err := domain.NormalizeIdentifier(bad[0], bad[1]); !errors.Is(err, domain.ErrIssueInvalid) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

// EDR-PSIRT-02 D12: a join is a person's act with a reason and the source that stated it; an
// identifier the issue holds in force is not joined twice, and one split earlier may be joined
// again.
func TestIssue_JoinAndSplit(t *testing.T) {
	i, _ := domain.NewIssueFromCVE("iss-1", "CVE-2026-0001", "key:a", issueAt)
	j, err := i.Join(domain.JoinInput{Kind: domain.IdentifierAdvisory, Key: " ADV-1 ", Source: " redhat ",
		Statement: " redhat ADV-1 names CVE-2026-0001 ", Reason: " the advisory fixes it "}, " key:b ", issueAt)
	if err != nil {
		t.Fatal(err)
	}
	if j.Key != "ADV-1" || j.Source != "redhat" || j.Statement != "redhat ADV-1 names CVE-2026-0001" || j.Reason != "the advisory fixes it" ||
		j.JoinedBy != "key:b" || j.Founding || j.JoinedAt.Location() != time.UTC || len(i.Identifiers) != 2 {
		t.Fatalf("join = %+v", j)
	}
	if _, err := i.Join(domain.JoinInput{Kind: domain.IdentifierAdvisory, Key: "ADV-1", Source: "redhat", Reason: "again"}, "key:b", issueAt); !errors.Is(err, domain.ErrIdentifierHeld) {
		t.Errorf("held twice: %v", err)
	}
	cve, err := i.Join(domain.JoinInput{Kind: domain.IdentifierCVE, Key: "cve-2026-0002", Source: "person", Reason: "the same flaw"}, "key:b", issueAt)
	if err != nil || cve.Key != "CVE-2026-0002" {
		t.Fatalf("cve join = %+v %v", cve, err)
	}
	if got := i.CVEs(); len(got) != 2 || got[1] != "CVE-2026-0002" {
		t.Fatalf("CVEs = %v", got)
	}
	for name, in := range map[string]domain.JoinInput{
		"no reason": {Kind: domain.IdentifierAdvisory, Key: "ADV-2", Source: "redhat"},
		"no source": {Kind: domain.IdentifierAdvisory, Key: "ADV-2", Reason: "r"},
		"bad kind":  {Kind: "report", Key: "R-1", Source: "person", Reason: "r"},
	} {
		if _, err := i.Join(in, "key:b", issueAt); !errors.Is(err, domain.ErrIssueInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := i.Join(domain.JoinInput{Kind: domain.IdentifierAdvisory, Key: "ADV-2", Source: "redhat", Reason: "r"}, "", issueAt); !errors.Is(err, domain.ErrIssueInvalid) {
		t.Errorf("no actor: %v", err)
	}

	// The store gives each row its Seq; a split names it.
	for n := range i.Identifiers {
		i.Identifiers[n].Seq = int64(n + 1)
	}
	if _, err := i.Split(1, "r", "key:b", issueAt); !errors.Is(err, domain.ErrIdentifierFounding) {
		t.Errorf("founding split: %v", err)
	}
	if _, err := i.Split(9, "r", "key:b", issueAt); !errors.Is(err, domain.ErrIdentifierUnknown) {
		t.Errorf("unknown split: %v", err)
	}
	if _, err := i.Split(3, " ", "key:b", issueAt); !errors.Is(err, domain.ErrIssueInvalid) {
		t.Errorf("split with no reason: %v", err)
	}
	ended, err := i.Split(3, " not the same flaw ", "key:c", issueAt)
	if err != nil || ended.InForce() || ended.EndedBy != "key:c" || ended.EndedReason != "not the same flaw" || ended.EndedAt.Location() != time.UTC {
		t.Fatalf("split = %+v %v", ended, err)
	}
	if _, err := i.Split(3, "again", "key:c", issueAt); !errors.Is(err, domain.ErrIdentifierEnded) {
		t.Errorf("split twice: %v", err)
	}
	if got := i.CVEs(); len(got) != 1 {
		t.Fatalf("a split CVE is not the issue's: %v", got)
	}
	// The record of the join stays, and the CVE may be joined again.
	if len(i.Identifiers) != 3 {
		t.Fatal("a split keeps the row")
	}
	if _, err := i.Join(domain.JoinInput{Kind: domain.IdentifierCVE, Key: "CVE-2026-0002", Source: "person", Reason: "it is after all"}, "key:b", issueAt); err != nil {
		t.Errorf("join after split: %v", err)
	}
}

// EDR-PSIRT-02 D12: a merge is a person's act with a reason, never of an issue with itself; a
// split ends it once.
func TestIssueMerge(t *testing.T) {
	m, err := domain.NewMerge("a", "b", " same flaw ", " key:a ", issueAt)
	if err != nil || m.Survivor != "a" || m.Absorbed != "b" || m.Reason != "same flaw" || m.By != "key:a" || !m.InForce() || m.At.Location() != time.UTC {
		t.Fatalf("merge = %+v %v", m, err)
	}
	for name, try := range map[string]func() error{
		"no survivor": func() error { _, err := domain.NewMerge("", "b", "r", "key:a", issueAt); return err },
		"itself":      func() error { _, err := domain.NewMerge("a", "a", "r", "key:a", issueAt); return err },
		"no reason":   func() error { _, err := domain.NewMerge("a", "b", " ", "key:a", issueAt); return err },
		"no time":     func() error { _, err := domain.NewMerge("a", "b", "r", "key:a", time.Time{}); return err },
	} {
		if err := try(); !errors.Is(err, domain.ErrIssueInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := m.Split(" ", "key:a", issueAt); !errors.Is(err, domain.ErrIssueInvalid) {
		t.Errorf("split with no reason: %v", err)
	}
	if err := m.Split(" not the same ", " key:b ", issueAt); err != nil || m.InForce() || m.SplitBy != "key:b" || m.SplitReason != "not the same" {
		t.Fatalf("split = %+v %v", m, err)
	}
	if err := m.Split("again", "key:b", issueAt); !errors.Is(err, domain.ErrMergeEnded) {
		t.Errorf("split twice: %v", err)
	}
}

// A new case founds its issue: the case's id, its opener, its CVE.
func TestIssueOfCase(t *testing.T) {
	issue, _ := domain.CVEIssue("CVE-2026-0001")
	c, err := domain.OpenCase("case-9", issue, domain.CaseOpening{How: domain.OpenedByPerson, By: "key:a", At: issueAt, Note: "a report"}, "", domain.Observation{})
	if err != nil {
		t.Fatal(err)
	}
	i := domain.IssueOfCase(c)
	if i.ID != "case-9" || i.CreatedBy != "key:a" || !i.CreatedAt.Equal(issueAt) || len(i.Identifiers) != 1 ||
		i.Identifiers[0].Key != "CVE-2026-0001" || !i.Identifiers[0].Founding {
		t.Fatalf("issue = %+v", i)
	}
}
