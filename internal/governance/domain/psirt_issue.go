package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
)

// The Security Issue (EDR-PSIRT-02 D11, D12; step I9 part 1).
//
// An issue has an id of its own. A CVE id or a vendor advisory id is an IDENTIFIER of it, kept
// with the source that stated it and the person who joined it. The issue lives in Governance
// only (owner's choice, 2026-12-08): a Knowledge card stays one per CVE, and an issue with no
// CVE has no card until a CVE joins it.
//
// Every join is a person's act, also when a source states the link: the statement is evidence
// and raises a proposed join that a person approves. Merge and split are both possible and both
// recorded with who, when and why. Nothing is ever erased: a split ends a row and keeps it.

// IssueID is the opaque identity of a Security Issue.
type IssueID string

// The kinds of identifier an issue can hold. A customer report (step I9 part 2, D15) joins by
// being filed, never by a join request.
const (
	IdentifierCVE      = "cve"
	IdentifierAdvisory = "advisory"
	IdentifierReport   = "report"
)

// IdentifierSourceReport is the source of a report identifier: the report itself, as filed.
const IdentifierSourceReport = "report"

// IdentifierSourceCase is the source of a founding CVE: the CVE a case was opened on.
const IdentifierSourceCase = "case"

// IssueIdentifier is one identifier of an issue, with who stated it, who joined it and why.
// EndedAt is set by a split: the row stays, and says the identifier is no longer the issue's.
type IssueIdentifier struct {
	Seq       int64 // the store's id; 0 until stored
	Kind      string
	Key       string
	Source    string // who stated the identifier: "case", "person", or a source key such as "redhat"
	Statement string // what the source said, e.g. "RHSA-2026:0001 names CVE-2026-0001"
	Founding  bool   // the identifier the issue was created with; not a join, never split
	JoinedBy  string
	JoinedAt  time.Time
	Reason    string

	EndedBy     string
	EndedAt     time.Time
	EndedReason string
}

// InForce reports whether the identifier is still the issue's.
func (i IssueIdentifier) InForce() bool { return i.EndedAt.IsZero() }

// Issue is a Security Issue with every identifier it ever held, in the order they were joined.
type Issue struct {
	ID          IssueID
	CreatedBy   string
	CreatedAt   time.Time
	Identifiers []IssueIdentifier
}

// IssueMerge records that Absorbed is the same issue as Survivor. Nothing is moved: the absorbed
// issue keeps its identifiers and its case, and a read follows the merge. A split ends it.
type IssueMerge struct {
	ID       int64
	Survivor IssueID
	Absorbed IssueID
	By       string
	At       time.Time
	Reason   string

	SplitBy     string
	SplitAt     time.Time
	SplitReason string
}

// InForce reports whether the merge still holds.
func (m IssueMerge) InForce() bool { return m.SplitAt.IsZero() }

// Errors of the issue rules.
var (
	ErrIssueInvalid = errors.New("governance: invalid issue request")
	// ErrIdentifierHeld: the identifier is already in force on the issue.
	ErrIdentifierHeld = errors.New("governance: the issue already holds this identifier")
	// ErrIdentifierFounding: the founding identifier was never joined, so it cannot be split.
	ErrIdentifierFounding = errors.New("governance: the founding identifier of an issue cannot be split")
	// ErrIdentifierEnded: the identifier was split already.
	ErrIdentifierEnded = errors.New("governance: the identifier is no longer the issue's")
	// ErrIdentifierUnknown: the issue never held the identifier named.
	ErrIdentifierUnknown = errors.New("governance: the issue has no such identifier")
	// ErrMergeEnded: the merge was split already.
	ErrMergeEnded = errors.New("governance: the merge was split already")
)

func invalidIssue(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrIssueInvalid, fmt.Sprintf(format, args...))
}

// NormalizeIdentifier checks one identifier and returns its canonical key: a CVE in its
// canonical spelling, an advisory id trimmed (its source names it, its spelling is the source's).
func NormalizeIdentifier(kind, key string) (string, error) {
	key = strings.TrimSpace(key)
	switch kind {
	case IdentifierCVE:
		id, err := value.NewCVEID(key)
		if err != nil {
			return "", invalidIssue("%q is not a CVE id", key)
		}
		return id.String(), nil
	case IdentifierAdvisory, IdentifierReport:
		if key == "" {
			return "", invalidIssue("an %s identifier needs its id", kind)
		}
		return key, nil
	}
	return "", invalidIssue("an identifier is a cve, an advisory or a report, not %q", kind)
}

// NewIssueFromCVE creates the issue a case is opened on: the CVE is its founding identifier.
func NewIssueFromCVE(id IssueID, cve, by string, at time.Time) (Issue, error) {
	by = strings.TrimSpace(by)
	if strings.TrimSpace(string(id)) == "" || by == "" || at.IsZero() {
		return Issue{}, invalidIssue("an issue needs an id, an actor and a time")
	}
	key, err := NormalizeIdentifier(IdentifierCVE, cve)
	if err != nil {
		return Issue{}, err
	}
	return foundedOn(id, key, by, at), nil
}

// NewIssueFromReport creates the issue a new report founds: the report is its founding
// identifier, and the issue has no CVE until one is joined.
func NewIssueFromReport(id IssueID, r Report) (Issue, error) {
	if strings.TrimSpace(string(id)) == "" || strings.TrimSpace(string(r.ID)) == "" || r.FiledBy == "" || r.FiledAt.IsZero() {
		return Issue{}, invalidIssue("an issue needs an id, a report, an actor and a time")
	}
	at := r.FiledAt.UTC()
	return Issue{ID: id, CreatedBy: r.FiledBy, CreatedAt: at, Identifiers: []IssueIdentifier{{
		Kind: IdentifierReport, Key: string(r.ID), Source: IdentifierSourceReport, Statement: r.Title,
		Founding: true, JoinedBy: r.FiledBy, JoinedAt: at,
	}}}, nil
}

// Founding is the identifier the issue was created with.
func (i Issue) Founding() IssueIdentifier {
	for _, id := range i.Identifiers {
		if id.Founding {
			return id
		}
	}
	return IssueIdentifier{}
}

// IssueOfCase is the issue a new case founds: the case's own id as the issue's, its opener, and
// its CVE as the founding identifier. The case's own rules have checked all three.
func IssueOfCase(c Case) Issue {
	return foundedOn(IssueID(c.ID), c.Issue.Key, c.Opening.By, c.Opening.At)
}

func foundedOn(id IssueID, cve, by string, at time.Time) Issue {
	at = at.UTC()
	return Issue{ID: id, CreatedBy: by, CreatedAt: at, Identifiers: []IssueIdentifier{{
		Kind: IdentifierCVE, Key: cve, Source: IdentifierSourceCase, Statement: "the CVE the case was opened on",
		Founding: true, JoinedBy: by, JoinedAt: at,
	}}}
}

// JoinInput is a person's join of one identifier into an issue.
type JoinInput struct {
	Kind      string
	Key       string
	Source    string // who stated it; "person" when the person states it themselves
	Statement string // what the source said, shown beside the identifier
	Reason    string // why the person joined it; required
}

// Join adds an identifier to the issue as a person's act. Whether another issue holds it is the
// store's to refuse: an identifier is in force on one issue at a time, and joining it from there
// is a merge of the two issues.
func (i *Issue) Join(in JoinInput, actor string, at time.Time) (IssueIdentifier, error) {
	actor, reason := strings.TrimSpace(actor), strings.TrimSpace(in.Reason)
	source := strings.TrimSpace(in.Source)
	switch {
	case actor == "" || at.IsZero():
		return IssueIdentifier{}, invalidIssue("a join needs an actor and a time")
	case reason == "":
		return IssueIdentifier{}, invalidIssue("a join says why")
	case source == "":
		return IssueIdentifier{}, invalidIssue("a join names who stated the identifier")
	}
	if in.Kind == IdentifierReport {
		return IssueIdentifier{}, invalidIssue("a report joins an issue by being filed")
	}
	return i.join(in, source, reason, actor, at)
}

// JoinReport adds a filed report to the issue: the person filing it decided, after seeing the
// possible duplicates, that it belongs here (D15).
func (i *Issue) JoinReport(report ReportID, title, reason, actor string, at time.Time) (IssueIdentifier, error) {
	actor, reason = strings.TrimSpace(actor), strings.TrimSpace(reason)
	switch {
	case actor == "" || at.IsZero():
		return IssueIdentifier{}, invalidIssue("a join needs an actor and a time")
	case reason == "":
		return IssueIdentifier{}, invalidIssue("a join says why")
	}
	return i.join(JoinInput{Kind: IdentifierReport, Key: string(report), Statement: title}, IdentifierSourceReport, reason, actor, at)
}

func (i *Issue) join(in JoinInput, source, reason, actor string, at time.Time) (IssueIdentifier, error) {
	key, err := NormalizeIdentifier(in.Kind, in.Key)
	if err != nil {
		return IssueIdentifier{}, err
	}
	for _, have := range i.Identifiers {
		if have.InForce() && have.Kind == in.Kind && have.Key == key {
			return IssueIdentifier{}, ErrIdentifierHeld
		}
	}
	id := IssueIdentifier{
		Kind: in.Kind, Key: key, Source: source, Statement: strings.TrimSpace(in.Statement),
		JoinedBy: actor, JoinedAt: at.UTC(), Reason: reason,
	}
	i.Identifiers = append(i.Identifiers, id)
	return id, nil
}

// Split ends a joined identifier: it is no longer the issue's, and the row stays as the record
// of the join and of its undoing. The founding identifier was never joined and is never split.
func (i *Issue) Split(seq int64, reason, actor string, at time.Time) (IssueIdentifier, error) {
	actor, reason = strings.TrimSpace(actor), strings.TrimSpace(reason)
	if actor == "" || at.IsZero() || reason == "" {
		return IssueIdentifier{}, invalidIssue("a split needs an actor, a time and a reason")
	}
	for n := range i.Identifiers {
		id := &i.Identifiers[n]
		if id.Seq != seq {
			continue
		}
		switch {
		case id.Founding:
			return IssueIdentifier{}, ErrIdentifierFounding
		case !id.InForce():
			return IssueIdentifier{}, ErrIdentifierEnded
		}
		id.EndedBy, id.EndedAt, id.EndedReason = actor, at.UTC(), reason
		return *id, nil
	}
	return IssueIdentifier{}, ErrIdentifierUnknown
}

// CVEs lists the CVE identifiers in force, in the order they were joined.
func (i Issue) CVEs() []string {
	var out []string
	for _, id := range i.Identifiers {
		if id.InForce() && id.Kind == IdentifierCVE {
			out = append(out, id.Key)
		}
	}
	return out
}

// NewMerge records that absorbed is the same issue as survivor, as a person's act. Whether
// either is already absorbed elsewhere, or the two are already one, is the store's to refuse.
func NewMerge(survivor, absorbed IssueID, reason, actor string, at time.Time) (IssueMerge, error) {
	actor, reason = strings.TrimSpace(actor), strings.TrimSpace(reason)
	switch {
	case strings.TrimSpace(string(survivor)) == "" || strings.TrimSpace(string(absorbed)) == "":
		return IssueMerge{}, invalidIssue("a merge names both issues")
	case survivor == absorbed:
		return IssueMerge{}, invalidIssue("an issue cannot be merged into itself")
	case actor == "" || at.IsZero() || reason == "":
		return IssueMerge{}, invalidIssue("a merge needs an actor, a time and a reason")
	}
	return IssueMerge{Survivor: survivor, Absorbed: absorbed, By: actor, At: at.UTC(), Reason: reason}, nil
}

// Split ends the merge: both issues are as they were before it.
func (m *IssueMerge) Split(reason, actor string, at time.Time) error {
	actor, reason = strings.TrimSpace(actor), strings.TrimSpace(reason)
	if actor == "" || at.IsZero() || reason == "" {
		return invalidIssue("a split needs an actor, a time and a reason")
	}
	if !m.InForce() {
		return ErrMergeEnded
	}
	m.SplitBy, m.SplitAt, m.SplitReason = actor, at.UTC(), reason
	return nil
}
