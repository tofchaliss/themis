package domain

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// The rule that opens a PSIRT case without a person (EDR-PSIRT-02 D13, step I5 part 2).
//
// The rule is configuration the owner sets, and it is off until a person switches it on. It
// opens a case only for a match the engine confirmed, on one of two independent triggers: the
// severity is Critical or High, or the CVE is known exploited. It acts on what happens after it
// was switched on: a new match, a CVE becoming known exploited, a severity rising to High. It
// never sweeps what was already there, and it never closes or downgrades a case.

// CaseRule is the rule as a person sets it.
type CaseRule struct {
	Enabled          bool
	OnSeverity       bool // the severity is Critical or High
	OnKnownExploited bool // the CVE is known exploited, whatever the score
}

// Acts reports whether the rule can open a case at all.
func (r CaseRule) Acts() bool { return r.Enabled && (r.OnSeverity || r.OnKnownExploited) }

// CaseRuleVersion is one setting of the rule. Settings are appended, never edited: the newest
// one is in force, and a case a rule opened names the version that opened it.
type CaseRuleVersion struct {
	Version int
	Rule    CaseRule
	SetBy   string
	SetAt   time.Time
	Note    string
}

// Name is how a case records the rule that opened it.
func (v CaseRuleVersion) Name() string { return fmt.Sprintf("case-rule v%d", v.Version) }

// NewCaseRuleVersion checks a setting a person asks for. A rule that is on names at least one
// trigger: "on, and nothing triggers it" would read as working and do nothing.
func NewCaseRuleVersion(rule CaseRule, setBy, note string, at time.Time) (CaseRuleVersion, error) {
	setBy = strings.TrimSpace(setBy)
	switch {
	case setBy == "" || at.IsZero():
		return CaseRuleVersion{}, invalidCase("setting the case rule needs an actor and a time")
	case rule.Enabled && !rule.OnSeverity && !rule.OnKnownExploited:
		return CaseRuleVersion{}, invalidCase("a rule that is on names at least one trigger: severity or known exploited")
	}
	return CaseRuleVersion{Rule: rule, SetBy: setBy, SetAt: at.UTC(), Note: strings.TrimSpace(note)}, nil
}

// The kinds of a case signal: something that happened to a CVE that a case, or the rule, may
// have to look at.
const (
	CaseSignalMatch          = "match"           // the engine recorded a new match
	CaseSignalKnownExploited = "known_exploited" // the known-exploited flag changed
	CaseSignalSeverity       = "severity"        // the severity bucket changed
)

// The outcomes a signal is settled with.
const (
	CaseSignalOpened    = "opened"    // the rule opened a case
	CaseSignalRefreshed = "refreshed" // an open case was brought in line
	CaseSignalReopened  = "reopened"  // a closed case was reopened on a new exposure
	CaseSignalNoted     = "noted"     // shown on a closed case, which stays closed
	CaseSignalNone      = "none"      // nothing to do, with the reason
)

// CaseSignal is one recorded signal. From and To are the value before and after for a change
// ("false" / "true", or a severity bucket); a match has neither.
type CaseSignal struct {
	ID        int64
	CVE       string
	FindingID FindingID
	Kind      string
	From, To  string
	NotedAt   time.Time
}

// Describe is the line a case's history shows for the signal.
func (s CaseSignal) Describe() string {
	switch s.Kind {
	case CaseSignalKnownExploited:
		return "known exploited"
	case CaseSignalSeverity:
		return "severity"
	default:
		return "new match"
	}
}

// CaseRuleFinding is what the rule reads about one Finding of the CVE.
type CaseRuleFinding struct {
	FindingID FindingID
	ReleaseID string
	Stage     Stage
	// BaseScore is the score priority and the deadline read (0-100): the owner-set one when a
	// person set it, else the original. OwnerSet says which.
	BaseScore      int
	OwnerSet       bool
	KnownExploited bool
	// Components are the live (not retired) matched components.
	Components []MatchedComponent
}

// Confirmed reports whether the Finding holds a match the engine confirmed: the Finding is
// live, and one of its components is open, carries the flaw (or nothing says it does not), and
// the engine did not answer "cannot tell" about its version. A component with no recorded
// answer counts: a gap in the record must never hide a live vulnerability.
func (f CaseRuleFinding) Confirmed() bool {
	if f.Stage == StageResolved || f.Stage == StageArchived {
		return false
	}
	for _, c := range f.Components {
		if !c.VerdictIsOpen() || !c.ActsAsCarrier() {
			continue
		}
		if st := VersionStatusOf(c.VerdictState, c.VerdictReasonCode); st == VersionAffected || st == VersionUnknown {
			return true
		}
	}
	return false
}

// Severity is the bucket of the score the rule reads; "" when there is no score.
func (f CaseRuleFinding) Severity() string { return SLABucketOf(f.BaseScore) }

// severityTriggers reports whether a bucket is one the severity trigger acts on.
func severityTriggers(bucket string) bool {
	return bucket == SLABucketCritical || bucket == SLABucketHigh
}

// CaseRuleVerdict is the rule's answer to one signal: open a case with this recorded trigger,
// or do nothing for this reason.
type CaseRuleVerdict struct {
	Open      bool
	Trigger   string
	Value     string
	ReadFrom  string
	FindingID FindingID
	Reason    string
}

func noCase(reason string) CaseRuleVerdict { return CaseRuleVerdict{Reason: reason} }

// JudgeCaseRule decides whether a signal opens a case for a CVE that has none. findings are
// every Finding of that CVE. A change opens a case only when it is a rise: the flag becoming
// true, the bucket entering High or Critical. A new match is itself the thing that happened,
// so it opens on what holds for it at that moment. Known exploited is read for the CVE: one
// Finding saying so says it for all, because a Finding opened after the last enrichment has
// not been told yet.
func JudgeCaseRule(rule CaseRule, sig CaseSignal, findings []CaseRuleFinding) CaseRuleVerdict {
	if !rule.Acts() {
		return noCase("the case rule is off")
	}
	exploited := false
	var confirmed []CaseRuleFinding
	for _, f := range findings {
		exploited = exploited || f.KnownExploited
		if f.Confirmed() && (sig.Kind != CaseSignalMatch || f.FindingID == sig.FindingID) {
			confirmed = append(confirmed, f)
		}
	}
	if len(confirmed) == 0 {
		return noCase("no match the engine confirmed")
	}
	// The Finding the trigger is read from: the highest score first, then the id, so the same
	// facts always name the same Finding.
	sort.SliceStable(confirmed, func(i, j int) bool {
		if confirmed[i].BaseScore != confirmed[j].BaseScore {
			return confirmed[i].BaseScore > confirmed[j].BaseScore
		}
		return confirmed[i].FindingID < confirmed[j].FindingID
	})
	top := confirmed[0]
	byExploit := CaseRuleVerdict{
		Open: true, Trigger: TriggerKnownExploited, Value: "known exploited", FindingID: top.FindingID,
		ReadFrom: "the exploit signals Knowledge reconciled for this CVE",
	}
	bySeverity := CaseRuleVerdict{
		Open: true, Trigger: TriggerSeverity, Value: fmt.Sprintf("%s (score %d)", top.Severity(), top.BaseScore), FindingID: top.FindingID,
		ReadFrom: "the original score of finding " + string(top.FindingID),
	}
	if top.OwnerSet {
		bySeverity.ReadFrom = "the owner-set severity of finding " + string(top.FindingID)
	}
	switch sig.Kind {
	case CaseSignalKnownExploited:
		switch {
		case !rule.OnKnownExploited:
			return noCase("the known-exploited trigger is off")
		case sig.To != "true" || sig.From == "true":
			return noCase("the CVE did not become known exploited")
		case !exploited:
			return noCase("the CVE is not known exploited now")
		}
		return byExploit
	case CaseSignalSeverity:
		switch {
		case !rule.OnSeverity:
			return noCase("the severity trigger is off")
		case !severityTriggers(sig.To) || severityTriggers(sig.From):
			return noCase("the severity did not rise to High or Critical")
		case !severityTriggers(top.Severity()):
			return noCase("no confirmed match reads High or Critical now")
		}
		return bySeverity
	case CaseSignalMatch:
		if rule.OnKnownExploited && exploited {
			return byExploit
		}
		if rule.OnSeverity && severityTriggers(top.Severity()) {
			return bySeverity
		}
		return noCase("no trigger holds for the new match")
	default:
		return noCase("not a signal the rule reads")
	}
}

// CaseEventSignal is the history line of a signal shown on a case: a later change never closes
// or downgrades a case, it is shown on it (D13).
const CaseEventSignal = "signal_changed"

// NoteSignal shows a signal on the case, whatever its state. It changes nothing else.
func (c *Case) NoteSignal(sig CaseSignal, actor string, at time.Time) error {
	actor = strings.TrimSpace(actor)
	if actor == "" || at.IsZero() {
		return invalidCase("a change to a case needs an actor and a time")
	}
	c.record(at, actor, CaseEventSignal, "", sig.From, sig.To, sig.Describe())
	return nil
}

// NewMatch reports the first engine match in a read of the sources that the case does not hold
// in force: the new exposure a closed case is reopened on (D14).
func (c Case) NewMatch(seen Observation) (SeenExposure, bool) {
	for _, s := range seen.Seen {
		if s.Evidence != EvidenceMatch || s.ProductID == "" || s.ReleaseID == "" || s.ComponentKey == "" {
			continue
		}
		cve := s.CVE
		if cve == "" {
			cve = c.Issue.Key
		}
		held := false
		if w := c.workstream(s.ProductID); w != nil {
			if i := exposureIndex(w.Exposures, s.ReleaseID, s.ComponentKey, cve); i >= 0 && w.Exposures[i].InForce() {
				held = true
			}
		}
		if !held {
			return s, true
		}
	}
	return SeenExposure{}, false
}
