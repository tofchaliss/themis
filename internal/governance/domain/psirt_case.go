package domain

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
)

// The PSIRT Case (EDR-PSIRT-02 D7, D13, D14; step I5).
//
// A Finding is one CVE on one release. A Case holds one ISSUE across products: who owns the
// investigation, where it stands, which products are associated and how far each is. Five
// things are kept apart, each with its own state and none a copy of another:
//
//	case lifecycle       where the investigation of the issue stands
//	product workstream   who handles it for one associated product, and how far
//	release exposure     which component of which release, on what evidence
//	Position             the decision on one Finding (unchanged, and not in this file)
//	triage state         whether a person has picked the item up
//
// A case links Findings and never holds a decision of its own about applicability: only a
// Position says a release is affected. A workstream is for an ASSOCIATED product and confirms
// nothing; its states are progress, never a decision.

// CaseID is the opaque identity of a case.
type CaseID string

// The kinds of thing a case is opened on: a CVE, or (step I9 part 2, D15) a customer report
// that founded an issue with no CVE.
const (
	IssueKindCVE    = "cve"
	IssueKindReport = "report"
)

// CaseIssue names the issue a case is about.
type CaseIssue struct {
	Kind string
	Key  string
}

// CVEIssue names the issue of one CVE, in its canonical spelling.
func CVEIssue(cve string) (CaseIssue, error) {
	id, err := value.NewCVEID(strings.TrimSpace(cve))
	if err != nil {
		return CaseIssue{}, fmt.Errorf("%w: %q", ErrCaseIssue, cve)
	}
	return CaseIssue{Kind: IssueKindCVE, Key: id.String()}, nil
}

// ReportIssue names the issue a report founded.
func ReportIssue(id ReportID) (CaseIssue, error) {
	key := strings.TrimSpace(string(id))
	if key == "" {
		return CaseIssue{}, invalidCase("a report issue needs the report's id")
	}
	return CaseIssue{Kind: IssueKindReport, Key: key}, nil
}

// FoundingCVE is the CVE the case was opened on; "" for a case opened on a report.
func (c Case) FoundingCVE() string {
	if c.Issue.Kind == IssueKindCVE {
		return c.Issue.Key
	}
	return ""
}

// CaseState is where the investigation of the issue stands.
type CaseState string

// The case lifecycle. A closed case can be reopened.
const (
	CaseIntake                  CaseState = "intake"
	CaseInvestigation           CaseState = "investigation"
	CaseAssessment              CaseState = "assessment"
	CaseRemediationCoordination CaseState = "remediation_coordination"
	CaseClosed                  CaseState = "closed"
)

// Open reports whether s is one of the four states of a case that is not closed.
func (s CaseState) Open() bool {
	switch s {
	case CaseIntake, CaseInvestigation, CaseAssessment, CaseRemediationCoordination:
		return true
	}
	return false
}

// WorkstreamState is how far the work for one associated product is. It is progress, never a
// decision: none of these stands in for a Finding's Position.
type WorkstreamState string

// The workstream states.
const (
	WorkstreamOpen              WorkstreamState = "open"
	WorkstreamAssessed          WorkstreamState = "assessed"
	WorkstreamRemediationLinked WorkstreamState = "remediation_linked"
	WorkstreamDone              WorkstreamState = "done"
)

// Valid reports whether s is a workstream state.
func (s WorkstreamState) Valid() bool {
	switch s {
	case WorkstreamOpen, WorkstreamAssessed, WorkstreamRemediationLinked, WorkstreamDone:
		return true
	}
	return false
}

// ExposureEvidence is how a release's component came into a case: the engine's own match, or
// one of the three candidate strengths of the PSIRT ladder (EDR-PSIRT-02 D4). A candidate is
// never a Finding, and an exposure without a Finding is not an affected release.
type ExposureEvidence string

// The evidence kinds. A person's report is a fifth kind and comes with step I9 (D15).
const (
	EvidenceMatch    ExposureEvidence = "match"    // the engine's own, version-aware match
	EvidenceIdentity ExposureEvidence = "identity" // the source names the same package
	EvidenceAlias    ExposureEvidence = "alias"    // a name a person confirmed
	EvidenceName     ExposureEvidence = "name"     // the names are alike and nothing more
)

// Valid reports whether e is an evidence kind.
func (e ExposureEvidence) Valid() bool {
	switch e {
	case EvidenceMatch, EvidenceIdentity, EvidenceAlias, EvidenceName:
		return true
	}
	return false
}

// VersionStatus is the engine's word about a version (EDR-PSIRT-02 D5, D8). It is a fact about
// software and never a decision.
type VersionStatus string

// The four values. Unknown is a candidate the engine has not judged.
const (
	VersionAffected    VersionStatus = "affected"
	VersionNotAffected VersionStatus = "not_affected"
	VersionCannotTell  VersionStatus = "cannot_tell"
	VersionUnknown     VersionStatus = "unknown"
)

// ParseVersionStatus reads a version status; anything else is unknown.
func ParseVersionStatus(s string) VersionStatus {
	switch v := VersionStatus(strings.TrimSpace(s)); v {
	case VersionAffected, VersionNotAffected, VersionCannotTell:
		return v
	}
	return VersionUnknown
}

// VersionStatusOf reads the engine's word from a mirrored occurrence verdict: its state and the
// closed reason code Knowledge states beside it (EDR-PSIRT-02 O8). The code decides where there
// is one. A row mirrored before the code existed has none: a cleared row is then not affected,
// because the clearance itself is that statement, and any other row is unknown. A status is
// never guessed from a missing reason.
func VersionStatusOf(verdictState, reasonCode string) VersionStatus {
	switch strings.TrimSpace(reasonCode) {
	case "in_range", "below_vendor_fix", "source_matched":
		return VersionAffected
	case "out_of_range", "vendor_fix_present":
		return VersionNotAffected
	case "version_unreadable", "no_range", "no_range_for_world":
		return VersionCannotTell
	}
	if verdictState == "cleared_vendor_fix" {
		return VersionNotAffected
	}
	return VersionUnknown
}

// CaseClosureReason is why a case was closed, from a closed set (D14).
type CaseClosureReason string

// The closure reasons.
const (
	ClosureNoExposureConfirmed  CaseClosureReason = "no_exposure_confirmed"  // the investigation found no product exposed
	ClosureAllNotAffected       CaseClosureReason = "all_not_affected"       // every release exposure was assessed as not affected
	ClosureRemediationInTickets CaseClosureReason = "remediation_in_tickets" // the remaining work is in the linked tickets
	ClosureDuplicate            CaseClosureReason = "duplicate"              // the same issue as another case, which stays
)

// Valid reports whether r is a closure reason.
func (r CaseClosureReason) Valid() bool {
	switch r {
	case ClosureNoExposureConfirmed, ClosureAllNotAffected, ClosureRemediationInTickets, ClosureDuplicate:
		return true
	}
	return false
}

// How a case was opened.
const (
	OpenedByPerson = "person"
	OpenedByRule   = "rule"
)

// What a case was opened on: what the issue was tied to at that moment.
const (
	OpenedOnMatch     = "match"     // at least one engine match
	OpenedOnCandidate = "candidate" // candidates only
	OpenedOnNothing   = "nothing"   // the issue had neither
	OpenedOnReport    = "report"    // a customer report (D15)
)

// The two triggers of the opening rule (D13).
const (
	TriggerSeverity       = "severity"
	TriggerKnownExploited = "known_exploited"
)

// CaseOpening records what opened a case (D13): who or which rule, on what, and when. For a
// rule it also records the trigger, the value it read and where it read it from. A later change
// to that value never closes or downgrades the case.
type CaseOpening struct {
	How  string // OpenedByPerson | OpenedByRule
	By   string // the actor: a person's key, or the rule's name
	At   time.Time
	On   string // OpenedOnMatch | OpenedOnCandidate | OpenedOnNothing
	Note string // what prompted it, in the person's words

	Rule     string // the rule that opened it; "" for a person
	Trigger  string // TriggerSeverity | TriggerKnownExploited
	Value    string // what the trigger read, e.g. "critical 9.8"
	ReadFrom string // where: the source of the score, the owner-set severity, or the listing
}

// CaseClosure records a close: the reason from the closed set, the evidence in the case
// owner's words, and for a duplicate the case that stays. Zero while the case is open.
type CaseClosure struct {
	Reason      CaseClosureReason
	Evidence    string
	DuplicateOf CaseID
	By          string
	At          time.Time
}

// Exposure is one component of one release in a case, with how it came in and what the engine
// says about its version. The Finding is optional: a candidate has none, and that is not a
// missing row. EndedAt is set when the tie or the match is no longer in force; nothing is
// deleted.
type Exposure struct {
	// CVE is the CVE of the issue the exposure came from: an issue can hold several (step I9),
	// and one component can be exposed to more than one of them, each with its own Finding.
	CVE           string
	ReleaseID     string
	ComponentKey  string // the component's purl, or "name:<name>" when the SBOM gives none
	ComponentName string
	ComponentPURL string
	Evidence      ExposureEvidence
	VersionStatus VersionStatus
	FindingID     FindingID
	AddedAt       time.Time
	EndedAt       time.Time

	// A report-sourced exposure (step I9 part 2, D15) has a reference of its own, unique in the
	// case, and the report it came from. Its outcome is recorded on it, never by rewriting it:
	// a correction or a completion is a replacement exposure, linked both ways.
	Ref            string
	Report         ReportID
	Outcome        ReportOutcome
	OutcomeBy      string
	OutcomeAt      time.Time
	OutcomeReason  string
	Replaces       string // the reference of the exposure this one corrected or completed
	ReplacedBy     string // the reference of the exposure that corrected or completed this one
	IdentitySource string // who says the component is this one, for a replacement

	// LinkedFrom is the case this exposure was linked in from by a consolidation (D14 rule 4);
	// empty when it was raised on this case.
	LinkedFrom CaseID
}

// InForce reports whether the exposure still stands.
func (e Exposure) InForce() bool { return e.EndedAt.IsZero() }

// Workstream is the work for one associated product: its owner, how far it is, the ticket the
// remediation lives in, and the release exposures of that product.
type Workstream struct {
	ProductID   string
	ProductName string
	Owner       string
	State       WorkstreamState
	Ticket      string
	AddedAt     time.Time
	Exposures   []Exposure
}

// DispositionCode classifies the account of a workstream that was not done at a close, from a
// closed, governed set (gate F2, the owner's choice of 2026-12-08). It is the only field of the
// account anything counts; the reason stays the case owner's words.
type DispositionCode string

// The disposition codes.
const (
	DispositionWorkInTickets        DispositionCode = "work_in_tickets"        // the remaining work is in the linked tickets
	DispositionOutOfSupport         DispositionCode = "out_of_support"         // the product or release is out of support
	DispositionExposureNotConfirmed DispositionCode = "exposure_not_confirmed" // the investigation did not confirm the exposure
	DispositionSupersededByRelease  DispositionCode = "superseded_by_release"  // a later release replaces the exposed one
	DispositionCoveredByPosition    DispositionCode = "covered_by_position"    // a decided Position covers it
	DispositionNoActionRequired     DispositionCode = "no_action_required"     // nothing needs doing
)

// DispositionCodes lists the set, in the order a person is offered it.
var DispositionCodes = []DispositionCode{
	DispositionWorkInTickets, DispositionOutOfSupport, DispositionExposureNotConfirmed,
	DispositionSupersededByRelease, DispositionCoveredByPosition, DispositionNoActionRequired,
}

// Valid reports whether d is a disposition code.
func (d DispositionCode) Valid() bool {
	for _, c := range DispositionCodes {
		if d == c {
			return true
		}
	}
	return false
}

// NeedsEvidence reports whether an account with this code must cite what it rests on (D14's
// "a disposition that cites nothing is allowed only where its code implies no evidence exists"):
// a ticket, a release or a Position exists to be named; an unsupported product, an exposure
// not confirmed and nothing to do are the absence of one.
func (d DispositionCode) NeedsEvidence() bool {
	return d == DispositionWorkInTickets || d == DispositionSupersededByRelease || d == DispositionCoveredByPosition
}

// WorkstreamDisposition is the case owner's recorded account of a workstream that was not done
// when the case closed (D14): a closure record, never the workstream's state. It is never
// edited: a correction is a new version, and reopening the case supersedes it and keeps it.
// Code is empty only on an account recorded before the codes existed.
type WorkstreamDisposition struct {
	ProductID    string
	Version      int
	Code         DispositionCode
	StateAtClose WorkstreamState
	Reason       string
	EvidenceRefs []string // what it rests on: a ticket, a Finding, a report
	Source       string   // who supplied the reason, when it was not the case owner
	RecordedBy   string
	RecordedAt   time.Time
	SupersededAt time.Time
}

// Current reports whether the disposition is the one in force.
func (d WorkstreamDisposition) Current() bool { return d.SupersededAt.IsZero() }

// The kinds of entry in a case's history.
const (
	CaseEventOpened              = "opened"
	CaseEventOwnerSet            = "owner_set"
	CaseEventStateMoved          = "state_moved"
	CaseEventWorkstreamAdded     = "workstream_added"
	CaseEventWorkstreamOwnerSet  = "workstream_owner_set"
	CaseEventWorkstreamMoved     = "workstream_state_moved"
	CaseEventTicketLinked        = "ticket_linked"
	CaseEventExposureAdded       = "exposure_added"
	CaseEventExposureEnded       = "exposure_ended"
	CaseEventExposureBack        = "exposure_back"
	CaseEventFindingLinked       = "finding_linked"
	CaseEventClosed              = "closed"
	CaseEventReopened            = "reopened"
	CaseEventDispositionRecorded = "disposition_recorded"
	CaseEventConsolidated        = "consolidated"         // on the survivor: a duplicate case was linked in
	CaseEventExposureLinked      = "exposure_linked"      // on the survivor: an exposure linked in from the duplicate
	CaseEventConsolidationUndone = "consolidation_undone" // on the survivor: a split ended what was linked in
)

// CaseEvent is one entry of a case's append-only history.
type CaseEvent struct {
	Seq       int
	At        time.Time
	Actor     string
	Kind      string
	ProductID string // the workstream the entry is about; "" for the case itself
	From      string
	To        string
	Note      string
	// Cause is why a reopening happened (a ReopenCause), set on the entry Reopen writes. It
	// rides with the entry only until the entry is stored and its event is written (F1); it is
	// not kept in the history table, where the note says the same in words.
	Cause ReopenCause
}

// ReopenCause is why a closed case was reopened, as the case-reopened event tells it (F1).
type ReopenCause string

// The causes of a reopening.
const (
	ReopenByPerson            ReopenCause = "person"               // a person reopened it, with their reason
	ReopenNewExposure         ReopenCause = "new_exposure"         // the engine matched an exposure the case did not hold
	ReopenReportAttached      ReopenCause = "report_attached"      // a report was filed on the closed case's issue
	ReopenConsolidationUndone ReopenCause = "consolidation_undone" // the merge behind its consolidation was split
)

// Case is the PSIRT Case: one per issue. Its fields are read freely; they are changed only
// through its methods, each of which records what it did in the history.
type Case struct {
	ID CaseID
	// IssueID is the Security Issue the case is about (step I9). Issue stays the CVE the case
	// was opened on.
	IssueID      IssueID
	Issue        CaseIssue
	State        CaseState
	Owner        string
	Opening      CaseOpening
	Closure      CaseClosure
	Workstreams  []Workstream
	Dispositions []WorkstreamDisposition
	History      []CaseEvent
	Version      int
}

// Errors of the case rules. An ErrCaseInvalid is a request that names nothing usable; the
// others are refusals of a change the case's state does not allow.
var (
	ErrCaseIssue   = errors.New("governance: a case needs a valid CVE id")
	ErrCaseInvalid = errors.New("governance: invalid case request")
	ErrCaseClosed  = errors.New("governance: the case is closed; reopen it first")
	ErrCaseOpen    = errors.New("governance: the case is not closed")
	// ErrCaseNoWorkstream: the case has no workstream for the product named.
	ErrCaseNoWorkstream = errors.New("governance: the case has no workstream for this product")
	// ErrWorkstreamNeedsTicket: remediation_linked says a ticket is linked, so one must be.
	ErrWorkstreamNeedsTicket = errors.New("governance: a workstream is remediation_linked only with a linked ticket")
)

func invalidCase(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrCaseInvalid, fmt.Sprintf(format, args...))
}

// SeenExposure is one exposure as a read of the sources found it: an engine match from
// Governance's own Findings, or a candidate from Knowledge's stored ties.
type SeenExposure struct {
	CVE           string // the CVE the read was for; "" is the CVE the case was opened on
	ProductID     string
	ProductName   string
	ReleaseID     string
	ComponentKey  string
	ComponentName string
	ComponentPURL string
	Evidence      ExposureEvidence
	VersionStatus VersionStatus
	FindingID     FindingID
}

// Observation is one read of what an issue is tied to. CandidatesRead is false when Knowledge
// could not be asked: the exposures a case knows from Knowledge only (those with no Finding) are
// then left exactly as they are, because "could not read" is never "no longer tied".
type Observation struct {
	Seen           []SeenExposure
	CandidatesRead bool
}

// OpenCase opens the case of an issue in state intake, with the exposures the issue has at
// that moment. An owner may be named later; a case a rule opened has none until a person takes
// it. A person who opens a case on an issue that is tied to nothing says what prompted it.
func OpenCase(id CaseID, issue CaseIssue, o CaseOpening, owner string, seen Observation) (Case, error) {
	o.By, o.Note, owner = strings.TrimSpace(o.By), strings.TrimSpace(o.Note), strings.TrimSpace(owner)
	switch {
	case strings.TrimSpace(string(id)) == "":
		return Case{}, invalidCase("a case needs an id")
	case (issue.Kind != IssueKindCVE && issue.Kind != IssueKindReport) || issue.Key == "":
		return Case{}, ErrCaseIssue
	case o.By == "" || o.At.IsZero():
		return Case{}, invalidCase("opening a case needs an actor and a time")
	case o.How != OpenedByPerson && o.How != OpenedByRule:
		return Case{}, invalidCase("a case is opened by a person or by a rule")
	case o.How == OpenedByRule && (o.Rule == "" || (o.Trigger != TriggerSeverity && o.Trigger != TriggerKnownExploited)):
		return Case{}, invalidCase("a rule that opens a case records its name and its trigger")
	}
	o.At = o.At.UTC()
	o.On = OpenedOnNothing
	for _, s := range seen.Seen {
		if s.Evidence == EvidenceMatch {
			o.On = OpenedOnMatch
			break
		}
		o.On = OpenedOnCandidate
	}
	if o.How == OpenedByRule && o.On != OpenedOnMatch {
		return Case{}, invalidCase("a rule opens a case only for a match of the engine")
	}
	if issue.Kind == IssueKindReport {
		if o.How != OpenedByPerson {
			return Case{}, invalidCase("a case on a report is opened by a person")
		}
		o.On = OpenedOnReport
	}
	if (o.On == OpenedOnNothing || o.On == OpenedOnReport) && o.Note == "" {
		return Case{}, invalidCase("the issue has no match and no candidate: say what prompted the case")
	}
	c := Case{ID: id, Issue: issue, State: CaseIntake, Owner: owner, Opening: o}
	c.record(o.At, o.By, CaseEventOpened, "", "", string(CaseIntake), o.Note)
	if owner != "" {
		c.record(o.At, o.By, CaseEventOwnerSet, "", "", owner, "")
	}
	c.observe(seen, o.By, o.At)
	return c, nil
}

func (c *Case) record(at time.Time, actor, kind, product, from, to, note string) {
	c.History = append(c.History, CaseEvent{
		Seq: len(c.History) + 1, At: at.UTC(), Actor: actor, Kind: kind, ProductID: product, From: from, To: to, Note: note,
	})
}

// change is the common guard of a change a person makes to an open case.
func (c *Case) change(actor string, at time.Time) (string, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" || at.IsZero() {
		return "", invalidCase("a change to a case needs an actor and a time")
	}
	if c.State == CaseClosed {
		return "", ErrCaseClosed
	}
	return actor, nil
}

// SetOwner names the person who owns the case.
func (c *Case) SetOwner(owner, actor string, at time.Time) error {
	actor, err := c.change(actor, at)
	if err != nil {
		return err
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return invalidCase("an owner must be named")
	}
	if owner == c.Owner {
		return nil
	}
	c.record(at, actor, CaseEventOwnerSet, "", c.Owner, owner, "")
	c.Owner = owner
	return nil
}

// Move takes the case to another of its four open states. Closing and reopening are acts of
// their own.
func (c *Case) Move(to CaseState, note, actor string, at time.Time) error {
	actor, err := c.change(actor, at)
	if err != nil {
		return err
	}
	if !to.Open() {
		return invalidCase("a case is moved to intake, investigation, assessment or remediation_coordination; closing is its own act")
	}
	if to == c.State {
		return nil
	}
	c.record(at, actor, CaseEventStateMoved, "", string(c.State), string(to), strings.TrimSpace(note))
	c.State = to
	return nil
}

// Observe brings the case's exposures in line with a read of the sources: a product seen for
// the first time gets a workstream, a new component of a release gets an exposure, an exposure
// that is no longer tied is ended, and one that is tied again is in force again. Nothing is
// deleted. It reports whether anything changed.
func (c *Case) Observe(seen Observation, actor string, at time.Time) (bool, error) {
	actor, err := c.change(actor, at)
	if err != nil {
		return false, err
	}
	before := len(c.History)
	changed := c.observe(seen, actor, at)
	return changed || len(c.History) != before, nil
}

func (c *Case) observe(seen Observation, actor string, at time.Time) bool {
	at = at.UTC()
	changed := false
	type key struct{ product, release, component, cve string }
	present := map[key]bool{}
	for _, s := range seen.Seen {
		if s.ProductID == "" || s.ReleaseID == "" || s.ComponentKey == "" || !s.Evidence.Valid() {
			continue // not an exposure a case can hold; the reader states what it could not place
		}
		if s.CVE == "" {
			s.CVE = c.Issue.Key
		}
		present[key{s.ProductID, s.ReleaseID, s.ComponentKey, s.CVE}] = true
		w := c.workstream(s.ProductID)
		if w == nil {
			c.Workstreams = append(c.Workstreams, Workstream{ProductID: s.ProductID, ProductName: s.ProductName, State: WorkstreamOpen, AddedAt: at})
			w = &c.Workstreams[len(c.Workstreams)-1]
			c.record(at, actor, CaseEventWorkstreamAdded, s.ProductID, "", string(WorkstreamOpen), s.ProductName)
		} else if s.ProductName != "" && w.ProductName != s.ProductName {
			w.ProductName, changed = s.ProductName, true
		}
		what := c.exposureNote(s.CVE, s.ReleaseID, s.ComponentKey)
		i := exposureIndex(w.Exposures, s.ReleaseID, s.ComponentKey, s.CVE)
		if i < 0 {
			w.Exposures = append(w.Exposures, Exposure{
				CVE: s.CVE, ReleaseID: s.ReleaseID, ComponentKey: s.ComponentKey, ComponentName: s.ComponentName, ComponentPURL: s.ComponentPURL,
				Evidence: s.Evidence, VersionStatus: s.VersionStatus, FindingID: s.FindingID, AddedAt: at,
			})
			c.record(at, actor, CaseEventExposureAdded, s.ProductID, "", string(s.Evidence), what)
			if s.FindingID != "" {
				c.record(at, actor, CaseEventFindingLinked, s.ProductID, "", string(s.FindingID), what)
			}
			continue
		}
		e := &w.Exposures[i]
		if !e.InForce() {
			e.EndedAt = time.Time{}
			c.record(at, actor, CaseEventExposureBack, s.ProductID, "", string(s.Evidence), what)
		}
		// A Finding, once linked, stays linked: optional means "not yet", never "no longer".
		if s.FindingID != "" && e.FindingID != s.FindingID {
			e.FindingID = s.FindingID
			c.record(at, actor, CaseEventFindingLinked, s.ProductID, "", string(s.FindingID), what)
		}
		if e.Evidence != s.Evidence || e.VersionStatus != s.VersionStatus || e.ComponentName != s.ComponentName || e.ComponentPURL != s.ComponentPURL {
			e.Evidence, e.VersionStatus, e.ComponentName, e.ComponentPURL = s.Evidence, s.VersionStatus, s.ComponentName, s.ComponentPURL
			changed = true
		}
	}
	for wi := range c.Workstreams {
		w := &c.Workstreams[wi]
		for ei := range w.Exposures {
			e := &w.Exposures[ei]
			// A report-sourced exposure is a person's statement: a read of the sources never ends it.
			if !e.InForce() || e.IsReport() || present[key{w.ProductID, e.ReleaseID, e.ComponentKey, e.CVE}] {
				continue
			}
			// An exposure with no Finding is known from Knowledge only. When Knowledge could not
			// be asked it is left as it is: "could not read" is never "no longer tied".
			if e.FindingID == "" && !seen.CandidatesRead {
				continue
			}
			e.EndedAt = at
			c.record(at, actor, CaseEventExposureEnded, w.ProductID, string(e.Evidence), "", c.exposureNote(e.CVE, e.ReleaseID, e.ComponentKey))
		}
	}
	c.confirmReports(seen.Seen, actor, at)
	c.sortExposures()
	return changed
}

func sortExposureList(list []Exposure) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].ReleaseID != list[j].ReleaseID {
			return list[i].ReleaseID < list[j].ReleaseID
		}
		if list[i].ComponentKey != list[j].ComponentKey {
			return list[i].ComponentKey < list[j].ComponentKey
		}
		if list[i].CVE != list[j].CVE {
			return list[i].CVE < list[j].CVE
		}
		return list[i].Ref < list[j].Ref
	})
}

func sortWorkstreams(list []Workstream) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].ProductName != list[j].ProductName {
			return list[i].ProductName < list[j].ProductName
		}
		return list[i].ProductID < list[j].ProductID
	})
}

func (c *Case) workstream(productID string) *Workstream {
	for i := range c.Workstreams {
		if c.Workstreams[i].ProductID == productID {
			return &c.Workstreams[i]
		}
	}
	return nil
}

// exposureNote names an exposure in the history: the release and the component, and the CVE
// when it is not the one the case was opened on, so a history written before an issue held a
// second CVE reads as it always did.
func (c *Case) exposureNote(cve, releaseID, componentKey string) string {
	what := releaseID + " " + componentKey
	if cve != "" && cve != c.Issue.Key {
		what += " (" + cve + ")"
	}
	return what
}

func exposureIndex(list []Exposure, releaseID, componentKey, cve string) int {
	for i := range list {
		if list[i].Ref == "" && list[i].ReleaseID == releaseID && list[i].ComponentKey == componentKey && list[i].CVE == cve {
			return i
		}
	}
	return -1
}

// WorkstreamChange is what a person changes on one workstream in one act. A nil field is left
// as it is.
type WorkstreamChange struct {
	Owner  *string
	State  *WorkstreamState
	Ticket *string
	Note   string
}

// ChangeWorkstream applies a person's change to the workstream of one product. Its states are
// progress and may go back. remediation_linked says a ticket is linked, so it needs one: the
// remediation lives in the ticket system and Themis only points at it.
func (c *Case) ChangeWorkstream(productID string, ch WorkstreamChange, actor string, at time.Time) error {
	actor, err := c.change(actor, at)
	if err != nil {
		return err
	}
	w := c.workstream(productID)
	if w == nil {
		return ErrCaseNoWorkstream
	}
	next := *w
	if ch.Owner != nil {
		next.Owner = strings.TrimSpace(*ch.Owner)
	}
	if ch.Ticket != nil {
		next.Ticket = strings.TrimSpace(*ch.Ticket)
	}
	if ch.State != nil {
		if !ch.State.Valid() {
			return invalidCase("a workstream is open, assessed, remediation_linked or done")
		}
		next.State = *ch.State
	}
	if next.State == WorkstreamRemediationLinked && next.Ticket == "" {
		return ErrWorkstreamNeedsTicket
	}
	note := strings.TrimSpace(ch.Note)
	if next.Owner != w.Owner {
		c.record(at, actor, CaseEventWorkstreamOwnerSet, productID, w.Owner, next.Owner, note)
	}
	if next.Ticket != w.Ticket {
		c.record(at, actor, CaseEventTicketLinked, productID, w.Ticket, next.Ticket, note)
	}
	if next.State != w.State {
		c.record(at, actor, CaseEventWorkstreamMoved, productID, string(w.State), string(next.State), note)
	}
	w.Owner, w.Ticket, w.State = next.Owner, next.Ticket, next.State
	return nil
}

// FindingDecision is what the closing guard reads about one linked Finding: whether it has a
// Position, and which.
type FindingDecision struct {
	Decided bool
	Stance  Stance
}

// DispositionInput is the case owner's account of one workstream that is not done at the close.
type DispositionInput struct {
	ProductID    string
	Code         DispositionCode
	Reason       string
	EvidenceRefs []string
	Source       string
}

// trimmed returns the input with its text trimmed and its empty references dropped.
func (d DispositionInput) trimmed() DispositionInput {
	d.ProductID, d.Reason, d.Source = strings.TrimSpace(d.ProductID), strings.TrimSpace(d.Reason), strings.TrimSpace(d.Source)
	d.Code = DispositionCode(strings.TrimSpace(string(d.Code)))
	var refs []string
	for _, r := range d.EvidenceRefs {
		if r = strings.TrimSpace(r); r != "" {
			refs = append(refs, r)
		}
	}
	d.EvidenceRefs = refs
	return d
}

// check refuses an account with no code from the set, or with nothing cited when its code
// needs evidence.
func (d DispositionInput) check() error {
	switch {
	case !d.Code.Valid():
		return invalidCase("the account of the workstream of product %q needs a code: %s", d.ProductID, codeList())
	case d.Code.NeedsEvidence() && len(d.EvidenceRefs) == 0:
		return invalidCase("the account of the workstream of product %q is %s: it must cite what it rests on", d.ProductID, d.Code)
	}
	return nil
}

func codeList() string {
	names := make([]string, len(DispositionCodes))
	for i, c := range DispositionCodes {
		names[i] = string(c)
	}
	return strings.Join(names, ", ")
}

// CaseCloseInput is a close as the case owner asks for it.
type CaseCloseInput struct {
	Reason       CaseClosureReason
	Evidence     string
	DuplicateOf  CaseID
	Dispositions []DispositionInput
	Actor        string
	At           time.Time
}

// CaseCloseRefusal is the closing guard saying no (D14), with everything that stands in the
// way at once: the linked Findings nobody has decided, the products with an affected Finding
// and no ticket, and the workstreams that are neither done nor accounted for.
type CaseCloseRefusal struct {
	NoOwner     bool
	Undecided   []FindingID
	NoTicket    []string // product ids
	Unaccounted []string // product ids
}

func (r *CaseCloseRefusal) Error() string {
	var parts []string
	if r.NoOwner {
		parts = append(parts, "the case has no owner, and closing is a named person's act")
	}
	if n := len(r.Undecided); n > 0 {
		parts = append(parts, fmt.Sprintf("%d linked finding(s) have no decision", n))
	}
	if n := len(r.NoTicket); n > 0 {
		parts = append(parts, fmt.Sprintf("%d product(s) have an affected finding and no linked ticket", n))
	}
	if n := len(r.Unaccounted); n > 0 {
		parts = append(parts, fmt.Sprintf("%d workstream(s) are not done and not accounted for", n))
	}
	return "governance: the case cannot be closed: " + strings.Join(parts, "; ")
}

// Close closes the case. The request must carry a reason from the closed set and its evidence;
// a duplicate names the case that stays. The guard then refuses while a linked Finding has no
// decision, a product with a Finding decided affected has no ticket linked, or a workstream
// that is not done has no recorded account. Open tickets do not block. A workstream need not be
// done: it must be accounted for, and the record keeps "we finished" apart from "we stopped".
func (c *Case) Close(in CaseCloseInput, decisions map[FindingID]FindingDecision) error {
	actor, err := c.change(in.Actor, in.At)
	if err != nil {
		return err
	}
	evidence := strings.TrimSpace(in.Evidence)
	switch {
	case !in.Reason.Valid():
		return invalidCase("a close needs a reason: no_exposure_confirmed, all_not_affected, remediation_in_tickets or duplicate")
	case evidence == "":
		return invalidCase("a close needs its evidence, in the case owner's words")
	case in.Reason == ClosureDuplicate && (in.DuplicateOf == "" || in.DuplicateOf == c.ID):
		return invalidCase("a duplicate names the other case, the one that stays")
	case in.Reason != ClosureDuplicate && in.DuplicateOf != "":
		return invalidCase("only a duplicate names another case")
	}
	given := map[string]DispositionInput{}
	for _, d := range in.Dispositions {
		d = d.trimmed()
		w := c.workstream(d.ProductID)
		switch {
		case w == nil:
			return fmt.Errorf("%w: %q", ErrCaseNoWorkstream, d.ProductID)
		case w.State == WorkstreamDone:
			return invalidCase("the workstream of product %q is done: it needs no account", d.ProductID)
		case d.Reason == "":
			return invalidCase("the account of the workstream of product %q needs a reason", d.ProductID)
		}
		if err := d.check(); err != nil {
			return err
		}
		given[d.ProductID] = d
	}

	refusal := &CaseCloseRefusal{NoOwner: c.Owner == ""}
	for _, w := range c.Workstreams {
		needsTicket := false
		for _, e := range w.Exposures {
			if !e.InForce() || e.FindingID == "" {
				continue
			}
			d := decisions[e.FindingID]
			if !d.Decided {
				refusal.Undecided = append(refusal.Undecided, e.FindingID)
				continue
			}
			needsTicket = needsTicket || d.Stance == StanceAffected
		}
		if needsTicket && w.Ticket == "" {
			refusal.NoTicket = append(refusal.NoTicket, w.ProductID)
		}
		if _, ok := given[w.ProductID]; w.State != WorkstreamDone && !ok {
			refusal.Unaccounted = append(refusal.Unaccounted, w.ProductID)
		}
	}
	refusal.Undecided = dedupeFindingIDs(refusal.Undecided)
	if refusal.NoOwner || len(refusal.Undecided)+len(refusal.NoTicket)+len(refusal.Unaccounted) > 0 {
		return refusal
	}

	at := in.At.UTC()
	for _, w := range c.Workstreams {
		if d, ok := given[w.ProductID]; ok {
			c.dispose(w, d, actor, at)
		}
	}
	c.record(at, actor, CaseEventClosed, "", string(c.State), string(CaseClosed), string(in.Reason)+": "+evidence)
	c.State = CaseClosed
	c.Closure = CaseClosure{Reason: in.Reason, Evidence: evidence, DuplicateOf: in.DuplicateOf, By: actor, At: at}
	return nil
}

// dispose appends the next version of a workstream's disposition and supersedes the one in
// force.
func (c *Case) dispose(w Workstream, in DispositionInput, actor string, at time.Time) {
	version := 1
	for i := range c.Dispositions {
		d := &c.Dispositions[i]
		if d.ProductID != w.ProductID {
			continue
		}
		version = max(version, d.Version+1)
		if d.Current() {
			d.SupersededAt = at
		}
	}
	c.Dispositions = append(c.Dispositions, WorkstreamDisposition{
		ProductID: w.ProductID, Version: version, Code: in.Code, StateAtClose: w.State, Reason: in.Reason, EvidenceRefs: in.EvidenceRefs,
		Source: in.Source, RecordedBy: actor, RecordedAt: at,
	})
	c.record(at, actor, CaseEventDispositionRecorded, w.ProductID, "", string(in.Code), in.Reason)
}

// CorrectDisposition records a new version of the account of one workstream on a CLOSED case.
// The version before it stays readable: a disposition is never edited.
func (c *Case) CorrectDisposition(in DispositionInput, actor string, at time.Time) error {
	actor = strings.TrimSpace(actor)
	if actor == "" || at.IsZero() {
		return invalidCase("a change to a case needs an actor and a time")
	}
	if c.State != CaseClosed {
		return ErrCaseOpen
	}
	w := c.workstream(strings.TrimSpace(in.ProductID))
	if w == nil {
		return ErrCaseNoWorkstream
	}
	in = in.trimmed()
	if in.Reason == "" {
		return invalidCase("the account of a workstream needs a reason")
	}
	if w.State == WorkstreamDone {
		return invalidCase("the workstream of product %q is done: it needs no account", w.ProductID)
	}
	if err := in.check(); err != nil {
		return err
	}
	c.dispose(*w, in, actor, at.UTC())
	return nil
}

// Reopen reopens a closed case on a person's word; see ReopenFor.
func (c *Case) Reopen(reason, actor string, at time.Time) error {
	return c.ReopenFor(ReopenByPerson, reason, actor, at)
}

// ReopenFor reopens a closed case on new evidence or a new exposure, saying why. It reopens the
// question, not the record: the closure and the dispositions stay as history, the dispositions
// in force are marked superseded, and every workstream is where it was. The case returns to
// investigation.
func (c *Case) ReopenFor(cause ReopenCause, reason, actor string, at time.Time) error {
	actor, reason = strings.TrimSpace(actor), strings.TrimSpace(reason)
	if actor == "" || at.IsZero() {
		return invalidCase("a change to a case needs an actor and a time")
	}
	if c.State != CaseClosed {
		return ErrCaseOpen
	}
	if reason == "" {
		return invalidCase("reopening a case needs a reason: the new evidence or the new exposure")
	}
	at = at.UTC()
	for i := range c.Dispositions {
		if c.Dispositions[i].Current() {
			c.Dispositions[i].SupersededAt = at
		}
	}
	c.record(at, actor, CaseEventReopened, "", string(CaseClosed), string(CaseInvestigation), reason)
	c.History[len(c.History)-1].Cause = cause
	c.State, c.Closure = CaseInvestigation, CaseClosure{}
	return nil
}

// LinkedFindings lists the Findings the case's exposures in force link, each once.
func (c Case) LinkedFindings() []FindingID {
	var out []FindingID
	for _, w := range c.Workstreams {
		for _, e := range w.Exposures {
			if e.InForce() && e.FindingID != "" {
				out = append(out, e.FindingID)
			}
		}
	}
	return dedupeFindingIDs(out)
}

func dedupeFindingIDs(ids []FindingID) []FindingID {
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := ids[:0]
	for i, id := range ids {
		if i == 0 || id != ids[i-1] {
			out = append(out, id)
		}
	}
	return out
}

// TriageState is whether a person has picked an item of the investigation queue up. It is its
// own state: it says nothing about the case, the workstreams or any decision.
type TriageState string

// The triage states. An issue nobody has touched is awaiting triage.
const (
	TriageAwaiting           TriageState = "awaiting_triage"
	TriageUnderInvestigation TriageState = "under_investigation"
	TriageTriaged            TriageState = "triaged"
)

// Valid reports whether s is a triage state.
func (s TriageState) Valid() bool {
	switch s {
	case TriageAwaiting, TriageUnderInvestigation, TriageTriaged:
		return true
	}
	return false
}

// Triage is the triage state of one issue as a person set it.
type Triage struct {
	Issue CaseIssue
	State TriageState
	By    string
	At    time.Time
	Note  string
}

// NewTriage records a person's triage state for an issue.
func NewTriage(issue CaseIssue, state TriageState, note, actor string, at time.Time) (Triage, error) {
	actor = strings.TrimSpace(actor)
	switch {
	case issue.Kind != IssueKindCVE || issue.Key == "":
		return Triage{}, ErrCaseIssue
	case !state.Valid():
		return Triage{}, invalidCase("a triage state is awaiting_triage, under_investigation or triaged")
	case actor == "" || at.IsZero():
		return Triage{}, invalidCase("a triage state needs an actor and a time")
	}
	return Triage{Issue: issue, State: state, By: actor, At: at.UTC(), Note: strings.TrimSpace(note)}, nil
}
