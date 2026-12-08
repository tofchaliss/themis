package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// A customer report (EDR-PSIRT-02 D15, F3; step I9 part 2).
//
// A report is a source record of its own: what a person was told, kept verbatim with who filed
// it. It joins a Security Issue as an identifier of kind "report", never by itself: the person
// filing it decides whether it is a new issue or belongs to an existing one, after Themis showed
// the possible duplicates.
//
// What the reporter named is placed by two rules, and nothing is ever rejected:
//
//  1. a release yields its product through the Registry's own graph (resolving, not inventing);
//  2. nothing is manufactured upward from a name: a component name implies no release, a release
//     implies no component. What cannot be placed stays on the report, verbatim.
//
// A report-sourced exposure is unconfirmed and says so: evidence kind "report", version status
// unknown, no Finding. Retiring one is a statement about the report, never about the software.

// ReportID is the opaque identity of a report.
type ReportID string

// Report is one customer report as it was filed. It is never edited.
type Report struct {
	ID         ReportID
	Title      string
	Body       string    // what the reporter said, verbatim
	Reporter   string    // who reported it, in the filer's words
	ReceivedAt time.Time // when it was received; zero when not said

	NamedProduct   string // the product id the reporter named, as filed
	NamedRelease   string // the release id the reporter named, as filed
	NamedComponent string // the component the reporter named, as filed

	FiledBy string
	FiledAt time.Time
}

// ErrReportInvalid is a report that cannot be filed as it is.
var ErrReportInvalid = errors.New("governance: invalid report")

func invalidReport(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrReportInvalid, fmt.Sprintf(format, args...))
}

// NewReport checks a report as a person files it: a title, a body, who filed it and when.
func NewReport(r Report) (Report, error) {
	r.ID = ReportID(strings.TrimSpace(string(r.ID)))
	r.Title, r.Body, r.Reporter = strings.TrimSpace(r.Title), strings.TrimSpace(r.Body), strings.TrimSpace(r.Reporter)
	r.NamedProduct, r.NamedRelease = strings.TrimSpace(r.NamedProduct), strings.TrimSpace(r.NamedRelease)
	r.NamedComponent, r.FiledBy = strings.TrimSpace(r.NamedComponent), strings.TrimSpace(r.FiledBy)
	switch {
	case r.ID == "":
		return Report{}, invalidReport("a report needs an id")
	case r.Title == "":
		return Report{}, invalidReport("a report needs a title")
	case r.Body == "":
		return Report{}, invalidReport("a report needs what the reporter said")
	case r.FiledBy == "" || r.FiledAt.IsZero():
		return Report{}, invalidReport("a report needs who filed it and when")
	}
	r.FiledAt = r.FiledAt.UTC()
	if !r.ReceivedAt.IsZero() {
		r.ReceivedAt = r.ReceivedAt.UTC()
	}
	return r, nil
}

// ReleaseOwner is what the Registry says about the release a report names: the product it
// belongs to, if the release resolves.
type ReleaseOwner struct {
	Found       bool
	ProductID   string
	ProductName string
}

// ReportPlacement is where a report lands below a case: the product of its workstream, the
// release of its exposure, and the component of that exposure ("" is an incomplete exposure,
// awaiting investigation). Unplaced holds, verbatim, what the reporter named that could not be
// placed.
type ReportPlacement struct {
	ProductID   string
	ProductName string
	ReleaseID   string
	Component   string
	Unplaced    []string
}

// Workstream reports whether the report names a product a case can hold.
func (p ReportPlacement) Workstream() bool { return p.ProductID != "" }

// Exposure reports whether the report names a release a case can hold.
func (p ReportPlacement) Exposure() bool { return p.ProductID != "" && p.ReleaseID != "" }

// PlaceReport places what the reporter named (D15's combination matrix). owner is the
// Registry's word on the named release; productName is the named product's name when known.
func PlaceReport(r Report, owner ReleaseOwner, productName string) ReportPlacement {
	var p ReportPlacement
	if r.NamedRelease != "" {
		switch {
		case !owner.Found:
			p.Unplaced = append(p.Unplaced, "release "+r.NamedRelease+" (not known to the Registry)")
		case r.NamedProduct != "" && r.NamedProduct != owner.ProductID:
			// The Registry owns which product a release belongs to; the product named is kept.
			p.Unplaced = append(p.Unplaced, "product "+r.NamedProduct+" (the release belongs to "+owner.ProductID+")")
			p.ProductID, p.ProductName, p.ReleaseID = owner.ProductID, owner.ProductName, r.NamedRelease
		default:
			p.ProductID, p.ProductName, p.ReleaseID = owner.ProductID, owner.ProductName, r.NamedRelease
		}
	}
	if p.ProductID == "" && r.NamedProduct != "" && (r.NamedRelease == "" || !owner.Found) {
		p.ProductID, p.ProductName = r.NamedProduct, productName
	}
	if r.NamedComponent != "" {
		if p.ReleaseID != "" {
			p.Component = r.NamedComponent
		} else {
			p.Unplaced = append(p.Unplaced, "component "+r.NamedComponent+" (no release named)")
		}
	}
	return p
}

// ReportOutcome is how a report-sourced exposure ended (D15, F3). Empty is still open.
type ReportOutcome string

// The outcomes. Confirmed is the engine's; the other three are a person's, with a reason.
const (
	OutcomeOpen      ReportOutcome = ""
	OutcomeConfirmed ReportOutcome = "confirmed" // the engine matched the component on the release
	OutcomeCorrected ReportOutcome = "corrected" // misreported; a new exposure for what was found, if anything
	OutcomeDisproved ReportOutcome = "disproved" // not reproduced
	OutcomeCompleted ReportOutcome = "completed" // an incomplete exposure whose component was established
)

// The history entries of a report.
const (
	CaseEventReportAttached = "report_attached"
	CaseEventReportOutcome  = "report_outcome"
)

// EvidenceReport is an exposure a person's report named. It is never an engine match.
const EvidenceReport ExposureEvidence = "report"

// reportComponentKey is the key a report's component is filed under: a purl as given, else its
// name.
func reportComponentKey(component string) string {
	if strings.HasPrefix(component, "pkg:") {
		return component
	}
	return "name:" + component
}

// IsReport reports whether the exposure came from a report.
func (e Exposure) IsReport() bool { return e.Ref != "" }

// AttachReport places a report under the case (D15): a workstream for a product the case does
// not cover, and an exposure for a release, or a release and component, it does not cover in
// force. Whatever it adds or not, the history names the report.
func (c *Case) AttachReport(r Report, p ReportPlacement, actor string, at time.Time) error {
	actor, err := c.change(actor, at)
	if err != nil {
		return err
	}
	at = at.UTC()
	added := 0
	if p.Workstream() {
		if c.workstream(p.ProductID) == nil {
			c.Workstreams = append(c.Workstreams, Workstream{ProductID: p.ProductID, ProductName: p.ProductName, State: WorkstreamOpen, AddedAt: at})
			c.record(at, actor, CaseEventWorkstreamAdded, p.ProductID, "", string(WorkstreamOpen), p.ProductName)
			added++
		}
	}
	if p.Exposure() {
		w := c.workstream(p.ProductID)
		if !w.covers(p.ReleaseID, p.Component) {
			e := c.reportExposure(r.ID, p.ReleaseID, p.Component, at)
			w.Exposures = append(w.Exposures, e)
			c.record(at, actor, CaseEventExposureAdded, p.ProductID, "", string(EvidenceReport), reportNote(e))
			added++
		}
	}
	note := string(r.ID) + ": " + r.Title
	switch {
	case !p.Workstream():
		note += " (names no product; held on the case only)"
	case added == 0:
		note += " (already covered)"
	}
	c.record(at, actor, CaseEventReportAttached, p.ProductID, "", string(r.ID), note)
	c.sortExposures()
	return nil
}

// covers reports whether an exposure in force already holds the release, and the component
// when one is named: by key or by name.
func (w *Workstream) covers(releaseID, component string) bool {
	for _, e := range w.Exposures {
		if !e.InForce() || e.ReleaseID != releaseID {
			continue
		}
		if component == "" || e.ComponentKey == reportComponentKey(component) || strings.EqualFold(e.ComponentName, component) {
			return true
		}
	}
	return false
}

// reportExposure builds a new report-sourced exposure with the next free reference.
func (c *Case) reportExposure(report ReportID, releaseID, component string, at time.Time) Exposure {
	e := Exposure{
		Ref: c.nextRef(report), Report: report, ReleaseID: releaseID, Evidence: EvidenceReport,
		VersionStatus: VersionUnknown, AddedAt: at,
	}
	if component != "" {
		e.ComponentKey, e.ComponentName = reportComponentKey(component), component
		if strings.HasPrefix(component, "pkg:") {
			e.ComponentPURL = component
		}
	}
	return e
}

func (c *Case) nextRef(report ReportID) string {
	n := 0
	for _, w := range c.Workstreams {
		for _, e := range w.Exposures {
			if e.Report == report {
				n++
			}
		}
	}
	return fmt.Sprintf("%s.%d", report, n+1)
}

func reportNote(e Exposure) string {
	what := e.Ref + " " + e.ReleaseID
	if e.ComponentKey == "" {
		return what + " (component awaiting investigation)"
	}
	return what + " " + e.ComponentKey
}

// ReportOutcomeInput is a person ending one report-sourced exposure. A correction may name what
// the investigation found; a completion must. IdentitySource says who says the component is
// this one: an SBOM, a scanner report, an inventory, or the person's own determination.
type ReportOutcomeInput struct {
	Ref     string
	Outcome ReportOutcome
	Reason  string
	// The replacement, for corrected (optional) and completed (required).
	ProductID      string // corrected only: the product the found release belongs to
	ProductName    string
	ReleaseID      string
	Component      string
	IdentitySource string
	Actor          string
	At             time.Time
}

// RecordReportOutcome ends one report-sourced exposure as a person's act (D15, F3). The original
// is never rewritten: it is marked with the outcome, and a correction or a completion creates a
// replacement exposure linked both ways. Nothing here writes a verdict, opens a Finding or
// changes a Position, and an engine match on the same release is left as it is.
func (c *Case) RecordReportOutcome(in ReportOutcomeInput) error {
	actor, err := c.change(in.Actor, in.At)
	if err != nil {
		return err
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		return invalidCase("an outcome needs a reason")
	}
	w, i := c.exposureByRef(strings.TrimSpace(in.Ref))
	if w == nil {
		return invalidCase("the case has no report exposure %q", in.Ref)
	}
	orig := &w.Exposures[i]
	if !orig.InForce() || orig.Outcome != OutcomeOpen {
		return invalidCase("the report exposure %s has an outcome already", orig.Ref)
	}
	in.ReleaseID, in.Component = strings.TrimSpace(in.ReleaseID), strings.TrimSpace(in.Component)
	in.IdentitySource, in.ProductID = strings.TrimSpace(in.IdentitySource), strings.TrimSpace(in.ProductID)
	at := in.At.UTC()
	var replacement *Exposure
	product := w.ProductID
	switch in.Outcome {
	case OutcomeDisproved:
		if in.ReleaseID != "" || in.Component != "" {
			return invalidCase("a disproved report names no replacement")
		}
	case OutcomeCompleted:
		switch {
		case orig.ComponentKey != "":
			return invalidCase("only an exposure awaiting its component is completed; correct this one")
		case in.Component == "" || in.IdentitySource == "":
			return invalidCase("a completion names the component and who says it is this one")
		case in.ReleaseID != "" && in.ReleaseID != orig.ReleaseID:
			return invalidCase("a completion keeps the release; a different release is a correction")
		}
		e := c.reportExposure(orig.Report, orig.ReleaseID, in.Component, at)
		replacement = &e
	case OutcomeCorrected:
		if in.ReleaseID == "" && in.Component != "" {
			return invalidCase("a correction that names a component names its release")
		}
		if in.ReleaseID != "" {
			if in.IdentitySource == "" {
				return invalidCase("a correction that names what was found says who says so")
			}
			if in.ProductID != "" {
				product = in.ProductID
			}
			e := c.reportExposure(orig.Report, in.ReleaseID, in.Component, at)
			replacement = &e
		}
	default:
		return invalidCase("an outcome is corrected, disproved or completed")
	}

	orig.EndedAt, orig.Outcome, orig.OutcomeBy, orig.OutcomeAt, orig.OutcomeReason = at, in.Outcome, actor, at, reason
	note := orig.Ref + ": " + reason
	if replacement != nil {
		replacement.Replaces, replacement.IdentitySource = orig.Ref, in.IdentitySource
		orig.ReplacedBy = replacement.Ref
		note = orig.Ref + " -> " + replacement.Ref + ": " + reason
	}
	c.record(at, actor, CaseEventReportOutcome, w.ProductID, "", string(in.Outcome), note)
	if replacement != nil {
		target := c.workstream(product)
		if target == nil {
			c.Workstreams = append(c.Workstreams, Workstream{ProductID: product, ProductName: strings.TrimSpace(in.ProductName), State: WorkstreamOpen, AddedAt: at})
			target = &c.Workstreams[len(c.Workstreams)-1]
			c.record(at, actor, CaseEventWorkstreamAdded, product, "", string(WorkstreamOpen), target.ProductName)
		}
		target.Exposures = append(target.Exposures, *replacement)
		c.record(at, actor, CaseEventExposureAdded, product, "", string(EvidenceReport), reportNote(*replacement))
	}
	c.sortExposures()
	return nil
}

func (c *Case) exposureByRef(ref string) (*Workstream, int) {
	if ref == "" {
		return nil, -1
	}
	for wi := range c.Workstreams {
		for ei := range c.Workstreams[wi].Exposures {
			if c.Workstreams[wi].Exposures[ei].Ref == ref {
				return &c.Workstreams[wi], ei
			}
		}
	}
	return nil, -1
}

// confirmReports marks the open report exposures that the engine now matches: the same release,
// and the same component by key or by name. The report evidence stays on the exposure as how it
// was found; the engine's Finding and verdict are added beside it.
func (c *Case) confirmReports(seen []SeenExposure, actor string, at time.Time) {
	for wi := range c.Workstreams {
		w := &c.Workstreams[wi]
		for ei := range w.Exposures {
			e := &w.Exposures[ei]
			if !e.IsReport() || !e.InForce() || e.Outcome != OutcomeOpen || e.ComponentKey == "" {
				continue
			}
			for _, s := range seen {
				if s.Evidence != EvidenceMatch || s.ReleaseID != e.ReleaseID ||
					(s.ComponentKey != e.ComponentKey && !strings.EqualFold(s.ComponentName, e.ComponentName)) {
					continue
				}
				e.Outcome, e.OutcomeBy, e.OutcomeAt = OutcomeConfirmed, actor, at
				e.OutcomeReason = "the engine matched " + s.ComponentKey
				e.FindingID, e.VersionStatus = s.FindingID, s.VersionStatus
				c.record(at, actor, CaseEventReportOutcome, w.ProductID, "", string(OutcomeConfirmed), e.Ref+": "+e.OutcomeReason)
				break
			}
		}
	}
}

// sortExposures keeps every workstream's exposures in the domain's order: release, component,
// CVE, then reference.
func (c *Case) sortExposures() {
	for wi := range c.Workstreams {
		sortExposureList(c.Workstreams[wi].Exposures)
	}
	sortWorkstreams(c.Workstreams)
}

// CaseRequired is the obligation a report raises on an issue that has no case (D15's third
// branch): a person must open the case. It is met only by a case being opened, and stays
// recorded after.
type CaseRequired struct {
	ID       int64
	IssueID  IssueID
	ReportID ReportID
	RaisedBy string
	RaisedAt time.Time
	MetBy    string
	MetAt    time.Time
	MetCase  CaseID
}

// Open reports whether the obligation still waits for a case.
func (r CaseRequired) Open() bool { return r.MetAt.IsZero() }
