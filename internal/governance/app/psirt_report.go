package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
)

// Customer report intake (EDR-PSIRT-02 D15, F3; step I9 part 2). The person filing a report has
// seen the possible duplicates and decides: a new issue, or an existing one. Either way the
// report, its identifier on the issue and the obligation to investigate it are written in one
// step, and the obligation is met only when a case holds the report. So a report can never land
// without an investigation being asked for.

// ErrReportNotFound: no report has the id named.
var ErrReportNotFound = errors.New("governance: no such PSIRT report")

// ErrReportsUnavailable: report intake is not wired on this node.
var ErrReportsUnavailable = errors.New("governance: report intake is not wired on this node")

// The effects a filing had, as stored on the report.
const (
	ReportNewCase      = "new_case"      // a new issue and its case
	ReportAttached     = "attached"      // the open case of an existing issue took it
	ReportReopened     = "reopened"      // the closed case of an existing issue was reopened for it
	ReportCaseRequired = "case_required" // the existing issue has no case: a person must open one
)

// ReportFiling is one filing as the store writes it, in one transaction: the report, its
// identifier (founding a new issue, or joined to an existing one), and the obligation.
type ReportFiling struct {
	Report   domain.Report
	Unplaced []string
	IssueID  domain.IssueID
	NewIssue *domain.Issue          // a new issue founded on the report
	Join     domain.IssueIdentifier // or the report joined to IssueID
	Effect   string
	// Required is the case-required event the filing publishes when the issue has no case
	// (F1): written with the filing, in its transaction, so the obligation and the telling of
	// it are one fact. Nil for every other effect, which opens or touches a case instead.
	Required *OutboxNote
}

// StoredReport is a report as filed, with where it went.
type StoredReport struct {
	Report   domain.Report
	Unplaced []string
	IssueID  domain.IssueID
	Effect   string
}

// PossibleDuplicate is one existing issue a new report may be about, and why it was shown.
type PossibleDuplicate struct {
	IssueID   domain.IssueID
	CaseID    domain.CaseID // "" when the issue has no case
	CaseState domain.CaseState
	Label     string   // the case's CVE or report, or the earlier report's title
	Why       []string // "release", "product", "component", "earlier report"
}

// DuplicateRow is one reason a store found an issue: the parts PossibleDuplicate groups.
type DuplicateRow struct {
	IssueID   domain.IssueID
	CaseID    domain.CaseID
	CaseState domain.CaseState
	Label     string
	Why       string
}

// CaseRequiredItem is one line of the queue of issues awaiting a case.
type CaseRequiredItem struct {
	domain.CaseRequired
	Title string
}

// ReportStore is the persistence seam of the reports.
type ReportStore interface {
	// FileReport writes a filing and its obligation in one transaction, and returns the
	// obligation's id. A join of a report another issue holds is an *IdentifierTakenError.
	FileReport(ctx context.Context, f ReportFiling) (int64, error)
	GetReport(ctx context.Context, id domain.ReportID) (StoredReport, bool, error)
	ReportDuplicates(ctx context.Context, product, release, component string) ([]DuplicateRow, error)
	// CaseOfIssue is the nearest case up the merges from the issue, its own first.
	CaseOfIssue(ctx context.Context, id domain.IssueID) (domain.Case, bool, error)
	OpenCaseRequired(ctx context.Context, issues []domain.IssueID) ([]domain.CaseRequired, error)
	MeetCaseRequired(ctx context.Context, ids []int64, c domain.CaseID, by string, at time.Time) error
	CaseRequiredQueue(ctx context.Context) ([]CaseRequiredItem, error)
}

// WithReports attaches the report store (step I9 part 2).
func (s *CaseService) WithReports(r ReportStore) *CaseService {
	s.reports = r
	return s
}

func (s *CaseService) reportsWired() error {
	if s.reports == nil || s.issues == nil {
		return ErrReportsUnavailable
	}
	return nil
}

// place puts what a report names where a case can hold it, resolving a named release to its
// product through the Registry (rule 1). With no Registry, a release cannot be resolved and
// stays on the report.
func (s *CaseService) place(ctx context.Context, r domain.Report) (domain.ReportPlacement, error) {
	var owner domain.ReleaseOwner
	name := ""
	if s.estate != nil && (r.NamedRelease != "" || r.NamedProduct != "") {
		byRelease, err := s.estate.ReleaseProducts(ctx)
		if err != nil {
			return domain.ReportPlacement{}, fmt.Errorf("read the Registry: %w", err)
		}
		if p, ok := byRelease[r.NamedRelease]; ok && p.ID != "" {
			owner = domain.ReleaseOwner{Found: true, ProductID: p.ID, ProductName: p.Name}
		}
		for _, p := range byRelease {
			if p.ID == r.NamedProduct {
				name = p.Name
				break
			}
		}
	}
	return domain.PlaceReport(r, owner, name), nil
}

// ReportDraft is what a person is about to file, as far as it decides duplicates.
type ReportDraft struct {
	Product, Release, Component string
}

// Duplicates lists the existing issues a report naming the draft's product, release or
// component may be about, before anything is created (D15). It decides nothing.
func (s *CaseService) Duplicates(ctx context.Context, d ReportDraft) ([]PossibleDuplicate, error) {
	if err := s.reportsWired(); err != nil {
		return nil, err
	}
	d.Product, d.Release, d.Component = strings.TrimSpace(d.Product), strings.TrimSpace(d.Release), strings.TrimSpace(d.Component)
	if d.Product == "" && d.Release == "" && d.Component == "" {
		return []PossibleDuplicate{}, nil
	}
	rows, err := s.reports.ReportDuplicates(ctx, d.Product, d.Release, d.Component)
	if err != nil {
		return nil, err
	}
	at := map[domain.IssueID]int{}
	out := []PossibleDuplicate{}
	for _, r := range rows {
		i, ok := at[r.IssueID]
		if !ok {
			at[r.IssueID], i = len(out), len(out)
			out = append(out, PossibleDuplicate{IssueID: r.IssueID})
		}
		p := &out[i]
		if p.CaseID == "" && r.CaseID != "" {
			p.CaseID, p.CaseState = r.CaseID, r.CaseState
		}
		if p.Label == "" {
			p.Label = r.Label
		}
		if !contains(p.Why, r.Why) {
			p.Why = append(p.Why, r.Why)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Why) > len(out[j].Why) })
	return out, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// FileReportInput is a person filing a report. Issue is "new", or the id of the existing issue
// the person decided it belongs to; Reason says why it belongs there.
type FileReportInput struct {
	Report domain.Report // ID, FiledBy and FiledAt are set by the service
	Issue  string
	Reason string
	Owner  string // the owner of a new case; may be empty
	Actor  string
}

// ReportResult is what a filing did.
type ReportResult struct {
	Report   domain.Report
	Unplaced []string
	IssueID  domain.IssueID
	Effect   string
	Case     *domain.Case // nil when the issue has no case: a person must open one
}

// FileReport files a report on the person's decision (D15): a new issue opens its case in the
// same step; an existing issue's open case takes it, a closed one is reopened for it, and an
// issue with no case carries the obligation until a person opens one.
func (s *CaseService) FileReport(ctx context.Context, in FileReportInput) (ReportResult, error) {
	if err := s.reportsWired(); err != nil {
		return ReportResult{}, err
	}
	now := s.clock.Now()
	in.Report.ID, in.Report.FiledBy, in.Report.FiledAt = domain.ReportID(s.ids.NewID()), in.Actor, now
	r, err := domain.NewReport(in.Report)
	if err != nil {
		return ReportResult{}, err
	}
	p, err := s.place(ctx, r)
	if err != nil {
		return ReportResult{}, err
	}
	target := strings.TrimSpace(in.Issue)
	filing := ReportFiling{Report: r, Unplaced: p.Unplaced}

	var existing domain.Case
	var hasCase bool
	switch target {
	case "":
		return ReportResult{}, fmt.Errorf("%w: say whether the report is a new issue (\"new\") or which issue it belongs to", domain.ErrReportInvalid)
	case "new":
		// The report was checked, and the id generator gave it an id: the issue has all it needs.
		issue, _ := domain.NewIssueFromReport(domain.IssueID(s.ids.NewID()), r)
		filing.IssueID, filing.NewIssue, filing.Effect = issue.ID, &issue, ReportNewCase
	default:
		issue, found, err := s.issues.GetIssue(ctx, domain.IssueID(target))
		if err != nil {
			return ReportResult{}, err
		}
		if !found {
			return ReportResult{}, ErrIssueNotFound
		}
		if up, absorbed, err := s.issues.IssueSurvivor(ctx, issue.ID); err != nil {
			return ReportResult{}, err
		} else if absorbed {
			return ReportResult{}, &IssueAbsorbedError{Issue: issue.ID, Survivor: up}
		}
		join, err := issue.JoinReport(r.ID, r.Title, in.Reason, in.Actor, now)
		if err != nil {
			return ReportResult{}, err
		}
		filing.IssueID, filing.Join = issue.ID, join
		existing, hasCase, err = s.reports.CaseOfIssue(ctx, issue.ID)
		if err != nil {
			return ReportResult{}, err
		}
		switch {
		case !hasCase:
			filing.Effect = ReportCaseRequired
			filing.Required = caseRequiredNote(issue.ID, r)
		case existing.State == domain.CaseClosed:
			filing.Effect = ReportReopened
		default:
			filing.Effect = ReportAttached
		}
	}
	if _, err := s.reports.FileReport(ctx, filing); err != nil {
		return ReportResult{}, err
	}
	res := ReportResult{Report: r, Unplaced: p.Unplaced, IssueID: filing.IssueID, Effect: filing.Effect}
	if filing.Effect == ReportCaseRequired {
		return res, nil
	}
	if filing.Effect == ReportNewCase {
		existing = reportCase(r, filing.IssueID, in.Owner)
	}
	c, err := s.takeUp(ctx, existing, filing.IssueID, in.Actor, "")
	if err != nil {
		return res, err
	}
	res.Case = &c
	return res, nil
}

// reportCase is the case a new report opens: on the report, with the issue's id as the case's
// and the report's title as what prompted it. A checked report satisfies every rule of the
// opening, so there is nothing to refuse.
func reportCase(r domain.Report, issue domain.IssueID, owner string) domain.Case {
	c, _ := domain.OpenCase(domain.CaseID(issue), domain.CaseIssue{Kind: domain.IssueKindReport, Key: string(r.ID)},
		domain.CaseOpening{How: domain.OpenedByPerson, By: r.FiledBy, At: r.FiledAt, Note: r.Title}, owner, domain.Observation{})
	c.IssueID = issue
	return c
}

// takeUp gives a case every report that waits on its issue's family, reopening a closed case for
// them, stores the case, and meets the obligations. A case that is new is stored as new.
func (s *CaseService) takeUp(ctx context.Context, c domain.Case, issue domain.IssueID, actor, note string) (domain.Case, error) {
	family, err := s.issues.IssueFamily(ctx, issue)
	if err != nil {
		return domain.Case{}, err
	}
	waiting, err := s.reports.OpenCaseRequired(ctx, family)
	if err != nil {
		return domain.Case{}, err
	}
	now := s.clock.Now()
	reports := make([]StoredReport, 0, len(waiting))
	for _, w := range waiting {
		r, found, err := s.reports.GetReport(ctx, w.ReportID)
		if err != nil {
			return domain.Case{}, err
		}
		if !found {
			return domain.Case{}, fmt.Errorf("governance: report %s of an obligation is gone", w.ReportID)
		}
		reports = append(reports, r)
	}
	if len(reports) > 0 && c.State == domain.CaseClosed {
		titles := make([]string, 0, len(reports))
		for _, r := range reports {
			titles = append(titles, string(r.Report.ID)+": "+r.Report.Title)
		}
		reason := "new report " + strings.Join(titles, "; ")
		if note = strings.TrimSpace(note); note != "" {
			reason = note + " (" + reason + ")"
		}
		if err := c.ReopenFor(domain.ReopenReportAttached, reason, actor, now); err != nil {
			return domain.Case{}, err
		}
		seen, _, err := s.readCase(ctx, c.FoundingCVE(), c.IssueID)
		if err != nil {
			return domain.Case{}, err
		}
		// The reopening checked the actor and the time, and the case is open: nothing to refuse.
		_, _ = c.Observe(seen, actor, now)
	}
	for _, r := range reports {
		p, err := s.place(ctx, r.Report)
		if err != nil {
			return domain.Case{}, err
		}
		if err := c.AttachReport(r.Report, p, actor, now); err != nil {
			return domain.Case{}, err
		}
	}
	saved, err := s.store.SaveCase(ctx, c)
	if err != nil {
		return domain.Case{}, err
	}
	if len(waiting) > 0 {
		ids := make([]int64, 0, len(waiting))
		for _, w := range waiting {
			ids = append(ids, w.ID)
		}
		if err := s.reports.MeetCaseRequired(ctx, ids, saved.ID, actor, now); err != nil {
			return domain.Case{}, err
		}
	}
	return saved, nil
}

// OpenOnIssue is a person opening the case of an issue (D13, D15's third branch): the case is
// opened on the issue's founding identifier and takes every report that waits for it. When the
// issue already has a case, that case takes the waiting reports instead (reopened if closed);
// with none waiting it is ErrCaseExists.
func (s *CaseService) OpenOnIssue(ctx context.Context, id domain.IssueID, owner, note, actor string) (domain.Case, CaseSources, error) {
	if err := s.reportsWired(); err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	issue, found, err := s.issues.GetIssue(ctx, id)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	if !found {
		return domain.Case{}, CaseSources{}, ErrIssueNotFound
	}
	c, hasCase, err := s.reports.CaseOfIssue(ctx, id)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	if hasCase {
		family, err := s.issues.IssueFamily(ctx, c.IssueID)
		if err != nil {
			return domain.Case{}, CaseSources{}, err
		}
		waiting, err := s.reports.OpenCaseRequired(ctx, family)
		if err != nil {
			return domain.Case{}, CaseSources{}, err
		}
		if len(waiting) == 0 {
			return c, CaseSources{}, ErrCaseExists
		}
		saved, err := s.takeUp(ctx, c, c.IssueID, actor, note)
		return saved, CaseSources{}, err
	}
	if up, absorbed, err := s.issues.IssueSurvivor(ctx, id); err != nil {
		return domain.Case{}, CaseSources{}, err
	} else if absorbed {
		return domain.Case{}, CaseSources{}, &IssueAbsorbedError{Issue: id, Survivor: up}
	}
	founding := issue.Founding()
	var ci domain.CaseIssue
	if founding.Kind == domain.IdentifierReport {
		ci = domain.CaseIssue{Kind: domain.IssueKindReport, Key: founding.Key}
		if strings.TrimSpace(note) == "" {
			note = founding.Statement
		}
	} else if ci, err = domain.CVEIssue(founding.Key); err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	cve := ""
	if ci.Kind == domain.IssueKindCVE {
		cve = ci.Key
	}
	seen, src, err := s.readCase(ctx, cve, id)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	opening := domain.CaseOpening{How: domain.OpenedByPerson, By: actor, At: s.clock.Now(), Note: note}
	c, err = domain.OpenCase(domain.CaseID(s.ids.NewID()), ci, opening, owner, seen)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	c.IssueID = id
	saved, err := s.takeUp(ctx, c, id, actor, "")
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	return saved, src, nil
}

// GetReport returns one report as filed.
func (s *CaseService) GetReport(ctx context.Context, id domain.ReportID) (StoredReport, error) {
	if err := s.reportsWired(); err != nil {
		return StoredReport{}, err
	}
	r, found, err := s.reports.GetReport(ctx, id)
	if err != nil {
		return StoredReport{}, err
	}
	if !found {
		return StoredReport{}, ErrReportNotFound
	}
	return r, nil
}

// CaseRequired lists the issues that wait for a person to open their case, oldest first. An
// item leaves the list only when a case takes its report.
func (s *CaseService) CaseRequired(ctx context.Context) ([]CaseRequiredItem, error) {
	if err := s.reportsWired(); err != nil {
		return nil, err
	}
	return s.reports.CaseRequiredQueue(ctx)
}

// ReportOutcome records a person's outcome for one report-sourced exposure (D15, F3). A
// correction that names a release is placed under that release's product, as the Registry says.
func (s *CaseService) ReportOutcome(ctx context.Context, id domain.CaseID, in domain.ReportOutcomeInput) (domain.Case, error) {
	in.At = s.clock.Now()
	if in.Outcome == domain.OutcomeCorrected && strings.TrimSpace(in.ReleaseID) != "" && s.estate != nil {
		byRelease, err := s.estate.ReleaseProducts(ctx)
		if err != nil {
			return domain.Case{}, fmt.Errorf("read the Registry: %w", err)
		}
		p, ok := byRelease[strings.TrimSpace(in.ReleaseID)]
		if !ok || p.ID == "" {
			return domain.Case{}, fmt.Errorf("%w: release %s is not known to the Registry", domain.ErrCaseInvalid, in.ReleaseID)
		}
		in.ProductID, in.ProductName = p.ID, p.Name
	}
	return s.change(ctx, id, func(c *domain.Case) error { return c.RecordReportOutcome(in) })
}
