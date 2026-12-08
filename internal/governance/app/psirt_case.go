package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
)

// The PSIRT Case (EDR-PSIRT-02 D7, D13, D14; step I5). The service keeps the cases and brings
// their exposures in line with two sources it only reads: Governance's own Findings (the
// engine's matches) and Knowledge's stored ties (the candidates). It decides nothing about any
// Finding: a case links Findings and never holds a Position.

var (
	// ErrCaseNotFound: no case has the id named.
	ErrCaseNotFound = errors.New("governance: no such PSIRT case")
	// ErrCaseExists: the issue already has a case. One issue has one case; a closed one is
	// reopened, never doubled.
	ErrCaseExists = errors.New("governance: the issue already has a PSIRT case")
)

// CaseSummary is one line of the case list.
type CaseSummary struct {
	ID        domain.CaseID
	IssueID   domain.IssueID
	Issue     domain.CaseIssue
	State     domain.CaseState
	Owner     string
	OpenedHow string
	OpenedAt  time.Time
	// ClosedReason and ClosedAt are zero while the case is open.
	ClosedReason domain.CaseClosureReason
	ClosedAt     time.Time
	UpdatedAt    time.Time
	// Workstreams counts the associated products, WorkstreamsNotDone those whose work is not
	// done; Exposures the exposures in force and Findings the Findings they link.
	Workstreams        int
	WorkstreamsNotDone int
	Exposures          int
	Findings           int
}

// CaseStore is the persistence seam of the case and of the triage state.
type CaseStore interface {
	// SaveCase writes the case whole. Version 0 is a new case (ErrCaseExists when the issue
	// already has one); any other is guarded by the version (ErrConcurrent). It returns the
	// case as stored.
	SaveCase(ctx context.Context, c domain.Case) (domain.Case, error)
	GetCase(ctx context.Context, id domain.CaseID) (domain.Case, bool, error)
	CaseByIssue(ctx context.Context, issue domain.CaseIssue) (domain.Case, bool, error)
	ListCases(ctx context.Context, state domain.CaseState, cve string) ([]CaseSummary, error)
	// SaveTriage appends a triage state; Triages returns the one in force per CVE (no keys:
	// every CVE that has one).
	SaveTriage(ctx context.Context, t domain.Triage) error
	Triages(ctx context.Context, cves []string) ([]domain.Triage, error)
	// The reads of the Overview (psirt_overview.go): the case and the Findings of each of the
	// given CVEs, and the case counters over every case.
	OverviewCases(ctx context.Context, cves []string) ([]OverviewCase, error)
	OverviewFindings(ctx context.Context, cves []string) ([]OverviewFinding, error)
	OverviewCounters(ctx context.Context) (OverviewCounters, error)
}

// CaseFindings is the slice of the Finding repository a case reads.
type CaseFindings interface {
	FindingsByCVE(ctx context.Context, cve string) ([]domain.FindingID, error)
	GetByID(ctx context.Context, id domain.FindingID) (domain.Finding, error)
}

// PSIRTTie is one stored tie of a CVE to a component of a release, as Knowledge states it
// (EDR-PSIRT-02 D4): the engine's own match or one of the three candidate strengths, with the
// engine's word about the version where it has one.
type PSIRTTie struct {
	ReleaseID     string
	ProductID     string
	ProductName   string
	ComponentKey  string
	ComponentName string
	ComponentPURL string
	Kind          string // match | identity | alias | name
	VersionStatus string // affected | not_affected | cannot_tell | unknown
}

// CaseCandidates reads the ties of one CVE from Knowledge's read API.
type CaseCandidates interface {
	PSIRTTies(ctx context.Context, cve string) ([]PSIRTTie, error)
}

// CaseSources says what a read of the sources could not do. A case is never worse for it: what
// could not be read is left as it was, and the answer says so.
type CaseSources struct {
	// CandidatesRead is false when Knowledge was not asked or did not answer; CandidatesError
	// says why.
	CandidatesRead  bool
	CandidatesError string
	// Unplaced are the Findings of the issue whose release has no product Themis could name,
	// so no workstream could take them.
	Unplaced []domain.FindingID
}

// CaseService keeps the PSIRT cases.
type CaseService struct {
	store      CaseStore
	findings   CaseFindings
	candidates CaseCandidates // nil: no Knowledge seam, a case holds the engine's matches only
	estate     EstateReader   // nil: no Registry seam, products come from Knowledge's ties only
	issues     IssueStore     // nil: no issue layer, a case reads the CVE it was opened on only
	reports    ReportStore    // nil: no report intake
	// consolidations is nil when consolidation is not wired: no case is consolidated.
	consolidations ConsolidationStore
	ids        IDGenerator
	clock      Clock
}

// NewCaseService wires the service over the store and Governance's own Findings.
func NewCaseService(store CaseStore, findings CaseFindings, ids IDGenerator, clock Clock) *CaseService {
	return &CaseService{store: store, findings: findings, ids: ids, clock: clock}
}

// WithCandidates attaches Knowledge's stored ties.
func (s *CaseService) WithCandidates(c CaseCandidates) *CaseService {
	s.candidates = c
	return s
}

// WithIssues attaches the Security Issues (step I9): a case is opened on an issue, and reads
// every CVE that issue holds.
func (s *CaseService) WithIssues(i IssueStore) *CaseService {
	s.issues = i
	return s
}

// issueOf names the issue that holds a CVE in force, if any. With no issue layer it is none.
func (s *CaseService) issueOf(ctx context.Context, cve string) (domain.IssueID, bool, error) {
	if s.issues == nil {
		return "", false, nil
	}
	return s.issues.IssueByIdentifier(ctx, domain.IdentifierCVE, cve)
}

// found writes the issue a new case is founded on (domain.IssueOfCase) and gives it to the case. It runs after the case's own rules have
// passed, so a refused opening leaves no issue behind. When another writer founded an issue on
// the CVE in the meantime, the case is opened on that one. With no issue layer it does nothing.
func (s *CaseService) found(ctx context.Context, c *domain.Case) error {
	if s.issues == nil || c.IssueID != "" {
		return nil
	}
	issue := domain.IssueOfCase(*c)
	err := s.issues.CreateIssue(ctx, issue)
	if err == nil {
		c.IssueID = issue.ID
		return nil
	}
	if !errors.Is(err, ErrIdentifierTaken) {
		return err
	}
	id, ok, err := s.issues.IssueByIdentifier(ctx, domain.IdentifierCVE, c.Issue.Key)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("governance: the issue of %s was taken and is gone", c.Issue.Key)
	}
	c.IssueID = id
	return nil
}

// readCase gathers what the case's issue is tied to now: every CVE it reads, each one read as
// a case on that CVE alone would read it. A source that could not be read for one CVE is said
// for the whole read. founding is "" for a case opened on a report.
func (s *CaseService) readCase(ctx context.Context, founding string, issue domain.IssueID) (domain.Observation, CaseSources, error) {
	var cves []string
	if founding != "" {
		cves = append(cves, founding)
	}
	if s.issues != nil && issue != "" {
		more, err := s.issues.IssueCVEs(ctx, issue)
		if err != nil {
			return domain.Observation{}, CaseSources{}, fmt.Errorf("read the CVEs of issue %s: %w", issue, err)
		}
		for _, cve := range more {
			if cve != founding {
				cves = append(cves, cve)
			}
		}
	}
	all := domain.Observation{CandidatesRead: true}
	src := CaseSources{CandidatesRead: true}
	for _, cve := range cves {
		seen, one, err := s.read(ctx, cve)
		if err != nil {
			return domain.Observation{}, CaseSources{}, err
		}
		for i := range seen.Seen {
			seen.Seen[i].CVE = cve
		}
		all.Seen = append(all.Seen, seen.Seen...)
		if !one.CandidatesRead {
			all.CandidatesRead, src.CandidatesRead = false, false
			if src.CandidatesError == "" {
				src.CandidatesError = one.CandidatesError
			}
		}
		src.Unplaced = append(src.Unplaced, one.Unplaced...)
	}
	return all, src, nil
}

// WithEstate attaches the Registry walk that names each release's product.
func (s *CaseService) WithEstate(e EstateReader) *CaseService {
	s.estate = e
	return s
}

// read gathers what the issue is tied to now. Governance's own Findings are the engine's
// matches; Knowledge's ties add the candidates and, for a match, the engine's word about the
// version where the Finding does not carry it yet. A Finding always wins over a tie for the
// same component of the same release.
func (s *CaseService) read(ctx context.Context, cve string) (domain.Observation, CaseSources, error) {
	ids, err := s.findings.FindingsByCVE(ctx, cve)
	if err != nil {
		return domain.Observation{}, CaseSources{}, fmt.Errorf("read the findings of %s: %w", cve, err)
	}
	findings := make([]domain.Finding, 0, len(ids))
	for _, id := range ids {
		f, err := s.findings.GetByID(ctx, id)
		if err != nil {
			return domain.Observation{}, CaseSources{}, fmt.Errorf("read finding %s: %w", id, err)
		}
		findings = append(findings, f)
	}

	var src CaseSources
	var ties []PSIRTTie
	if s.candidates == nil {
		src.CandidatesError = "the Knowledge seam is not wired on this node"
	} else if ties, err = s.candidates.PSIRTTies(ctx, cve); err != nil {
		ties, src.CandidatesError = nil, err.Error()
	} else {
		src.CandidatesRead = true
	}

	// The product of a release: Registry's word where there is one, else the product the tie
	// was stored with.
	products := map[string]ProductRef{}
	if s.estate != nil {
		if byRelease, err := s.estate.ReleaseProducts(ctx); err == nil {
			products = byRelease
		}
	}
	productOf := func(releaseID string) (ProductRef, bool) {
		if p, ok := products[releaseID]; ok && p.ID != "" {
			return p, true
		}
		for _, t := range ties {
			if t.ReleaseID == releaseID && t.ProductID != "" {
				return ProductRef{ID: t.ProductID, Name: t.ProductName}, true
			}
		}
		return ProductRef{}, false
	}

	type key struct{ release, component string }
	at := map[key]int{}
	var seen []domain.SeenExposure
	for _, f := range findings {
		product, placed := productOf(f.ReleaseID())
		if !placed {
			src.Unplaced = append(src.Unplaced, f.ID())
			continue
		}
		for _, c := range f.ActiveComponents() {
			k := key{f.ReleaseID(), exposureKey(c.PURL, c.Name)}
			if _, dup := at[k]; dup || k.component == "" {
				continue
			}
			at[k] = len(seen)
			seen = append(seen, domain.SeenExposure{
				ProductID: product.ID, ProductName: product.Name, ReleaseID: f.ReleaseID(),
				ComponentKey: k.component, ComponentName: c.Name, ComponentPURL: c.PURL,
				Evidence: domain.EvidenceMatch, VersionStatus: domain.VersionStatusOf(c.VerdictState, c.VerdictReasonCode),
				FindingID: f.ID(),
			})
		}
	}
	for _, t := range ties {
		evidence := domain.ExposureEvidence(t.Kind)
		k := key{t.ReleaseID, t.ComponentKey}
		status := domain.ParseVersionStatus(t.VersionStatus)
		if i, held := at[k]; held {
			if seen[i].VersionStatus == domain.VersionUnknown {
				seen[i].VersionStatus = status
			}
			continue
		}
		product, placed := productOf(t.ReleaseID)
		if !placed || !evidence.Valid() || k.release == "" || k.component == "" {
			continue
		}
		at[k] = len(seen)
		seen = append(seen, domain.SeenExposure{
			ProductID: product.ID, ProductName: product.Name, ReleaseID: t.ReleaseID,
			ComponentKey: t.ComponentKey, ComponentName: t.ComponentName, ComponentPURL: t.ComponentPURL,
			Evidence: evidence, VersionStatus: status,
		})
	}
	return domain.Observation{Seen: seen, CandidatesRead: src.CandidatesRead}, src, nil
}

// exposureKey is the key of a component within a release, the one Knowledge files a tie under:
// the purl, or "name:<name>" when there is none.
func exposureKey(purl, name string) string {
	if p := strings.TrimSpace(purl); p != "" {
		return p
	}
	if n := strings.TrimSpace(name); n != "" {
		return "name:" + n
	}
	return ""
}

// OpenCaseInput is a person opening a case on a CVE.
type OpenCaseInput struct {
	CVE   string
	Owner string // may be empty: an owner can be named later
	Note  string // what prompted it; required when the CVE is tied to nothing
	Actor string
}

// Open opens the case of a CVE with the exposures it has at that moment. An issue that already
// has a case answers ErrCaseExists with that case: a closed one is reopened, never doubled.
func (s *CaseService) Open(ctx context.Context, in OpenCaseInput) (domain.Case, CaseSources, error) {
	issue, err := domain.CVEIssue(in.CVE)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	if existing, found, err := s.store.CaseByIssue(ctx, issue); err != nil {
		return domain.Case{}, CaseSources{}, err
	} else if found {
		return existing, CaseSources{}, ErrCaseExists
	}
	issueID, _, err := s.issueOf(ctx, issue.Key)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	seen, src, err := s.readCase(ctx, issue.Key, issueID)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	opening := domain.CaseOpening{How: domain.OpenedByPerson, By: in.Actor, At: s.clock.Now(), Note: in.Note}
	c, err := domain.OpenCase(domain.CaseID(s.ids.NewID()), issue, opening, in.Owner, seen)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	c.IssueID = issueID
	if err := s.found(ctx, &c); err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	saved, err := s.save(ctx, c, in.Actor)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	return saved, src, nil
}

// save stores a new case. With report intake wired, the case also takes the reports that wait
// for a case on its issue (D15), so a case opened on a CVE meets them too.
func (s *CaseService) save(ctx context.Context, c domain.Case, actor string) (domain.Case, error) {
	if s.reportsWired() == nil && c.IssueID != "" {
		return s.takeUp(ctx, c, c.IssueID, actor, "")
	}
	return s.store.SaveCase(ctx, c)
}

// Get returns one case whole.
func (s *CaseService) Get(ctx context.Context, id domain.CaseID) (domain.Case, error) {
	c, found, err := s.store.GetCase(ctx, id)
	if err != nil {
		return domain.Case{}, err
	}
	if !found {
		return domain.Case{}, ErrCaseNotFound
	}
	return c, nil
}

// List lists the cases, open ones first. state "" is every state and cve "" every issue.
func (s *CaseService) List(ctx context.Context, state, cve string) ([]CaseSummary, error) {
	st := domain.CaseState(strings.TrimSpace(state))
	if st != "" && st != domain.CaseClosed && !st.Open() {
		return nil, fmt.Errorf("%w: state is intake, investigation, assessment, remediation_coordination or closed", domain.ErrCaseInvalid)
	}
	key := ""
	if strings.TrimSpace(cve) != "" {
		issue, err := domain.CVEIssue(cve)
		if err != nil {
			return nil, err
		}
		key = issue.Key
	}
	return s.store.ListCases(ctx, st, key)
}

// change loads a case, applies one change and stores it.
func (s *CaseService) change(ctx context.Context, id domain.CaseID, apply func(c *domain.Case) error) (domain.Case, error) {
	c, err := s.Get(ctx, id)
	if err != nil {
		return domain.Case{}, err
	}
	if err := apply(&c); err != nil {
		return domain.Case{}, err
	}
	return s.store.SaveCase(ctx, c)
}

// SetOwner names the person who owns the case.
func (s *CaseService) SetOwner(ctx context.Context, id domain.CaseID, owner, actor string) (domain.Case, error) {
	return s.change(ctx, id, func(c *domain.Case) error { return c.SetOwner(owner, actor, s.clock.Now()) })
}

// Move takes the case to another of its open states.
func (s *CaseService) Move(ctx context.Context, id domain.CaseID, to domain.CaseState, note, actor string) (domain.Case, error) {
	return s.change(ctx, id, func(c *domain.Case) error { return c.Move(to, note, actor, s.clock.Now()) })
}

// ChangeWorkstream applies a person's change to the workstream of one product.
func (s *CaseService) ChangeWorkstream(ctx context.Context, id domain.CaseID, productID string, ch domain.WorkstreamChange, actor string) (domain.Case, error) {
	return s.change(ctx, id, func(c *domain.Case) error { return c.ChangeWorkstream(productID, ch, actor, s.clock.Now()) })
}

// Refresh brings the exposures of an open case in line with the sources as they are now.
func (s *CaseService) Refresh(ctx context.Context, id domain.CaseID, actor string) (domain.Case, CaseSources, error) {
	var src CaseSources
	c, err := s.change(ctx, id, func(c *domain.Case) error {
		if c.State == domain.CaseClosed {
			return domain.ErrCaseClosed
		}
		seen, read, err := s.readCase(ctx, c.FoundingCVE(), c.IssueID)
		if err != nil {
			return err
		}
		src = read
		_, err = c.Observe(seen, actor, s.clock.Now())
		return err
	})
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	return c, src, nil
}

// CloseCaseInput is a close as the case owner asks for it.
type CloseCaseInput struct {
	Reason       domain.CaseClosureReason
	Evidence     string
	DuplicateOf  domain.CaseID
	Dispositions []domain.DispositionInput
	Actor        string
}

// Close closes a case under the closing guard (D14). The exposures are brought up to date
// first, so the guard judges the case as it is now and not as it was last read; then each
// linked Finding is asked for its Position. A refusal comes back as a *domain.CaseCloseRefusal
// beside the case as refreshed, which is stored: what was read is true whether or not the close
// went through.
func (s *CaseService) Close(ctx context.Context, id domain.CaseID, in CloseCaseInput) (domain.Case, CaseSources, error) {
	c, err := s.Get(ctx, id)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	if c.State == domain.CaseClosed {
		return domain.Case{}, CaseSources{}, domain.ErrCaseClosed
	}
	if in.Reason == domain.ClosureDuplicate && in.DuplicateOf != "" && in.DuplicateOf != c.ID {
		if _, found, err := s.store.GetCase(ctx, in.DuplicateOf); err != nil {
			return domain.Case{}, CaseSources{}, err
		} else if !found {
			return domain.Case{}, CaseSources{}, fmt.Errorf("%w: the case named as the one that stays does not exist", domain.ErrCaseInvalid)
		}
	}
	now := s.clock.Now()
	seen, src, err := s.readCase(ctx, c.FoundingCVE(), c.IssueID)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	if _, err := c.Observe(seen, in.Actor, now); err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	decisions := map[domain.FindingID]domain.FindingDecision{}
	for _, fid := range c.LinkedFindings() {
		f, err := s.findings.GetByID(ctx, fid)
		if err != nil {
			return domain.Case{}, CaseSources{}, fmt.Errorf("read finding %s: %w", fid, err)
		}
		if p, decided := f.CurrentPosition(); decided {
			decisions[fid] = domain.FindingDecision{Decided: true, Stance: p.Stance()}
		}
	}
	closeErr := c.Close(domain.CaseCloseInput{
		Reason: in.Reason, Evidence: in.Evidence, DuplicateOf: in.DuplicateOf, Dispositions: in.Dispositions, Actor: in.Actor, At: now,
	}, decisions)
	var refusal *domain.CaseCloseRefusal
	if closeErr != nil && !errors.As(closeErr, &refusal) {
		return domain.Case{}, CaseSources{}, closeErr
	}
	saved, err := s.store.SaveCase(ctx, c)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	return saved, src, closeErr
}

// Reopen reopens a closed case on new evidence or a new exposure, and brings its exposures up
// to date in the same act.
func (s *CaseService) Reopen(ctx context.Context, id domain.CaseID, reason, actor string) (domain.Case, CaseSources, error) {
	into, err := s.consolidatedInto(ctx, id)
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	if into != "" {
		return domain.Case{}, CaseSources{}, fmt.Errorf("%w: case %s stays for it; splitting the merge of their issues reopens this one", ErrConsolidated, into)
	}
	var src CaseSources
	c, err := s.change(ctx, id, func(c *domain.Case) error {
		now := s.clock.Now()
		if err := c.Reopen(reason, actor, now); err != nil {
			return err
		}
		seen, read, err := s.readCase(ctx, c.FoundingCVE(), c.IssueID)
		if err != nil {
			return err
		}
		src = read
		_, err = c.Observe(seen, actor, now)
		return err
	})
	if err != nil {
		return domain.Case{}, CaseSources{}, err
	}
	return c, src, nil
}

// CorrectDisposition records a new version of the account of one workstream of a closed case.
func (s *CaseService) CorrectDisposition(ctx context.Context, id domain.CaseID, in domain.DispositionInput, actor string) (domain.Case, error) {
	return s.change(ctx, id, func(c *domain.Case) error { return c.CorrectDisposition(in, actor, s.clock.Now()) })
}

// SetTriage records a person's triage state for a CVE. It is its own state: it changes no
// case, no workstream and no decision.
func (s *CaseService) SetTriage(ctx context.Context, cve string, state domain.TriageState, note, actor string) (domain.Triage, error) {
	issue, err := domain.CVEIssue(cve)
	if err != nil {
		return domain.Triage{}, err
	}
	t, err := domain.NewTriage(issue, state, note, actor, s.clock.Now())
	if err != nil {
		return domain.Triage{}, err
	}
	if err := s.store.SaveTriage(ctx, t); err != nil {
		return domain.Triage{}, err
	}
	return t, nil
}

// Triage reads the triage state in force. With CVEs named it answers one row for each, in the
// order asked, and a CVE nobody has touched is awaiting triage; with none it lists every CVE a
// person has set a state for.
func (s *CaseService) Triage(ctx context.Context, cves []string) ([]domain.Triage, error) {
	issues := make([]domain.CaseIssue, 0, len(cves))
	keys := make([]string, 0, len(cves))
	for _, cve := range cves {
		issue, err := domain.CVEIssue(cve)
		if err != nil {
			return nil, err
		}
		issues, keys = append(issues, issue), append(keys, issue.Key)
	}
	stored, err := s.store.Triages(ctx, keys)
	if err != nil {
		return nil, err
	}
	if len(issues) == 0 {
		return stored, nil
	}
	by := make(map[string]domain.Triage, len(stored))
	for _, t := range stored {
		by[t.Issue.Key] = t
	}
	out := make([]domain.Triage, 0, len(issues))
	for _, issue := range issues {
		t, ok := by[issue.Key]
		if !ok {
			t = domain.Triage{Issue: issue, State: domain.TriageAwaiting}
		}
		out = append(out, t)
	}
	return out, nil
}
