package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/governance/domain"
)

// The Security Issue (EDR-PSIRT-02 D11, D12; step I9 part 1). The service keeps the issues, the
// identifiers joined into them, and the merges between them, and reads Knowledge's source
// records only to PROPOSE joins: a record that names a CVE is that source's statement, and a
// person approves every join. It decides nothing about any Finding and changes no Position.

var (
	// ErrIssueNotFound: no issue has the id named, or no issue holds the identifier named.
	ErrIssueNotFound = errors.New("governance: no such security issue")
	// ErrIssueAbsorbed: the issue was merged into another one; act on the survivor.
	ErrIssueAbsorbed = errors.New("governance: the issue was merged into another; act on the issue it was merged into")
	// ErrIdentifierTaken: the identifier is in force on another issue; joining it from there
	// is a merge of the two issues.
	ErrIdentifierTaken = errors.New("governance: the identifier belongs to another issue; merge the two issues instead")
	// ErrMergeNotFound: no merge has the id named.
	ErrMergeNotFound = errors.New("governance: no such merge")
)

// IdentifierTakenError names the issue that holds the identifier in force.
type IdentifierTakenError struct {
	Kind, Key string
	Issue     domain.IssueID
}

func (e *IdentifierTakenError) Error() string {
	return fmt.Sprintf("%s: %s %s is held by issue %s", ErrIdentifierTaken, e.Kind, e.Key, e.Issue)
}

func (e *IdentifierTakenError) Unwrap() error { return ErrIdentifierTaken }

// IssueAbsorbedError names the issue an issue was merged into.
type IssueAbsorbedError struct {
	Issue, Survivor domain.IssueID
}

func (e *IssueAbsorbedError) Error() string {
	return fmt.Sprintf("%s: issue %s was merged into %s", ErrIssueAbsorbed, e.Issue, e.Survivor)
}

func (e *IssueAbsorbedError) Unwrap() error { return ErrIssueAbsorbed }

// IssueStore is the persistence seam of the issues. Nothing is ever deleted: a split ends a row.
type IssueStore interface {
	// CreateIssue writes a new issue with its founding identifier. An *IdentifierTakenError
	// when that identifier is in force on another issue.
	CreateIssue(ctx context.Context, i domain.Issue) error
	GetIssue(ctx context.Context, id domain.IssueID) (domain.Issue, bool, error)
	// IssueByIdentifier names the issue that holds the identifier in force, merges not followed.
	IssueByIdentifier(ctx context.Context, kind, key string) (domain.IssueID, bool, error)
	// AddIdentifier writes a joined identifier and returns it with its Seq. An
	// *IdentifierTakenError when it is in force on another issue.
	AddIdentifier(ctx context.Context, issue domain.IssueID, id domain.IssueIdentifier) (domain.IssueIdentifier, error)
	// EndIdentifier writes a split; ErrConcurrent when another writer ended it first.
	EndIdentifier(ctx context.Context, issue domain.IssueID, id domain.IssueIdentifier) error
	// SaveMerge writes a merge and returns it with its ID. An *IssueAbsorbedError when the
	// absorbed issue is already absorbed by another.
	SaveMerge(ctx context.Context, m domain.IssueMerge) (domain.IssueMerge, error)
	GetMerge(ctx context.Context, id int64) (domain.IssueMerge, bool, error)
	// SplitMerge writes a merge's split; ErrConcurrent when another writer split it first.
	SplitMerge(ctx context.Context, m domain.IssueMerge) error
	// IssueSurvivor names the issue that absorbed id; found is false when id is absorbed by none.
	IssueSurvivor(ctx context.Context, id domain.IssueID) (domain.IssueID, bool, error)
	// IssueFamily lists root and every issue absorbed into it, directly or not, root first.
	IssueFamily(ctx context.Context, root domain.IssueID) ([]domain.IssueID, error)
	// IssueMerges lists every merge, in force or split, that names one of the issues.
	IssueMerges(ctx context.Context, ids []domain.IssueID) ([]domain.IssueMerge, error)
	// IssueCases lists the cases of the issues, open ones first.
	IssueCases(ctx context.Context, ids []domain.IssueID) ([]CaseSummary, error)
	// IssueCVEs lists the CVEs a case on the issue reads: the issue's own, then those of every
	// issue absorbed into it that has no case of its own (an absorbed issue with a case keeps
	// reading them on that case until a person consolidates the two).
	IssueCVEs(ctx context.Context, id domain.IssueID) ([]string, error)
	// References lists what the issues and their cases point at (PSIRTReferences).
	References(ctx context.Context) (PSIRTReferences, error)
}

// PSIRTReferences is what the Security Issues and their cases point at, for Knowledge's
// retention of its PSIRT index (EDR-PSIRT-02 O1, O5; PSIRT-RETAIN-1): a source record that
// names one of these is never pruned. CVEs are every CVE an issue holds in force and every CVE
// a case or one of its exposures was ever about; Advisories are every advisory an issue holds
// in force. A split releases an identifier (O5: the protection follows the reference); a case
// is never deleted, so its CVEs stay referenced. Both lists are sorted, each entry once.
type PSIRTReferences struct {
	CVEs       []string
	Advisories []AdvisoryRef
}

// AdvisoryRef names one advisory by the source that published it and its id there.
type AdvisoryRef struct {
	Source string
	Key    string
}

// PSIRTRecord is one source record that names a CVE, in that source's words, as Knowledge
// states it. Own is true for the CVE's own record.
type PSIRTRecord struct {
	Source    string
	SourceID  string
	Own       bool
	Severity  string
	Score     float64
	Published time.Time
}

// IssueRecords reads the source records that name one CVE from Knowledge's read API.
type IssueRecords interface {
	PSIRTRecords(ctx context.Context, cve string) ([]PSIRTRecord, error)
}

// ProposedJoin is a join a source states and no person has approved: an advisory that names a
// CVE of the issue. It is shown first with the statement it rests on, and a person decides.
// HeldBy names the issue that holds the identifier already, when one does: joining it is then
// a merge of the two issues.
type ProposedJoin struct {
	Kind      string
	Key       string
	Source    string
	Statement string
	NamesCVE  string
	Severity  string
	Published time.Time
	HeldBy    domain.IssueID
}

// IssueView is one issue as a person reads it: the issue asked, the issue it was merged into
// (Root, itself when none), every issue of that family with its identifiers, the merges, the
// cases, the CVEs, and the joins the sources propose.
type IssueView struct {
	Issue  domain.Issue
	Root   domain.IssueID
	Family []domain.Issue
	Merges []domain.IssueMerge
	Cases  []CaseSummary
	// CVEs are the CVEs in force across the family.
	CVEs []string
	// OpenCases counts the open cases of the family: more than one is a pair a merge left,
	// which a person consolidates (D14); until then both stay open and both are counted.
	OpenCases int
	Proposals []ProposedJoin
	// ProposalsRead is false when Knowledge was not asked or did not answer; ProposalsError
	// says why. An unread proposal is never "no proposal".
	ProposalsRead  bool
	ProposalsError string
}

// IssueService keeps the Security Issues.
type IssueService struct {
	store   IssueStore
	records IssueRecords // nil: no Knowledge seam, no proposals
	clock   Clock
	// undo undoes the case consolidations a split of a merge separates; nil: none to undo.
	undo ConsolidationUndoer
}

// ConsolidationUndoer undoes the consolidations a split separates (D14): those with one case
// about an issue of the absorbed family and the other not.
type ConsolidationUndoer interface {
	UndoConsolidations(ctx context.Context, absorbedFamily []domain.IssueID, reason, actor string) error
}

// WithConsolidationUndo attaches what undoes consolidations when a merge is split.
func (s *IssueService) WithConsolidationUndo(u ConsolidationUndoer) *IssueService {
	s.undo = u
	return s
}

// NewIssueService wires the service over its store.
func NewIssueService(store IssueStore, clock Clock) *IssueService {
	return &IssueService{store: store, clock: clock}
}

// WithRecords attaches Knowledge's source records, which the proposals are read from.
func (s *IssueService) WithRecords(r IssueRecords) *IssueService {
	s.records = r
	return s
}

// References lists what the issues and their cases point at.
func (s *IssueService) References(ctx context.Context) (PSIRTReferences, error) {
	return s.store.References(ctx)
}

// root follows the merges up from id to the issue nobody absorbed.
func (s *IssueService) root(ctx context.Context, id domain.IssueID) (domain.IssueID, error) {
	seen := map[domain.IssueID]bool{id: true}
	for {
		up, absorbed, err := s.store.IssueSurvivor(ctx, id)
		if err != nil || !absorbed {
			return id, err
		}
		if seen[up] {
			return "", fmt.Errorf("governance: the merges of issue %s form a loop", id)
		}
		seen[up], id = true, up
	}
}

func (s *IssueService) get(ctx context.Context, id domain.IssueID) (domain.Issue, error) {
	i, found, err := s.store.GetIssue(ctx, id)
	if err != nil {
		return domain.Issue{}, err
	}
	if !found {
		return domain.Issue{}, ErrIssueNotFound
	}
	return i, nil
}

// Get reads one issue as a person sees it.
func (s *IssueService) Get(ctx context.Context, id domain.IssueID) (IssueView, error) {
	issue, err := s.get(ctx, id)
	if err != nil {
		return IssueView{}, err
	}
	root, err := s.root(ctx, id)
	if err != nil {
		return IssueView{}, err
	}
	ids, err := s.store.IssueFamily(ctx, root)
	if err != nil {
		return IssueView{}, err
	}
	v := IssueView{Issue: issue, Root: root}
	held := map[string]bool{}
	for _, fid := range ids {
		member := issue
		if fid != issue.ID {
			if member, err = s.get(ctx, fid); err != nil {
				return IssueView{}, err
			}
		}
		v.Family = append(v.Family, member)
		for _, ident := range member.Identifiers {
			if ident.InForce() {
				held[ident.Kind+" "+ident.Key] = true
			}
		}
		v.CVEs = append(v.CVEs, member.CVEs()...)
	}
	if v.Merges, err = s.store.IssueMerges(ctx, ids); err != nil {
		return IssueView{}, err
	}
	if v.Cases, err = s.store.IssueCases(ctx, ids); err != nil {
		return IssueView{}, err
	}
	for _, c := range v.Cases {
		if c.State.Open() {
			v.OpenCases++
		}
	}
	if err := s.propose(ctx, &v, held); err != nil {
		return IssueView{}, err
	}
	return v, nil
}

// propose reads, for each CVE of the family, the records that name it and are not its own,
// and lists those the family does not hold yet. A record Knowledge cannot give is said, never
// read as "nothing proposed".
func (s *IssueService) propose(ctx context.Context, v *IssueView, held map[string]bool) error {
	if s.records == nil {
		v.ProposalsError = "the Knowledge seam is not wired on this node"
		return nil
	}
	v.ProposalsRead = true
	for _, cve := range v.CVEs {
		records, err := s.records.PSIRTRecords(ctx, cve)
		if err != nil {
			v.Proposals, v.ProposalsRead, v.ProposalsError = nil, false, err.Error()
			return nil
		}
		for _, r := range records {
			if r.Own || held[domain.IdentifierAdvisory+" "+r.SourceID] {
				continue
			}
			held[domain.IdentifierAdvisory+" "+r.SourceID] = true
			p := ProposedJoin{
				Kind: domain.IdentifierAdvisory, Key: r.SourceID, Source: r.Source, NamesCVE: cve,
				Statement: r.Source + " " + r.SourceID + " names " + cve, Severity: r.Severity, Published: r.Published,
			}
			holder, found, err := s.store.IssueByIdentifier(ctx, domain.IdentifierAdvisory, r.SourceID)
			if err != nil {
				return err
			}
			if found {
				p.HeldBy = holder
			}
			v.Proposals = append(v.Proposals, p)
		}
	}
	return nil
}

// ByCVE reads the issue that holds a CVE in force.
func (s *IssueService) ByCVE(ctx context.Context, cve string) (IssueView, error) {
	key, err := domain.NormalizeIdentifier(domain.IdentifierCVE, cve)
	if err != nil {
		return IssueView{}, err
	}
	id, found, err := s.store.IssueByIdentifier(ctx, domain.IdentifierCVE, key)
	if err != nil {
		return IssueView{}, err
	}
	if !found {
		return IssueView{}, ErrIssueNotFound
	}
	return s.Get(ctx, id)
}

// active reads an issue a person acts on: it must exist and must not be absorbed by another.
func (s *IssueService) active(ctx context.Context, id domain.IssueID) (domain.Issue, error) {
	issue, err := s.get(ctx, id)
	if err != nil {
		return domain.Issue{}, err
	}
	if up, absorbed, err := s.store.IssueSurvivor(ctx, id); err != nil {
		return domain.Issue{}, err
	} else if absorbed {
		return domain.Issue{}, &IssueAbsorbedError{Issue: id, Survivor: up}
	}
	return issue, nil
}

// Join joins one identifier into an issue as a person's act (D12).
func (s *IssueService) Join(ctx context.Context, id domain.IssueID, in domain.JoinInput, actor string) (IssueView, error) {
	issue, err := s.active(ctx, id)
	if err != nil {
		return IssueView{}, err
	}
	ident, err := issue.Join(in, actor, s.clock.Now())
	if err != nil {
		return IssueView{}, err
	}
	if _, err := s.store.AddIdentifier(ctx, id, ident); err != nil {
		return IssueView{}, err
	}
	return s.Get(ctx, id)
}

// SplitIdentifier ends one joined identifier of an issue: it is no longer the issue's, and the
// record of the join and of its undoing stays.
func (s *IssueService) SplitIdentifier(ctx context.Context, id domain.IssueID, seq int64, reason, actor string) (IssueView, error) {
	issue, err := s.get(ctx, id)
	if err != nil {
		return IssueView{}, err
	}
	ended, err := issue.Split(seq, reason, actor, s.clock.Now())
	if err != nil {
		return IssueView{}, err
	}
	if err := s.store.EndIdentifier(ctx, id, ended); err != nil {
		return IssueView{}, err
	}
	return s.Get(ctx, id)
}

// Merge records that absorbed is the same issue as survivor, as a person's act. Nothing is
// moved: each keeps its identifiers and its case, and a read follows the merge. Two open cases
// for one issue are left open, both counted, for a person to consolidate (D14).
func (s *IssueService) Merge(ctx context.Context, survivor, absorbed domain.IssueID, reason, actor string) (IssueView, error) {
	m, err := domain.NewMerge(survivor, absorbed, reason, actor, s.clock.Now())
	if err != nil {
		return IssueView{}, err
	}
	for _, id := range []domain.IssueID{survivor, absorbed} {
		if _, err := s.active(ctx, id); err != nil {
			return IssueView{}, err
		}
	}
	if _, err := s.store.SaveMerge(ctx, m); err != nil {
		return IssueView{}, err
	}
	return s.Get(ctx, survivor)
}

// SplitMerge ends a merge: both issues are as they were before it. It answers the view of the
// issue that had been the survivor.
func (s *IssueService) SplitMerge(ctx context.Context, mergeID int64, reason, actor string) (IssueView, error) {
	m, found, err := s.store.GetMerge(ctx, mergeID)
	if err != nil {
		return IssueView{}, err
	}
	if !found {
		return IssueView{}, ErrMergeNotFound
	}
	if err := m.Split(strings.TrimSpace(reason), actor, s.clock.Now()); err != nil {
		return IssueView{}, err
	}
	if s.undo != nil {
		// The consolidations the split separates are undone first: if that fails, the merge
		// stays in force and nothing is half done.
		family, err := s.store.IssueFamily(ctx, m.Absorbed)
		if err != nil {
			return IssueView{}, err
		}
		if err := s.undo.UndoConsolidations(ctx, family, m.SplitReason, m.SplitBy); err != nil {
			return IssueView{}, err
		}
	}
	if err := s.store.SplitMerge(ctx, m); err != nil {
		return IssueView{}, err
	}
	return s.Get(ctx, m.Survivor)
}
