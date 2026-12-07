package app

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The stored associations of the PSIRT ladder (EDR-PSIRT-02 D4, D5; step I3). A background
// pass ties the CVEs of the world index to the components of the estate and stores each tie
// with its rung, so that a page read computes nothing and walks nothing: it reads rows.
//
// The pass decides nothing about applicability. Rungs 2 to 4 say "may be present"; the
// version verdict is the engine's, and rung 1 is the engine's own match, read from the match
// table. The pass never compares a version.

// IndexLineNames is what the live source records of one index line say the CVE affects: the
// names ("vendor:product[:package]") and the package identities ("type/namespace/name").
//
// Affected and Packages are what the CVE's OWN records state (NVD's, CVE.org's). NamedAffected
// and NamedPackages are what the records state that only name the CVE (a vendor advisory, step
// I7); they are tied only while the CVE is new (domain.NamingRecordNamesTie), which
// HasOwnRecord and OwnPublished decide.
type IndexLineNames struct {
	CVE      string
	Affected []string
	Packages []string

	NamedAffected []string
	NamedPackages []string
	// HasOwnRecord reports that some source holds the CVE's own live record, and OwnPublished
	// is the earliest publication time such a record states (zero when none states one).
	HasOwnRecord bool
	OwnPublished time.Time
}

// EngineTie is one live match the engine holds for a CVE that has an index line.
type EngineTie struct {
	CVE           string
	ReleaseID     string
	ComponentPURL string
	ComponentName string
}

// CandidateStore is what a pass reads and writes. Everything it reads is Knowledge's own.
type CandidateStore interface {
	// IndexNames returns one entry per CVE of the index whose live records name something.
	IndexNames(ctx context.Context) ([]IndexLineNames, error)
	// IndexEngineTies returns the engine's live matches of the CVEs that have an index line.
	IndexEngineTies(ctx context.Context) ([]EngineTie, error)
	AliasesInForce(ctx context.Context) ([]domain.Alias, error)
	// Associations returns every stored association, retired ones included: a pass needs
	// them to reactivate a tie under its own id instead of creating a second one.
	Associations(ctx context.Context) ([]domain.Association, error)
	// ApplyAssociationChanges writes the changes of one pass in one transaction.
	ApplyAssociationChanges(ctx context.Context, changes []domain.AssociationChange) error
}

// Why a release was not checked (D4: no match is not proof of absence).
const (
	NotCheckedNoSBOM     = "no_sbom"              // the release has no SBOM to read
	NotCheckedUnreadable = "inventory_unreadable" // Evidence did not answer for it
)

// ReleaseNotChecked is a release the last pass could not look at. Its stored ties are left as
// they were, and it must never read as "nothing found".
type ReleaseNotChecked struct {
	ReleaseID   string
	ProductID   string
	ProductName string
	Reason      string
}

// MatchingStatus is how the matching is doing, as a page states it beside the rows.
type MatchingStatus struct {
	// LastSuccessAt is when the last complete pass ended; zero = none since this node started.
	LastSuccessAt time.Time
	// LastError is the last pass's error; empty when the last pass was good.
	LastError string
	// Releases is how many releases the estate had at the last complete pass, Checked how
	// many of them were read, and NotChecked which were not and why.
	Releases   int
	Checked    int
	NotChecked []ReleaseNotChecked
}

// CandidatePassReport is what one pass did.
type CandidatePassReport struct {
	Releases   int
	Checked    int
	NotChecked int
	Components int
	Lines      int // index lines that name something
	Ties       int // ties in force after the pass
	Created    int
	Changed    int
	Retired    int
}

// ErrCandidatesUnwired is a pass on a node that has no estate source: there is nothing to tie
// the index to.
var ErrCandidatesUnwired = errors.New("psirt: no estate source wired on this node")

// CandidateService runs the passes.
type CandidateService struct {
	estate    EstateProducts
	sboms     ReleaseSBOMSource
	inventory InventoryReader
	store     CandidateStore
	clock     Clock

	// passMu lets one pass run at a time: two passes writing the same plan would collide.
	passMu sync.Mutex
	// mu guards what a pass leaves behind for readers and for a re-tie without a walk.
	mu     sync.Mutex
	kept   *estateSnapshot
	status MatchingStatus
	// nudge asks the loop that runs the passes for one now (Nudge).
	nudge chan struct{}
}

// estateSnapshot is the estate as one walk read it.
type estateSnapshot struct {
	index      *domain.LadderIndex
	productOf  map[string]ProductRef // every release of the estate
	checked    map[string]struct{}   // the releases whose inventory was read
	notChecked []ReleaseNotChecked
}

// NewCandidateService wires the passes. A nil estate, SBOM source or inventory reader makes
// every pass fail with ErrCandidatesUnwired, which the status then states.
func NewCandidateService(estate EstateProducts, sboms ReleaseSBOMSource, inventory InventoryReader, store CandidateStore, clock Clock) *CandidateService {
	return &CandidateService{estate: estate, sboms: sboms, inventory: inventory, store: store, clock: clock, nudge: make(chan struct{}, 1)}
}

// Nudge asks the loop that runs the passes to run one now instead of waiting out its period
// (EDR-PSIRT-02 D5 item 4): a release's correlation completed, so its new inventory is to be
// tied to the index today, or an alias statement raised ties the engine is now asked about. It
// never blocks, and a burst of nudges while a pass is pending is one pass: what a pass does is
// decided by what is stored, not by how often it was asked.
func (s *CandidateService) Nudge() {
	select {
	case s.nudge <- struct{}{}:
	default:
	}
}

// NudgeC is the wake-up channel the composition root's loop selects on beside its period.
func (s *CandidateService) NudgeC() <-chan struct{} { return s.nudge }

// Status is how the matching is doing since this node started.
func (s *CandidateService) Status() MatchingStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.status
	out.NotChecked = append([]ReleaseNotChecked(nil), s.status.NotChecked...)
	return out
}

// RunOnce walks the estate, ties the index to it and stores the result. A release that cannot
// be read is reported as not checked and its stored ties stay; only a failure to read the
// estate's list of releases, the index or the store fails the pass, and then nothing changes.
func (s *CandidateService) RunOnce(ctx context.Context) (CandidatePassReport, error) {
	s.passMu.Lock()
	defer s.passMu.Unlock()
	snap, err := s.walk(ctx)
	if err != nil {
		return CandidatePassReport{}, s.failed(err)
	}
	estate := make(map[string]struct{}, len(snap.productOf))
	for id := range snap.productOf {
		estate[id] = struct{}{}
	}
	rep, err := s.tie(ctx, snap, estate)
	if err != nil {
		return CandidatePassReport{}, s.failed(err)
	}
	s.mu.Lock()
	s.kept = snap
	s.status = MatchingStatus{
		LastSuccessAt: s.clock.Now().UTC(), Releases: len(snap.productOf), Checked: len(snap.checked),
		NotChecked: snap.notChecked,
	}
	s.mu.Unlock()
	return rep, nil
}

// Retie ties the index again to the estate the last walk read, without walking: what an alias
// statement needs to take effect at once. applied is false when no walk has completed since
// this node started; the next pass then does it.
func (s *CandidateService) Retie(ctx context.Context) (applied bool, err error) {
	s.passMu.Lock()
	defer s.passMu.Unlock()
	s.mu.Lock()
	snap := s.kept
	s.mu.Unlock()
	if snap == nil {
		return false, nil
	}
	// The estate was not read now, so no release is called gone on the strength of an old walk.
	if _, err := s.tie(ctx, snap, nil); err != nil {
		return false, err
	}
	return true, nil
}

func (s *CandidateService) failed(err error) error {
	s.mu.Lock()
	s.status.LastError = err.Error()
	s.mu.Unlock()
	return err
}

// walk reads every release's product and inventory. It is the one place the matching talks to
// Registry and Evidence.
func (s *CandidateService) walk(ctx context.Context) (*estateSnapshot, error) {
	if s.estate == nil || s.sboms == nil || s.inventory == nil {
		return nil, ErrCandidatesUnwired
	}
	releases, err := s.estate.ReleaseProducts(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(releases))
	for id := range releases {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	snap := &estateSnapshot{productOf: releases, checked: map[string]struct{}{}}
	var comps []domain.LadderComponent
	for _, id := range ids {
		// A pass that ran out of time must not report the rest of the estate as unreadable.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ref := releases[id]
		skip := func(reason string) {
			snap.notChecked = append(snap.notChecked, ReleaseNotChecked{ReleaseID: id, ProductID: ref.ID, ProductName: ref.Name, Reason: reason})
		}
		evidenceID, found, err := s.sboms.SBOMForRelease(ctx, id)
		if err != nil {
			skip(NotCheckedUnreadable)
			continue
		}
		if !found {
			skip(NotCheckedNoSBOM)
			continue
		}
		inv, err := s.inventory.GetInventory(ctx, evidenceID)
		if err != nil {
			skip(NotCheckedUnreadable)
			continue
		}
		snap.checked[id] = struct{}{}
		for _, c := range inv.Components {
			comps = append(comps, domain.LadderComponent{
				ReleaseID: id, Name: strings.TrimSpace(c.Name), Source: strings.TrimSpace(c.Source), PURL: strings.TrimSpace(c.PURL),
			})
		}
	}
	snap.index = domain.NewLadderIndex(comps)
	return snap, nil
}

// tie computes the ties the estate snapshot and the index give, and stores the difference to
// what is stored. estate is every release the estate has, or nil when it was not read now.
func (s *CandidateService) tie(ctx context.Context, snap *estateSnapshot, estate map[string]struct{}) (CandidatePassReport, error) {
	lines, err := s.store.IndexNames(ctx)
	if err != nil {
		return CandidatePassReport{}, err
	}
	aliases, err := s.store.AliasesInForce(ctx)
	if err != nil {
		return CandidatePassReport{}, err
	}
	engine, err := s.store.IndexEngineTies(ctx)
	if err != nil {
		return CandidatePassReport{}, err
	}
	existing, err := s.store.Associations(ctx)
	if err != nil {
		return CandidatePassReport{}, err
	}
	book := domain.NewAliasBook(aliases)
	desired := map[domain.AssociationKey]domain.DesiredAssociation{}
	rejectedOnly := map[domain.AssociationKey]struct{}{}
	now := s.clock.Now()
	for _, l := range lines {
		affected, packages := l.Affected, l.Packages
		if domain.NamingRecordNamesTie(l.HasOwnRecord, l.OwnPublished, now) {
			affected = append(append([]string(nil), affected...), l.NamedAffected...)
			packages = append(append([]string(nil), packages...), l.NamedPackages...)
		}
		found, rejected := snap.index.Candidates(domain.LineNames{Refs: domain.AffectedRefs(affected), Packages: packages}, book)
		for i, e := range found {
			c := snap.index.Component(i)
			ref := snap.productOf[c.ReleaseID]
			key := domain.AssociationKey{CVE: l.CVE, ReleaseID: c.ReleaseID, ComponentKey: c.Key()}
			desired[key] = domain.DesiredAssociation{
				Key: key, ComponentName: c.Name, ComponentPURL: c.PURL, ComponentIdentity: c.Identity(),
				ProductID: ref.ID, ProductName: ref.Name, Evidence: e,
			}
		}
		for i := range rejected {
			c := snap.index.Component(i)
			rejectedOnly[domain.AssociationKey{CVE: l.CVE, ReleaseID: c.ReleaseID, ComponentKey: c.Key()}] = struct{}{}
		}
	}
	// The engine's own match is rung 1 whatever the names say, also for a release this pass
	// could not read: it is evidence Knowledge already holds. A match of a release the estate
	// no longer has ties nothing.
	for _, t := range engine {
		ref, known := snap.productOf[t.ReleaseID]
		if !known {
			continue
		}
		key := domain.AssociationKey{CVE: t.CVE, ReleaseID: t.ReleaseID, ComponentKey: domain.ComponentKey(t.ComponentPURL, t.ComponentName)}
		desired[key] = domain.DesiredAssociation{
			Key: key, ComponentName: t.ComponentName, ComponentPURL: t.ComponentPURL,
			ComponentIdentity: domain.ComponentIdentity(t.ComponentPURL, t.ComponentName),
			ProductID:         ref.ID, ProductName: ref.Name,
			Evidence: domain.Evidence{Rung: domain.RungMatch, MatchedOn: domain.MatchedOnEngine, Field: domain.FieldEngine},
		}
		delete(rejectedOnly, key)
	}
	want := make([]domain.DesiredAssociation, 0, len(desired))
	for _, d := range desired {
		want = append(want, d)
	}
	changes := domain.PlanAssociations(existing, want, domain.AssociationScope{Checked: snap.checked, Estate: estate, RejectedOnly: rejectedOnly}, s.clock.Now())
	if err := s.store.ApplyAssociationChanges(ctx, changes); err != nil {
		return CandidatePassReport{}, err
	}
	rep := CandidatePassReport{
		Releases: len(snap.productOf), Checked: len(snap.checked), NotChecked: len(snap.notChecked),
		Components: snap.index.Len(), Lines: len(lines),
	}
	wasActive := make(map[int64]bool, len(existing))
	for _, a := range existing {
		wasActive[a.ID] = a.Active()
		if a.Active() {
			rep.Ties++
		}
	}
	for _, c := range changes {
		switch c.Kind {
		case domain.ChangeCreate:
			rep.Created++
			rep.Ties++
		case domain.ChangeRetire:
			rep.Retired++
			rep.Ties--
		default:
			rep.Changed++
			if !wasActive[c.Association.ID] { // a retired row is in force again
				rep.Ties++
			}
		}
	}
	return rep, nil
}
