package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/registry/domain"
)

// Merging a project into another project of the same product (EDR-KERNEL-01 D6).
//
// A rename to a name another project of the product already carries is refused (D5). The usual
// cause is a CI job that once sent a slightly different name, so one real project's releases sit
// under two rows. A merge moves every release of the SOURCE under the TARGET and removes the
// emptied source row. Only Registry changes: every other context keys its state by release and
// reads the owning project live from Registry, so findings, decisions and watches follow the
// releases with no event and no restart.

var (
	// ErrProjectMergesUnavailable is returned when no merge store is wired.
	ErrProjectMergesUnavailable = errors.New("registry: project merges are not enabled on this node")
	// ErrMergeSameProject is a merge of a project into itself.
	ErrMergeSameProject = errors.New("registry: a project cannot be merged into itself")
	// ErrMergeOtherProduct is a merge across products. A project belongs to one product; moving
	// releases to another product's project would change whose estate they are.
	ErrMergeOtherProduct = errors.New("registry: both projects must belong to the same product")
	// ErrMergeVersionClash is the database's last word when a moved release would land on a
	// version the target already has. Since D6 C1b (owner, 2026-12-21) the merge renames such a
	// release instead of refusing, so this only surfaces if the unique index is reached anyway.
	ErrMergeVersionClash = errors.New("registry: both projects have a release of the same version")
	// ErrMergeNoActor is a merge with no named person.
	ErrMergeNoActor = errors.New("registry: a merge needs the person who asks for it")
)

// MergeRelease is one release as the merge sees it.
type MergeRelease struct {
	ID, Version string
	// NewVersion is set when the target already has Version: the release moves under this
	// name instead, so both builds are kept side by side (D6 C1b). Empty means unchanged.
	NewVersion string
}

// MergedSuffix is what a clashing release's version gains when it moves (D6 C1b).
const MergedSuffix = "-merged"

// mergedVersion is the first of `<v>-merged`, `<v>-merged-2`, … that no release of either
// project carries yet. taken is updated so two clashing releases never pick the same name.
func mergedVersion(v string, taken map[string]bool) string {
	name := v + MergedSuffix
	for n := 2; taken[name]; n++ {
		name = fmt.Sprintf("%s%s-%d", v, MergedSuffix, n)
	}
	taken[name] = true
	return name
}

// MergeProjectRef names a project as it was when the merge looked at it.
type MergeProjectRef struct {
	ID, ProductID, Name string
}

// ProjectMergeState is what the store reads, under lock, before a merge decides.
type ProjectMergeState struct {
	Source, Target                 MergeProjectRef
	SourceReleases, TargetReleases []MergeRelease
	// SourceTags are the source project's own tags. They are removed with the source row: the
	// target's own tags stay, and a moved release keeps its own (D6 C2).
	SourceTags []string
	// SourceHasRequirements / SourceHasBuildProfile tell whether the source project has its own
	// CR/IR/AR or build profile now. Those tables are append-only, so the rows stay as history,
	// but nothing reads them once the source row is gone (D6 C2).
	SourceHasRequirements, SourceHasBuildProfile bool
}

// ProjectMerge is the outcome of a merge, or of its dry run.
type ProjectMerge struct {
	Source, Target MergeProjectRef
	// Moved lists the releases that move (or, in a dry run, would move), by version.
	Moved []MergeRelease
	// Clashes lists the versions both projects have. Each such source release moves under its
	// NewVersion (D6 C1b); the list says which ones were renamed.
	Clashes []string
	// DroppedTags, DroppedRequirements and DroppedBuildProfile name the source project's own
	// settings that stop applying.
	DroppedTags                              []string
	DroppedRequirements, DroppedBuildProfile bool
	Actor, Via                               string
	At                                       time.Time
	DryRun                                   bool
}

// ProjectMergeStore runs a merge in one transaction. It locks both project rows, reads their
// state, hands it to decide, and writes only when decide returns a merge that is not a dry run:
// the releases move, the source's own tags and row are removed and one audit row is written.
// A project that does not exist is ErrUnknownProject.
type ProjectMergeStore interface {
	MergeProject(ctx context.Context, source, target domain.ProjectID, decide func(ProjectMergeState) (ProjectMerge, error)) (ProjectMerge, error)
}

// WithProjectMerges wires the merge store and the clock that stamps each merge.
func (s *RegistryService) WithProjectMerges(store ProjectMergeStore, now func() time.Time) *RegistryService {
	s.merges, s.mergeClock = store, now
	return s
}

// MergeProject moves every release of source under target (EDR-KERNEL-01 D6). With dryRun it
// writes nothing and reports what the merge would do, clashes included. The checks run on the
// state the store read under lock, so a release registered meanwhile cannot slip past them.
func (s *RegistryService) MergeProject(ctx context.Context, source, target domain.ProjectID, actor, via string, dryRun bool) (ProjectMerge, error) {
	if s.merges == nil {
		return ProjectMerge{}, ErrProjectMergesUnavailable
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return ProjectMerge{}, ErrMergeNoActor
	}
	if source == target {
		return ProjectMerge{}, ErrMergeSameProject
	}
	at := s.mergeClock().UTC()
	return s.merges.MergeProject(ctx, source, target, func(st ProjectMergeState) (ProjectMerge, error) {
		return decideMerge(st, actor, via, at, dryRun)
	})
}

// decideMerge is the rule of D6 over the state read under lock.
func decideMerge(st ProjectMergeState, actor, via string, at time.Time, dryRun bool) (ProjectMerge, error) {
	if st.Source.ProductID != st.Target.ProductID {
		return ProjectMerge{}, ErrMergeOtherProduct
	}
	have := make(map[string]bool, len(st.TargetReleases))
	taken := make(map[string]bool, len(st.TargetReleases)+len(st.SourceReleases))
	for _, r := range st.TargetReleases {
		have[r.Version], taken[r.Version] = true, true
	}
	for _, r := range st.SourceReleases {
		taken[r.Version] = true
	}
	m := ProjectMerge{
		Source: st.Source, Target: st.Target,
		Moved: []MergeRelease{}, Clashes: []string{},
		DroppedTags:         append([]string{}, st.SourceTags...),
		DroppedRequirements: st.SourceHasRequirements, DroppedBuildProfile: st.SourceHasBuildProfile,
		Actor: actor, Via: via, At: at, DryRun: dryRun,
	}
	source := append([]MergeRelease{}, st.SourceReleases...)
	// A project's versions are unique (the index on project_id, version), so this order is total.
	sort.Slice(source, func(i, j int) bool { return source[i].Version < source[j].Version })
	for _, r := range source {
		if have[r.Version] {
			m.Clashes = append(m.Clashes, r.Version)
			r.NewVersion = mergedVersion(r.Version, taken)
		}
		m.Moved = append(m.Moved, r)
	}
	sort.Strings(m.Clashes)
	sort.Strings(m.DroppedTags)
	return m, nil
}
