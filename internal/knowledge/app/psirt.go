package app

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// ProductRef names the product a release belongs to (Registry's estate graph).
type ProductRef struct {
	ID   string
	Name string
}

// EstateProducts maps every release in the estate to its product, read from Registry's read API
// (EDR-PSIRT-01 P2). It never touches Registry's tables.
type EstateProducts interface {
	ReleaseProducts(ctx context.Context) (map[string]ProductRef, error)
}

// worldListing is the stored world index as the alert reads it (EDR-PSIRT-02 I1): the lines of
// a window, with no call to any source.
type worldListing interface {
	Listing(ctx context.Context, days int) (WorldListing, error)
}

// EngineMatch is one release component the Themis engine has already matched a CVE to.
type EngineMatch struct {
	ReleaseID string
	Component string
}

// EngineMatches reads what the engine already filed for the given CVEs: their live (not
// retired) match rows, by CVE. It is Knowledge's own correlation, read from its own store.
type EngineMatches interface {
	MatchesByCVE(ctx context.Context, cves []string) (map[string][]EngineMatch, error)
}

// MatchedOnThemis is PSIRTMatch.MatchedOn for a match the Themis engine made (exact and
// version-aware), as opposed to a name match.
const MatchedOnThemis = "themis"

// PSIRTMatch is one product component a world CVE's affected name matched (Q1, name match).
type PSIRTMatch struct {
	ProductID   string
	ProductName string
	Component   string
	MatchedOn   string
}

// PSIRTAlert is one row of the PSIRT early alert: a CVE the world published recently, its
// original (source) score, and the product components it may hit. No Themis score (owner B).
type PSIRTAlert struct {
	PublishedCVE
	// ScoreSource names where Score came from: the index source that stated the highest score
	// ("nvd", "cveorg"; owner A: the highest source score wins).
	ScoreSource string
	Matches     []PSIRTMatch
	// Sources are the stored source records that name this CVE, each with its own score and
	// status (EDR-PSIRT-02 D2). FirstNamedBy / FirstNamedAt say which source first named the
	// identifier and when Themis saw that — never the same thing as Published.
	Sources      []LineSource
	FirstNamedBy string
	FirstNamedAt time.Time
}

// PSIRTResult is the alert list plus what the page must say beside it.
type PSIRTResult struct {
	Alerts []PSIRTAlert
	// EstateUnavailable is set when the product inventory could not be read: the rows are still
	// listed, but "no product matched" would then be a lie, so the page says why instead.
	EstateUnavailable bool
	// Fed reports whether the ingest worker is switched on for this node. When it is not, the
	// list is whatever an earlier run stored, and the page says it is not fed.
	Fed bool
	// Coverage states, per source, what the worker has stored: "not covered" must never read
	// as "no match" (EDR-PSIRT-02 D3.6).
	Coverage []SourceCoverage
	// Enrichment is the state of the enrichment queue (EDR-PSIRT-02 D3.7): how many stored
	// records still wait for CVE.org's answer. nil when the index has no queue.
	Enrichment *EnrichStatus
}

// PSIRTEstateTTL is how long the product inventory is reused between reads. Releases and SBOMs
// change on upload, minutes apart at most; one walk per read would be one Evidence round-trip
// per release on every page view.
const PSIRTEstateTTL = 15 * time.Minute

// PSIRTService builds the PSIRT early alert (EDR-PSIRT-01 P2). It reads the STORED world index
// (EDR-PSIRT-02 I1: no source is walked on a page view, so no CVE is lost to a read limit) and
// name-matches each CVE against the estate's components. It decides nothing, and it asks no
// source anything: what NVD left without a score or names is filled by the enrichment queue in
// the background (I2), and a row still waiting is listed as NVD gave it.
type PSIRTService struct {
	world     worldListing
	estate    EstateProducts
	sboms     ReleaseSBOMSource
	inventory InventoryReader
	engine    EngineMatches // may be nil: carded rows get name matches only
	clock     Clock

	// mu guards the kept inventory below. It is never held across a walk, so a read is not
	// held up by a refresh that is under way.
	mu       sync.Mutex
	cachedAt time.Time
	cached   []productComponents
	// releaseOf maps a release to its product, from the same walk as cached.
	releaseOf map[string]ProductRef
	// walkMu lets one walk run at a time: a read that finds nothing kept waits for the walk
	// that is under way instead of starting a second one.
	walkMu sync.Mutex
}

type productComponents struct {
	ref   ProductRef
	comps []domain.ComponentRef
}

// NewPSIRTService wires the alert. A nil estate, SBOM source or inventory reader lists the
// world rows with EstateUnavailable set.
func NewPSIRTService(world worldListing, estate EstateProducts, sboms ReleaseSBOMSource, inventory InventoryReader, clock Clock) *PSIRTService {
	return &PSIRTService{world: world, estate: estate, sboms: sboms, inventory: inventory, clock: clock}
}

// WithEngine adds the engine's own matches: a CVE Themis already filed shows the products its
// correlation found, beside any name match (EDR-PSIRT-01 P4).
func (s *PSIRTService) WithEngine(e EngineMatches) *PSIRTService {
	s.engine = e
	return s
}

// Alerts lists the CVEs published in the last `days` days whose original score is at least
// minSeverity ("critical" | "high" | "medium" | "low"; "" = "high"), sorted by score, then
// newest first, each with the product components it may hit.
func (s *PSIRTService) Alerts(ctx context.Context, days int, minSeverity string) (PSIRTResult, error) {
	listing, err := s.world.Listing(ctx, days)
	if err != nil {
		return PSIRTResult{}, err
	}
	floor := severityFloor(minSeverity)
	alerts := make([]PSIRTAlert, len(listing.Lines))
	for i, l := range listing.Lines {
		alerts[i] = PSIRTAlert{PublishedCVE: l.PublishedCVE, ScoreSource: l.ScoreSource,
			Sources: l.Sources, FirstNamedBy: l.FirstNamedBy, FirstNamedAt: l.FirstNamedAt}
	}
	res := PSIRTResult{Fed: listing.Fed, Coverage: listing.Coverage, Enrichment: listing.Enrichment}

	products, releaseOf, estateErr := s.products(ctx)
	res.EstateUnavailable = estateErr != nil
	kept := alerts[:0]
	var carded []string
	for _, a := range alerts {
		// An unscored row is not an alert at any floor: the alert is about severity.
		if severityRankOf(a.Score) < floor {
			continue
		}
		if a.Carded {
			carded = append(carded, a.CVE)
		}
		// The bare names (no vendor) still match whole component names; the vendor:product
		// pairs also allow a path's last segment (domain.MatchComponents).
		refs := domain.AffectedRefs(append(append([]string(nil), a.Affected...), a.AffectedRefs...))
		for _, p := range products {
			for _, m := range domain.MatchComponents(refs, p.comps) {
				a.Matches = append(a.Matches, PSIRTMatch{ProductID: p.ref.ID, ProductName: p.ref.Name, Component: m.Component, MatchedOn: m.MatchedOn})
			}
		}
		kept = append(kept, a)
	}
	if err := s.addEngineMatches(ctx, kept, carded, releaseOf); err != nil {
		res.EstateUnavailable = true
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].Score != kept[j].Score {
			return kept[i].Score > kept[j].Score
		}
		if !kept[i].Published.Equal(kept[j].Published) {
			return kept[i].Published.After(kept[j].Published)
		}
		return kept[i].CVE < kept[j].CVE
	})
	res.Alerts = kept
	return res, nil
}

// addEngineMatches puts the engine's own matches first on each carded row: what Themis already
// filed is exact and version-aware, so it beats a name match for the same component, which is
// then not repeated. A release outside the estate walk (removed since) is left out.
func (s *PSIRTService) addEngineMatches(ctx context.Context, alerts []PSIRTAlert, cves []string, releaseOf map[string]ProductRef) error {
	if s.engine == nil || len(cves) == 0 || releaseOf == nil {
		return nil
	}
	byCVE, err := s.engine.MatchesByCVE(ctx, cves)
	if err != nil {
		return err
	}
	for i := range alerts {
		a := &alerts[i]
		seen := map[[2]string]struct{}{}
		var engine []PSIRTMatch
		for _, m := range byCVE[a.CVE] {
			ref, ok := releaseOf[m.ReleaseID]
			if !ok {
				continue
			}
			key := [2]string{ref.ID, m.Component}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			engine = append(engine, PSIRTMatch{ProductID: ref.ID, ProductName: ref.Name, Component: m.Component, MatchedOn: MatchedOnThemis})
		}
		if len(engine) == 0 {
			continue
		}
		sort.Slice(engine, func(x, y int) bool {
			if engine[x].ProductName != engine[y].ProductName {
				return engine[x].ProductName < engine[y].ProductName
			}
			return engine[x].Component < engine[y].Component
		})
		for _, m := range a.Matches {
			if _, dup := seen[[2]string{m.ProductID, m.Component}]; !dup {
				engine = append(engine, m)
			}
		}
		a.Matches = engine
	}
	return nil
}

// products returns every product with the components of all its releases' latest SBOMs,
// reused for PSIRTEstateTTL. Any failure is an error: a partial estate would silently read as
// "no product matched".
func (s *PSIRTService) products(ctx context.Context) ([]productComponents, map[string]ProductRef, error) {
	return s.estateWithin(ctx, PSIRTEstateTTL)
}

// RefreshEstate walks the product inventory now unless the kept copy is younger than maxAge,
// so that a page read finds it in memory and does not pay for the walk itself (backlog
// PSIRT-COLD-READ-1). It is called from a background loop; a read that arrives while it walks
// is answered from the copy already kept. A failed walk keeps the old copy for the rest of
// its PSIRTEstateTTL. On a node with no estate source there is nothing to refresh.
func (s *PSIRTService) RefreshEstate(ctx context.Context, maxAge time.Duration) error {
	if s.estate == nil || s.sboms == nil || s.inventory == nil {
		return nil
	}
	_, _, err := s.estateWithin(ctx, maxAge)
	return err
}

// kept returns the inventory in memory when it is younger than maxAge.
func (s *PSIRTService) kept(maxAge time.Duration) ([]productComponents, map[string]ProductRef, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached != nil && s.clock.Now().Sub(s.cachedAt) < maxAge {
		return s.cached, s.releaseOf, true
	}
	return nil, nil, false
}

// estateWithin returns the kept inventory when it is younger than maxAge, and walks the estate
// otherwise. One walk runs at a time: the kept copy is looked at once before waiting for a walk
// under way and once after, so the caller that waited uses that walk's result.
func (s *PSIRTService) estateWithin(ctx context.Context, maxAge time.Duration) ([]productComponents, map[string]ProductRef, error) {
	if s.estate == nil || s.sboms == nil || s.inventory == nil {
		return nil, nil, errEstateUnwired
	}
	unlock := func() {}
	defer func() { unlock() }()
	for pass := 0; pass < 2; pass++ {
		if comps, releaseOf, ok := s.kept(maxAge); ok {
			return comps, releaseOf, nil
		}
		if pass == 0 {
			s.walkMu.Lock()
			unlock = s.walkMu.Unlock
		}
	}
	now := s.clock.Now()
	releases, err := s.estate.ReleaseProducts(ctx)
	if err != nil {
		return nil, nil, err
	}
	byProduct := map[string]*productComponents{}
	seen := map[string]map[domain.ComponentRef]struct{}{}
	ids := make([]string, 0, len(releases))
	for id := range releases {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, releaseID := range ids {
		ref := releases[releaseID]
		evidenceID, found, err := s.sboms.SBOMForRelease(ctx, releaseID)
		if err != nil {
			return nil, nil, err
		}
		pc := byProduct[ref.ID]
		if pc == nil {
			pc = &productComponents{ref: ref}
			byProduct[ref.ID], seen[ref.ID] = pc, map[domain.ComponentRef]struct{}{}
		}
		if !found {
			continue
		}
		inv, err := s.inventory.GetInventory(ctx, evidenceID)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range inv.Components {
			ref := domain.ComponentRef{Name: strings.TrimSpace(c.Name), Source: strings.TrimSpace(c.Source)}
			if ref.Name == "" {
				continue
			}
			if _, dup := seen[pc.ref.ID][ref]; !dup {
				seen[pc.ref.ID][ref] = struct{}{}
				pc.comps = append(pc.comps, ref)
			}
		}
	}
	out := make([]productComponents, 0, len(byProduct))
	for _, pc := range byProduct {
		out = append(out, *pc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ref.Name != out[j].ref.Name {
			return out[i].ref.Name < out[j].ref.Name
		}
		return out[i].ref.ID < out[j].ref.ID
	})
	s.mu.Lock()
	s.cached, s.cachedAt, s.releaseOf = out, now, releases
	s.mu.Unlock()
	return out, releases, nil
}

var errEstateUnwired = errors.New("psirt: no estate source wired on this node")

// severityFloor maps the requested minimum to a rank; anything unknown is "high", the
// owner's default for the alert.
func severityFloor(min string) int {
	switch strings.ToLower(strings.TrimSpace(min)) {
	case "critical":
		return 4
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 3
	}
}

func severityRankOf(score float64) int {
	switch value.SeverityFromCVSSScore(score) {
	case value.SeverityCritical:
		return 4
	case value.SeverityHigh:
		return 3
	case value.SeverityMedium:
		return 2
	case value.SeverityLow:
		return 1
	default:
		return 0
	}
}
