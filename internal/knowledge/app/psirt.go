package app

import (
	"context"
	"sort"
	"strings"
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
	ListingUpdated(ctx context.Context, days int) (WorldListing, error)
	ListingOf(ctx context.Context, cves []string) (WorldListing, error)
	Since(days int) time.Time
}

// AssociationReader reads the stored ties in force of the given CVEs (EDR-PSIRT-02 I3).
type AssociationReader interface {
	ActiveAssociations(ctx context.Context, cves []string) ([]domain.Association, error)
	// AssociatedSince returns the CVEs that have a tie in force first found at or after since.
	AssociatedSince(ctx context.Context, since time.Time) ([]string, error)
}

// matchingState says how the background matching is doing (CandidateService.Status).
type matchingState interface {
	Status() MatchingStatus
}

// MatchedOnThemis is PSIRTMatch.MatchedOn for a match the Themis engine made (exact and
// version-aware), as opposed to a tie on a name.
const MatchedOnThemis = domain.MatchedOnEngine

// PSIRTMatch is one product component a world CVE is tied to, and how strongly (EDR-PSIRT-02
// D4). The ties of one component in several releases of a product read as one match, with the
// releases beside it — as long as the engine says the same about them: releases with another
// answer are another match.
type PSIRTMatch struct {
	ProductID   string
	ProductName string
	Component   string
	MatchedOn   string
	// Rung is the ladder's rung, 1 (the engine's match) to 4 (name only); Kind is its name.
	Rung int
	Kind string
	// ComponentIdentity, SourceVendor and SourceName are the pair an alias statement about
	// this match would be about; the source names are empty when no name was what matched.
	ComponentIdentity string
	SourceVendor      string
	SourceName        string
	// ReleaseIDs are the releases of the product that hold the tie.
	ReleaseIDs []string
	// FirstAssociatedAt is when the earliest of the ties was found: never the publish date.
	FirstAssociatedAt time.Time
	// ReasonCode is the closed reason code of the engine's version verdict for these releases
	// (EDR-PSIRT-02 D5, O8), and VersionStatus the status it stands for: affected, not
	// affected, cannot tell, or unknown while the engine has not answered. On rung 1 it is the
	// code of the engine's own match. Never a Position.
	ReasonCode    domain.VerdictReasonCode
	VersionStatus domain.VersionStatus
	// Pending is why there is no answer yet (domain.Pending*); "" when there is one, and on a
	// tie nothing is waited for.
	Pending string
	// CheckedAt is when the engine last answered for one of the releases; zero on rung 1,
	// whose verdict is the match table's.
	CheckedAt time.Time
	// CheckRequested reports that a person asked to check this name match.
	CheckRequested bool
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
	// Incomplete: a record of this CVE still waits for the enrichment queue (WorldLine).
	Incomplete bool
	// KnownExploited is the card's signal, stated only when Carded (WorldLine).
	KnownExploited bool
	// NamedOnly, VendorSeverity and VendorSeveritySource are the line's (WorldLine, step I7):
	// no source holds the CVE's own record yet, and the severity word a vendor gave its
	// advisory without a score.
	NamedOnly            bool
	VendorSeverity       string
	VendorSeveritySource string
}

// SeverityUnscored asks the alert for the rows it otherwise leaves out: a CVE no source has
// scored, or one whose record still waits for the enrichment queue (EDR-PSIRT-02 D8, the
// filter "unscored or incomplete").
const SeverityUnscored = "unscored"

// AlertQuery is what a read of the alert asks for.
type AlertQuery struct {
	// Days is the length of the window (default 7, clamped to 30).
	Days int
	// MinSeverity is the floor ("critical" | "high" | "medium" | "low"; "" = "high"), or
	// SeverityUnscored.
	MinSeverity string
	// Window is what the window is measured on (WindowPublished, WindowUpdated or
	// WindowAssociated; "" = WindowPublished).
	Window string
}

// PSIRTResult is the alert list plus what the page must say beside it.
type PSIRTResult struct {
	// Window is the window the list was read for.
	Window string
	Alerts []PSIRTAlert
	// EstateUnavailable is set when no matching runs on this node, or when it has not
	// completed since the node started and its last try failed: "no product matched" would
	// then be a lie, so the page says why instead. The rows still show what is stored.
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
	// Matching is the state of the background matching (EDR-PSIRT-02 I3): when it last
	// completed, and which releases it could not check. nil when none is wired on this node.
	Matching *MatchingStatus
}

// PSIRTService builds the PSIRT early alert (EDR-PSIRT-01 P2). It reads the STORED world index
// (EDR-PSIRT-02 I1) and the STORED ties to the estate's components (I3): no source is asked,
// no inventory is walked and no name is compared on a page view. It decides nothing.
type PSIRTService struct {
	world    worldListing
	ties     AssociationReader
	matching matchingState // may be nil: no matching runs on this node
}

// NewPSIRTService wires the alert over the stored index and the stored ties.
func NewPSIRTService(world worldListing, ties AssociationReader) *PSIRTService {
	return &PSIRTService{world: world, ties: ties}
}

// WithMatching names the background matching whose state the alert reports.
func (s *PSIRTService) WithMatching(c *CandidateService) *PSIRTService {
	if c != nil {
		s.matching = c
	}
	return s
}

// Alerts lists the CVEs published in the last `days` days whose original score is at least
// minSeverity ("critical" | "high" | "medium" | "low"; "" = "high"), sorted by score, then
// newest first, each with the product components it is tied to. A CVE no source has scored is
// listed at the severity word a vendor gave its advisory, when one did (alertRank).
func (s *PSIRTService) Alerts(ctx context.Context, days int, minSeverity string) (PSIRTResult, error) {
	return s.AlertsIn(ctx, AlertQuery{Days: days, MinSeverity: minSeverity})
}

// AlertsIn is Alerts for any window (EDR-PSIRT-02 D8). WindowUpdated lists the CVEs a source
// changed in the window; WindowAssociated the CVEs tied to a component of the estate in the
// window, whatever their publish date. SeverityUnscored lists, instead of a floor, the rows
// with no score or with a record still waiting to be completed.
func (s *PSIRTService) AlertsIn(ctx context.Context, q AlertQuery) (PSIRTResult, error) {
	var (
		listing WorldListing
		err     error
	)
	window := q.Window
	switch window {
	case WindowUpdated:
		listing, err = s.world.ListingUpdated(ctx, q.Days)
	case WindowAssociated:
		var tied []string
		if tied, err = s.ties.AssociatedSince(ctx, s.world.Since(q.Days)); err == nil {
			listing, err = s.world.ListingOf(ctx, tied)
		}
	default:
		window = WindowPublished
		listing, err = s.world.Listing(ctx, q.Days)
	}
	if err != nil {
		return PSIRTResult{}, err
	}
	unscored := strings.EqualFold(strings.TrimSpace(q.MinSeverity), SeverityUnscored)
	floor := severityFloor(q.MinSeverity)
	res := PSIRTResult{Window: window, Fed: listing.Fed, Coverage: listing.Coverage, Enrichment: listing.Enrichment, EstateUnavailable: true}
	if s.matching != nil {
		st := s.matching.Status()
		res.Matching = &st
		res.EstateUnavailable = st.LastSuccessAt.IsZero() && st.LastError != ""
	}
	kept := make([]PSIRTAlert, 0, len(listing.Lines))
	cves := make([]string, 0, len(listing.Lines))
	for _, l := range listing.Lines {
		// A row with no score and no vendor rating is not an alert at any floor: the alert
		// is about severity. It is listed only when the rows that are not complete are what
		// was asked for.
		if unscored {
			if l.Score != 0 && !l.Incomplete {
				continue
			}
		} else if alertRank(l.Score, l.VendorSeverity) < floor {
			continue
		}
		kept = append(kept, PSIRTAlert{PublishedCVE: l.PublishedCVE, ScoreSource: l.ScoreSource,
			Sources: l.Sources, FirstNamedBy: l.FirstNamedBy, FirstNamedAt: l.FirstNamedAt,
			Incomplete: l.Incomplete, KnownExploited: l.KnownExploited,
			NamedOnly: l.NamedOnly, VendorSeverity: l.VendorSeverity, VendorSeveritySource: l.VendorSeveritySource})
		cves = append(cves, l.CVE)
	}
	ties, err := s.ties.ActiveAssociations(ctx, cves)
	if err != nil {
		return PSIRTResult{}, err
	}
	byCVE := map[string][]domain.Association{}
	for _, a := range ties {
		byCVE[a.Key.CVE] = append(byCVE[a.Key.CVE], a)
	}
	for i := range kept {
		kept[i].Matches = matchesOf(byCVE[kept[i].CVE])
	}
	sort.SliceStable(kept, func(i, j int) bool {
		// The band first, so a row a vendor rated without a score sits with its band and
		// below every scored row of it; among scored rows this is the order by score.
		if ri, rj := alertRank(kept[i].Score, kept[i].VendorSeverity), alertRank(kept[j].Score, kept[j].VendorSeverity); ri != rj {
			return ri > rj
		}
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

// PSIRTTie is one stored tie in force of a CVE to one component of one release: the row the
// alert groups into a match, ungrouped. A PSIRT case in Governance reads these when it gathers
// the exposures of its issue (EDR-PSIRT-02 step I5).
type PSIRTTie struct {
	// AssociationID is the tie's own id, what a request to tell its state again names.
	AssociationID     int64
	ReleaseID         string
	ProductID         string
	ProductName       string
	ComponentKey      string
	ComponentName     string
	ComponentPURL     string
	ComponentIdentity string
	Rung              int
	Kind              string
	ReasonCode        domain.VerdictReasonCode
	VersionStatus     domain.VersionStatus
	Pending           string
	FirstAssociatedAt time.Time
}

// Ties lists the stored ties in force of one CVE, the strongest rung first. It reads stored
// rows only: no source is asked and no name is compared.
func (s *PSIRTService) Ties(ctx context.Context, cve string) ([]PSIRTTie, error) {
	ties, err := s.ties.ActiveAssociations(ctx, []string{cve})
	if err != nil {
		return nil, err
	}
	out := make([]PSIRTTie, 0, len(ties))
	for _, a := range ties {
		code, pending := a.Answer()
		out = append(out, PSIRTTie{
			AssociationID: a.ID, ReleaseID: a.Key.ReleaseID, ProductID: a.ProductID, ProductName: a.ProductName,
			ComponentKey: a.Key.ComponentKey, ComponentName: a.ComponentName, ComponentPURL: a.ComponentPURL,
			ComponentIdentity: a.ComponentIdentity, Rung: a.Evidence.Rung, Kind: domain.RungKind(a.Evidence.Rung),
			ReasonCode: code, VersionStatus: code.Status(), Pending: pending, FirstAssociatedAt: a.FirstAssociatedAt,
		})
	}
	return out, nil
}

// matchesOf reads one CVE's ties as the page shows them: one match per product, component,
// rung and engine answer, with the releases that hold it. The strongest rung comes first, then
// the product and the component by name.
func matchesOf(ties []domain.Association) []PSIRTMatch {
	type key struct {
		product, component string
		rung               int
		code               domain.VerdictReasonCode
		pending            string
	}
	at := map[key]int{}
	var out []PSIRTMatch
	for _, a := range ties {
		component := a.ComponentName
		if component == "" {
			component = a.ComponentPURL
		}
		code, pending := a.Answer()
		k := key{product: a.ProductID, component: component, rung: a.Evidence.Rung, code: code, pending: pending}
		i, seen := at[k]
		if !seen {
			i = len(out)
			at[k] = i
			out = append(out, PSIRTMatch{
				ProductID: a.ProductID, ProductName: a.ProductName, Component: component, MatchedOn: a.Evidence.MatchedOn,
				Rung: a.Evidence.Rung, Kind: domain.RungKind(a.Evidence.Rung),
				ComponentIdentity: a.ComponentIdentity, SourceVendor: a.Evidence.SourceVendor, SourceName: a.Evidence.SourceName,
				FirstAssociatedAt: a.FirstAssociatedAt,
				ReasonCode:        code, VersionStatus: code.Status(), Pending: pending,
			})
		}
		m := &out[i]
		m.ReleaseIDs = append(m.ReleaseIDs, a.Key.ReleaseID)
		m.CheckRequested = m.CheckRequested || !a.CheckRequestedAt.IsZero()
		if a.Evidence.Rung != domain.RungMatch && code != "" && a.Judgement.JudgedAt.After(m.CheckedAt) {
			m.CheckedAt = a.Judgement.JudgedAt
		}
		if a.FirstAssociatedAt.Before(m.FirstAssociatedAt) {
			m.FirstAssociatedAt = a.FirstAssociatedAt
		}
	}
	for i := range out {
		out[i].ReleaseIDs = dedupeSorted(out[i].ReleaseIDs)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Rung != out[j].Rung {
			return out[i].Rung < out[j].Rung
		}
		if out[i].ProductName != out[j].ProductName {
			return out[i].ProductName < out[j].ProductName
		}
		if out[i].ProductID != out[j].ProductID {
			return out[i].ProductID < out[j].ProductID
		}
		if out[i].Component != out[j].Component {
			return out[i].Component < out[j].Component
		}
		if out[i].ReasonCode != out[j].ReasonCode {
			return out[i].ReasonCode < out[j].ReasonCode
		}
		return out[i].Pending < out[j].Pending
	})
	return out
}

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
	return severityRank(value.SeverityFromCVSSScore(score))
}

// alertRank is the band a line is listed at: the band of its score, and for a line no source
// has scored the band of the severity word a vendor gave its advisory (EDR-PSIRT-02 step I7).
// A score always wins: the word is the rating of a whole advisory, an upper bound for each CVE
// it names, and it counts only while nothing better is known. A false alarm is the accepted
// direction of the alert.
func alertRank(score float64, vendorSeverity string) int {
	if score > 0 {
		return severityRankOf(score)
	}
	return severityRankOfWord(vendorSeverity)
}

func severityRank(sev value.Severity) int {
	switch sev {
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

// PSIRTRecord is one source record in force that names a CVE, in that source's own words
// (EDR-PSIRT-02 step I9). Own is true for the CVE's own record; false for a record that names
// the CVE among others, such as a vendor advisory. Governance reads them to PROPOSE joins into
// a Security Issue: a record naming a CVE is that source's statement, never a join (D12).
type PSIRTRecord struct {
	LineSource
	Own bool
}

// Records lists the source records in force that name one CVE, the CVE's own records first,
// then by source and id. A CVE the index does not hold answers none.
func (s *PSIRTService) Records(ctx context.Context, cve string) ([]PSIRTRecord, error) {
	listing, err := s.world.ListingOf(ctx, []string{cve})
	if err != nil {
		return nil, err
	}
	var out []PSIRTRecord
	for _, l := range listing.Lines { // ListingOf answers the lines of the CVEs asked, and only those
		for _, src := range l.Sources {
			out = append(out, PSIRTRecord{LineSource: src, Own: strings.EqualFold(src.SourceID, cve)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Own != out[j].Own {
			return out[i].Own
		}
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].SourceID < out[j].SourceID
	})
	return out, nil
}
