package app

import (
	"context"
	"sort"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The world CVE index as the PSIRT alert reads it (EDR-PSIRT-02 D2, step I1): one line per
// known CVE identifier, put together from the stored source records that name it. Reading it
// calls no source. It is a listing, never a join: two records that name one CVE sit on one line,
// each score beside its own source, nothing merged.

// Coverage states of one source (D3.6).
const (
	CoverageNotStarted = "not_started" // the worker has stored no slice yet
	CoverageOK         = "ok"
	CoverageBehind     = "behind"  // the last stored slice is older than it should be
	CoverageFailing    = "failing" // the last run failed; LastError says why
)

// WorldRecord is one current link of the index: a CVE and the current statement of one source
// record that names it.
type WorldRecord struct {
	CVE         string
	StatementID int64
	Statement   domain.SourceStatement
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	// FirstNamedBy / FirstNamedAt are the line's own facts: which source first named this
	// identifier, and when Themis saw that.
	FirstNamedBy string
	FirstNamedAt time.Time
	// Waiting reports that this record still waits for an answer of the enrichment queue
	// (D3.7): what it states may be completed later.
	Waiting bool
}

// The windows a listing is asked for (EDR-PSIRT-02 D8). "Newly associated" is not "newly
// published": a CVE of last year tied to a component today is new to the estate today.
const (
	WindowPublished  = "published"  // published in the window; the default
	WindowUpdated    = "updated"    // a source changed its record in the window, after publishing it
	WindowAssociated = "associated" // tied to a component of the estate in the window
)

// SourceCoverage is what one source's worker has stored, and how it is doing.
type SourceCoverage struct {
	Source string
	Status string
	// CoveredFrom..CoveredUpTo is the publish-date range stored to the end of every slice.
	CoveredFrom time.Time
	CoveredUpTo time.Time
	// ChangesUpTo is how far the modified-date walk has been stored.
	ChangesUpTo   time.Time
	LastSuccessAt time.Time
	LastError     string
}

// EnrichStatus is the enrichment queue as the reader must be told about it (D3.7): how many
// stored records still wait for the second source's answer, and how that source's worker is
// doing. A record that waits is listed as its first source gave it.
type EnrichStatus struct {
	Source string
	// Pending is how many records wait for a first answer; Failing how many of the waiting
	// records had their last lookup fail.
	Pending       int
	Failing       int
	LastSuccessAt time.Time
	// LastError is the last pass's error; empty when the last pass was good.
	LastError string
}

// WorldIndexStore is the read side of the stored index.
type WorldIndexStore interface {
	// WorldRecordsPublishedSince returns every current link of every CVE that some current
	// source record published at or after since.
	WorldRecordsPublishedSince(ctx context.Context, since time.Time) ([]WorldRecord, error)
	// WorldRecordsModifiedSince is the same for the CVEs some current source record changed
	// at or after since.
	WorldRecordsModifiedSince(ctx context.Context, since time.Time) ([]WorldRecord, error)
	// WorldRecordsOf is the same for the given CVEs, whatever their dates.
	WorldRecordsOf(ctx context.Context, cves []string) ([]WorldRecord, error)
	// CardedCVEs returns which of the given CVEs the estate holds a card for.
	CardedCVEs(ctx context.Context, cves []string) (map[string]struct{}, error)
	// KnownExploitedCVEs returns which of the given CVEs the estate's card says are known
	// exploited. A CVE with no card is never in the answer: nothing was reconciled for it.
	KnownExploitedCVEs(ctx context.Context, cves []string) (map[string]struct{}, error)
	IngestCheckpoints(ctx context.Context) ([]IngestCheckpoint, error)
	IngestHealthRows(ctx context.Context) ([]IngestHealth, error)
	EnrichCounts(ctx context.Context) (EnrichCounts, error)
}

// LineSource is one source's own statement about a CVE, shown beside its source.
type LineSource struct {
	Source      string
	SourceID    string
	Status      string
	Score       float64
	Severity    string
	Published   time.Time
	Modified    time.Time
	FirstSeenAt time.Time
	LastSeenAt  time.Time
}

// WorldLine is one line of the index, in the shape the alert works on.
type WorldLine struct {
	PublishedCVE
	// ScoreSource names the source whose score the line shows (the highest stated; the first
	// source by name on a tie). Empty when no source stated a score.
	ScoreSource  string
	Sources      []LineSource
	FirstNamedBy string
	FirstNamedAt time.Time
	// Incomplete reports that a live record of the line still waits for the enrichment
	// queue's answer, so its score or its names may yet be completed.
	Incomplete bool
	// KnownExploited is the card's reconciled signal. It is stated only for a carded CVE:
	// for a CVE with no card nobody has looked, which is not "not exploited".
	KnownExploited bool
	// NamedOnly reports that no source holds the CVE's own record: the line exists because a
	// vendor advisory names the identifier (EDR-PSIRT-02 D2). Its Published is then the
	// advisory's date, which is all that is known, and never the CVE's.
	NamedOnly bool
	// VendorSeverity is the highest severity WORD a live record states without a score (a
	// vendor rates its advisory "important" and gives no number), and VendorSeveritySource the
	// source that states it. It is the rating of the advisory, so for each CVE the advisory
	// names it is an upper bound. Empty when no live record states such a word. It is never
	// turned into a score.
	VendorSeverity       string
	VendorSeveritySource string
}

// WorldListing is the lines of a window plus what the reader must be told beside them.
type WorldListing struct {
	Lines []WorldLine
	// Fed reports whether this node's ingest worker is switched on. Without it the index is
	// whatever an earlier run left, and the view must say it is not fed.
	Fed      bool
	Coverage []SourceCoverage
	// Enrichment is the state of the enrichment queue; nil when this service has none.
	Enrichment *EnrichStatus
}

// WorldIndexService serves the listing.
type WorldIndexService struct {
	store WorldIndexStore
	clock Clock
	fed   bool
	// staleAfter is how old a source's last stored slice may be before it reads as behind.
	staleAfter time.Duration
	// enrichSource is the source that answers the enrichment queue ("" = no queue). It is
	// asked per record and walks no window, so it has no coverage line; it has a queue state.
	enrichSource string
}

// NewWorldIndexService wires the read. fed says whether the ingest worker runs on this node;
// pollInterval is the worker's cadence, from which "behind" is derived (two missed polls).
func NewWorldIndexService(store WorldIndexStore, clock Clock, fed bool, pollInterval time.Duration) *WorldIndexService {
	if pollInterval <= 0 {
		pollInterval = 12 * time.Hour
	}
	return &WorldIndexService{store: store, clock: clock, fed: fed, staleAfter: 2*pollInterval + time.Hour}
}

// WithEnrichment names the source that answers the enrichment queue (D3.7), so a listing
// states the queue beside the lines and that source is not read as a walked one.
func (s *WorldIndexService) WithEnrichment(source string) *WorldIndexService {
	s.enrichSource = source
	return s
}

// Since is the start of a window of `days` days (default 7, clamped to 30) ending now.
func (s *WorldIndexService) Since(days int) time.Time {
	if days <= 0 {
		days = PublishedDefaultDays
	}
	if days > PublishedMaxDays {
		days = PublishedMaxDays
	}
	return s.clock.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
}

// Listing returns the lines of the CVEs published in the last `days` days (default 7, clamped
// to 30), newest first. A line whose every source says rejected or withdrawn is left out:
// there is nothing to alert on. The stored record stays.
func (s *WorldIndexService) Listing(ctx context.Context, days int) (WorldListing, error) {
	since := s.Since(days)
	return s.listing(ctx,
		func() ([]WorldRecord, error) { return s.store.WorldRecordsPublishedSince(ctx, since) },
		func(l WorldLine) bool { return !l.Published.Before(since) },
		func(a, b WorldLine) bool { return a.Published.After(b.Published) })
}

// ListingUpdated returns the lines a source changed in the last `days` days after it had
// published them, the latest change first. A CVE published in the window and not changed
// since is not "updated": it is new, and Listing has it.
func (s *WorldIndexService) ListingUpdated(ctx context.Context, days int) (WorldListing, error) {
	since := s.Since(days)
	return s.listing(ctx,
		func() ([]WorldRecord, error) { return s.store.WorldRecordsModifiedSince(ctx, since) },
		func(l WorldLine) bool { return !l.Modified.Before(since) && l.Modified.After(l.Published) },
		func(a, b WorldLine) bool { return a.Modified.After(b.Modified) })
}

// ListingOf returns the lines of the given CVEs, whatever their dates, newest first.
func (s *WorldIndexService) ListingOf(ctx context.Context, cves []string) (WorldListing, error) {
	return s.listing(ctx,
		func() ([]WorldRecord, error) { return s.store.WorldRecordsOf(ctx, cves) },
		func(WorldLine) bool { return true },
		func(a, b WorldLine) bool { return a.Published.After(b.Published) })
}

// listing builds the lines of the records read, keeps those the window wants, and states
// beside them what the reader must be told. before orders two lines; a tie is by CVE id.
func (s *WorldIndexService) listing(ctx context.Context, read func() ([]WorldRecord, error),
	keep func(WorldLine) bool, before func(a, b WorldLine) bool) (WorldListing, error) {
	out := WorldListing{Fed: s.fed}
	var err error
	if out.Coverage, out.Enrichment, err = s.state(ctx); err != nil {
		return WorldListing{}, err
	}
	records, err := read()
	if err != nil {
		return WorldListing{}, err
	}
	byCVE := map[string][]WorldRecord{}
	for _, r := range records {
		byCVE[r.CVE] = append(byCVE[r.CVE], r)
	}
	cves := make([]string, 0, len(byCVE))
	for cve, recs := range byCVE {
		line, ok := buildLine(cve, recs)
		if !ok || !keep(line) {
			continue
		}
		out.Lines = append(out.Lines, line)
		cves = append(cves, cve)
	}
	carded, err := s.store.CardedCVEs(ctx, cves)
	if err != nil {
		return WorldListing{}, err
	}
	exploited, err := s.store.KnownExploitedCVEs(ctx, cves)
	if err != nil {
		return WorldListing{}, err
	}
	for i := range out.Lines {
		_, out.Lines[i].Carded = carded[out.Lines[i].CVE]
		_, known := exploited[out.Lines[i].CVE]
		out.Lines[i].KnownExploited = out.Lines[i].Carded && known
	}
	sort.Slice(out.Lines, func(i, j int) bool {
		if before(out.Lines[i], out.Lines[j]) != before(out.Lines[j], out.Lines[i]) {
			return before(out.Lines[i], out.Lines[j])
		}
		return out.Lines[i].CVE < out.Lines[j].CVE
	})
	return out, nil
}

// buildLine puts one CVE's current source records side by side. ok is false when no source has
// a live (published) record for the CVE.
//
// A record is either the CVE's OWN record (an NVD or a CVE.org record) or one that only names
// the CVE (a vendor advisory, step I7). The line's dates are the CVE's: the earliest published
// and the latest modified any live own record states. An advisory's date is the day a vendor
// shipped a fix, often long after the CVE was published, so it is the line's date only while
// no own record is stored, and the line then says so (NamedOnly). The same holds for the
// summary. A score is shown beside its source whoever states it; a severity word with no score
// is kept apart from the scores and never turned into one.
func buildLine(cve string, recs []WorldRecord) (WorldLine, bool) {
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Statement.Source != recs[j].Statement.Source {
			return recs[i].Statement.Source < recs[j].Statement.Source
		}
		return recs[i].Statement.SourceID < recs[j].Statement.SourceID
	})
	line := WorldLine{PublishedCVE: PublishedCVE{CVE: cve}, FirstNamedBy: recs[0].FirstNamedBy, FirstNamedAt: recs[0].FirstNamedAt, NamedOnly: true}
	var (
		cwes, refs                 []string
		live, liveOwn              bool
		namedPublished             time.Time
		namedSummary               string
		ownWaiting, namedWaiting   bool
		wordRank                   int
		ownModified, namedModified time.Time
	)
	for _, r := range recs {
		st := r.Statement
		src := LineSource{
			Source: st.Source, SourceID: st.SourceID, Status: st.Status, Score: st.Score, Severity: st.Severity,
			Published: st.Published.Instant, Modified: st.Modified.Instant, FirstSeenAt: r.FirstSeenAt, LastSeenAt: r.LastSeenAt,
		}
		line.Sources = append(line.Sources, src)
		own := st.OwnRecordOf(cve)
		if own {
			line.NamedOnly = false
		}
		if st.Status != domain.SourceStatusPublished {
			continue
		}
		live = true
		if st.Score > line.Score {
			line.Score, line.Severity, line.ScoreSource = st.Score, st.Severity, st.Source
		}
		if rank := severityRankOfWord(st.Severity); st.Score == 0 && rank > wordRank {
			wordRank, line.VendorSeverity, line.VendorSeveritySource = rank, st.Severity, st.Source
		}
		cwes = append(cwes, st.CWEs...)
		refs = append(refs, st.Affected...)
		if !own {
			namedWaiting = namedWaiting || r.Waiting
			if st.Published.Ordered && (namedPublished.IsZero() || src.Published.Before(namedPublished)) {
				namedPublished = src.Published
			}
			if src.Modified.After(namedModified) {
				namedModified = src.Modified
			}
			if namedSummary == "" {
				namedSummary = st.Summary
			}
			continue
		}
		liveOwn = true
		ownWaiting = ownWaiting || r.Waiting
		if st.Published.Ordered && (line.Published.IsZero() || src.Published.Before(line.Published)) {
			line.Published = src.Published
		}
		if src.Modified.After(ownModified) {
			ownModified = src.Modified
		}
		if line.Summary == "" {
			line.Summary = st.Summary
		}
	}
	if !live {
		return WorldLine{}, false
	}
	// A record that only names the CVE waits for the CVE's own record, so once one is live
	// nothing of the line is waited for on its account.
	line.Modified, line.Incomplete = ownModified, ownWaiting
	if !liveOwn {
		line.Published, line.Modified, line.Summary, line.Incomplete = namedPublished, namedModified, namedSummary, namedWaiting
	}
	line.Weaknesses = domain.NormalizeCWEs(cwes...)
	line.AffectedRefs = dedupeSorted(refs)
	line.Affected = domain.AffectedNames(nil, line.AffectedRefs)
	return line, true
}

// severityRankOfWord ranks a severity word a source stated: 4 critical, 3 high (a vendor's
// "important"), 2 medium ("moderate"), 1 low, 0 for none or a word nobody knows.
func severityRankOfWord(word string) int {
	return severityRank(value.ParseSeverity(word))
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	n := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[n-1] {
			out[n] = out[i]
			n++
		}
	}
	return out[:n]
}

// Coverage states, per source, what the worker has stored and how it is doing. A source with
// health but no stored slice reads as not started (or failing, with its error).
func (s *WorldIndexService) Coverage(ctx context.Context) ([]SourceCoverage, error) {
	coverage, _, err := s.state(ctx)
	return coverage, err
}

// state reads the coverage of every walked source and, when a queue is wired, the state of the
// enrichment queue. The queue's source is asked per record: it has no slice, so it is not in
// the coverage.
func (s *WorldIndexService) state(ctx context.Context) ([]SourceCoverage, *EnrichStatus, error) {
	cps, err := s.store.IngestCheckpoints(ctx)
	if err != nil {
		return nil, nil, err
	}
	health, err := s.store.IngestHealthRows(ctx)
	if err != nil {
		return nil, nil, err
	}
	var enrich *EnrichStatus
	if s.enrichSource != "" {
		counts, err := s.store.EnrichCounts(ctx)
		if err != nil {
			return nil, nil, err
		}
		enrich = &EnrichStatus{Source: s.enrichSource, Pending: counts.Pending, Failing: counts.Failing}
	}
	bySource := map[string]*SourceCoverage{}
	get := func(source string) *SourceCoverage {
		c := bySource[source]
		if c == nil {
			c = &SourceCoverage{Source: source}
			bySource[source] = c
		}
		return c
	}
	for _, cp := range cps {
		if cp.Walk != WalkPublished && cp.Walk != WalkModified {
			continue // a marker, such as the history run's WalkIdentityRecheck: no coverage
		}
		c := get(cp.Source)
		if cp.Walk == WalkPublished {
			c.CoveredFrom, c.CoveredUpTo = cp.CoveredFrom, cp.CoveredUpTo
		} else {
			c.ChangesUpTo = cp.CoveredUpTo
		}
	}
	failing := map[string]bool{}
	for _, h := range health {
		if enrich != nil && h.Source == enrich.Source {
			enrich.LastSuccessAt, enrich.LastError = h.LastSuccessAt, h.LastError
			continue
		}
		c := get(h.Source)
		c.LastSuccessAt, c.LastError = h.LastSuccessAt, h.LastError
		failing[h.Source] = h.ConsecutiveFailures > 0
	}
	now := s.clock.Now().UTC()
	out := make([]SourceCoverage, 0, len(bySource))
	for _, c := range bySource {
		switch {
		case failing[c.Source]:
			c.Status = CoverageFailing
		case c.CoveredUpTo.IsZero() || !c.CoveredUpTo.After(c.CoveredFrom):
			c.Status = CoverageNotStarted
		case now.Sub(c.CoveredUpTo) > s.staleAfter:
			c.Status = CoverageBehind
		default:
			c.Status = CoverageOK
		}
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out, enrich, nil
}
