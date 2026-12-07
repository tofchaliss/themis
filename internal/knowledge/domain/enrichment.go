package domain

import "time"

// The enrichment queue of the world index (EDR-PSIRT-02 D3.7, step I2). A source record that
// states no score, or no affected names, waits for a second source to be asked about its CVE.
// The state is class 2 of D2 — what Themis did, never what the source said — so it is outside
// the digest and changing it opens no history row.

// Enrichment states of one current source record.
const (
	EnrichNone    = "none"    // the record needs nothing, or nothing looked at it yet
	EnrichPending = "pending" // waits for its first answer
	EnrichRecheck = "recheck" // answered, still without a score or names: asked again later
	EnrichDone    = "done"    // answered; nothing more to ask
)

const (
	// EnrichRecheckEvery is how long an answered record that still lacks a score or names waits
	// before it is asked again: a CNA or an ADP often adds its rating days after the record.
	EnrichRecheckEvery = 24 * time.Hour
	// EnrichRecheckWindow is how long after its publication a record is asked again. It is the
	// widest window the alert lists; an older record without a score is no longer an alert.
	EnrichRecheckWindow = 30 * 24 * time.Hour
	// enrichBackoffBase and enrichBackoffMax bound the wait after a failed lookup: it doubles
	// with every failure in a row, so a source that is down is not asked in a loop.
	enrichBackoffBase = 5 * time.Minute
	enrichBackoffMax  = 6 * time.Hour
)

// NeedsEnrichment reports whether the statement leaves a gap a second source may fill: a live
// record without a score, or without any affected name. A rejected or withdrawn record is not
// asked about — there is nothing to alert on.
func (s SourceStatement) NeedsEnrichment() bool {
	return s.Status == SourceStatusPublished && (s.Score == 0 || len(s.Affected) == 0)
}

// EnrichmentAfterAnswer decides what happens to a waiting record once the second source was
// asked without an error. answer is nil when that source holds no record for the CVE. The
// record is done when score and names are both known between the two, or when it is older than
// the recheck window; otherwise it is asked again after EnrichRecheckEvery. next is zero for a
// record that is done.
func EnrichmentAfterAnswer(target SourceStatement, answer *SourceStatement, now time.Time) (state string, next time.Time) {
	scored, named := target.Score > 0, len(target.Affected) > 0
	if answer != nil && answer.Status == SourceStatusPublished {
		scored = scored || answer.Score > 0
		named = named || len(answer.Affected) > 0
	}
	if scored && named {
		return EnrichDone, time.Time{}
	}
	// A record with no orderable publication time cannot be shown to be young: asked once.
	if !target.Published.Ordered || now.Sub(target.Published.Instant) >= EnrichRecheckWindow {
		return EnrichDone, time.Time{}
	}
	return EnrichRecheck, now.Add(EnrichRecheckEvery)
}

// EnrichmentAfterNamed decides the same for ONE CVE that a waiting record only names (a vendor
// advisory; SourceStatement.OwnRecordOf is false) once the second source was asked about that
// CVE without an error. What is wanted there is the CVE's own record, whatever it states: its
// date is what tells a new CVE from an old one an advisory of today fixes. So a record that
// was found ends the wait for that CVE. One that was not is asked for again after
// EnrichRecheckEvery while the naming record is young, by the rule of EnrichmentAfterAnswer.
func EnrichmentAfterNamed(target SourceStatement, found bool, now time.Time) (state string, next time.Time) {
	if found || !target.Published.Ordered || now.Sub(target.Published.Instant) >= EnrichRecheckWindow {
		return EnrichDone, time.Time{}
	}
	return EnrichRecheck, now.Add(EnrichRecheckEvery)
}

// EnrichmentBackoff is the wait after the given number of failed lookups in a row (1 = the
// first failure): five minutes, doubling, at most six hours.
func EnrichmentBackoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := enrichBackoffBase
	for i := 1; i < failures && d < enrichBackoffMax; i++ {
		d *= 2
	}
	if d > enrichBackoffMax {
		d = enrichBackoffMax
	}
	return d
}
