package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A source record is what ONE source published about ONE of its own identifiers, with every
// earlier version kept (EDR-PSIRT-02 D2). It is not a card: no Proposals, no reconciliation, no
// ranges, no lifecycle, and nothing in Governance reads it. It answers "what was published and
// did we read all of it", never "what does it mean for us".
//
// This file holds the part of that contract that is pure: the statement (the source-stated
// content), its canonical bytes and digest, the timestamp rule, and the rule that tells a retry
// from a revision and a newer statement from an older one.

// The status a source states for its own record. A rejected or withdrawn record keeps its row
// and says so; absence from a feed is never read as one of these (D3.6).
const (
	SourceStatusPublished = "published"
	SourceStatusRejected  = "rejected"
	SourceStatusWithdrawn = "withdrawn"
)

// SourceSummaryMaxRunes bounds the stored summary: the record is slim (D2), and the bound is
// part of the canonical form, so changing it re-digests every record.
const SourceSummaryMaxRunes = 1000

// ErrSourceStatementInvalid is returned for a statement that names no source or no source id.
var ErrSourceStatementInvalid = errors.New("source statement: the source and the source's own id are required")

// StatedTime is a timestamp as a source stated it, in the form the digest covers (D3.3).
//
// The rule is "normalize the zone, never the precision": Text is RFC 3339 in UTC with every
// fractional digit the source gave, minus trailing zeros. Where the instant cannot be
// represented exactly — more than nine fractional digits, a leap second, or bytes that are not
// a timestamp — Text is the source's own string, untouched, and Verbatim says so. The digest
// never improves on what the source said.
type StatedTime struct {
	// Text is what the digest covers. Empty means the source stated nothing.
	Text string
	// Instant is the moment, for ordering and for a query column only. Zero unless Ordered.
	Instant time.Time
	// Ordered reports whether Instant may be used to order statements. False for an absent or
	// unparseable timestamp, which then falls through to the next ordering key (D3.3).
	Ordered bool
	// Verbatim reports that Text is the source's original bytes rather than the canonical form.
	Verbatim bool
}

// IsZero reports whether the source stated no timestamp at all.
func (t StatedTime) IsZero() bool { return t.Text == "" }

// rfc3339Shape is RFC 3339's date-time, with the fraction and the zone captured. Lower-case
// "t" and "z" are legal there and Go's parser refuses them, so the shape is checked here first.
var rfc3339Shape = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$`)

// canonicalTimeLayout writes UTC with up to nine fractional digits, trailing zeros stripped and
// an all-zero fraction omitted: one instant, one spelling.
const canonicalTimeLayout = "2006-01-02T15:04:05.999999999Z"

// maxFractionDigits is the precision ceiling, the native precision of time.Time.
const maxFractionDigits = 9

// CanonicalTime reads a timestamp a source stated (RFC 3339) into its digested form.
func CanonicalTime(raw string) StatedTime {
	if strings.TrimSpace(raw) == "" {
		return StatedTime{}
	}
	m := rfc3339Shape.FindStringSubmatch(raw)
	if m == nil {
		return StatedTime{Text: raw, Verbatim: true}
	}
	date, hourMin, sec, frac, zone := m[1], m[2], m[3], m[4], strings.ToUpper(m[5])
	verbatim := false
	add := time.Duration(0)
	if sec == "60" {
		// A leap second is kept as written. For ordering it is the second after :59.
		sec, add, verbatim = "59", time.Second, true
	}
	if len(frac) > maxFractionDigits+1 {
		// Finer than a nanosecond: the digest keeps the source's bytes; ordering uses the
		// instant cut to the ceiling, which can only tie, never reverse.
		frac, verbatim = frac[:maxFractionDigits+1], true
	}
	t, err := time.Parse(time.RFC3339Nano, date+"T"+hourMin+":"+sec+frac+zone)
	if err != nil {
		return StatedTime{Text: raw, Verbatim: true} // out of range: a month 13, an hour 25
	}
	t = t.Add(add).UTC()
	if verbatim {
		return StatedTime{Text: raw, Instant: t, Ordered: true, Verbatim: true}
	}
	return StatedTime{Text: t.Format(canonicalTimeLayout), Instant: t, Ordered: true}
}

// SourceStatement is the source-stated content of one version of a source record: class 1 of
// EDR-PSIRT-02 D2, and exactly what the digest covers. Observation metadata (when Themis read
// it, how often) is deliberately not here: it would differ between two installations reading
// the same record, and a digest over it would open a revision on every poll.
type SourceStatement struct {
	// Source and SourceID are the record's key: the source, and the source's OWN id for the
	// record (for NVD, the CVE id; for a vendor, its advisory id).
	Source   string
	SourceID string
	// CVEs are the CVE identifiers this statement names: zero, one or many. They are content,
	// not part of the key.
	CVEs      []string
	Published StatedTime
	Modified  StatedTime
	// Status is the source's own status for the record (SourceStatus*).
	Status  string
	Summary string
	// Score and Severity are THAT source's own rating. Zero / empty = the source stated none.
	// The index shows each source's score beside its source and never merges them.
	Score    float64
	Severity string
	CWEs     []string
	// Affected are the names the source gave, "vendor:product[:package]".
	Affected []string
	// Packages are the package identities the source stated ("type/namespace/name",
	// PackageIdentity): what rung 2 of the ladder compares (D4). Most records state none.
	Packages []string
}

// NewSourceStatement builds a statement in normal form: ids trimmed, CVE ids upper-cased,
// list values sorted bytewise with duplicates and blanks dropped (a source that reorders or
// repeats a list entry has not changed its statement), the summary trimmed and bounded, the
// severity word lower-cased, and an empty status read as published.
func NewSourceStatement(s SourceStatement) (SourceStatement, error) {
	s.Source = strings.ToLower(strings.TrimSpace(s.Source))
	s.SourceID = strings.TrimSpace(s.SourceID)
	if s.Source == "" || s.SourceID == "" {
		return SourceStatement{}, ErrSourceStatementInvalid
	}
	cves := make([]string, 0, len(s.CVEs))
	for _, c := range s.CVEs {
		cves = append(cves, strings.ToUpper(c))
	}
	s.CVEs = sortedSet(cves)
	s.CWEs = sortedSet(s.CWEs)
	s.Affected = sortedSet(s.Affected)
	s.Packages = sortedSet(s.Packages)
	s.Summary = strings.TrimSpace(s.Summary)
	if r := []rune(s.Summary); len(r) > SourceSummaryMaxRunes {
		s.Summary = strings.TrimSpace(string(r[:SourceSummaryMaxRunes]))
	}
	s.Severity = strings.ToLower(strings.TrimSpace(s.Severity))
	switch strings.ToLower(strings.TrimSpace(s.Status)) {
	case SourceStatusRejected:
		s.Status = SourceStatusRejected
	case SourceStatusWithdrawn:
		s.Status = SourceStatusWithdrawn
	default:
		s.Status = SourceStatusPublished
	}
	if s.Score < 0 {
		s.Score = 0
	}
	return s, nil
}

// OwnRecordOf reports whether this statement is the source's own record OF the given CVE: the
// source's id for the record is the CVE id itself, as for an NVD or a CVE.org record. A vendor
// advisory is keyed by the vendor's advisory id and only NAMES its CVEs (EDR-PSIRT-02 D2, D3
// item 9), so it is the own record of none of them. What it states — its date, its rating —
// is said about the advisory, never about one CVE of it.
func (s SourceStatement) OwnRecordOf(cve string) bool {
	return s.SourceID != "" && strings.EqualFold(s.SourceID, strings.TrimSpace(cve))
}

func sortedSet(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Canonical is the statement's canonical serialization (D3.3): one JSON object, keys sorted
// bytewise, no insignificant whitespace, absent fields omitted rather than written as null,
// list values sorted bytewise. It is part of the contract — changing one byte of it re-digests
// every stored record — and it is pinned by a test over stored fixtures.
func (s SourceStatement) Canonical() []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	first := true
	field := func(key string, write func()) {
		if !first {
			b.WriteByte(',')
		}
		first = false
		writeJSONString(&b, key)
		b.WriteByte(':')
		write()
	}
	text := func(key, v string) {
		if v != "" {
			field(key, func() { writeJSONString(&b, v) })
		}
	}
	list := func(key string, vs []string) {
		if len(vs) == 0 {
			return
		}
		field(key, func() {
			b.WriteByte('[')
			for i, v := range vs {
				if i > 0 {
					b.WriteByte(',')
				}
				writeJSONString(&b, v)
			}
			b.WriteByte(']')
		})
	}
	// The keys below are in bytewise order; the fixture test fails if one is added out of it.
	list("affected", s.Affected)
	list("cves", s.CVEs)
	list("cwes", s.CWEs)
	text("modified", s.Modified.Text)
	list("packages", s.Packages)
	text("published", s.Published.Text)
	if s.Score > 0 {
		field("score", func() { b.WriteString(strconv.FormatFloat(s.Score, 'f', -1, 64)) })
	}
	text("severity", s.Severity)
	text("source", s.Source)
	text("source_id", s.SourceID)
	text("status", s.Status)
	text("summary", s.Summary)
	b.WriteByte('}')
	return b.Bytes()
}

// writeJSONString writes v as a JSON string without HTML escaping, so "<" stays one byte and
// the canonical form does not depend on an encoder default.
func writeJSONString(b *bytes.Buffer, v string) {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // a string always encodes
	b.Truncate(b.Len() - 1)
}

// Digest is the statement's version: the SHA-256 of its canonical bytes, and of nothing else.
// It identifies the CONTENT, so it can repeat (a source that reverts a change states the old
// content again). It is never the key of a history row.
func (s SourceStatement) Digest() string {
	sum := sha256.Sum256(s.Canonical())
	return hex.EncodeToString(sum[:])
}

// canonicalStatement is the stored shape of Canonical, for reading a statement back.
type canonicalStatement struct {
	Affected  []string `json:"affected"`
	CVEs      []string `json:"cves"`
	CWEs      []string `json:"cwes"`
	Modified  string   `json:"modified"`
	Packages  []string `json:"packages"`
	Published string   `json:"published"`
	Score     float64  `json:"score"`
	Severity  string   `json:"severity"`
	Source    string   `json:"source"`
	SourceID  string   `json:"source_id"`
	Status    string   `json:"status"`
	Summary   string   `json:"summary"`
}

// ParseSourceStatement reads a statement back from its canonical bytes. Reading and writing
// again yields the same bytes, so a stored statement can always be checked against its digest.
func ParseSourceStatement(canonical []byte) (SourceStatement, error) {
	var c canonicalStatement
	if err := json.Unmarshal(canonical, &c); err != nil {
		return SourceStatement{}, err
	}
	return NewSourceStatement(SourceStatement{
		Source: c.Source, SourceID: c.SourceID, CVEs: c.CVEs,
		Published: CanonicalTime(c.Published), Modified: CanonicalTime(c.Modified),
		Status: c.Status, Summary: c.Summary, Score: c.Score, Severity: c.Severity,
		CWEs: c.CWEs, Affected: c.Affected, Packages: c.Packages,
	})
}

// StatementOrder is what ordering two statements of one source record needs: the source's own
// modified and published times, and when Themis first read the statement.
type StatementOrder struct {
	Modified  StatedTime
	Published StatedTime
	FirstSeen time.Time
}

// key is the first ordering key present: modified, else published, else first seen.
func (o StatementOrder) key() time.Time {
	switch {
	case o.Modified.Ordered:
		return o.Modified.Instant
	case o.Published.Ordered:
		return o.Published.Instant
	default:
		return o.FirstSeen
	}
}

// Supersedes reports whether an incoming statement becomes the current one over the current
// statement of the same record (D3.3). Current is the newest statement by the source's
// modified; with no modified, by published; with neither, by when Themis first read it. A
// statement with no modified never displaces one that has it — an absent timestamp is not
// evidence of being newer — and on a tie the later read wins, so the order is total.
func (o StatementOrder) Supersedes(current StatementOrder) bool {
	if !o.Modified.Ordered && current.Modified.Ordered {
		return false
	}
	if in, cur := o.key(), current.key(); !in.Equal(cur) {
		return in.After(cur)
	}
	return !o.FirstSeen.Before(current.FirstSeen)
}

// StatementOutcome is what reading one statement did to its source record.
type StatementOutcome string

const (
	// StatementCreated: the first statement of a record Themis had not seen.
	StatementCreated StatementOutcome = "created"
	// StatementUnchanged: the digest equals the current statement's. A retry or an unchanged
	// re-read: only last_seen_at moves, no history row, no index change.
	StatementUnchanged StatementOutcome = "unchanged"
	// StatementRevised: a different digest that is newer. The current statement is superseded
	// and this one becomes current. A revert to earlier content lands here too.
	StatementRevised StatementOutcome = "revised"
	// StatementHistory: a different digest that is OLDER than the current statement. It is kept
	// as history and does not become current.
	StatementHistory StatementOutcome = "history"
	// StatementRepeated: an older statement that is already the last one written for this
	// record. It is not written again, so a source that keeps serving a stale copy cannot grow
	// the history on every poll.
	StatementRepeated StatementOutcome = "repeated"
)

// DecideStatement says what an incoming statement is to its source record. hasCurrent is false
// for a record Themis has not seen; lastWrittenDigest is the digest of the statement written
// last for the record (which is the current one unless an older statement arrived after it).
func DecideStatement(incomingDigest string, incoming StatementOrder, hasCurrent bool, currentDigest string, current StatementOrder, lastWrittenDigest string) StatementOutcome {
	switch {
	case !hasCurrent:
		return StatementCreated
	case incomingDigest == currentDigest:
		return StatementUnchanged
	case incoming.Supersedes(current):
		return StatementRevised
	case incomingDigest == lastWrittenDigest:
		return StatementRepeated
	default:
		return StatementHistory
	}
}

// NamingRecordNamesWindow is how long after a CVE's own publication the names of a record that
// only names the CVE (a vendor advisory) are tied to the estate's components. It is the widest
// window the alert lists.
const NamingRecordNamesWindow = 30 * 24 * time.Hour

// NamingRecordNamesTie reports whether the names of the records that only NAME a CVE are tied
// to components (EDR-PSIRT-02 step I7, owner choice of 2026-12-07). They are while the CVE is
// new: no source holds the CVE's own live record yet, or that record was published inside
// NamingRecordNamesWindow. An advisory of today names the packages it ships for every CVE it
// fixes, however old; for an old CVE the engine's own match is the exact answer and a tie by
// package name would only say "may be present" about what the engine already judged. An own
// record with no readable publication time cannot be shown to be new, so it does not tie.
// ownPublished is the earliest publication time a live own record states (zero when none
// states one).
func NamingRecordNamesTie(hasOwnRecord bool, ownPublished, now time.Time) bool {
	if !hasOwnRecord {
		return true
	}
	return !ownPublished.IsZero() && now.Sub(ownPublished) < NamingRecordNamesWindow
}
