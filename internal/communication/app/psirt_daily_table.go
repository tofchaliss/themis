package app

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The daily PSIRT mail as a table (owner's ask, 2026-12-11: "a table for each release with CVE,
// component and component version as columns"). One row per component, version and verdict, with
// every CVE that shares them (2026-12-23) and the component names that share them: the same
// package read under two distro tags, or the sub-packages of one build (glibc, glibc-common, ...),
// is one row, not one line each.

// SnapshotPSIRTDailyTable is the JSON of the daily mail's tables ([]PSIRTReleaseTable).
const SnapshotPSIRTDailyTable = "psirt_daily_table"

// PSIRTDailyRowLimit caps the rows of one release's table; the counts stay whole.
const PSIRTDailyRowLimit = 50

// PSIRTReleaseTable is one release's table in the daily mail.
type PSIRTReleaseTable struct {
	Release string          `json:"release"`
	Changes int             `json:"changes"`
	Rows    []PSIRTTableRow `json:"rows"`
	More    int             `json:"more,omitempty"` // rows left out past PSIRTDailyRowLimit
}

// PSIRTTableRow is the CVEs that hit one component version of a release with one verdict.
type PSIRTTableRow struct {
	CVE        string `json:"cve"`        // one or more CVE ids, comma separated, sorted
	Components string `json:"components"` // names, comma separated, sorted
	Version    string `json:"version,omitempty"`
	Verdict    string `json:"verdict"`
}

// PSIRTComponentOf reads the component's name and version from a notice's evidence line. A purl
// gives both; any other evidence gives its first word as the name and no version.
func PSIRTComponentOf(evidence string) (name, version string) {
	fields := strings.Fields(evidence)
	if len(fields) == 0 {
		return "", ""
	}
	first := fields[0]
	if !strings.HasPrefix(first, "pkg:") {
		return first, ""
	}
	p := strings.TrimPrefix(first, "pkg:")
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, "@"); i >= 0 {
		version = unescape(p[i+1:])
		p = p[:i]
	}
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	return unescape(p), version
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// psirtVerdict says a notice's outcome in a table cell.
func psirtVerdict(n PSIRTNotice) string {
	var v string
	switch {
	case strings.HasPrefix(n.StateKey, "verdict:"):
		v = "now " + words(firstNonBlank(n.VersionStatus, "unknown")) + " (was " + words(firstNonBlank(n.PreviousVersionStatus, "unknown")) + ")"
	case n.AssociationState == "match":
		v = words(firstNonBlank(n.VersionStatus, "cannot tell"))
	default:
		v = "tied by name, not judged"
	}
	if n.Reannounced {
		v += "; sent again"
	}
	return v
}

// withoutJudgedCandidates leaves out a "tied by name, not judged" notice when the same daily
// mail also holds the engine's match for the same release, CVE, component and version: the tie was
// told twice, first when the name was confirmed and again when the engine judged it, and the
// verdict is the newer and stronger word (owner's question 2026-12-30). A candidate newer than
// the match, and a notice an admin sent again on purpose, always stay.
func withoutJudgedCandidates(rows []PSIRTNotice) []PSIRTNotice {
	type key struct{ release, cve, name, version string }
	of := func(n PSIRTNotice) key {
		name, version := PSIRTComponentOf(n.Evidence)
		return key{n.ReleaseID, n.CVE, name, version}
	}
	judged := map[key]time.Time{} // when the engine last spoke
	for _, n := range rows {
		if k := of(n); n.AssociationState == "match" && !n.OccurredAt.Before(judged[k]) {
			judged[k] = n.OccurredAt
		}
	}
	out := make([]PSIRTNotice, 0, len(rows))
	for _, n := range rows {
		at, ok := judged[of(n)]
		if n.AssociationState == "match" || n.Reannounced || !ok || n.OccurredAt.After(at) {
			out = append(out, n)
		}
	}
	return out
}

// psirtReleaseTable builds one release's table in two steps (owner's ask 2026-12-23). First the
// notices fold by component, version and verdict, gathering their CVEs: "stdlib 1.27.4 affected"
// is one row with its six CVEs, not six rows. Then components whose CVE list, version and
// verdict are all the same fold into one row (the sub-packages of one build, glibc and
// glibc-common, or one package read under two distro tags). Rows sort by their first CVE.
func psirtReleaseTable(label string, rows []PSIRTNotice) PSIRTReleaseTable {
	type key struct{ name, version, verdict string }
	byComponent := map[key]map[string]bool{}
	for _, n := range rows {
		name, version := PSIRTComponentOf(n.Evidence)
		k := key{name, version, psirtVerdict(n)}
		if byComponent[k] == nil {
			byComponent[k] = map[string]bool{}
		}
		byComponent[k][n.CVE] = true
	}
	type group struct{ cves, version, verdict string }
	names := map[group]map[string]bool{}
	firstCVE := map[group]string{}
	for k, set := range byComponent {
		list := sortedKeys(set)
		sort.SliceStable(list, func(a, b int) bool { return cveLess(list[a], list[b]) })
		g := group{strings.Join(list, ", "), k.version, k.verdict}
		if names[g] == nil {
			names[g] = map[string]bool{}
			firstCVE[g] = list[0]
		}
		if k.name != "" {
			names[g][k.name] = true
		}
	}
	out := make([]PSIRTTableRow, 0, len(names))
	first := map[int]string{}
	for g, ns := range names {
		first[len(out)] = firstCVE[g]
		out = append(out, PSIRTTableRow{CVE: g.cves, Components: strings.Join(sortedKeys(ns), ", "), Version: g.version, Verdict: g.verdict})
	}
	idx := make([]int, len(out))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool {
		x, y := out[idx[a]], out[idx[b]]
		if first[idx[a]] != first[idx[b]] {
			return cveLess(first[idx[a]], first[idx[b]])
		}
		if x.Version != y.Version {
			return x.Version < y.Version
		}
		if x.Verdict != y.Verdict {
			return x.Verdict < y.Verdict
		}
		return x.Components < y.Components
	})
	t := PSIRTReleaseTable{Release: label, Changes: len(rows)}
	for n, i := range idx {
		if n == PSIRTDailyRowLimit {
			t.More = len(idx) - PSIRTDailyRowLimit
			break
		}
		t.Rows = append(t.Rows, out[i])
	}
	return t
}

// cveLess orders CVE ids by year, then number (CVE-2026-9999 before CVE-2026-10000); ids that
// are not CVE-YYYY-N keep the plain string order.
func cveLess(a, b string) bool {
	ya, na, okA := cveParts(a)
	yb, nb, okB := cveParts(b)
	if okA && okB {
		if ya != yb {
			return ya < yb
		}
		if na != nb {
			return na < nb
		}
	}
	return a < b
}

func cveParts(id string) (year, num int, ok bool) {
	p := strings.Split(id, "-")
	if len(p) != 3 || !strings.EqualFold(p[0], "CVE") {
		return 0, 0, false
	}
	y, err1 := strconv.Atoi(p[1])
	n, err2 := strconv.Atoi(p[2])
	return y, n, err1 == nil && err2 == nil
}

// encodeTables is the snapshot form of the tables. Marshalling these plain structs cannot fail.
func encodeTables(t []PSIRTReleaseTable) string {
	b, _ := json.Marshal(t)
	return string(b)
}

// DecodePSIRTTables reads the tables back from a daily mail's snapshot; nil when absent or not
// readable.
func DecodePSIRTTables(s string) []PSIRTReleaseTable {
	var t []PSIRTReleaseTable
	if json.Unmarshal([]byte(s), &t) != nil {
		return nil
	}
	return t
}

// The second part of the daily mail (owner's choice 2026-12-11: "Critical and High"): the CVEs
// the world published in the mail's day at High or above that Themis tied to none of the
// releases. Read from Knowledge's PSIRT alert; a read that fails leaves the part out and says so,
// never "nothing new".

// Snapshot keys of the untied part.
const (
	SnapshotPSIRTDailyNew     = "psirt_daily_new"      // JSON []PSIRTNewCVE, capped
	SnapshotPSIRTDailyNewMore = "psirt_daily_new_more" // how many past the cap
	SnapshotPSIRTDailyNewNote = "psirt_daily_new_note" // why the part is missing; empty when read
)

// PSIRTDailyNewLimit caps the untied CVEs one mail lists.
const PSIRTDailyNewLimit = 100

// PSIRTNewCVE is one new CVE no release is tied to.
type PSIRTNewCVE struct {
	CVE       string    `json:"cve"`
	Severity  string    `json:"severity"`
	Score     float64   `json:"score,omitempty"`
	Published time.Time `json:"published"`
	Summary   string    `json:"summary,omitempty"`
}

// PSIRTNewCVEReader reads the CVEs published in (from, to] at High or above that no release
// is tied to, highest score first.
type PSIRTNewCVEReader interface {
	NewUntiedCVEs(ctx context.Context, from, to time.Time) ([]PSIRTNewCVE, error)
}

// WithNewCVEs adds the untied part to the daily mail.
func (d *PSIRTDigest) WithNewCVEs(r PSIRTNewCVEReader) *PSIRTDigest {
	d.news = r
	return d
}

// DecodePSIRTNewCVEs reads the untied part back from a snapshot; nil when absent or unreadable.
func DecodePSIRTNewCVEs(s string) []PSIRTNewCVE {
	var out []PSIRTNewCVE
	if json.Unmarshal([]byte(s), &out) != nil {
		return nil
	}
	return out
}

// newCVEPart reads the untied part into snapshot entries, and how many CVEs it lists.
func (d *PSIRTDigest) newCVEPart(ctx context.Context, from, to time.Time) (map[string]string, int) {
	if d.news == nil {
		return nil, 0
	}
	list, err := d.news.NewUntiedCVEs(ctx, from, to)
	if err != nil {
		return map[string]string{SnapshotPSIRTDailyNewNote: "could not be read from Knowledge: " + err.Error()}, 0
	}
	out := map[string]string{}
	if len(list) > PSIRTDailyNewLimit {
		out[SnapshotPSIRTDailyNewMore] = strconv.Itoa(len(list) - PSIRTDailyNewLimit)
		list = list[:PSIRTDailyNewLimit]
	}
	b, _ := json.Marshal(list)
	out[SnapshotPSIRTDailyNew] = string(b)
	return out, len(list)
}

// The third part of the daily mail (owner's ask 2026-12-28: "name only ties wait for a person"):
// the day's new CVEs at High or above whose only tie to the estate is a name that looks alike
// (rung 4). Such a tie is never announced and the engine judges nothing for it until a person
// asks, and a CVE with one is not "tied to nothing" either, so without this part it was in no
// part of the mail: three quiet days read as "nothing new" while several hundred of them waited.

// Snapshot keys of the name-only part.
const (
	SnapshotPSIRTDailyNameOnly     = "psirt_daily_name_only"      // JSON []PSIRTNameOnlyCVE, capped
	SnapshotPSIRTDailyNameOnlyMore = "psirt_daily_name_only_more" // how many past the cap
	SnapshotPSIRTDailyNameOnlyNote = "psirt_daily_name_only_note" // why the part is missing; empty when read
)

// PSIRTDailyNameOnlyLimit caps the name-only CVEs one mail lists; the count stays whole.
const PSIRTDailyNameOnlyLimit = 50

// PSIRTNameOnlyCVE is one new CVE tied to the estate by a name alone.
type PSIRTNameOnlyCVE struct {
	CVE        string    `json:"cve"`
	Severity   string    `json:"severity"`
	Score      float64   `json:"score,omitempty"`
	Published  time.Time `json:"published"`
	Components string    `json:"components"` // "product: component", comma separated, sorted
}

// PSIRTNameOnlyReader reads the CVEs published in (from, to] at High or above whose every tie
// is by name only, highest score first.
type PSIRTNameOnlyReader interface {
	NameOnlyCVEs(ctx context.Context, from, to time.Time) ([]PSIRTNameOnlyCVE, error)
}

// WithNameOnlyCVEs adds the name-only part to the daily mail.
func (d *PSIRTDigest) WithNameOnlyCVEs(r PSIRTNameOnlyReader) *PSIRTDigest {
	d.nameOnly = r
	return d
}

// DecodePSIRTNameOnlyCVEs reads the name-only part back from a snapshot; nil when absent or
// unreadable.
func DecodePSIRTNameOnlyCVEs(s string) []PSIRTNameOnlyCVE {
	var out []PSIRTNameOnlyCVE
	if json.Unmarshal([]byte(s), &out) != nil {
		return nil
	}
	return out
}

// nameOnlyPart reads the name-only part into snapshot entries, and how many CVEs it holds in
// all. A read that fails leaves the part out and says so, never "none".
func (d *PSIRTDigest) nameOnlyPart(ctx context.Context, from, to time.Time) (map[string]string, int) {
	if d.nameOnly == nil {
		return nil, 0
	}
	list, err := d.nameOnly.NameOnlyCVEs(ctx, from, to)
	if err != nil {
		return map[string]string{SnapshotPSIRTDailyNameOnlyNote: "could not be read from Knowledge: " + err.Error()}, 0
	}
	total := len(list)
	out := map[string]string{}
	if total > PSIRTDailyNameOnlyLimit {
		out[SnapshotPSIRTDailyNameOnlyMore] = strconv.Itoa(total - PSIRTDailyNameOnlyLimit)
		list = list[:PSIRTDailyNameOnlyLimit]
	}
	b, _ := json.Marshal(list)
	out[SnapshotPSIRTDailyNameOnly] = string(b)
	return out, total
}
