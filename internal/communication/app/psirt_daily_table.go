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
// component and component version as columns"). One row per CVE, version and verdict, with the
// component names that share them: the same package read under two distro tags, or the
// sub-packages of one build (glibc, glibc-common, ...), is one row, not one line each.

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

// PSIRTTableRow is one CVE on one component version of a release.
type PSIRTTableRow struct {
	CVE        string `json:"cve"`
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

// psirtReleaseTable builds one release's table: rows merged by CVE, version and verdict, sorted
// by CVE, then version.
func psirtReleaseTable(label string, rows []PSIRTNotice) PSIRTReleaseTable {
	type key struct{ cve, version, verdict string }
	names := map[key]map[string]bool{}
	var order []key
	for _, n := range rows {
		name, version := PSIRTComponentOf(n.Evidence)
		k := key{n.CVE, version, psirtVerdict(n)}
		if names[k] == nil {
			names[k] = map[string]bool{}
			order = append(order, k)
		}
		if name != "" {
			names[k][name] = true
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].cve != order[j].cve {
			return order[i].cve < order[j].cve
		}
		if order[i].version != order[j].version {
			return order[i].version < order[j].version
		}
		return order[i].verdict < order[j].verdict
	})
	t := PSIRTReleaseTable{Release: label, Changes: len(rows)}
	for i, k := range order {
		if i == PSIRTDailyRowLimit {
			t.More = len(order) - PSIRTDailyRowLimit
			break
		}
		t.Rows = append(t.Rows, PSIRTTableRow{CVE: k.cve, Components: strings.Join(sortedKeys(names[k]), ", "), Version: k.version, Verdict: k.verdict})
	}
	return t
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
