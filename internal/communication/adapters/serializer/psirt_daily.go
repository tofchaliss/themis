package serializer

import (
	"fmt"
	"html"
	"strconv"
	"strings"

	"github.com/themis-project/themis/internal/communication/app"
)

// RenderPSIRTDailyEmail renders the one PSIRT mail of a day (owner's choices 2026-12-09 and
// 2026-12-11): the counts over every release, then one table per release (CVE, component,
// version, verdict). It returns a plain-text body and an HTML body; the mail carries both.
func RenderPSIRTDailyEmail(in app.Intent) (subject string, text, htmlBody []byte) {
	s := in.Snapshot
	news := app.DecodePSIRTNewCVEs(s[app.SnapshotPSIRTDailyNew])
	newMore, _ := strconv.Atoi(s[app.SnapshotPSIRTDailyNewMore])
	subject = fmt.Sprintf("Themis PSIRT daily: %s change(s) on %s release(s), %s",
		firstNonEmpty(s[app.SnapshotPSIRTCount], "0"), firstNonEmpty(s[app.SnapshotPSIRTDailyReleases], "0"), firstNonEmpty(s[app.SnapshotPSIRTDailyDay], "today"))
	if n := len(news) + newMore; n > 0 {
		subject += fmt.Sprintf(", %d new untied CVE(s)", n)
	}
	named := app.DecodePSIRTNameOnlyCVEs(s[app.SnapshotPSIRTDailyNameOnly])
	namedMore, _ := strconv.Atoi(s[app.SnapshotPSIRTDailyNameOnlyMore])
	if n := len(named) + namedMore; n > 0 {
		subject += fmt.Sprintf(", %d tied by name only", n)
	}
	facts := []fact{
		{"Releases", firstNonEmpty(s[app.SnapshotPSIRTDailyReleases], "0")},
		{"Changes", firstNonEmpty(s[app.SnapshotPSIRTCount], "0")},
		{"New matches", firstNonEmpty(s[app.SnapshotPSIRTMatches], "0")},
		{"Ties by a confirmed name", firstNonEmpty(s[app.SnapshotPSIRTConfirmed], "0")},
		{"Verdicts that got worse", firstNonEmpty(s[app.SnapshotPSIRTEscalations], "0")},
		{"Sent again by an admin", firstNonEmpty(s[app.SnapshotPSIRTToldAgain], "0")},
		{"From (UTC)", s[app.SnapshotPSIRTDailyFrom]},
		{"To (UTC)", s[app.SnapshotPSIRTDailyTo]},
	}
	tables := app.DecodePSIRTTables(s[app.SnapshotPSIRTDailyTable])
	const intro = "What Themis tied to your releases in the last day. Each tie is told once: a tie that comes back, or a verdict that gets better, is not told again."
	part := psirtNewPart{list: news, more: newMore, note: s[app.SnapshotPSIRTDailyNewNote], asked: s[app.SnapshotPSIRTDailyNew] != "" || s[app.SnapshotPSIRTDailyNewNote] != ""}
	waiting := psirtNamePart{list: named, more: namedMore, note: s[app.SnapshotPSIRTDailyNameOnlyNote], asked: s[app.SnapshotPSIRTDailyNameOnly] != "" || s[app.SnapshotPSIRTDailyNameOnlyNote] != ""}
	return subject, psirtDailyText(intro, facts, tables, part, waiting), psirtDailyHTML(intro, facts, tables, part, waiting)
}

// psirtNamePart is the mail's list of new CVEs tied to a release by a name only (EDR-PSIRT-02
// 26.3). asked is false when the node does not read it: the part is then left out without a word.
type psirtNamePart struct {
	list  []app.PSIRTNameOnlyCVE
	more  int
	note  string
	asked bool
}

const psirtNameTitle = "New CVEs at High or above tied to your releases by name only"

func (p psirtNamePart) intro() string {
	switch {
	case p.note != "":
		return "This part is missing: " + p.note + "."
	case len(p.list) == 0:
		return "None in this day."
	default:
		return fmt.Sprintf("%d CVE(s) wait for a person. A name of the CVE looks like a component of a release, and nothing more is known: Themis judges no version until a person checks the match or confirms the name on the PSIRT page.", len(p.list)+p.more)
	}
}

// psirtNewPart is the mail's list of new CVEs no release is tied to. asked is false when the node
// does not read it at all: the part is then left out without a word.
type psirtNewPart struct {
	list  []app.PSIRTNewCVE
	more  int
	note  string
	asked bool
}

const psirtNewTitle = "New CVEs at High or above that Themis tied to none of your releases"

func (p psirtNewPart) intro() string {
	switch {
	case p.note != "":
		return "This part is missing: " + p.note + "."
	case len(p.list) == 0:
		return "None were published in this day."
	default:
		return "Published in this day. No component of any release matched their names; a person may still find a product affected."
	}
}

func scoreText(f float64) string {
	if f <= 0 {
		return "-"
	}
	return strconv.FormatFloat(f, 'f', 1, 64)
}

func psirtDailyText(intro string, facts []fact, tables []app.PSIRTReleaseTable, part psirtNewPart, waiting psirtNamePart) []byte {
	var b strings.Builder
	b.WriteString(intro + "\n\n")
	writeFacts(&b, facts)
	for _, t := range tables {
		fmt.Fprintf(&b, "\n%s: %d change(s)\n", t.Release, t.Changes)
		for _, r := range t.Rows {
			fmt.Fprintf(&b, "  %s | %s | %s | %s\n", r.CVE, r.Components, firstNonEmpty(r.Version, "-"), r.Verdict)
		}
		if t.More > 0 {
			fmt.Fprintf(&b, "  ... and %d more row(s) on the release's PSIRT page\n", t.More)
		}
	}
	if waiting.asked {
		b.WriteString("\n" + psirtNameTitle + "\n" + waiting.intro() + "\n")
		for _, n := range waiting.list {
			fmt.Fprintf(&b, "  %s | %s | %s | %s | %s\n", n.CVE, firstNonEmpty(n.Severity, "-"), scoreText(n.Score), n.Published.Format("2006-01-02"), firstNonEmpty(n.Components, "-"))
		}
		if waiting.more > 0 {
			fmt.Fprintf(&b, "  ... and %d more on the PSIRT alert page\n", waiting.more)
		}
	}
	if part.asked {
		b.WriteString("\n" + psirtNewTitle + "\n" + part.intro() + "\n")
		for _, n := range part.list {
			fmt.Fprintf(&b, "  %s | %s | %s | %s | %s\n", n.CVE, firstNonEmpty(n.Severity, "-"), scoreText(n.Score), n.Published.Format("2006-01-02"), firstNonEmpty(n.Summary, "-"))
		}
		if part.more > 0 {
			fmt.Fprintf(&b, "  ... and %d more on the PSIRT alert page\n", part.more)
		}
	}
	b.WriteString("\n" + PSIRTLimit + "\n")
	return []byte(b.String())
}

// The HTML is plain and inline-styled: mail readers drop style sheets. Every value is escaped.
const (
	psirtCell = `style="border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top"`
	psirtHead = `style="border:1px solid #d0d7de;padding:4px 8px;text-align:left;background:#f3f5f8"`
)

func psirtDailyHTML(intro string, facts []fact, tables []app.PSIRTReleaseTable, part psirtNewPart, waiting psirtNamePart) []byte {
	e := html.EscapeString
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>` + "\n" + `<html><body style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1f2328">` + "\n")
	b.WriteString("<p>" + e(intro) + "</p>\n")
	b.WriteString(`<table style="border-collapse:collapse;margin-bottom:12px">` + "\n")
	for _, f := range facts {
		if f.value == "" {
			continue
		}
		fmt.Fprintf(&b, "<tr><td %s>%s</td><td %s>%s</td></tr>\n", psirtHead, e(f.label), psirtCell, e(f.value))
	}
	b.WriteString("</table>\n")
	for _, t := range tables {
		fmt.Fprintf(&b, `<h3 style="font-size:14px;margin:16px 0 6px">%s <span style="font-weight:normal;color:#57606a">(%d change(s))</span></h3>`+"\n", e(t.Release), t.Changes)
		b.WriteString(`<table style="border-collapse:collapse">` + "\n")
		fmt.Fprintf(&b, "<tr><th %[1]s>CVE</th><th %[1]s>Component</th><th %[1]s>Version</th><th %[1]s>Verdict</th></tr>\n", psirtHead)
		for _, r := range t.Rows {
			fmt.Fprintf(&b, "<tr><td %[1]s>%[2]s</td><td %[1]s>%[3]s</td><td %[1]s>%[4]s</td><td %[1]s>%[5]s</td></tr>\n",
				psirtCell, e(r.CVE), e(r.Components), e(firstNonEmpty(r.Version, "-")), e(r.Verdict))
		}
		b.WriteString("</table>\n")
		if t.More > 0 {
			fmt.Fprintf(&b, "<p>... and %d more row(s) on the release's PSIRT page.</p>\n", t.More)
		}
	}
	if waiting.asked {
		fmt.Fprintf(&b, `<h3 style="font-size:14px;margin:20px 0 6px">%s</h3>`+"\n<p>%s</p>\n", e(psirtNameTitle), e(waiting.intro()))
		if len(waiting.list) > 0 {
			b.WriteString(`<table style="border-collapse:collapse">` + "\n")
			fmt.Fprintf(&b, "<tr><th %[1]s>CVE</th><th %[1]s>Severity</th><th %[1]s>Score</th><th %[1]s>Published</th><th %[1]s>Looks like</th></tr>\n", psirtHead)
			for _, n := range waiting.list {
				fmt.Fprintf(&b, "<tr><td %[1]s>%[2]s</td><td %[1]s>%[3]s</td><td %[1]s>%[4]s</td><td %[1]s>%[5]s</td><td %[1]s>%[6]s</td></tr>\n",
					psirtCell, e(n.CVE), e(firstNonEmpty(n.Severity, "-")), scoreText(n.Score), n.Published.Format("2006-01-02"), e(firstNonEmpty(n.Components, "-")))
			}
			b.WriteString("</table>\n")
		}
		if waiting.more > 0 {
			fmt.Fprintf(&b, "<p>... and %d more on the PSIRT alert page.</p>\n", waiting.more)
		}
	}
	if part.asked {
		fmt.Fprintf(&b, `<h3 style="font-size:14px;margin:20px 0 6px">%s</h3>`+"\n<p>%s</p>\n", e(psirtNewTitle), e(part.intro()))
		if len(part.list) > 0 {
			b.WriteString(`<table style="border-collapse:collapse">` + "\n")
			fmt.Fprintf(&b, "<tr><th %[1]s>CVE</th><th %[1]s>Severity</th><th %[1]s>Score</th><th %[1]s>Published</th><th %[1]s>Summary</th></tr>\n", psirtHead)
			for _, n := range part.list {
				fmt.Fprintf(&b, "<tr><td %[1]s>%[2]s</td><td %[1]s>%[3]s</td><td %[1]s>%[4]s</td><td %[1]s>%[5]s</td><td %[1]s>%[6]s</td></tr>\n",
					psirtCell, e(n.CVE), e(firstNonEmpty(n.Severity, "-")), scoreText(n.Score), n.Published.Format("2006-01-02"), e(firstNonEmpty(n.Summary, "-")))
			}
			b.WriteString("</table>\n")
		}
		if part.more > 0 {
			fmt.Fprintf(&b, "<p>... and %d more on the PSIRT alert page.</p>\n", part.more)
		}
	}
	b.WriteString("<p><i>" + e(PSIRTLimit) + "</i></p>\n</body></html>\n")
	return []byte(b.String())
}
