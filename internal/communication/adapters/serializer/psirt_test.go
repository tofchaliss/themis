package serializer_test

import (
	"context"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/communication/adapters/serializer"
	"github.com/themis-project/themis/internal/communication/app"
	"github.com/themis-project/themis/internal/communication/domain"
)

// EDR-PSIRT-02 D9 (step I8 part 2): the release's PSIRT summary as a webhook line.
func TestRenderWebhook_PSIRTSummary(t *testing.T) {
	r := serializer.NewOutwardRenderer(nil).WithDashboardURL("https://themis.example")
	doc := renderHook(t, r, hook(app.WebhookPSIRTAssociated, map[string]string{
		app.SnapshotPSIRTLabel: "P1 / alpha v1.0", app.SnapshotPSIRTCount: "4", app.SnapshotPSIRTMatches: "2",
		app.SnapshotPSIRTConfirmed: "0", app.SnapshotPSIRTEscalations: "1", app.SnapshotPSIRTToldAgain: "1",
		app.SnapshotPSIRTCVEs: "CVE-1,CVE-2"}))
	want := "PSIRT on P1 / alpha v1.0: 2 new match(es), 1 verdict(s) got worse, 1 sent again by an admin. CVE-1, CVE-2. " + serializer.PSIRTLimit
	if doc.Summary != want || doc.Event != "psirt_associated" || doc.Link == "" {
		t.Fatalf("summary = %+v", doc)
	}
	// With lines: each tie is named (five at most), and the rest are counted.
	lines := []string{"CVE-1: matched, version affected; pkg:rpm/x@1 matched by the engine", "CVE-2: a", "CVE-3: b", "CVE-4: c", "CVE-5: d", "CVE-6: e"}
	doc = renderHook(t, r, hook(app.WebhookPSIRTAssociated, map[string]string{
		app.SnapshotPSIRTLabel: "P1 / alpha v1.0", app.SnapshotPSIRTCount: "40", app.SnapshotPSIRTMatches: "40",
		app.SnapshotPSIRTLines: strings.Join(lines, "\n")}))
	want = "PSIRT on P1 / alpha v1.0: 40 new match(es). CVE-1: matched, version affected; pkg:rpm/x@1 matched by the engine. CVE-2: a. CVE-3: b. CVE-4: c. CVE-5: d. And 35 more in the mail. " + serializer.PSIRTLimit
	if doc.Summary != want {
		t.Fatalf("lines = %q", doc.Summary)
	}
	doc = renderHook(t, r, hook(app.WebhookPSIRTAssociated, map[string]string{app.SnapshotPSIRTCount: "1", app.SnapshotPSIRTLines: "CVE-1: a"}))
	if strings.Contains(doc.Summary, "more") {
		t.Fatalf("one line = %q", doc.Summary)
	}
	// No counts and no label in the snapshot: the release's own label, the bare count.
	doc = renderHook(t, serializer.NewOutwardRenderer(nil), hook(app.WebhookPSIRTAssociated, nil))
	if doc.Summary != "PSIRT on Release rel-1: 0 change(s). "+serializer.PSIRTLimit {
		t.Fatalf("bare = %q", doc.Summary)
	}
}

func TestRenderPSIRTSummaryEmail(t *testing.T) {
	r := serializer.NewOutwardRenderer(nil).WithIdentity(identitySource{ref: domain.RollupProductRef{Product: "P1", Project: "alpha", Version: "1.0", ReleaseID: "rel-1"}})
	in := app.Intent{Type: app.IntentEmail, ReleaseID: "rel-1", Lineage: app.IntentLineage{EventType: "knowledge.psirt_associated", EventID: "psirt-digest:1"},
		Snapshot: map[string]string{"notification": "psirt_summary", app.SnapshotPSIRTLabel: "P1 / alpha v1.0",
			app.SnapshotPSIRTCount: "31", app.SnapshotPSIRTMatches: "31",
			app.SnapshotPSIRTLines: "CVE-1: matched, version affected; pkg:rpm/x@1 matched by the engine\nCVE-2: matched, version cannot tell"}}
	payload, err := r.RenderIntentPayload(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	subject, body := app.SplitPayload(payload)
	if subject != "Themis: 31 PSIRT change(s) on P1 / alpha v1.0" {
		t.Fatalf("subject = %q", subject)
	}
	for _, want := range []string{"New matches:", "Verdicts that got worse:", "  CVE-1: matched, version affected", "  CVE-2: matched",
		"and 1 more on the release's PSIRT page", "knowledge.psirt_associated (psirt-digest:1)", serializer.PSIRTLimit} {
		if !strings.Contains(string(body), want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	// Bare: no identity, no lines.
	subject, body = serializer.NewOutwardRenderer(nil).RenderPSIRTSummaryEmail(context.Background(), app.Intent{Type: app.IntentEmail, ReleaseID: "rel-9", Snapshot: map[string]string{"notification": "psirt_summary"}})
	if subject != "Themis: 0 PSIRT change(s) on Release rel-9" || strings.Contains(string(body), "What changed") {
		t.Errorf("bare = %q\n%s", subject, body)
	}
}

// EDR-PSIRT-02 O10 (step I9 part 3b): a case opened and a case required, as webhook lines that
// point at the case or the list of cases.
func TestRenderWebhook_PSIRTCase(t *testing.T) {
	r := serializer.NewOutwardRenderer(nil).WithDashboardURL("https://themis.example/")
	caseHook := func(kind string, snap map[string]string) app.Intent {
		in := hook(kind, snap)
		in.ReleaseID, in.FindingID = "", ""
		return in
	}
	doc := renderHook(t, r, caseHook(app.WebhookPSIRTCaseOpened, map[string]string{app.SnapshotPSIRTCaseID: "case 1",
		app.SnapshotPSIRTIssueKey: "CVE-2026-0001", app.SnapshotPSIRTOpenedBy: "person", app.SnapshotPSIRTActor: "key:k1",
		app.SnapshotPSIRTReason: "from the queue", app.SnapshotPSIRTProducts: "P1,P2"}))
	if doc.Summary != "PSIRT case opened on CVE-2026-0001 by key:k1: from the queue. Products: P1, P2. It needs an owner who works it." ||
		doc.Link != "https://themis.example/#/psirt/cases/case%201" || doc.ReleaseID != "" {
		t.Fatalf("by person = %+v", doc)
	}
	doc = renderHook(t, r, caseHook(app.WebhookPSIRTCaseOpened, map[string]string{app.SnapshotPSIRTCaseID: "case-2",
		app.SnapshotPSIRTIssueKey: "CVE-2026-0002", app.SnapshotPSIRTOpenedBy: "rule", app.SnapshotPSIRTActor: "exploited",
		app.SnapshotPSIRTReason: "listed"}))
	if doc.Summary != "PSIRT case opened on CVE-2026-0002 by the rule exploited (listed). It needs an owner who works it." {
		t.Fatalf("by rule = %q", doc.Summary)
	}
	doc = renderHook(t, serializer.NewOutwardRenderer(nil), caseHook(app.WebhookPSIRTCaseOpened, map[string]string{app.SnapshotPSIRTOpenedBy: "rule"}))
	if doc.Summary != "PSIRT case opened on an issue by the rule ?. It needs an owner who works it." || doc.Link != "" {
		t.Fatalf("bare rule = %+v", doc)
	}
	doc = renderHook(t, r, caseHook(app.WebhookPSIRTCaseOpened, nil))
	if doc.Summary != "PSIRT case opened on an issue by a person. It needs an owner who works it." {
		t.Fatalf("bare = %q", doc.Summary)
	}
	doc = renderHook(t, r, caseHook(app.WebhookPSIRTCaseRequired, map[string]string{app.SnapshotPSIRTIssueID: "iss-3",
		app.SnapshotPSIRTReportID: "rpt-1", app.SnapshotPSIRTReportName: "crash on input", app.SnapshotPSIRTActor: "key:k1"}))
	if doc.Summary != `PSIRT case required: the report "crash on input" was filed by key:k1 on an issue that has no case. Nobody works it until a person opens the case.` ||
		doc.Link != "https://themis.example/#/psirt/cases" {
		t.Fatalf("required = %+v", doc)
	}
	doc = renderHook(t, r, caseHook(app.WebhookPSIRTCaseRequired, nil))
	if !strings.Contains(doc.Summary, `the report "a report" was filed by someone`) {
		t.Fatalf("bare required = %q", doc.Summary)
	}
}

// The one PSIRT mail of a day (owner's choices 2026-12-09 and 2026-12-11): counts over every
// release, a table per release (CVE, component, version, verdict), then the new CVEs at High or
// above that no release is tied to. The mail carries a plain-text and an HTML body.
func TestRenderPSIRTDailyEmail(t *testing.T) {
	tables := `[{"release":"P1 / alpha v1.0","changes":3,"rows":[{"cve":"CVE-1","components":"openssl, libssl","version":"3.0.7","verdict":"in range"},{"cve":"CVE-2","components":"<b>x</b>","version":"","verdict":"cannot tell"}],"more":1}]`
	news := `[{"cve":"CVE-9","severity":"CRITICAL","score":9.8,"published":"2026-12-10T01:00:00Z","summary":"heap & stack"},{"cve":"CVE-8","severity":"HIGH","score":0,"published":"2026-12-10T01:00:00Z","summary":""}]`
	in := app.Intent{Type: app.IntentEmail, Snapshot: map[string]string{"notification": "psirt_daily",
		app.SnapshotPSIRTDailyDay: "2026-12-10", app.SnapshotPSIRTDailyReleases: "1", app.SnapshotPSIRTCount: "3",
		app.SnapshotPSIRTMatches: "2", app.SnapshotPSIRTDailyFrom: "2026-12-09T02:30:00Z", app.SnapshotPSIRTDailyTo: "2026-12-10T02:30:00Z",
		app.SnapshotPSIRTDailyTable: tables, app.SnapshotPSIRTDailyNew: news, app.SnapshotPSIRTDailyNewMore: "1"}}
	payload, err := serializer.NewOutwardRenderer(nil).RenderIntentPayload(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	subject, body, htmlBody := app.SplitHTMLPayload(payload)
	if subject != "Themis PSIRT daily: 3 change(s) on 1 release(s), 2026-12-10, 3 new untied CVE(s)" {
		t.Fatalf("subject = %q", subject)
	}
	for _, want := range []string{"Releases:", "New matches:", "From (UTC):", "P1 / alpha v1.0: 3 change(s)",
		"  CVE-1 | openssl, libssl | 3.0.7 | in range", "  CVE-2 | <b>x</b> | - | cannot tell", "1 more row(s)",
		"tied to none of your releases", "  CVE-9 | CRITICAL | 9.8 | 2026-12-10 | heap & stack", "  CVE-8 | HIGH | - | 2026-12-10 | -",
		"and 1 more on the PSIRT alert page", serializer.PSIRTLimit} {
		if !strings.Contains(string(body), want) {
			t.Errorf("text lacks %q:\n%s", want, body)
		}
	}
	for _, want := range []string{"<th", ">CVE</th>", ">Component</th>", ">Version</th>", ">Verdict</th>", "&lt;b&gt;x&lt;/b&gt;",
		"heap &amp; stack", ">9.8</td>", "1 more row(s)", "1 more on the PSIRT alert page", "Published in this day."} {
		if !strings.Contains(string(htmlBody), want) {
			t.Errorf("html lacks %q:\n%s", want, htmlBody)
		}
	}
	if strings.Contains(string(htmlBody), "<b>x</b>") {
		t.Error("html not escaped")
	}

	// The part was asked but Knowledge could not be read: it says so, in both bodies.
	_, text, h := serializer.RenderPSIRTDailyEmail(app.Intent{Snapshot: map[string]string{app.SnapshotPSIRTDailyNewNote: "down"}})
	if !strings.Contains(string(text), "This part is missing: down.") || !strings.Contains(string(h), "This part is missing: down.") {
		t.Errorf("note:\n%s\n%s", text, h)
	}
	// Asked and empty.
	_, text, _ = serializer.RenderPSIRTDailyEmail(app.Intent{Snapshot: map[string]string{app.SnapshotPSIRTDailyNew: "[]"}})
	if !strings.Contains(string(text), "None were published in this day.") {
		t.Errorf("empty:\n%s", text)
	}
	// Not asked at all: no part, no word.
	subject, text, h = serializer.RenderPSIRTDailyEmail(app.Intent{Snapshot: map[string]string{}})
	if subject != "Themis PSIRT daily: 0 change(s) on 0 release(s), today" || strings.Contains(string(text), "tied to none") || strings.Contains(string(h), "tied to none") {
		t.Errorf("bare = %q\n%s", subject, text)
	}
}

// The name-only part (owner's ask 2026-12-28): the new CVEs tied to a release by a name alone
// are counted in the subject and listed before the untied ones, with what they look like; a
// failed read says so, an empty day says none, and a node that does not read it says nothing.
func TestRenderPSIRTDailyEmailNameOnly(t *testing.T) {
	named := `[{"cve":"CVE-7","severity":"Critical","score":9.8,"published":"2026-12-27T01:00:00Z","components":"P1: <i>alpha</i>"},{"cve":"CVE-6","severity":"","score":0,"published":"2026-12-27T01:00:00Z","components":""}]`
	subject, text, h := serializer.RenderPSIRTDailyEmail(app.Intent{Snapshot: map[string]string{
		app.SnapshotPSIRTDailyDay: "2026-12-28", app.SnapshotPSIRTDailyNameOnly: named, app.SnapshotPSIRTDailyNameOnlyMore: "3"}})
	if subject != "Themis PSIRT daily: 0 change(s) on 0 release(s), 2026-12-28, 5 tied by name only" {
		t.Fatalf("subject = %q", subject)
	}
	for _, want := range []string{"tied to your releases by name only", "5 CVE(s) wait for a person.",
		"  CVE-7 | Critical | 9.8 | 2026-12-27 | P1: <i>alpha</i>", "  CVE-6 | - | - | 2026-12-27 | -", "and 3 more on the PSIRT alert page"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	for _, want := range []string{">Looks like</th>", "P1: &lt;i&gt;alpha&lt;/i&gt;", "5 CVE(s) wait for a person.", "3 more on the PSIRT alert page"} {
		if !strings.Contains(string(h), want) {
			t.Errorf("html lacks %q:\n%s", want, h)
		}
	}
	if strings.Contains(string(text), "tied to none of your releases") {
		t.Error("the untied part was not asked but is in the mail")
	}
	_, text, h = serializer.RenderPSIRTDailyEmail(app.Intent{Snapshot: map[string]string{app.SnapshotPSIRTDailyNameOnlyNote: "down"}})
	if !strings.Contains(string(text), "This part is missing: down.") || !strings.Contains(string(h), "This part is missing: down.") {
		t.Errorf("note:\n%s\n%s", text, h)
	}
	_, text, h = serializer.RenderPSIRTDailyEmail(app.Intent{Snapshot: map[string]string{app.SnapshotPSIRTDailyNameOnly: "[]"}})
	if !strings.Contains(string(text), "None in this day.") || strings.Contains(string(h), "Looks like") {
		t.Errorf("empty:\n%s\n%s", text, h)
	}
	_, text, _ = serializer.RenderPSIRTDailyEmail(app.Intent{Snapshot: map[string]string{}})
	if strings.Contains(string(text), "by name only") {
		t.Errorf("not asked:\n%s", text)
	}
}
