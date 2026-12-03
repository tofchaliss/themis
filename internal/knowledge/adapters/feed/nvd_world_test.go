package feed

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// EDR-PSIRT-02 I1: one page of one slice. The publish walk asks by pubStartDate/pubEndDate and
// the modified walk by lastModStartDate/lastModEndDate, at the full page size; the page reports
// NVD's own total and the next start index; a rejected record keeps its row and says so; an
// unscored record is kept; a record with no id is not one.
func TestNVDWorldSource_Page(t *testing.T) {
	var queries []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := map[string]string{}
		for k, v := range r.URL.Query() {
			q[k] = v[0]
		}
		queries = append(queries, q)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"totalResults":2500,"vulnerabilities":[
		  {"cve":{"id":"cve-2026-1000","published":"2026-11-19T07:17:11.740","lastModified":"2026-11-21T11:12:13.456","vulnStatus":"Analyzed",
		    "descriptions":[{"lang":"en","value":"A flaw in foo."}],
		    "weaknesses":[{"description":[{"value":"CWE-787"},{"value":"NVD-CWE-noinfo"}]}],
		    "configurations":[{"nodes":[{"cpeMatch":[
		      {"vulnerable":true,"criteria":"cpe:2.3:a:example:libfoo:*:*:*:*:*:*:*:*"},
		      {"vulnerable":true,"criteria":"cpe:2.3:o:example:someos:1:*:*:*:*:*:*:*"}]}]}],
		    "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":7.4,"baseSeverity":"HIGH","vectorString":"CVSS:3.1/x"}}]}}},
		  {"cve":{"id":"CVE-2026-1001","published":"2026-11-19T08:00:00.000","lastModified":"2026-11-19T09:00:00.000","vulnStatus":"Rejected"}},
		  {"cve":{"id":"CVE-2026-1002","published":"2026-11-19T09:00:00Z","vulnStatus":"Received"}},
		  {"cve":{"id":" ","published":"2026-11-19T09:00:00.000"}}
		]}`)
	}))
	defer srv.Close()

	src := NewNVDWorldSource(NewNVDClient(srv.URL, "", srv.Client()))
	from := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	page, err := src.Page(context.Background(), app.WalkPublished, from, to, 2000)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2500 || page.Next != 2004 || len(page.Statements) != 3 {
		t.Fatalf("page = total %d next %d statements %d", page.Total, page.Next, len(page.Statements))
	}
	q := queries[0]
	if q["pubStartDate"] != "2026-11-19T00:00:00.000" || q["pubEndDate"] != "2026-11-20T00:00:00.000" || q["resultsPerPage"] != "2000" || q["startIndex"] != "2000" || q["lastModStartDate"] != "" {
		t.Errorf("publish walk query = %v", q)
	}
	st := page.Statements[0]
	want, _ := domain.NewSourceStatement(domain.SourceStatement{
		Source: "nvd", SourceID: "CVE-2026-1000", CVEs: []string{"CVE-2026-1000"},
		Published: domain.CanonicalTime("2026-11-19T07:17:11.74Z"), Modified: domain.CanonicalTime("2026-11-21T11:12:13.456Z"),
		Summary: "A flaw in foo.", Score: 7.4, Severity: "high", CWEs: []string{"CWE-787"}, Affected: []string{"example:libfoo"},
	})
	if string(st.Canonical()) != string(want.Canonical()) {
		t.Errorf("statement\n got %s\nwant %s", st.Canonical(), want.Canonical())
	}
	if r := page.Statements[1]; r.Status != domain.SourceStatusRejected || r.SourceID != "CVE-2026-1001" {
		t.Errorf("a rejected record keeps its row and says so: %+v", r)
	}
	if r := page.Statements[2]; r.Score != 0 || r.Published.Text != "2026-11-19T09:00:00Z" || !r.Modified.IsZero() || r.Status != domain.SourceStatusPublished {
		t.Errorf("an unscored record with a zoned date and no modified: %+v", r)
	}

	if _, err := src.Page(context.Background(), app.WalkModified, from, to, 0); err != nil {
		t.Fatal(err)
	}
	q = queries[1]
	if q["lastModStartDate"] != "2026-11-19T00:00:00.000" || q["lastModEndDate"] != "2026-11-20T00:00:00.000" || q["pubStartDate"] != "" || q["startIndex"] != "0" {
		t.Errorf("modified walk query = %v", q)
	}

	srv.Close()
	if _, err := src.Page(context.Background(), app.WalkPublished, from, to, 0); err == nil {
		t.Error("an unreachable source is an error, never an empty page")
	}
}

func TestNVDZoned(t *testing.T) {
	cases := map[string]string{
		"2026-11-19T07:17:11.740":       "2026-11-19T07:17:11.740Z",
		" 2026-11-19T07:17:11 ":         "2026-11-19T07:17:11Z",
		"2026-11-19T07:17:11.740Z":      "2026-11-19T07:17:11.740Z",
		"2026-11-19T07:17:11.740+01:00": "2026-11-19T07:17:11.740+01:00",
		"":                              "",
	}
	for in, want := range cases {
		if got := nvdZoned(in); got != want {
			t.Errorf("nvdZoned(%q) = %q, want %q", in, got, want)
		}
	}
}
