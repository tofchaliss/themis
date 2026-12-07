package feed

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// EDR-PSIRT-02 I7: one slice of the vendor's advisory list. The list is asked by date, a day
// wider on each side, and cut to the slice here; one advisory is ONE record that names its
// CVEs; the vendor's severity word is kept and no score is made of it; the packages are names
// only; a row with no id or no readable time counts and gives no record; a list that ignores
// the page number ends the read all the same.
func TestRedHatAdvisorySource_Page(t *testing.T) {
	var queries []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/csaf.json" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("request = %s, Accept %q", r.URL.Path, r.Header.Get("Accept"))
		}
		q := map[string]string{}
		for k, v := range r.URL.Query() {
			q[k] = v[0]
		}
		queries = append(queries, q)
		// The same rows whatever page is asked: a list that ignores the page number.
		_, _ = fmt.Fprint(w, `[
		  {"RHSA":"rhsa-2026:0002","severity":"important","released_on":"2026-11-19T10:00:00+00:00",
		   "CVEs":["CVE-2026-1001","cve-2026-1000","not a cve"],
		   "released_packages":["libfoo-0:1.2.3-4.el9_5.x86_64","libfoo-0:1.2.3-4.el9_5.aarch64","libfoo-devel-1.2.3-4.el9_5","1.2.3-4.el9"]},
		  {"RHSA":"RHSA-2026:0001","severity":"moderate","released_on":"2026-11-19","CVEs":[],"released_packages":[]},
		  {"RHSA":"RHSA-2026:0003","severity":"low","released_on":"2026-11-19T23:59:59","CVEs":["CVE-2026-1002"]},
		  {"RHSA":"RHSA-2026:0009","severity":"critical","released_on":"2026-11-18T23:59:59Z","CVEs":["CVE-2026-1009"]},
		  {"RHSA":"RHSA-2026:0010","severity":"critical","released_on":"2026-11-20T00:00:00Z","CVEs":["CVE-2026-1010"]},
		  {"RHSA":" ","severity":"low","released_on":"2026-11-19T12:00:00Z"},
		  {"RHSA":"RHSA-2026:0011","severity":"low","released_on":"some day"}
		]`)
	}))
	defer srv.Close()

	src := NewRedHatAdvisorySource(srv.URL+"/", srv.Client())
	from := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	page, err := src.Page(context.Background(), app.WalkPublished, from, to, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Three records in the slice, one row with no id and one with no readable time; the two
	// rows of the days around the slice belong to those days' slices.
	if page.Total != 5 || page.Next != 5 || len(page.Statements) != 3 {
		t.Fatalf("page = total %d next %d statements %d", page.Total, page.Next, len(page.Statements))
	}
	// The first page is asked without a number: it is the list's own first page.
	if _, numbered := queries[0]["page"]; len(queries) != 2 || numbered || queries[1]["page"] != "2" {
		t.Fatalf("the read ends on the first page that brings nothing new: %v", queries)
	}
	if q := queries[0]; q["after"] != "2026-11-18" || q["before"] != "2026-11-21" || q["per_page"] != "1000" {
		t.Errorf("query = %v", q)
	}
	ids := ""
	for _, st := range page.Statements {
		ids += st.SourceID + " "
	}
	if ids != "RHSA-2026:0001 RHSA-2026:0002 RHSA-2026:0003 " {
		t.Errorf("records = %s, want them in the order of their ids", ids)
	}
	want, _ := domain.NewSourceStatement(domain.SourceStatement{
		Source: "redhat", SourceID: "RHSA-2026:0002", CVEs: []string{"CVE-2026-1000", "CVE-2026-1001"},
		Published: domain.CanonicalTime("2026-11-19T10:00:00Z"), Status: domain.SourceStatusPublished,
		Severity: "important", Affected: []string{"redhat:libfoo", "redhat:libfoo-devel"},
	})
	got := page.Statements[1]
	if string(got.Canonical()) != string(want.Canonical()) {
		t.Errorf("statement\n got %s\nwant %s", got.Canonical(), want.Canonical())
	}
	if got.Score != 0 || !got.Modified.IsZero() || len(got.Packages) != 0 {
		t.Errorf("no score, no change date and no package identity are made up: %+v", got)
	}
	if got.OwnRecordOf("CVE-2026-1000") || !got.NeedsEnrichment() {
		t.Errorf("an advisory names its CVEs and waits for their own records: %+v", got)
	}
	// A bare day is that day's first second, and a time with no zone is UTC.
	if d := page.Statements[0]; !d.Published.Instant.Equal(from) || len(d.CVEs) != 0 {
		t.Errorf("a bare day: %+v", d)
	}
	if z := page.Statements[2]; !z.Published.Instant.Equal(to.Add(-time.Second)) {
		t.Errorf("a time with no zone: %+v", z.Published)
	}
}

// A list that does page is read to the page that brings nothing.
func TestRedHatAdvisorySource_ReadsEveryPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("page") {
		case "":
			_, _ = fmt.Fprint(w, `[{"RHSA":"RHSA-2026:0001","released_on":"2026-11-19T10:00:00Z","CVEs":["CVE-2026-1000"]}]`)
		case "2":
			_, _ = fmt.Fprint(w, `[{"RHSA":"RHSA-2026:0002","released_on":"2026-11-19T11:00:00Z","CVEs":["CVE-2026-1000"]}]`)
		default:
			_, _ = fmt.Fprint(w, `[]`)
		}
	}))
	defer srv.Close()
	from := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	page, err := NewRedHatAdvisorySource(srv.URL, srv.Client()).Page(context.Background(), app.WalkPublished, from, from.Add(24*time.Hour), 0)
	if err != nil || page.Total != 2 || len(page.Statements) != 2 {
		t.Fatalf("page = %+v, %v", page, err)
	}
}

func TestRedHatAdvisorySource_Refusals(t *testing.T) {
	from := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	ctx := context.Background()

	// The list has no walk by change date.
	if _, err := NewRedHatAdvisorySource("http://127.0.0.1:1", nil).Page(ctx, app.WalkModified, from, to, 0); err == nil || !strings.Contains(err.Error(), "no modified walk") {
		t.Errorf("modified walk: %v", err)
	}

	answers := map[string]func(w http.ResponseWriter, n int){
		"status 503": func(w http.ResponseWriter, _ int) { w.WriteHeader(http.StatusServiceUnavailable) },
		"not a list": func(w http.ResponseWriter, _ int) { _, _ = fmt.Fprint(w, `{"error":"try later"}`) },
		"more than 50 pages": func(w http.ResponseWriter, n int) {
			_, _ = fmt.Fprintf(w, `[{"RHSA":"RHSA-2026:%04d","released_on":"2026-11-19T10:00:00Z"}]`, n)
		},
		"unexpected EOF": func(w http.ResponseWriter, _ int) {
			w.Header().Set("Content-Length", "100")
			_, _ = fmt.Fprint(w, `[`)
		},
	}
	for want, answer := range answers {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { n++; answer(w, n) }))
		_, err := NewRedHatAdvisorySource(srv.URL, srv.Client()).Page(ctx, app.WalkPublished, from, to, 0)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}

	// A server that is not there, and a base URL that is not one.
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if _, err := NewRedHatAdvisorySource(srv.URL, nil).Page(ctx, app.WalkPublished, from, to, 0); err == nil {
		t.Error("an unreachable list is an error")
	}
	if _, err := NewRedHatAdvisorySource("http://\x7f", nil).Page(ctx, app.WalkPublished, from, to, 0); err == nil {
		t.Error("a base URL that cannot be read is an error")
	}
	if s := NewRedHatAdvisorySource(" ", nil); s.baseURL != defaultRedHatBaseURL || s.http != http.DefaultClient {
		t.Errorf("defaults = %+v", s)
	}
}
