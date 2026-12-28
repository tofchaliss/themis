package knowledge_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/communication/adapters/knowledge"
)

func serve(t *testing.T, status int, body string, seen *http.Request) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = *r.Clone(context.Background())
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The read keeps only CVEs with no match published inside (from, to], highest score first; a
// CVE with no score takes the vendor's word; the summary is one line.
func TestNewUntiedCVEs(t *testing.T) {
	to := time.Now().UTC().Truncate(time.Second)
	from := to.Add(-24 * time.Hour)
	in := to.Add(-time.Hour).Format(time.RFC3339)
	long := strings.Repeat("word ", 60)
	body := `{"estate_unavailable":false,"alerts":[
	 {"cve":"CVE-A","published":"` + in + `","summary":"two\n lines","original_score":7.5,"original_severity":"HIGH","matches":[]},
	 {"cve":"CVE-B","published":"` + in + `","summary":"` + long + `","original_score":9.8,"original_severity":"CRITICAL"},
	 {"cve":"CVE-C","published":"` + in + `","original_score":0,"original_severity":"","vendor_severity":"important"},
	 {"cve":"CVE-0","published":"` + in + `","original_score":7.5,"original_severity":"high"},
	 {"cve":"CVE-D","published":"` + in + `","original_score":9.0,"matches":[{"component":"x"}]},
	 {"cve":"CVE-E","published":"` + from.Format(time.RFC3339) + `","original_score":9.0},
	 {"cve":"CVE-F","published":"` + to.Add(time.Hour).Format(time.RFC3339) + `","original_score":9.0},
	 {"cve":"CVE-G","published":"` + in + `","original_score":0}]}`
	var seen http.Request
	srv := serve(t, http.StatusOK, body, &seen)
	got, err := knowledge.NewClient(srv.URL+"/", srv.Client()).WithAPIKey(" k1 ").NewUntiedCVEs(context.Background(), from, to)
	if err != nil {
		t.Fatal(err)
	}
	if seen.URL.Path != "/api/v1/psirt/alerts" || seen.URL.Query().Get("days") != "2" || seen.URL.Query().Get("min_severity") != "high" ||
		seen.URL.Query().Get("window") != "published" || seen.Header.Get("X-API-Key") != "k1" {
		t.Fatalf("request = %s %v", seen.URL, seen.Header)
	}
	var ids []string
	for _, c := range got {
		ids = append(ids, c.CVE)
	}
	if strings.Join(ids, ",") != "CVE-B,CVE-0,CVE-A,CVE-C,CVE-G" {
		t.Fatalf("order = %v", ids)
	}
	if got[0].Severity != "Critical" || len([]rune(got[0].Summary)) != 200 || !strings.HasSuffix(got[0].Summary, "…") {
		t.Errorf("B = %+v", got[0])
	}
	if got[2].Summary != "two lines" || got[2].Severity != "High" || got[3].Severity != "Important" || got[4].Severity != "" {
		t.Errorf("rows = %+v", got)
	}
}

// Every failure is an error the mail states, never an empty list: a refused key names the
// variable, an unreadable estate is not "untied", a broken body or a dead node is reported.
func TestNewUntiedCVEsFailures(t *testing.T) {
	ctx := context.Background()
	from := time.Now().AddDate(0, 0, -60)
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{http.StatusUnauthorized, "", "THEMIS_API_KEY"},
		{http.StatusForbidden, "", "THEMIS_API_KEY"},
		{http.StatusBadGateway, "", "status 502"},
		{http.StatusOK, "{", "knowledge PSIRT alert"},
		{http.StatusOK, `{"estate_unavailable":true,"alerts":[]}`, "estate could not be read"},
	} {
		var seen http.Request
		srv := serve(t, c.status, c.body, &seen)
		_, err := knowledge.NewClient(srv.URL, nil).NewUntiedCVEs(ctx, from, time.Now())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%d %q: err = %v, want %q", c.status, c.body, err, c.want)
		}
		if seen.Header.Get("X-API-Key") != "" || seen.URL.Query().Get("days") != "30" {
			t.Errorf("request = %s %v", seen.URL, seen.Header)
		}
	}
	srv := serve(t, http.StatusOK, "{}", nil)
	srv.Close()
	if _, err := knowledge.NewClient(srv.URL, nil).NewUntiedCVEs(ctx, from, time.Now()); err == nil {
		t.Error("a dead node read as no CVEs")
	}
	if _, err := knowledge.NewClient("http://bad\x7f", nil).NewUntiedCVEs(ctx, from, time.Now()); err == nil {
		t.Error("a bad URL read as no CVEs")
	}
}

// A window that ends in the future still asks for one day.
func TestNewUntiedCVEsFutureWindow(t *testing.T) {
	var seen http.Request
	srv := serve(t, http.StatusOK, `{"alerts":[]}`, &seen)
	got, err := knowledge.NewClient(srv.URL, nil).NewUntiedCVEs(context.Background(), time.Now().Add(time.Hour), time.Now().Add(2*time.Hour))
	if err != nil || len(got) != 0 || seen.URL.Query().Get("days") != "1" {
		t.Fatalf("got = %v %v %s", got, err, seen.URL)
	}
}

// The name-only read keeps the CVEs published inside (from, to] whose every match is on rung 4,
// highest score first, with the components they look like as "product: component", sorted and
// without repeats. A CVE with any stronger match, or with none, is left out.
func TestNameOnlyCVEs(t *testing.T) {
	to := time.Now().UTC().Truncate(time.Second)
	from := to.Add(-24 * time.Hour)
	in := to.Add(-time.Hour).Format(time.RFC3339)
	body := `{"alerts":[
	 {"cve":"CVE-A","published":"` + in + `","original_score":7.5,"original_severity":"HIGH","matches":[
	   {"product_name":"P1","component":"zlib","rung":4},{"product_name":"P1","component":"alpha","rung":4},
	   {"product_name":"P1","component":"zlib","rung":4},{"component":"bare","rung":4}]},
	 {"cve":"CVE-B","published":"` + in + `","original_score":9.8,"original_severity":"critical","matches":[{"product_name":"P2","component":"beta","rung":4}]},
	 {"cve":"CVE-C","published":"` + in + `","original_score":9.9,"matches":[{"component":"x","rung":4},{"component":"y","rung":1}]},
	 {"cve":"CVE-D","published":"` + in + `","original_score":9.9,"matches":[]},
	 {"cve":"CVE-E","published":"` + from.Format(time.RFC3339) + `","original_score":9.0,"matches":[{"component":"x","rung":4}]},
	 {"cve":"CVE-F","published":"` + to.Add(time.Hour).Format(time.RFC3339) + `","original_score":9.0,"matches":[{"component":"x","rung":4}]},
	 {"cve":"CVE-0","published":"` + in + `","original_score":7.5,"matches":[{"component":"x","rung":4}]}]}`
	var seen http.Request
	srv := serve(t, http.StatusOK, body, &seen)
	got, err := knowledge.NewClient(srv.URL, srv.Client()).NameOnlyCVEs(context.Background(), from, to)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range got {
		ids = append(ids, c.CVE)
	}
	if strings.Join(ids, ",") != "CVE-B,CVE-0,CVE-A" {
		t.Fatalf("order = %v", ids)
	}
	if got[0].Severity != "Critical" || got[0].Components != "P2: beta" || got[2].Components != "P1: alpha, P1: zlib, bare" {
		t.Errorf("rows = %+v", got)
	}
	// A failed read is an error, never an empty list.
	bad := serve(t, http.StatusForbidden, `{}`, &seen)
	if _, err := knowledge.NewClient(bad.URL, nil).NameOnlyCVEs(context.Background(), from, to); err == nil || !strings.Contains(err.Error(), "THEMIS_API_KEY") {
		t.Fatalf("err = %v", err)
	}
}
