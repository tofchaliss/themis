package knowledge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// EDR-PSIRT-02 step I5: the ties of one CVE are read from Knowledge as they are stated. The
// rung by name and the version status are Knowledge's words; this client compares nothing.
func TestPSIRTTies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/psirt/associations" || r.URL.Query().Get("cve") != "CVE-2026-0001" {
			t.Errorf("request = %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"cve":"CVE-2026-0001","ties":[
			{"release_id":"rel-a","product_id":"p1","product_name":"first","component_key":"pkg:generic/lib@1.0",
			 "component_name":"lib","component_purl":"pkg:generic/lib@1.0","rung":1,"kind":"match",
			 "version_status":"cannot_tell","reason_code":"no_range","first_associated_at":"2026-12-04T10:00:00Z"},
			{"release_id":"rel-b","product_id":"p2","product_name":"second","component_key":"name:lib","rung":4,"kind":"name",
			 "version_status":"unknown","pending":"person","first_associated_at":"2026-12-04T10:00:00Z"}]}`))
	}))
	defer srv.Close()

	got, err := NewClient(srv.URL, srv.Client()).PSIRTTies(context.Background(), "CVE-2026-0001")
	if err != nil || len(got) != 2 {
		t.Fatalf("PSIRTTies: %+v, %v", got, err)
	}
	if m := got[0]; m.ReleaseID != "rel-a" || m.ProductID != "p1" || m.ProductName != "first" || m.ComponentKey != "pkg:generic/lib@1.0" ||
		m.ComponentName != "lib" || m.ComponentPURL != "pkg:generic/lib@1.0" || m.Kind != "match" || m.VersionStatus != "cannot_tell" {
		t.Errorf("match = %+v", m)
	}
	if n := got[1]; n.Kind != "name" || n.VersionStatus != "unknown" || n.ComponentPURL != "" {
		t.Errorf("name tie = %+v", n)
	}
}

func TestPSIRTTies_Errors(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	if _, err := NewClient(down.URL, down.Client()).PSIRTTies(context.Background(), "CVE-2026-0001"); err == nil || !strings.Contains(err.Error(), "status 503") {
		t.Errorf("a refusing node: %v", err)
	}

	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ties":`))
	}))
	defer garbage.Close()
	if _, err := NewClient(garbage.URL, garbage.Client()).PSIRTTies(context.Background(), "CVE-2026-0001"); err == nil {
		t.Error("a broken body is an error")
	}

	// A base URL nothing answers on, and one that cannot form a request.
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	if _, err := NewClient(gone.URL, nil).PSIRTTies(context.Background(), "CVE-2026-0001"); err == nil {
		t.Error("a node that is not there is an error")
	}
	if _, err := NewClient("http://bad host", nil).PSIRTTies(context.Background(), "CVE-2026-0001"); err == nil {
		t.Error("a base URL that is no URL is an error")
	}
}

// EDR-PSIRT-02 step I9: the records naming one CVE are read as their sources state them; a
// record with no publication date keeps the zero time.
func TestPSIRTRecords(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/psirt/records" || r.URL.Query().Get("cve") != "CVE-2026-0001" {
			t.Errorf("request = %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"cve":"CVE-2026-0001","records":[
			{"source":"cve.org","source_id":"CVE-2026-0001","own":true,"score":9.8,"severity":"critical","published_at":"2026-12-04T10:00:00+02:00"},
			{"source":"redhat","source_id":"RHSA-2026:0001","own":false,"severity":"important"}]}`))
	}))
	defer srv.Close()

	got, err := NewClient(srv.URL, srv.Client()).PSIRTRecords(context.Background(), "CVE-2026-0001")
	if err != nil || len(got) != 2 {
		t.Fatalf("PSIRTRecords: %+v, %v", got, err)
	}
	if r := got[0]; r.Source != "cve.org" || !r.Own || r.Score != 9.8 || r.Severity != "critical" ||
		r.Published.Location().String() != "UTC" || r.Published.Hour() != 8 {
		t.Errorf("own record = %+v", r)
	}
	if r := got[1]; r.SourceID != "RHSA-2026:0001" || r.Own || !r.Published.IsZero() {
		t.Errorf("advisory = %+v", r)
	}
}

func TestPSIRTRecords_Errors(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer down.Close()
	if _, err := NewClient(down.URL, down.Client()).PSIRTRecords(context.Background(), "CVE-2026-0001"); err == nil || !strings.Contains(err.Error(), "status 502") {
		t.Errorf("a refusing node: %v", err)
	}

	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"records":`))
	}))
	defer garbage.Close()
	if _, err := NewClient(garbage.URL, garbage.Client()).PSIRTRecords(context.Background(), "CVE-2026-0001"); err == nil {
		t.Error("a broken body is an error")
	}

	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	if _, err := NewClient(gone.URL, nil).PSIRTRecords(context.Background(), "CVE-2026-0001"); err == nil {
		t.Error("a node that is not there is an error")
	}
	if _, err := NewClient("http://bad host", nil).PSIRTRecords(context.Background(), "CVE-2026-0001"); err == nil {
		t.Error("a base URL that is no URL is an error")
	}
}
