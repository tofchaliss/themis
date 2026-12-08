package governance_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/knowledge/adapters/governance"
)

// PSIRT-RETAIN-1: the references are read with the key; every failure is an error, never an
// empty answer, so the retention prunes nothing when Governance cannot be asked.
func TestPSIRTReferences(t *testing.T) {
	status, body, key := http.StatusOK, `{"cves":["CVE-2026-0001"],"advisories":[{"source":"redhat","key":"ADV-1"}]}`, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key = r.Header.Get("X-API-Key")
		if r.URL.Path != "/api/v1/psirt/references" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	ctx := context.Background()

	refs, err := governance.NewClient(srv.URL+"/", nil).WithAPIKey(" k1 ").PSIRTReferences(ctx)
	if err != nil || key != "k1" || len(refs.CVEs) != 1 || refs.Advisories[0].Source != "redhat" || refs.Advisories[0].ID != "ADV-1" {
		t.Fatalf("refs = %+v, key %q, err %v", refs, key, err)
	}
	if _, err := governance.NewClient(srv.URL, srv.Client()).PSIRTReferences(ctx); err != nil || key != "" {
		t.Fatalf("no key: key %q, err %v", key, err)
	}

	status = http.StatusUnauthorized
	if _, err := governance.NewClient(srv.URL, nil).PSIRTReferences(ctx); err == nil || !strings.Contains(err.Error(), "sent no X-API-Key") {
		t.Errorf("401 without key = %v", err)
	}
	if _, err := governance.NewClient(srv.URL, nil).WithAPIKey("k").PSIRTReferences(ctx); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("401 with key = %v", err)
	}
	status = http.StatusInternalServerError
	if _, err := governance.NewClient(srv.URL, nil).PSIRTReferences(ctx); err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Errorf("500 = %v", err)
	}
	status, body = http.StatusOK, "{"
	if _, err := governance.NewClient(srv.URL, nil).PSIRTReferences(ctx); err == nil {
		t.Error("a bad body must fail")
	}
	if _, err := governance.NewClient("http://127.0.0.1:1", nil).PSIRTReferences(ctx); err == nil {
		t.Error("an unreachable node must fail")
	}
	if _, err := governance.NewClient("http://bad host", nil).PSIRTReferences(ctx); err == nil {
		t.Error("a bad URL must fail")
	}
}
