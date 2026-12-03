package feed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

const cveOrgWorldRecord = `{
  "dataVersion": "5.1",
  "cveMetadata": {"cveId": "cve-2026-0001", "state": "PUBLISHED",
    "datePublished": "2026-11-19T07:17:11.740", "dateUpdated": "2026-11-20T10:00:00.000Z"},
  "containers": {
    "cna": {
      "providerMetadata": {"shortName": "acme"},
      "descriptions": [{"lang": "es", "value": "desbordamiento"}, {"lang": "en-US", "value": " A buffer overflow in widget. "}],
      "problemTypes": [{"descriptions": [{"cweId": "CWE-787"}, {"cweId": "cwe-787"}]}, {"descriptions": [{"cweId": ""}]}],
      "affected": [{"vendor": "Acme", "product": "Widget", "packageName": "widgetd"}, {"vendor": "n/a", "product": "Gadget"}],
      "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}]
    },
    "adp": [{
      "providerMetadata": {"shortName": "adp-one"},
      "metrics": [{"cvssV4_0": {"version": "4.0", "baseScore": 9.3, "vectorString": "CVSS:4.0/AV:N"}}, {"cvssV2_0": {"baseScore": 5.0}}]
    }]
  }
}`

func TestCVEOrgSourceStatement(t *testing.T) {
	st, ok, err := CVEOrgSourceStatement([]byte(cveOrgWorldRecord))
	if err != nil || !ok {
		t.Fatalf("CVEOrgSourceStatement = ok %v, err %v", ok, err)
	}
	if st.Source != CVEOrgSourceName || st.SourceID != "CVE-2026-0001" || len(st.CVEs) != 1 || st.CVEs[0] != "CVE-2026-0001" {
		t.Errorf("key = %s/%s cves %v", st.Source, st.SourceID, st.CVEs)
	}
	if st.Status != domain.SourceStatusPublished {
		t.Errorf("status = %q", st.Status)
	}
	// The highest base score of any container, with its band.
	if st.Score != 9.3 || st.Severity != "critical" {
		t.Errorf("score = %v %q, want 9.3 critical", st.Score, st.Severity)
	}
	if st.Summary != "A buffer overflow in widget." {
		t.Errorf("summary = %q, want the English description", st.Summary)
	}
	if got := strings.Join(st.CWEs, ","); got != "CWE-787" {
		t.Errorf("cwes = %q", got)
	}
	if got := strings.Join(st.Affected, ","); got != "Acme:Widget:widgetd,Gadget" {
		t.Errorf("affected = %q", got)
	}
	// A time without a zone is UTC, in the canonical form (no trailing zero).
	if st.Published.Text != "2026-11-19T07:17:11.74Z" {
		t.Errorf("published = %q", st.Published.Text)
	}
	if !st.Published.Ordered || !st.Modified.Ordered || !st.Modified.Instant.After(st.Published.Instant) {
		t.Errorf("times not ordered: %+v %+v", st.Published, st.Modified)
	}
}

func TestCVEOrgSourceStatement_States(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		wantOK     bool
		wantStatus string
		wantErr    bool
	}{
		{"rejected keeps its row and says so", `{"cveMetadata":{"cveId":"CVE-2026-0002","state":"REJECTED"},"containers":{"cna":{}}}`, true, domain.SourceStatusRejected, false},
		{"reserved states nothing", `{"cveMetadata":{"cveId":"CVE-2026-0003","state":"RESERVED"}}`, false, "", false},
		{"no id is not a record", `{"cveMetadata":{"state":"PUBLISHED"}}`, false, "", false},
		{"not json", `<html>`, false, "", true},
	}
	for _, c := range cases {
		st, ok, err := CVEOrgSourceStatement([]byte(c.body))
		if ok != c.wantOK || (err != nil) != c.wantErr || (ok && st.Status != c.wantStatus) {
			t.Errorf("%s: ok %v status %q err %v", c.name, ok, st.Status, err)
		}
	}
	// A record with no score states none, and a non-English description is used when it is the only one.
	st, ok, err := CVEOrgSourceStatement([]byte(`{"cveMetadata":{"cveId":"CVE-2026-0004","state":"PUBLISHED"},
		"containers":{"cna":{"descriptions":[{"lang":"de","value":"Pufferüberlauf"}]}}}`))
	if err != nil || !ok || st.Score != 0 || st.Severity != "" || st.Summary != "Pufferüberlauf" || !st.NeedsEnrichment() {
		t.Errorf("unscored record: ok %v err %v %+v", ok, err, st)
	}
}

func TestCVEOrgClient_Record(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		switch r.URL.Path {
		case "/cve/CVE-2026-0001":
			_, _ = w.Write([]byte(cveOrgWorldRecord))
		case "/cve/CVE-2026-0404":
			w.WriteHeader(http.StatusNotFound)
		case "/cve/CVE-2026-0429":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			_, _ = w.Write([]byte(`<html>`))
		}
	}))
	defer srv.Close()
	c := NewCVEOrgClient(srv.URL, srv.Client())
	ctx := context.Background()

	st, found, err := c.Record(ctx, " cve-2026-0001 ")
	if err != nil || !found || st.SourceID != "CVE-2026-0001" {
		t.Fatalf("Record = found %v err %v id %q", found, err, st.SourceID)
	}
	if asked[0] != "/cve/CVE-2026-0001" {
		t.Errorf("asked %q, want the id upper-cased and trimmed", asked[0])
	}
	if _, found, err := c.Record(ctx, "CVE-2026-0404"); err != nil || found {
		t.Errorf("404: found %v err %v, want not found and no error", found, err)
	}
	// A refusal is an error that names the status, never "no record".
	if _, found, err := c.Record(ctx, "CVE-2026-0429"); err == nil || found || !strings.Contains(err.Error(), "429") {
		t.Errorf("429: found %v err %v", found, err)
	}
	if _, _, err := c.Record(ctx, "CVE-2026-0500"); err == nil || !strings.Contains(err.Error(), "CVE-2026-0500") {
		t.Errorf("bad body: err %v, want it to name the CVE", err)
	}
}
