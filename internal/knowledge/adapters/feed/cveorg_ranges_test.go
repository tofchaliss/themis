package feed

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
)

// EDR-PSIRT-02 section 16: the CNA's affected versions as range statements, on the safe side.

// cveOrgRangeRecord builds a published CVE JSON 5 record with the given `affected` entries.
func cveOrgRangeRecord(affected string) string {
	return `{"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED",
		"datePublished": "2026-11-19T07:17:11.740", "dateUpdated": "2026-11-20T10:00:00.000Z"},
		"containers": {"cna": {"affected": [` + affected + `]}}}`
}

// statementsOf translates a record through the registry and lists its statements as
// "ecosystem|package|range".
func statementsOf(t *testing.T, record string) []string {
	t.Helper()
	out, err := NewRegistry().Translate(CVEOrgSourceName, []byte(record))
	if err != nil {
		t.Fatalf("translate: %v", err)
	}
	if len(out) == 0 {
		return nil
	}
	if len(out) != 1 || out[0].CVE.String() != "CVE-2026-0001" || out[0].Proposal.Source() != CVEOrgSourceName {
		t.Fatalf("translated = %+v", out)
	}
	facts, ok := out[0].Proposal.VulnFacts()
	if !ok || facts.Severity != value.SeverityUnknown || len(facts.Fixes) != 0 || len(facts.AffectedRanges) != 0 || facts.Summary != "" {
		t.Fatalf("the Proposal states more than ranges: %+v", facts)
	}
	var got []string
	for _, st := range facts.RangeStatements {
		got = append(got, st.Ecosystem+"|"+st.Package+"|"+st.Range)
	}
	return got
}

func TestCVEOrgRanges_WhatARecordStates(t *testing.T) {
	// A product named only by name: no world, every bound shape, and three spellings of the name.
	got := statementsOf(t, cveOrgRangeRecord(`{"vendor": "Acme", "product": "Acme Widget", "defaultStatus": "unaffected", "versions": [
		{"version": "9.0.0", "lessThan": "9.0.99", "status": "affected", "versionType": "semver"},
		{"version": "0", "lessThanOrEqual": "8.5.3", "status": "affected"},
		{"version": "unspecified", "lessThan": "7.1", "status": "Affected", "versionType": "custom"},
		{"version": "10.1.0", "status": "affected"},
		{"version": "8.5.4", "lessThan": "9.0.0", "status": "unaffected"},
		{"version": "n/a", "status": "unknown"}]}`))
	want := []string{}
	for _, name := range []string{"Acme Widget", "acme widget", "acme-widget"} {
		for _, rng := range []string{"10.1.0", "< 7.1", "<= 8.5.3", ">= 9.0.0, < 9.0.99"} {
			want = append(want, "|"+name+"|"+rng)
		}
	}
	if strings.Join(got, ";") != strings.Join(want, ";") {
		t.Errorf("statements =\n%v\nwant\n%v", got, want)
	}

	// The world an entry states: the purl's type, else the registry of its collection URL. The
	// package name and the product are both names of the entry.
	got = statementsOf(t, cveOrgRangeRecord(`
		{"product": "lib", "packageName": "lib", "collectionURL": "https://pypi.org/project", "versions": [{"version": "0", "lessThan": "2.0", "status": "affected"}]},
		{"product": "n/a", "packageName": "core", "packageURL": "pkg:npm/%40acme/core", "collectionURL": "https://pypi.org", "versions": [{"version": "1.0", "lessThan": "1.5", "status": "affected"}]},
		{"product": "tool", "packageURL": "pkg:broken", "collectionURL": "http://[::1", "versions": [{"version": "0", "lessThan": "3.0", "status": "affected"}]},
		{"product": "other", "collectionURL": "https://registry.example", "versions": [{"version": "0", "lessThan": "4.0", "status": "affected"}]}`))
	if want := "|other|< 4.0;|tool|< 3.0;npm|core|>= 1.0, < 1.5;pypi|lib|< 2.0"; strings.Join(got, ";") != want {
		t.Errorf("worlds = %v\nwant %s", got, want)
	}

	// An entry with no name, or named "n/a", names no product: its range is not taken.
	if got := statementsOf(t, cveOrgRangeRecord(`{"vendor": "Acme", "product": "N/A", "versions": [{"version": "0", "lessThan": "2.0", "status": "affected"}]},
		{"vendor": "Acme", "versions": [{"version": "0", "lessThan": "2.0", "status": "affected"}]}`)); got != nil {
		t.Errorf("a range with no product was taken: %v", got)
	}
	// Nothing affected is listed: nothing is stated.
	if got := statementsOf(t, cveOrgRangeRecord(`{"product": "lib", "versions": [{"version": "1.0", "status": "unaffected"}]}`)); got != nil {
		t.Errorf("statements from an entry with no affected version: %v", got)
	}
}

// What a list of affected ranges cannot express is never narrowed into one: the product gets no
// statement at all, and the engine keeps answering "cannot tell" about it.
func TestCVEOrgRanges_TheSafeSide(t *testing.T) {
	good := `{"product": "fine", "versions": [{"version": "0", "lessThan": "2.0", "status": "affected"}]}`
	for name, entry := range map[string]string{
		"default status affected": `{"product": "lib", "defaultStatus": "Affected", "versions": [{"version": "0", "lessThan": "2.0", "status": "unaffected"}]}`,
		"a git commit":            `{"product": "lib", "versions": [{"version": "1da177e4c3f4", "lessThan": "9a5b2c1d0e3f", "status": "affected", "versionType": "git"}]}`,
		"status changes inside":   `{"product": "lib", "versions": [{"version": "1.0", "lessThan": "3.0", "status": "affected", "changes": [{"at": "2.5", "status": "unaffected"}]}]}`,
		"a wildcard bound":        `{"product": "lib", "versions": [{"version": "9.0.0", "lessThanOrEqual": "9.0.*", "status": "affected"}]}`,
		"a bound that is a word":  `{"product": "lib", "versions": [{"version": "1.0", "lessThan": "next release", "status": "affected"}]}`,
		"an upper bound of all":   `{"product": "lib", "versions": [{"version": "1.0", "lessThanOrEqual": "*", "status": "affected"}]}`,
		"a start that is a word":  `{"product": "lib", "versions": [{"version": "trunk", "lessThan": "2.0", "status": "affected"}]}`,
		"one unnamed version":     `{"product": "lib", "versions": [{"version": "n/a", "status": "affected"}]}`,
		"a version with a comma":  `{"product": "lib", "versions": [{"version": "1.0,1.1", "status": "affected"}]}`,
	} {
		if got := statementsOf(t, cveOrgRangeRecord(entry+","+good)); strings.Join(got, ";") != "|fine|< 2.0" {
			t.Errorf("%s: statements = %v, want only the other product's", name, got)
		}
		if got := statementsOf(t, cveOrgRangeRecord(entry)); got != nil {
			t.Errorf("%s alone: statements = %v, want none", name, got)
		}
	}

	// One entry of a product cannot be expressed: what another entry states about the same
	// product, however it spells the name, is dropped with it.
	got := statementsOf(t, cveOrgRangeRecord(`
		{"product": "Acme Widget", "versions": [{"version": "0", "lessThan": "2.0", "status": "affected"}]},
		{"product": "acme_widget", "defaultStatus": "affected", "versions": [{"version": "6.1", "status": "affected"}]},`+good))
	if strings.Join(got, ";") != "|fine|< 2.0" {
		t.Errorf("a spoiled product kept statements: %v", got)
	}
}

func TestCVEOrgRanges_RecordsThatStateNothing(t *testing.T) {
	r := NewRegistry()
	entry := `{"product": "lib", "versions": [{"version": "0", "lessThan": "2.0", "status": "affected"}]}`
	record := func(id, state, published, updated string) string {
		return fmt.Sprintf(`{"cveMetadata": {"cveId": %q, "state": %q, "datePublished": %q, "dateUpdated": %q}, "containers": {"cna": {"affected": [%s]}}}`,
			id, state, published, updated, entry)
	}
	for name, raw := range map[string]string{
		"rejected": record("CVE-2026-0001", "REJECTED", "2026-11-19T07:17:11Z", "2026-11-20T10:00:00Z"),
		"reserved": record("CVE-2026-0001", "", "", ""),
	} {
		if out, err := r.Translate(CVEOrgSourceName, []byte(raw)); err != nil || out != nil {
			t.Errorf("%s: %+v, %v", name, out, err)
		}
	}
	for name, raw := range map[string]string{
		"not json": `{`,
		"no id":    record("", "PUBLISHED", "2026-11-19T07:17:11Z", "2026-11-20T10:00:00Z"),
		"no date":  record("CVE-2026-0001", "PUBLISHED", "", "soon"),
	} {
		if out, err := r.Translate(CVEOrgSourceName, []byte(raw)); err == nil {
			t.Errorf("%s: translated to %+v, want an error", name, out)
		}
	}

	// The Proposal is observed when the record was last updated; without that date, when it was
	// published. The same record is the same Proposal however often it is read.
	updated, _ := r.Translate(CVEOrgSourceName, []byte(record("CVE-2026-0001", "published", "2026-11-19T07:17:11.740", "2026-11-20T10:00:00.000Z")))
	published, _ := r.Translate(CVEOrgSourceName, []byte(record("CVE-2026-0001", "PUBLISHED", "2026-11-19T07:17:11.740", "")))
	if len(updated) != 1 || len(published) != 1 {
		t.Fatalf("translated %d and %d", len(updated), len(published))
	}
	if at := updated[0].Proposal.ObservedAt(); !at.Equal(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("observed at %s, want the update time", at)
	}
	if at := published[0].Proposal.ObservedAt(); !at.Equal(time.Date(2026, 11, 19, 7, 17, 11, 740_000_000, time.UTC)) {
		t.Errorf("observed at %s, want the publish time", at)
	}
}

func TestCVEOrgClient_VulnsForCVE(t *testing.T) {
	answers := map[string]struct {
		status int
		body   string
	}{
		"CVE-2026-0001": {200, cveOrgRangeRecord(`{"product": "lib", "versions": [{"version": "0", "lessThan": "2.0", "status": "affected"}]}`)},
		"CVE-2026-0002": {200, cveOrgRangeRecord(`{"product": "lib", "defaultStatus": "affected"}`)},
		"CVE-2026-0003": {404, ``},
		"CVE-2026-0004": {500, ``},
		"CVE-2026-0005": {200, `{`},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := answers[strings.TrimPrefix(r.URL.Path, "/cve/")]
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}))
	defer srv.Close()
	c := NewCVEOrgClient(srv.URL, srv.Client())
	ask := func(id string) (bool, error) {
		cve, err := value.NewCVEID(id)
		if err != nil {
			t.Fatal(err)
		}
		facts, err := c.VulnsForCVE(context.Background(), cve)
		if facts.Withdrawn {
			t.Errorf("%s: reported as withdrawn", id)
		}
		if facts.Found {
			f, ok := facts.Proposal.Proposal.VulnFacts()
			if !ok || len(f.RangeStatements) == 0 || facts.Proposal.CVE.String() != "CVE-2026-0001" {
				t.Errorf("%s: found without a range: %+v", id, facts)
			}
		}
		return facts.Found, err
	}
	if found, err := ask("CVE-2026-0001"); err != nil || !found {
		t.Errorf("a record with a range: found %v, %v", found, err)
	}
	for _, id := range []string{"CVE-2026-0002", "CVE-2026-0003"} {
		if found, err := ask(id); err != nil || found {
			t.Errorf("%s: found %v, %v, want not found and no error", id, found, err)
		}
	}
	for _, id := range []string{"CVE-2026-0004", "CVE-2026-0005"} {
		if found, err := ask(id); err == nil || found {
			t.Errorf("%s: found %v, %v, want an error", id, found, err)
		}
	}
}
