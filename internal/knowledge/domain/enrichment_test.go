package domain

import (
	"testing"
	"time"
)

func TestNeedsEnrichment(t *testing.T) {
	cases := []struct {
		name string
		st   SourceStatement
		want bool
	}{
		{"scored and named", SourceStatement{Status: SourceStatusPublished, Score: 7.5, Affected: []string{"acme:widget"}}, false},
		{"no score", SourceStatement{Status: SourceStatusPublished, Affected: []string{"acme:widget"}}, true},
		{"no names", SourceStatement{Status: SourceStatusPublished, Score: 9.8}, true},
		{"neither", SourceStatement{Status: SourceStatusPublished}, true},
		{"rejected is not asked about", SourceStatement{Status: SourceStatusRejected}, false},
		{"withdrawn is not asked about", SourceStatement{Status: SourceStatusWithdrawn}, false},
	}
	for _, c := range cases {
		if got := c.st.NeedsEnrichment(); got != c.want {
			t.Errorf("%s: NeedsEnrichment = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestEnrichmentAfterAnswer(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	young := CanonicalTime("2026-12-01T00:00:00Z")
	old := CanonicalTime("2026-10-01T00:00:00Z")
	edge := CanonicalTime("2026-11-03T12:00:00Z") // exactly the window: no longer young
	pub := func(score float64, names ...string) *SourceStatement {
		return &SourceStatement{Status: SourceStatusPublished, Score: score, Affected: names}
	}
	target := func(p StatedTime, score float64, names ...string) SourceStatement {
		return SourceStatement{Status: SourceStatusPublished, Published: p, Score: score, Affected: names}
	}
	cases := []struct {
		name      string
		target    SourceStatement
		answer    *SourceStatement
		wantState string
		wantNext  time.Time
	}{
		{"the answer brings both", target(young, 0), pub(8.1, "acme:widget"), EnrichDone, time.Time{}},
		{"the answer brings the names the record lacked", target(young, 9.8), pub(0, "acme:widget"), EnrichDone, time.Time{}},
		{"the answer brings the score the record lacked", target(young, 0, "acme:widget"), pub(7.0), EnrichDone, time.Time{}},
		{"still no score, young: asked again", target(young, 0, "acme:widget"), pub(0, "acme:widget"), EnrichRecheck, now.Add(EnrichRecheckEvery)},
		{"still no names, young: asked again", target(young, 9.8), pub(9.8), EnrichRecheck, now.Add(EnrichRecheckEvery)},
		{"no record at the second source, young: asked again", target(young, 0), nil, EnrichRecheck, now.Add(EnrichRecheckEvery)},
		{"a rejected answer fills nothing", target(young, 0), &SourceStatement{Status: SourceStatusRejected, Score: 9.0, Affected: []string{"acme:widget"}}, EnrichRecheck, now.Add(EnrichRecheckEvery)},
		{"still lacking but old: done", target(old, 0), nil, EnrichDone, time.Time{}},
		{"exactly the window old: done", target(edge, 0), nil, EnrichDone, time.Time{}},
		{"no orderable publication time: asked once", target(StatedTime{}, 0), nil, EnrichDone, time.Time{}},
	}
	for _, c := range cases {
		state, next := EnrichmentAfterAnswer(c.target, c.answer, now)
		if state != c.wantState || !next.Equal(c.wantNext) {
			t.Errorf("%s: got (%s, %v), want (%s, %v)", c.name, state, next, c.wantState, c.wantNext)
		}
	}
}

// A record that only names a CVE waits for the CVE's own record and nothing else: found ends
// the wait, whatever that record states; not found is asked again while the naming record is
// young.
func TestEnrichmentAfterNamed(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	advisory := func(published string) SourceStatement {
		return SourceStatement{Source: "vendor-a", SourceID: "ADV-1", Status: SourceStatusPublished, Published: CanonicalTime(published)}
	}
	cases := []struct {
		name      string
		published string
		found     bool
		want      string
	}{
		{"found", "2026-12-01T00:00:00Z", true, EnrichDone},
		{"not found, young", "2026-12-01T00:00:00Z", false, EnrichRecheck},
		{"not found, exactly the window", "2026-11-03T12:00:00Z", false, EnrichDone},
		{"not found, old", "2026-10-01T00:00:00Z", false, EnrichDone},
		{"not found, no readable date", "soon", false, EnrichDone},
	}
	for _, c := range cases {
		state, next := EnrichmentAfterNamed(advisory(c.published), c.found, now)
		if state != c.want {
			t.Errorf("%s: state = %s, want %s", c.name, state, c.want)
		}
		if wantNext := state == EnrichRecheck; wantNext != next.Equal(now.Add(EnrichRecheckEvery)) || (!wantNext && !next.IsZero()) {
			t.Errorf("%s: next = %v", c.name, next)
		}
	}
}

// A record is a CVE's own when the CVE is its id, however either is spelled; an advisory that
// names the CVE is not.
func TestOwnRecordOf(t *testing.T) {
	own := SourceStatement{Source: "nvd", SourceID: "CVE-2026-1"}
	advisory := SourceStatement{Source: "vendor-a", SourceID: "ADV-1", CVEs: []string{"CVE-2026-1"}}
	if !own.OwnRecordOf("CVE-2026-1") || !own.OwnRecordOf(" cve-2026-1 ") || own.OwnRecordOf("CVE-2026-2") {
		t.Error("a record whose id is the CVE is its own record")
	}
	if advisory.OwnRecordOf("CVE-2026-1") || (SourceStatement{}).OwnRecordOf("") {
		t.Error("a record that names the CVE, or has no id, is not its own record")
	}
}

// The names of a record that only names a CVE tie while the CVE is new: no own record yet, or
// an own record published inside the window. An own record with no readable date does not.
func TestNamingRecordNamesTie(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		hasOwn bool
		own    time.Time
		want   bool
	}{
		{"no own record yet", false, time.Time{}, true},
		{"own record of yesterday", true, now.Add(-24 * time.Hour), true},
		{"own record just inside the window", true, now.Add(-NamingRecordNamesWindow + time.Second), true},
		{"own record exactly the window old", true, now.Add(-NamingRecordNamesWindow), false},
		{"own record of last year", true, now.AddDate(-1, 0, 0), false},
		{"own record with no readable date", true, time.Time{}, false},
	}
	for _, c := range cases {
		if got := NamingRecordNamesTie(c.hasOwn, c.own, now); got != c.want {
			t.Errorf("%s: tie = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestEnrichmentBackoff(t *testing.T) {
	want := map[int]time.Duration{
		0:  5 * time.Minute, // read as the first failure
		1:  5 * time.Minute,
		2:  10 * time.Minute,
		3:  20 * time.Minute,
		7:  320 * time.Minute,
		8:  6 * time.Hour, // 640 minutes is over the bound
		50: 6 * time.Hour,
	}
	for failures, d := range want {
		if got := EnrichmentBackoff(failures); got != d {
			t.Errorf("EnrichmentBackoff(%d) = %v, want %v", failures, got, d)
		}
	}
}
