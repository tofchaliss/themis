package domain_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

type timeVector struct {
	Name     string `json:"name"`
	Raw      string `json:"raw"`
	Text     string `json:"text"`
	Ordered  bool   `json:"ordered"`
	Verbatim bool   `json:"verbatim"`
}

type statementInput struct {
	Source    string   `json:"source"`
	SourceID  string   `json:"source_id"`
	CVEs      []string `json:"cves"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	Status    string   `json:"status"`
	Summary   string   `json:"summary"`
	Score     float64  `json:"score"`
	Severity  string   `json:"severity"`
	CWEs      []string `json:"cwes"`
	Affected  []string `json:"affected"`
}

type statementVector struct {
	Name      string         `json:"name"`
	Input     statementInput `json:"input"`
	Canonical string         `json:"canonical"`
	Digest    string         `json:"digest"`
}

type vectors struct {
	Times      []timeVector      `json:"times"`
	Statements []statementVector `json:"statements"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/source_statement_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Times) == 0 || len(v.Statements) == 0 {
		t.Fatal("the fixture holds no vectors")
	}
	return v
}

func build(t *testing.T, in statementInput) domain.SourceStatement {
	t.Helper()
	s, err := domain.NewSourceStatement(domain.SourceStatement{
		Source: in.Source, SourceID: in.SourceID, CVEs: in.CVEs,
		Published: domain.CanonicalTime(in.Published), Modified: domain.CanonicalTime(in.Modified),
		Status: in.Status, Summary: in.Summary, Score: in.Score, Severity: in.Severity,
		CWEs: in.CWEs, Affected: in.Affected,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The canonicalization contract, pinned over stored fixtures from the first row (D3.3).
func TestCanonicalTimeVectors(t *testing.T) {
	for _, v := range loadVectors(t).Times {
		got := domain.CanonicalTime(v.Raw)
		if got.Text != v.Text || got.Ordered != v.Ordered || got.Verbatim != v.Verbatim {
			t.Errorf("%s: CanonicalTime(%q) = {%q ordered=%v verbatim=%v}, want {%q ordered=%v verbatim=%v}",
				v.Name, v.Raw, got.Text, got.Ordered, got.Verbatim, v.Text, v.Ordered, v.Verbatim)
		}
		if got.IsZero() != (v.Text == "") {
			t.Errorf("%s: IsZero = %v", v.Name, got.IsZero())
		}
		if !got.Ordered && !got.Instant.IsZero() {
			t.Errorf("%s: an unordered time carries an instant", v.Name)
		}
		// Reading the digested text again yields the same text: a stored statement re-reads
		// to the same bytes.
		if again := domain.CanonicalTime(got.Text); again.Text != got.Text {
			t.Errorf("%s: not stable, %q then %q", v.Name, got.Text, again.Text)
		}
	}
}

func TestCanonicalTimeSameInstantOneDigestDifferentInstantsDiffer(t *testing.T) {
	same := []string{"2026-11-19T07:17:11.740Z", "2026-11-19T07:17:11.74Z", "2026-11-19T08:17:11.74+01:00", "2026-11-19T07:17:11.740000000Z"}
	for _, raw := range same[1:] {
		if a, b := domain.CanonicalTime(same[0]), domain.CanonicalTime(raw); a.Text != b.Text || !a.Instant.Equal(b.Instant) {
			t.Errorf("%q and %q name one instant but read %q and %q", same[0], raw, a.Text, b.Text)
		}
	}
	a, b := domain.CanonicalTime("2026-11-19T07:17:11.740Z"), domain.CanonicalTime("2026-11-19T07:17:11.741Z")
	if a.Text == b.Text {
		t.Error("two instants a millisecond apart must not read alike")
	}
	// Sub-second precision is never cut: a statement whose only change is a fraction of a
	// second in `modified` is a different statement.
	sa := build(t, statementInput{Source: "nvd", SourceID: "CVE-2026-0001", Modified: "2026-11-19T07:17:11.740Z"})
	sb := build(t, statementInput{Source: "nvd", SourceID: "CVE-2026-0001", Modified: "2026-11-19T07:17:11.741Z"})
	if sa.Digest() == sb.Digest() {
		t.Error("a sub-second change in modified must change the digest")
	}
}

func TestCanonicalTimeLeapSecondOrdersAsTheNextSecond(t *testing.T) {
	got := domain.CanonicalTime("2026-12-31T23:59:60Z")
	want := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if !got.Ordered || !got.Instant.Equal(want) {
		t.Fatalf("instant = %v ordered=%v, want %v", got.Instant, got.Ordered, want)
	}
	fine := domain.CanonicalTime("2026-11-19T07:17:11.1234567891Z")
	if !fine.Instant.Equal(time.Date(2026, 11, 19, 7, 17, 11, 123456789, time.UTC)) {
		t.Fatalf("finer-than-nanosecond instant = %v", fine.Instant)
	}
}

func TestSourceStatementCanonicalVectors(t *testing.T) {
	for _, v := range loadVectors(t).Statements {
		s := build(t, v.Input)
		if got := string(s.Canonical()); got != v.Canonical {
			t.Errorf("%s: canonical\n got %s\nwant %s", v.Name, got, v.Canonical)
		}
		if got := s.Digest(); got != v.Digest {
			t.Errorf("%s: digest %s, want %s", v.Name, got, v.Digest)
		}
		back, err := domain.ParseSourceStatement([]byte(v.Canonical))
		if err != nil {
			t.Fatalf("%s: parse: %v", v.Name, err)
		}
		if string(back.Canonical()) != v.Canonical {
			t.Errorf("%s: a stored statement must read back to the same bytes, got %s", v.Name, back.Canonical())
		}
	}
}

func TestSourceStatementNormalForm(t *testing.T) {
	a := build(t, statementInput{Source: " NVD ", SourceID: " CVE-2026-0001 ", CVEs: []string{"cve-2026-0001"},
		CWEs: []string{"CWE-79", "CWE-20"}, Affected: []string{"b:b", "a:a"}, Severity: " High ", Summary: " text "})
	b := build(t, statementInput{Source: "nvd", SourceID: "CVE-2026-0001", CVEs: []string{"CVE-2026-0001", "CVE-2026-0001", " "},
		CWEs: []string{"CWE-20", "CWE-79", "CWE-20"}, Affected: []string{"a:a", "b:b", ""}, Severity: "high", Summary: "text", Status: "published"})
	if a.Digest() != b.Digest() {
		t.Fatalf("a reordered or repeated list entry is not a new statement:\n%s\n%s", a.Canonical(), b.Canonical())
	}
	if a.Source != "nvd" || a.SourceID != "CVE-2026-0001" || a.Status != domain.SourceStatusPublished {
		t.Fatalf("normal form: %+v", a)
	}
	// Observation never enters the digest: there is no field for it. What does enter it is
	// every source-stated field, one at a time.
	base := statementInput{Source: "nvd", SourceID: "CVE-2026-0001", CVEs: []string{"CVE-2026-0001"}, Published: "2026-11-19T07:17:11Z",
		Modified: "2026-11-19T07:17:11Z", Summary: "s", Score: 7.4, Severity: "high", CWEs: []string{"CWE-20"}, Affected: []string{"a:a"}}
	change := map[string]func(*statementInput){
		"cves":      func(i *statementInput) { i.CVEs = append(i.CVEs, "CVE-2026-0002") },
		"published": func(i *statementInput) { i.Published = "2026-11-19T07:17:12Z" },
		"modified":  func(i *statementInput) { i.Modified = "2026-11-19T07:17:12Z" },
		"status":    func(i *statementInput) { i.Status = "rejected" },
		"summary":   func(i *statementInput) { i.Summary = "t" },
		"score":     func(i *statementInput) { i.Score = 7.5 },
		"severity":  func(i *statementInput) { i.Severity = "critical" },
		"cwes":      func(i *statementInput) { i.CWEs = []string{"CWE-79"} },
		"affected":  func(i *statementInput) { i.Affected = []string{"a:b"} },
	}
	for name, mutate := range change {
		in := base
		in.CVEs = append([]string(nil), base.CVEs...)
		mutate(&in)
		if build(t, in).Digest() == build(t, base).Digest() {
			t.Errorf("changing %s must change the digest", name)
		}
	}
}

func TestSourceStatementBoundsAndRefusals(t *testing.T) {
	long := build(t, statementInput{Source: "nvd", SourceID: "CVE-2026-0001", Summary: strings.Repeat("é", domain.SourceSummaryMaxRunes+50), Score: -1})
	if got := len([]rune(long.Summary)); got != domain.SourceSummaryMaxRunes {
		t.Fatalf("summary runes = %d", got)
	}
	if long.Score != 0 {
		t.Fatalf("a negative score is no score, got %v", long.Score)
	}
	for _, in := range []domain.SourceStatement{{SourceID: "x"}, {Source: "nvd"}, {Source: " ", SourceID: " "}} {
		if _, err := domain.NewSourceStatement(in); !errors.Is(err, domain.ErrSourceStatementInvalid) {
			t.Errorf("NewSourceStatement(%+v) err = %v", in, err)
		}
	}
	if _, err := domain.ParseSourceStatement([]byte("{")); err == nil {
		t.Error("broken canonical bytes must not parse")
	}
	if _, err := domain.ParseSourceStatement([]byte(`{"status":"published"}`)); !errors.Is(err, domain.ErrSourceStatementInvalid) {
		t.Errorf("a stored statement with no key: %v", err)
	}
}

func order(modified, published string, firstSeen time.Time) domain.StatementOrder {
	return domain.StatementOrder{Modified: domain.CanonicalTime(modified), Published: domain.CanonicalTime(published), FirstSeen: firstSeen}
}

func TestStatementOrderSupersedes(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	cases := []struct {
		name     string
		incoming domain.StatementOrder
		current  domain.StatementOrder
		want     bool
	}{
		{"a newer modified wins", order("2026-11-20T00:00:00Z", "", t1), order("2026-11-19T00:00:00Z", "", t0), true},
		{"an older modified is history, whenever it was read", order("2026-11-18T00:00:00Z", "", t1), order("2026-11-19T00:00:00Z", "", t0), false},
		{"the same modified: the later read wins", order("2026-11-19T00:00:00Z", "", t1), order("2026-11-19T00:00:00Z", "", t0), true},
		{"the same modified, read at the same moment: the incoming one wins", order("2026-11-19T00:00:00Z", "", t0), order("2026-11-19T00:00:00Z", "", t0), true},
		{"the same modified, read earlier: stays history", order("2026-11-19T00:00:00Z", "", t0), order("2026-11-19T00:00:00Z", "", t1), false},
		{"no modified never displaces one that has it", order("", "2027-01-01T00:00:00Z", t1), order("2026-11-19T00:00:00Z", "", t0), false},
		{"an unparseable modified counts as absent", order("soon", "2027-01-01T00:00:00Z", t1), order("2026-11-19T00:00:00Z", "", t0), false},
		{"no modified on either side: published decides", order("", "2026-11-20T00:00:00Z", t1), order("", "2026-11-19T00:00:00Z", t0), true},
		{"no modified on either side: an older published is history", order("", "2026-11-18T00:00:00Z", t1), order("", "2026-11-19T00:00:00Z", t0), false},
		{"neither time on either side: the read time decides", order("", "", t1), order("", "", t0), true},
		{"neither time, read earlier", order("", "", t0), order("", "", t1), false},
		{"a modified against a record that had none: the instants compare", order("2026-11-20T00:00:00Z", "", t1), order("", "2026-11-19T00:00:00Z", t0), true},
		{"a modified older than the published the record stood on", order("2026-11-18T00:00:00Z", "", t1), order("", "2026-11-19T00:00:00Z", t0), false},
	}
	for _, c := range cases {
		if got := c.incoming.Supersedes(c.current); got != c.want {
			t.Errorf("%s: Supersedes = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDecideStatement(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cur := order("2026-11-19T00:00:00Z", "", t0)
	newer := order("2026-11-20T00:00:00Z", "", t0.Add(time.Hour))
	older := order("2026-11-18T00:00:00Z", "", t0.Add(time.Hour))
	cases := []struct {
		name        string
		digest      string
		incoming    domain.StatementOrder
		hasCurrent  bool
		lastWritten string
		want        domain.StatementOutcome
	}{
		{"a record never seen", "a", newer, false, "", domain.StatementCreated},
		{"the same digest is a retry, whatever its times say", "cur", older, true, "cur", domain.StatementUnchanged},
		{"a different digest that is newer is a revision", "b", newer, true, "cur", domain.StatementRevised},
		{"a revert that is newer is a revision too", "old", newer, true, "cur", domain.StatementRevised},
		{"a different digest that is older is history", "b", older, true, "cur", domain.StatementHistory},
		{"the same older statement again is not written twice", "b", older, true, "b", domain.StatementRepeated},
	}
	for _, c := range cases {
		if got := domain.DecideStatement(c.digest, c.incoming, c.hasCurrent, "cur", cur, c.lastWritten); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
