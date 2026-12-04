//go:build integration

package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/golang-migrate/migrate/v4"

	"github.com/themis-project/themis/internal/governance/adapters/store"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/event"
)

func mustSetCaseRule(t *testing.T, st *store.Store, rule domain.CaseRule, note string, minute int) domain.CaseRuleVersion {
	t.Helper()
	v, err := domain.NewCaseRuleVersion(rule, "key:k-1", note, caseMinute(minute))
	if err != nil {
		t.Fatalf("NewCaseRuleVersion: %v", err)
	}
	saved, err := st.SaveCaseRule(context.Background(), v)
	if err != nil {
		t.Fatalf("SaveCaseRule: %v", err)
	}
	return saved
}

func matchOf(cve, finding string) domain.CaseSignal {
	return domain.CaseSignal{CVE: cve, FindingID: domain.FindingID(finding), Kind: domain.CaseSignalMatch}
}

// inboxStep runs one step the way the consumer runs a handler: inside the inbox transaction.
type inboxStep func(ctx context.Context) error

func (s inboxStep) Handle(ctx context.Context, _ event.Envelope) error { return s(ctx) }

// EDR-PSIRT-02 step I5 part 2: the case rule is a setting kept as versions. Never set, it is
// off; a new setting is the next version and the old ones stay to be read.
func TestPSIRTCaseRule_Versions(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	if _, found, err := st.CaseRuleInForce(ctx); err != nil || found {
		t.Fatalf("never set: found %v, err %v", found, err)
	}
	if h, err := st.CaseRuleHistory(ctx, 10); err != nil || len(h) != 0 {
		t.Fatalf("never set: history %v, err %v", h, err)
	}

	first := mustSetCaseRule(t, st, domain.CaseRule{Enabled: true, OnKnownExploited: true}, "start with known exploited", 1)
	if first.Version != 1 || !first.Rule.Enabled || !first.Rule.OnKnownExploited || first.Rule.OnSeverity ||
		first.SetBy != "key:k-1" || !first.SetAt.Equal(caseMinute(1)) || first.Note != "start with known exploited" {
		t.Fatalf("first = %+v", first)
	}
	second := mustSetCaseRule(t, st, domain.CaseRule{}, "off again", 2)
	if second.Version != 2 || second.Rule.Enabled {
		t.Fatalf("second = %+v", second)
	}

	got, found, err := st.CaseRuleInForce(ctx)
	if err != nil || !found || got != second {
		t.Fatalf("in force = %+v, found %v, err %v", got, found, err)
	}
	h, err := st.CaseRuleHistory(ctx, 10)
	if err != nil || len(h) != 2 || h[0] != second || h[1] != first {
		t.Fatalf("history = %+v, err %v", h, err)
	}
	if h, _ := st.CaseRuleHistory(ctx, 1); len(h) != 1 || h[0].Version != 2 {
		t.Fatalf("history of one = %+v", h)
	}

	// The table itself refuses a rule that is on with nothing to act on.
	if _, err := st.SaveCaseRule(ctx, domain.CaseRuleVersion{Rule: domain.CaseRule{Enabled: true}, SetBy: "key:k-1", SetAt: caseMinute(3)}); err == nil {
		t.Fatal("a rule that is on with no trigger is refused by the table")
	}
}

// A signal is recorded only when somebody will read it: the CVE has a case, or the rule in
// force is on. So nothing from before the switch-on is ever looked at.
func TestPSIRTCaseSignal_RecordedOnlyWhenRead(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	const signals = `SELECT count(*) FROM psirt_case_signals`
	note := func(sig domain.CaseSignal) {
		t.Helper()
		if err := st.NoteCaseSignal(ctx, sig); err != nil {
			t.Fatalf("NoteCaseSignal: %v", err)
		}
	}

	note(matchOf("CVE-2026-0001", "f1"))
	if n := count(t, pool, signals); n != 0 {
		t.Fatalf("signals = %d, want 0: the rule was never set and the CVE has no case", n)
	}

	mustSaveCase(t, st, twoProductCase(t, "case-1", "CVE-2026-0001"))
	note(matchOf(" cve-2026-0001 ", "f1"))
	note(matchOf("CVE-2026-0002", "f2"))
	if n := count(t, pool, signals); n != 1 {
		t.Fatalf("signals = %d, want 1: only the CVE with a case is recorded", n)
	}
	if n := count(t, pool, signals+` WHERE cve = 'CVE-2026-0001' AND finding_id = 'f1' AND kind = 'match' AND settled_at IS NULL`); n != 1 {
		t.Fatal("the signal is stored with the CVE in its canonical spelling, and open")
	}

	mustSetCaseRule(t, st, domain.CaseRule{Enabled: true, OnSeverity: true}, "", 1)
	note(matchOf("CVE-2026-0002", "f2"))
	if n := count(t, pool, signals); n != 2 {
		t.Fatalf("signals = %d, want 2: the rule is on", n)
	}

	mustSetCaseRule(t, st, domain.CaseRule{}, "", 2)
	note(matchOf("CVE-2026-0003", "f3"))
	if n := count(t, pool, signals); n != 2 {
		t.Fatalf("signals = %d, want 2: the newest setting is off", n)
	}
}

// The same signal still waiting is one row. Once it is settled, the next one is a new row; a
// different change of the same Finding is its own row.
func TestPSIRTCaseSignal_PendingSettleAndList(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	mustSetCaseRule(t, st, domain.CaseRule{Enabled: true, OnSeverity: true, OnKnownExploited: true}, "", 1)
	note := func(sig domain.CaseSignal) {
		t.Helper()
		if err := st.NoteCaseSignal(ctx, sig); err != nil {
			t.Fatalf("NoteCaseSignal: %v", err)
		}
	}
	rise := domain.CaseSignal{CVE: "CVE-2026-0001", FindingID: "f1", Kind: domain.CaseSignalSeverity, From: "medium", To: "high"}

	note(matchOf("CVE-2026-0001", "f1"))
	note(matchOf("CVE-2026-0001", "f1"))
	note(rise)
	note(domain.CaseSignal{CVE: "CVE-2026-0002", Kind: domain.CaseSignalKnownExploited, From: "false", To: "true"})

	pending, err := st.PendingCaseSignals(ctx, 10)
	if err != nil || len(pending) != 3 {
		t.Fatalf("pending = %+v, err %v", pending, err)
	}
	if p := pending[0]; p.ID == 0 || p.CVE != "CVE-2026-0001" || p.FindingID != "f1" || p.Kind != domain.CaseSignalMatch || p.NotedAt.IsZero() {
		t.Fatalf("oldest first: %+v", p)
	}
	if p := pending[1]; p.Kind != domain.CaseSignalSeverity || p.From != "medium" || p.To != "high" {
		t.Fatalf("second: %+v", p)
	}
	if p, _ := st.PendingCaseSignals(ctx, 2); len(p) != 2 {
		t.Fatalf("limit of two: %+v", p)
	}

	if err := st.SettleCaseSignal(ctx, pending[0].ID, domain.CaseSignalOpened, "severity high", "case-9", caseMinute(5)); err != nil {
		t.Fatalf("SettleCaseSignal: %v", err)
	}
	// A second settle of the same signal changes nothing.
	if err := st.SettleCaseSignal(ctx, pending[0].ID, domain.CaseSignalNone, "late", "", caseMinute(6)); err != nil {
		t.Fatalf("SettleCaseSignal again: %v", err)
	}
	if p, _ := st.PendingCaseSignals(ctx, 10); len(p) != 2 || p[0].ID != pending[1].ID {
		t.Fatalf("after the settle: %+v", p)
	}

	// The same match arrives again after the first was settled: a new row.
	note(matchOf("CVE-2026-0001", "f1"))
	if p, _ := st.PendingCaseSignals(ctx, 10); len(p) != 3 {
		t.Fatalf("a settled signal does not hold back the next one: %+v", p)
	}

	all, err := st.CaseSignals(ctx, "", 10)
	if err != nil || len(all) != 4 {
		t.Fatalf("all = %+v, err %v", all, err)
	}
	if all[0].ID < all[1].ID {
		t.Fatal("the newest signal is first")
	}
	first := all[3]
	if !first.Settled || !first.SettledAt.Equal(caseMinute(5)) || first.Outcome != domain.CaseSignalOpened ||
		first.Reason != "severity high" || first.CaseID != "case-9" {
		t.Fatalf("the settled signal reads back with what came of it: %+v", first)
	}
	if open := all[0]; open.Settled || open.Outcome != "" || !open.SettledAt.IsZero() {
		t.Fatalf("an open signal has no outcome: %+v", open)
	}
	one, err := st.CaseSignals(ctx, "CVE-2026-0002", 10)
	if err != nil || len(one) != 1 || one[0].Kind != domain.CaseSignalKnownExploited || one[0].FindingID != "" {
		t.Fatalf("one CVE = %+v, err %v", one, err)
	}
	if two, _ := st.CaseSignals(ctx, "", 2); len(two) != 2 {
		t.Fatalf("limit of two: %+v", two)
	}
}

// What the Findings of one Faultline say now is read in the inbox transaction, and a signal
// noted there is kept or dropped with the envelope.
func TestPSIRTCaseSignal_RidesTheInboxTransaction(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	mustSetCaseRule(t, st, domain.CaseRule{Enabled: true, OnKnownExploited: true}, "", 1)

	if s, err := st.CaseSignalState(ctx, "fl-none"); err != nil || s.Findings != 0 || s.CVE != "" || s.KnownExploited || s.BaseScore != 0 {
		t.Fatalf("no Finding: %+v, err %v", s, err)
	}
	for _, f := range []domain.Finding{
		newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-0001"),
		newFinding(t, "fnd-2", "rel-2", "fl-1", "CVE-2026-0001"),
		newFinding(t, "fnd-3", "rel-1", "fl-2", "CVE-2026-0002"),
	} {
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE findings SET base_score = 55 WHERE id = 'fnd-1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE findings SET base_score = 72, signal_kev = true WHERE id = 'fnd-2'`); err != nil {
		t.Fatal(err)
	}
	s, err := st.CaseSignalState(ctx, "fl-1")
	if err != nil || s.CVE != "CVE-2026-0001" || s.Findings != 2 || !s.KnownExploited || s.BaseScore != 72 {
		t.Fatalf("state = %+v, err %v", s, err)
	}

	failed := errors.New("the handler failed")
	dropped := store.NewInboxConsumer(pool, inboxStep(func(ctx context.Context) error {
		if err := st.NoteCaseSignal(ctx, matchOf("CVE-2026-0001", "fnd-1")); err != nil {
			return err
		}
		return failed
	}))
	if err := dropped.Handle(ctx, event.Envelope{ID: "evt-1"}); !errors.Is(err, failed) {
		t.Fatalf("err = %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_case_signals`); n != 0 {
		t.Fatalf("signals = %d, want 0: the envelope was rolled back", n)
	}

	kept := store.NewInboxConsumer(pool, inboxStep(func(ctx context.Context) error {
		before, err := st.CaseSignalState(ctx, "fl-2")
		if err != nil || before.Findings != 1 || before.KnownExploited {
			t.Errorf("state inside the transaction = %+v, err %v", before, err)
		}
		return st.NoteCaseSignal(ctx, matchOf("CVE-2026-0002", "fnd-3"))
	}))
	if err := kept.Handle(ctx, event.Envelope{ID: "evt-2"}); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_case_signals WHERE cve = 'CVE-2026-0002'`); n != 1 {
		t.Fatalf("signals = %d, want 1: the envelope was applied", n)
	}
}

// The rule reads every Finding of the CVE: the stage, the score in force (the one a person set
// when there is one), whether the CVE is known exploited, and the live components.
func TestPSIRTCaseRule_Findings(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()

	if got, err := st.CaseRuleFindings(ctx, "CVE-2026-0001"); err != nil || got != nil {
		t.Fatalf("no Finding: %+v, err %v", got, err)
	}

	first := newFinding(t, "fnd-1", "rel-1", "fl-1", "CVE-2026-0001")
	for _, c := range []domain.MatchedComponent{
		{PURL: "pkg:generic/lib@1.0", Name: "lib", Version: "1.0", Ecosystem: "generic", ClaimClass: "carrier", VerdictState: "open", VerdictReasonCode: "no_range"},
		{PURL: "pkg:generic/old@0.9", Name: "old", Version: "0.9", VerdictState: "open"},
	} {
		if _, err := first.AbsorbComponent(c); err != nil {
			t.Fatal(err)
		}
	}
	second := newFinding(t, "fnd-2", "rel-2", "fl-1", "CVE-2026-0001")
	other := newFinding(t, "fnd-3", "rel-1", "fl-2", "CVE-2026-0002")
	if _, err := other.AbsorbComponent(domain.MatchedComponent{PURL: "pkg:generic/else@2", Name: "else", Version: "2"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []domain.Finding{first, second, other} {
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`UPDATE findings SET base_score = 91, signal_kev = true WHERE id = 'fnd-1'`,
		`UPDATE findings SET base_score = 91, owner_base_score = 40 WHERE id = 'fnd-2'`,
		`UPDATE finding_components SET retired_at = now() WHERE purl = 'pkg:generic/old@0.9'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	got, err := st.CaseRuleFindings(ctx, "CVE-2026-0001")
	if err != nil || len(got) != 2 {
		t.Fatalf("findings = %+v, err %v", got, err)
	}
	a, b := got[0], got[1]
	if a.FindingID != "fnd-1" || a.ReleaseID != "rel-1" || a.Stage != first.Stage() || a.BaseScore != 91 || a.OwnerSet || !a.KnownExploited {
		t.Fatalf("first = %+v", a)
	}
	if len(a.Components) != 1 {
		t.Fatalf("components = %+v, want the live one only", a.Components)
	}
	if c := a.Components[0]; c.PURL != "pkg:generic/lib@1.0" || c.Name != "lib" || c.Version != "1.0" || c.Ecosystem != "generic" ||
		c.ClaimClass != "carrier" || c.VerdictState != "open" || c.VerdictReasonCode != "no_range" {
		t.Fatalf("component = %+v", c)
	}
	if b.FindingID != "fnd-2" || b.BaseScore != 40 || !b.OwnerSet || b.KnownExploited || len(b.Components) != 0 {
		t.Fatalf("second = %+v: the score a person set is the one in force", b)
	}
}

// Migration 34 adds the two tables of the rule and takes them away again; the cases stay.
func TestMigration_PSIRTCaseRule(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	mustSaveCase(t, st, twoProductCase(t, "case-1", "CVE-2026-0001"))
	mustSetCaseRule(t, st, domain.CaseRule{Enabled: true, OnSeverity: true}, "", 1)
	if err := st.NoteCaseSignal(ctx, matchOf("CVE-2026-0001", "f1")); err != nil {
		t.Fatal(err)
	}

	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer m.Close()
	const tables = `SELECT count(*) FROM information_schema.tables WHERE table_name IN ('psirt_case_rules', 'psirt_case_signals')`

	if err := m.Migrate(33); err != nil {
		t.Fatalf("down to 33: %v", err)
	}
	if n := count(t, pool, tables); n != 0 {
		t.Fatalf("rule tables = %d, want 0 after the down", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_cases`); n != 1 {
		t.Fatalf("cases = %d, want 1: the down leaves the cases alone", n)
	}
	if err := m.Migrate(34); err != nil {
		t.Fatalf("up to 34: %v", err)
	}
	if n := count(t, pool, tables); n != 2 {
		t.Fatalf("rule tables = %d, want 2", n)
	}
	if _, found, err := st.CaseRuleInForce(ctx); err != nil || found {
		t.Fatalf("the rule comes back never set, so off: found %v, err %v", found, err)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_case_signals`); n != 0 {
		t.Fatalf("signals = %d, want 0", n)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("up: %v", err)
	}
}
