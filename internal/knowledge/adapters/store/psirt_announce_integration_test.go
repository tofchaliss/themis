//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// announced reads the psirt_associated events in the order they were written.
func announced(t *testing.T, pool *pgxpool.Pool) []domain.AssociationAnnounced {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT payload FROM knowledge_outbox WHERE event_type = $1 ORDER BY occurred_at, id`, app.EventPSIRTAssociated)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []domain.AssociationAnnounced
	for rows.Next() {
		var raw []byte
		var ev domain.AssociationAnnounced
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

// stateEntries lists one tie's entries as "key/seq/told".
func stateEntries(t *testing.T, pool *pgxpool.Pool, id int64) string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT state_key || '/' || announce_seq || '/' || announced FROM psirt_association_states
		 WHERE association_id = $1 ORDER BY entered_at, state_key, announce_seq`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func byKey(t *testing.T, st *store.Store, release string) domain.Association {
	t.Helper()
	all, err := st.Associations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if a.Key.ReleaseID == release {
			return a
		}
	}
	t.Fatalf("no tie of %s", release)
	return domain.Association{}
}

// EDR-PSIRT-02 D9 (step I8): every state a tie enters is recorded once, ever, in the pass that
// changes it; only a match, a confirmed name and a verdict that got worse are told; a tie that
// flaps, or is retired and comes back, tells nothing twice; a person can tell one state again.
func TestPSIRTAnnounce_StatesOverPostgres(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	at := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	const cve = "CVE-2026-0001"
	indexLine(t, st, "nvd", cve, []string{"apache:http_server"}, nil, at)
	card, _, err := service(pool).FoldProposal(ctx, cveID(t, cve), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	inRange := domain.OpenVerdict()
	inRange.Code = domain.ReasonInRange
	record := func(v domain.OccurrenceVerdict, when time.Time) {
		t.Helper()
		if _, err := recordCurrent(ctx, st, app.Match{ReleaseID: "rel-c", FaultlineID: card.ID(), CVE: cve,
			Component: patchable, Verdict: v, OccurredAt: when}); err != nil {
			t.Fatal(err)
		}
	}
	// The engine matched before any tie held the occurrence: nothing is recorded for it yet.
	record(inRange, at)
	if got := announced(t, pool); len(got) != 0 {
		t.Fatalf("an occurrence no tie holds told %d", len(got))
	}

	name := tie(cve, "rel-a", patchable.PURL, domain.RungName, at)
	alias := tie(cve, "rel-b", patchable.PURL, domain.RungAlias, at)
	match := tie(cve, "rel-c", patchable.PURL, domain.RungMatch, at)
	apply := func(kind string, as ...domain.Association) {
		t.Helper()
		var changes []domain.AssociationChange
		for _, a := range as {
			changes = append(changes, domain.AssociationChange{Kind: kind, Association: a})
		}
		if err := st.ApplyAssociationChanges(ctx, changes); err != nil {
			t.Fatal(err)
		}
	}
	apply(domain.ChangeCreate, name, alias, match)
	name, alias, match = byKey(t, st, "rel-a"), byKey(t, st, "rel-b"), byKey(t, st, "rel-c")
	if got := stateEntries(t, pool, name.ID); got != "candidate:4/0/false" {
		t.Errorf("rung 4: %s", got)
	}
	if got := stateEntries(t, pool, alias.ID); got != "candidate:3/0/true" {
		t.Errorf("rung 3: %s", got)
	}
	if got := stateEntries(t, pool, match.ID); got != "match/0/true verdict:affected@1/0/false" {
		t.Errorf("rung 1: %s", got)
	}
	got := announced(t, pool)
	if len(got) != 2 {
		t.Fatalf("told %d, want the confirmed name and the match", len(got))
	}
	byState := map[string]domain.AssociationAnnounced{}
	for _, ev := range got {
		byState[ev.StateKey] = ev
	}
	if ev := byState["match"]; ev.AssociationState != "match" || ev.VersionStatus != "affected" || ev.FaultlineID != string(card.ID()) ||
		ev.AssociationID != match.ID || ev.ReleaseID != "rel-c" || ev.CVE != cve || !ev.FirstAssociated.Equal(at) {
		t.Errorf("the match event = %+v", ev)
	}
	if ev := byState["candidate:3"]; ev.AssociationState != "candidate" || ev.VersionStatus != "unknown" || ev.Rung != 3 ||
		ev.Evidence != patchable.PURL+" tied on rung 3 by apache:http-server" {
		t.Errorf("the candidate event = %+v", ev)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1 AND subject = $2",
		app.EventPSIRTAssociated, string(card.ID())); n != 2 {
		t.Errorf("events on the card's subject = %d", n)
	}

	// A name confirmed (4 to 3) is told, with the rung before it.
	later := at.Add(time.Hour)
	name.Evidence.Rung, name.PreviousRung, name.RungSince = domain.RungAlias, domain.RungName, later
	apply(domain.ChangeUpdate, name)
	if got := announced(t, pool); len(got) != 3 || got[2].PreviousRung != 4 || got[2].StateKey != "candidate:3" {
		t.Fatalf("the escalation: %+v", got)
	}
	// It flaps back and forth: nothing more is recorded or told.
	name.Evidence.Rung, name.PreviousRung = domain.RungName, domain.RungAlias
	apply(domain.ChangeUpdate, name)
	name.Evidence.Rung, name.PreviousRung = domain.RungAlias, domain.RungName
	apply(domain.ChangeUpdate, name)
	if got := stateEntries(t, pool, name.ID); got != "candidate:4/0/false candidate:3/0/true" || len(announced(t, pool)) != 3 {
		t.Errorf("a flap: %s, told %d", got, len(announced(t, pool)))
	}
	// Retired, then back: the same tie, nothing told again.
	alias.RetiredAt, alias.RetireCause = later, domain.RetireNoLongerTied
	apply(domain.ChangeRetire, alias)
	alias.RetiredAt, alias.RetireCause = time.Time{}, ""
	apply(domain.ChangeUpdate, alias)
	if got := stateEntries(t, pool, alias.ID); got != "candidate:3/0/true" || len(announced(t, pool)) != 3 {
		t.Errorf("a reactivation: %s, told %d", got, len(announced(t, pool)))
	}

	// The verdict moves under the match. Cleared (not affected) is recorded and not told; open
	// again on new inputs is told, with what it was before; the same verdict again writes nothing.
	cleared := domain.ClearedVendorFix(domain.VerdictGradeObserved, "vendor fix present")
	cleared.Code = domain.ReasonVendorFixPresent
	record(cleared, later)
	if got := announced(t, pool); len(got) != 3 {
		t.Fatalf("a de-escalation told: %+v", got[len(got)-1])
	}
	record(inRange, later.Add(time.Minute))
	got = announced(t, pool)
	if len(got) != 4 {
		t.Fatalf("an escalation of the verdict: told %d", len(got))
	}
	if ev := got[3]; ev.StateKey != "verdict:affected@3" || ev.PreviousVersionStatus != "not_affected" || ev.VersionStatus != "affected" ||
		ev.AssociationState != "match" {
		t.Errorf("the verdict event = %+v", ev)
	}
	record(inRange, later.Add(2*time.Minute))
	if got := stateEntries(t, pool, match.ID); got != "match/0/true verdict:affected@1/0/false verdict:not_affected@2/0/false verdict:affected@3/0/true" ||
		len(announced(t, pool)) != 4 {
		t.Errorf("the verdict entries: %s, told %d", got, len(announced(t, pool)))
	}

	// A person tells a state again, with a reason: a new entry under the next number.
	ev, err := st.Reannounce(ctx, domain.ReannounceRequest{AssociationID: match.ID, ActorID: "key:k-admin", Reason: "the exposure changed", At: later})
	if err != nil || !ev.Reannounced || ev.ReannounceReason != "the exposure changed" || ev.StateKey != "match" || ev.VersionStatus != "affected" {
		t.Fatalf("Reannounce = %+v, %v", ev, err)
	}
	if _, err := st.Reannounce(ctx, domain.ReannounceRequest{AssociationID: match.ID, ActorID: "key:k-admin", Reason: "again", At: later}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_association_states WHERE association_id = $1 AND state_key = 'match'
		AND announce_seq IN (1, 2) AND actor_id = 'key:k-admin' AND announced`, match.ID); n != 2 {
		t.Errorf("told again entries = %d", n)
	}
	again := 0
	for _, ev := range announced(t, pool) {
		if ev.Reannounced {
			again++
		}
	}
	if got := announced(t, pool); len(got) != 6 || again != 2 {
		t.Errorf("told again: %d events, %d marked", len(got), again)
	}
	// A candidate with no card is told again on its own subject.
	other := tie("CVE-2026-0002", "rel-d", patchable.PURL, domain.RungAlias, at)
	indexLine(t, st, "nvd", "CVE-2026-0002", []string{"apache:http_server"}, nil, at)
	apply(domain.ChangeCreate, other)
	other = byKey(t, st, "rel-d")
	if ev, err := st.Reannounce(ctx, domain.ReannounceRequest{AssociationID: other.ID, ActorID: "key:k-admin", Reason: "why", At: later}); err != nil ||
		ev.FaultlineID != "" || ev.VersionStatus != "unknown" {
		t.Errorf("Reannounce a candidate = %+v, %v", ev, err)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1 AND subject = $2",
		app.EventPSIRTAssociated, fmt.Sprintf("psirt-association:%d", other.ID)); n != 2 {
		t.Errorf("events on the tie's own subject = %d", n)
	}

	// Refusals.
	alias.RetiredAt, alias.RetireCause = later, domain.RetireNoLongerTied
	apply(domain.ChangeRetire, alias)
	if _, err := st.Reannounce(ctx, domain.ReannounceRequest{AssociationID: alias.ID, ActorID: "a", Reason: "r", At: later}); !errors.Is(err, app.ErrAssociationRetired) {
		t.Errorf("a retired tie: %v", err)
	}
	if _, err := st.Reannounce(ctx, domain.ReannounceRequest{AssociationID: 99999, ActorID: "a", Reason: "r", At: later}); !errors.Is(err, app.ErrAssociationNotFound) {
		t.Errorf("no such tie: %v", err)
	}
	if _, err := st.Reannounce(cancelledCtx(), domain.ReannounceRequest{AssociationID: match.ID, ActorID: "a", Reason: "r", At: later}); err == nil {
		t.Error("Reannounce: a failed query must surface")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO psirt_association_states (association_id, state_key, announce_seq, entered_at, announced)
		VALUES ($1, 'match', 9, now(), TRUE)`, match.ID); err == nil {
		t.Error("an entry told again with no actor and no reason must be refused")
	}
}

// The migration seeds every tie that exists with the state it is in, told to nobody, and goes
// down and up again.
func TestMigration_PSIRTAssociationStates(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	ctx := context.Background()
	at := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	t.Cleanup(func() {
		if err := migrateUp(testDSN); err != nil {
			t.Errorf("restore the schema: %v", err)
		}
	})
	const cve = "CVE-2026-0001"
	indexLine(t, st, "nvd", cve, []string{"apache:http_server"}, nil, at)
	card, _, err := service(pool).FoldProposal(ctx, cveID(t, cve), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	for release, code := range map[string]domain.VerdictReasonCode{"rel-a": domain.ReasonInRange, "rel-b": domain.ReasonNoRange, "rel-e": ""} {
		v := domain.OpenVerdict()
		v.Code = code
		if _, err := recordCurrent(ctx, st, app.Match{ReleaseID: release, FaultlineID: card.ID(), CVE: cve, Component: patchable, Verdict: v, OccurredAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Migrate(19); err != nil {
		t.Fatalf("down to 19: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'psirt_association_states'`); n != 0 {
		t.Fatal("down leaves the table")
	}
	// Ties written by a build from before this step.
	for _, a := range []domain.Association{
		tie(cve, "rel-a", patchable.PURL, domain.RungMatch, at), tie(cve, "rel-b", patchable.PURL, domain.RungMatch, at),
		tie(cve, "rel-e", patchable.PURL, domain.RungMatch, at), tie(cve, "rel-c", patchable.PURL, domain.RungAlias, at),
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO psirt_associations (cve_id, release_id, component_key, component_purl, rung, first_associated_at, rung_since)
			VALUES ($1, $2, $3, $4, $5, $6, $6)`, a.Key.CVE, a.Key.ReleaseID, a.Key.ComponentKey, a.ComponentPURL, a.Evidence.Rung, at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO psirt_associations (cve_id, release_id, component_key, component_purl, rung, first_associated_at, rung_since, retired_at, retire_cause)
		VALUES ($1, 'rel-d', 'k', 'k', 4, $2, $2, $2, 'no_longer_tied')`, cve, at); err != nil {
		t.Fatal(err)
	}
	if err := m.Migrate(20); err != nil {
		t.Fatalf("up to 20: %v", err)
	}
	rows, err := pool.Query(ctx, `SELECT a.release_id || ' ' || s.state_key FROM psirt_association_states s
		JOIN psirt_associations a USING (association_id) WHERE s.seeded AND NOT s.announced AND s.announce_seq = 0 ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var seeded []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		seeded = append(seeded, s)
	}
	rows.Close()
	want := "rel-a match|rel-a verdict:affected@1|rel-b match|rel-b verdict:cannot_tell@1|rel-c candidate:3|rel-d candidate:4|rel-e match|rel-e verdict:unknown@1"
	if strings.Join(seeded, "|") != want {
		t.Errorf("seeded:\n got %s\nwant %s", strings.Join(seeded, "|"), want)
	}
	if n := count(t, pool, `SELECT count(*) FROM psirt_association_states`); n != 8 {
		t.Errorf("entries = %d", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventPSIRTAssociated); n != 0 {
		t.Errorf("seeding told %d", n)
	}
	// A pass after the seeding tells nothing about what was already there.
	fresh, err := pgxpool.New(ctx, testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	fst := store.New(fresh)
	a := byKey(t, fst, "rel-a")
	a.ProductName = "P1 renamed"
	if err := fst.ApplyAssociationChanges(ctx, []domain.AssociationChange{{Kind: domain.ChangeUpdate, Association: a}}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, fresh, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventPSIRTAssociated); n != 0 {
		t.Errorf("a seeded tie told %d", n)
	}
}
