//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/communication/adapters/delivery"
	"github.com/themis-project/themis/internal/communication/adapters/inbound"
	"github.com/themis-project/themis/internal/communication/adapters/store"
	"github.com/themis-project/themis/internal/communication/adapters/wiring"
	"github.com/themis-project/themis/internal/communication/app"
	"github.com/themis-project/themis/internal/kernel/event"
	"github.com/themis-project/themis/internal/platform/eventbus"
	"github.com/themis-project/themis/internal/platform/observability"
)

// EDR-PSIRT-02 D9 (step I8 part 2): the notices over Postgres — once per event, waiting until
// sent or closed, a failed try written on every waiting notice of the release, a close kept with
// who and why, and the database refusing a close with no person or a sent notice closed.
func TestPSIRTNotices_OverPostgres(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	n := func(id, rel string) app.PSIRTNotice {
		return app.PSIRTNotice{EventID: id, ReleaseID: rel, CVE: "CVE-2026-1", AssociationID: 7, AssociationState: "match",
			Rung: 1, StateKey: "match", Evidence: "pkg:rpm/x@1 matched by the engine", VersionStatus: "affected",
			Reannounced: true, ReannounceReason: "check", OccurredAt: at, RecordedAt: at}
	}
	for _, x := range []app.PSIRTNotice{n("e1", "rel-1"), n("e2", "rel-1"), n("e3", "rel-2"), n("e1", "rel-1")} {
		if err := st.RecordPSIRTNotice(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	w, err := st.WaitingPSIRTNotices(ctx)
	if err != nil || len(w) != 3 || w[0].EventID != "e1" || !w[0].Reannounced || w[0].ReannounceReason != "check" ||
		w[0].AssociationID != 7 || !w[0].OccurredAt.Equal(at) || !w[0].FirstFailedAt.IsZero() || !w[0].NextAttemptAt.IsZero() {
		t.Fatalf("waiting = %+v %v", w, err)
	}
	f := app.PSIRTResolveFailure{ReleaseID: "rel-1", Attempts: 2, FirstFailedAt: at, Reason: "registry: 404", NextAttemptAt: at.Add(10 * time.Minute)}
	if err := st.RecordPSIRTResolveFailure(ctx, f); err != nil {
		t.Fatal(err)
	}
	w, _ = st.WaitingPSIRTNotices(ctx)
	if w[1].ResolveAttempts != 2 || !w[1].FirstFailedAt.Equal(at) || w[1].LastError != "registry: 404" || !w[1].NextAttemptAt.Equal(f.NextAttemptAt) ||
		w[2].ResolveAttempts != 0 {
		t.Fatalf("failure = %+v", w)
	}
	if err := st.MarkPSIRTNoticesSent(ctx, []string{"e3"}, "psirt-digest:1", "P1 / beta v2.0", at); err != nil {
		t.Fatal(err)
	}
	// The daily mail reads what was sent in (from, to], with the name the summary said.
	sent, err := st.SentPSIRTNotices(ctx, at.Add(-time.Hour), at)
	if err != nil || len(sent) != 1 || sent[0].EventID != "e3" || sent[0].ReleaseLabel != "P1 / beta v2.0" || !sent[0].SentAt.Equal(at) {
		t.Fatalf("sent = %+v %v", sent, err)
	}
	if none, err := st.SentPSIRTNotices(ctx, at, at.Add(time.Hour)); err != nil || len(none) != 0 {
		t.Fatalf("sent after = %+v %v", none, err)
	}
	closed, err := st.ClosePSIRTNoticesUndeliverable(ctx, "rel-1", "key:k-1", "release deleted", at)
	if err != nil || closed != 2 {
		t.Fatalf("close = %d %v", closed, err)
	}
	if w, _ := st.WaitingPSIRTNotices(ctx); len(w) != 0 {
		t.Fatalf("still waiting = %+v", w)
	}
	// A closed notice is not sent later; a sent one is not closed later.
	if err := st.MarkPSIRTNoticesSent(ctx, []string{"e1"}, "psirt-digest:2", "x", at); err != nil {
		t.Fatal(err)
	}
	if again, _ := st.ClosePSIRTNoticesUndeliverable(ctx, "rel-2", "key:k-1", "x", at); again != 0 {
		t.Fatalf("closed a sent notice: %d", again)
	}
	if c := count(t, pool, `SELECT count(*) FROM psirt_notices WHERE event_id = 'e1' AND digest_id IS NULL AND resolved_by = 'key:k-1' AND resolved_reason = 'release deleted'`); c != 1 {
		t.Fatalf("close record = %d", c)
	}
	// The database refuses a close with nobody named, and a notice both sent and closed.
	if _, err := pool.Exec(ctx, `UPDATE psirt_notices SET undeliverable_at = now() WHERE event_id = 'e3'`); err == nil {
		t.Fatal("a sent notice was closed")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO psirt_notices (event_id, release_id, cve, association_id, association_state, rung, state_key,
		occurred_at, recorded_at, undeliverable_at) VALUES ('e9','rel-9','CVE-1',1,'match',1,'match',now(),now(),now())`); err == nil {
		t.Fatal("a close with no person was stored")
	}
}

// migrateBus adds the bus tables to the test database: the two readers below drain an
// event_log as they would on a node.
func migrateBus(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	for _, f := range []string{"000001_bus.up.sql", "000002_bus.up.sql"} {
		sql, err := os.ReadFile(filepath.Join("..", "..", "..", "platform", "eventbus", "migrations", f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(context.Background(), string(sql)); err != nil && !isDuplicateColumn(err) {
			t.Fatalf("bus %s: %v", f, err)
		}
	}
	if _, err := pool.Exec(context.Background(), `TRUNCATE event_log, stream_cursor`); err != nil {
		t.Fatal(err)
	}
}

func isDuplicateColumn(err error) bool {
	return err != nil && strings.Contains(err.Error(), "already exists")
}

func busEnv(t *testing.T, id, stream, typ string, payload any) event.Envelope {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	e, err := event.NewEnvelope(id, typ, stream, "subj-"+id, typ+".v1", "corr", time.Unix(1_700_000_000, 0).UTC(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func cursorOf(t *testing.T, pool *pgxpool.Pool, stream string) int64 {
	t.Helper()
	var seq int64
	_ = pool.QueryRow(context.Background(), `SELECT last_seq FROM stream_cursor WHERE consumer = 'communication' AND source_context = $1`, stream).Scan(&seq)
	return seq
}

// Task 8.6a: the second binding leaves the governance binding as it was. Both readers drain one
// bus under one consumer name: each has its own cursor, each applies only its own types, the
// inbox makes a redelivery of either a no-op, and a poison event halts only its own stream.
func TestPSIRTNotices_SecondBindingLeavesGovernanceUntouched(t *testing.T) {
	pool := newPool(t)
	migrateBus(t, pool)
	ctx := context.Background()
	comm := wiring.Wire(pool, "http://127.0.0.1:1", "http://127.0.0.1:1", "", nil, nil, noopPublisher{})
	if w := wiring.WireDelivery(comm, delivery.Config{Enabled: true}, nil); w == nil {
		t.Fatal("delivery not wired")
	}
	pub := eventbus.NewPublisher(pool)
	position := struct {
		FindingID, ReleaseID, FaultlineID, CVE string
		Version                                int
		Stance                                 string
	}{"fnd-1", "rel-1", "fl-1", "CVE-2024-1", 1, "affected"}
	psirt := map[string]any{"release_id": "rel-1", "cve": "CVE-2026-1", "association_id": 7, "association_state": "match",
		"rung": 1, "state_key": "match", "evidence": "pkg:rpm/x@1 matched by the engine", "version_status": "affected",
		"first_associated_at": "2026-12-07T10:00:00Z", "occurred_at": "2026-12-07T10:00:00Z"}
	for _, e := range []event.Envelope{
		busEnv(t, "g1", "governance", "governance.position_established", position),
		busEnv(t, "k1", "knowledge", "knowledge.component_matched", map[string]string{"x": "y"}),
		busEnv(t, "k2", "knowledge", "knowledge.psirt_associated", psirt),
		busEnv(t, "g2", "governance", "governance.finding_resolved", map[string]string{"x": "y"}),
	} {
		if err := pub.Publish(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	gov := inbound.Subscription.NewReader(pool, observability.Nop(), store.NewInboxConsumer(pool, comm.Consumer))
	kn := inbound.KnowledgeSubscription.NewReader(pool, observability.Nop(), store.NewInboxConsumer(pool, comm.Consumer))

	if n, err := gov.Drain(ctx); err != nil || n != 2 {
		t.Fatalf("governance drain = %d %v", n, err)
	}
	govCursor := cursorOf(t, pool, "governance")
	if v, _ := publishableState(t, pool, "fnd-1"); v != 1 || count(t, pool, `SELECT count(*) FROM psirt_notices`) != 0 {
		t.Fatal("the governance reader applied the wrong things")
	}
	if n, err := kn.Drain(ctx); err != nil || n != 2 {
		t.Fatalf("knowledge drain = %d %v", n, err)
	}
	if count(t, pool, `SELECT count(*) FROM psirt_notices WHERE event_id = 'k2' AND release_id = 'rel-1'`) != 1 ||
		cursorOf(t, pool, "governance") != govCursor || cursorOf(t, pool, "knowledge") == 0 {
		t.Fatal("the knowledge reader did not keep the notice on its own cursor")
	}
	// Only applied types are claimed in the inbox: g1 and k2, not the out-of-interest pair.
	if c := count(t, pool, `SELECT count(*) FROM processed_events WHERE envelope_id IN ('g1','g2','k1','k2')`); c != 2 {
		t.Fatalf("inbox claims = %d", c)
	}
	// A redelivery of either stream is a no-op.
	if _, err := pool.Exec(ctx, `UPDATE stream_cursor SET last_seq = 0 WHERE consumer = 'communication'`); err != nil {
		t.Fatal(err)
	}
	if _, err := gov.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := kn.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, `SELECT count(*) FROM psirt_notices`) != 1 || count(t, pool, `SELECT count(*) FROM publishable_positions`) != 1 {
		t.Fatal("a redelivery applied twice")
	}
	// A poison knowledge event halts the knowledge reader only.
	if err := pub.Publish(ctx, busEnv(t, "k3", "knowledge", "knowledge.psirt_associated", "not an object")); err != nil {
		t.Fatal(err)
	}
	position.Version, position.FindingID = 1, "fnd-2"
	if err := pub.Publish(ctx, busEnv(t, "g3", "governance", "governance.position_established", position)); err != nil {
		t.Fatal(err)
	}
	if _, err := kn.Drain(ctx); err == nil || !kn.Halted() {
		t.Fatalf("poison not halted: %v", err)
	}
	if n, err := gov.Drain(ctx); err != nil || n != 1 || gov.Halted() {
		t.Fatalf("governance after a knowledge halt = %d %v", n, err)
	}
	if v, _ := publishableState(t, pool, "fnd-2"); v != 1 {
		t.Fatal("the governance binding stopped with the knowledge one")
	}
}
