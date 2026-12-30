package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/communication/app"
	"github.com/themis-project/themis/internal/communication/domain"
)

// fakePSIRTStore is an in-memory PSIRTNoticeStore with the store's rules: once per event id,
// waiting = neither sent nor closed, oldest first.
type fakePSIRTStore struct {
	rows      []app.PSIRTNotice
	sent      map[string]string
	closed    map[string]string
	failures  []app.PSIRTResolveFailure
	recErr    error
	listErr   error
	markErr   error
	failErr   error
	closeErr  error
	closeSeen [3]string
	sentErr   error
	sentReads int
}

func newPSIRTStore() *fakePSIRTStore {
	return &fakePSIRTStore{sent: map[string]string{}, closed: map[string]string{}}
}

func (f *fakePSIRTStore) RecordPSIRTNotice(_ context.Context, n app.PSIRTNotice) error {
	if f.recErr != nil {
		return f.recErr
	}
	for _, r := range f.rows {
		if r.EventID == n.EventID {
			return nil
		}
	}
	f.rows = append(f.rows, n)
	return nil
}

func (f *fakePSIRTStore) WaitingPSIRTNotices(context.Context) ([]app.PSIRTNotice, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []app.PSIRTNotice
	for _, r := range f.rows {
		if _, s := f.sent[r.EventID]; s {
			continue
		}
		if _, c := f.closed[r.EventID]; c {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakePSIRTStore) MarkPSIRTNoticesSent(_ context.Context, ids []string, digest, label string, at time.Time) error {
	if f.markErr != nil {
		return f.markErr
	}
	for _, id := range ids {
		f.sent[id] = digest
		for i := range f.rows {
			if f.rows[i].EventID == id {
				f.rows[i].ReleaseLabel, f.rows[i].SentAt = label, at
			}
		}
	}
	return nil
}

func (f *fakePSIRTStore) SentPSIRTNotices(_ context.Context, from, to time.Time) ([]app.PSIRTNotice, error) {
	f.sentReads++
	if f.sentErr != nil {
		return nil, f.sentErr
	}
	var out []app.PSIRTNotice
	for _, r := range f.rows {
		if _, s := f.sent[r.EventID]; s && r.SentAt.After(from) && !r.SentAt.After(to) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakePSIRTStore) RecordPSIRTResolveFailure(_ context.Context, fl app.PSIRTResolveFailure) error {
	if f.failErr != nil {
		return f.failErr
	}
	f.failures = append(f.failures, fl)
	for i := range f.rows {
		if f.rows[i].ReleaseID == fl.ReleaseID {
			f.rows[i].ResolveAttempts, f.rows[i].FirstFailedAt = fl.Attempts, fl.FirstFailedAt
			f.rows[i].LastError, f.rows[i].NextAttemptAt = fl.Reason, fl.NextAttemptAt
		}
	}
	return nil
}

func (f *fakePSIRTStore) ClosePSIRTNoticesUndeliverable(ctx context.Context, rel, actor, reason string, _ time.Time) (int, error) {
	if f.closeErr != nil {
		return 0, f.closeErr
	}
	f.closeSeen = [3]string{rel, actor, reason}
	waiting, _ := f.WaitingPSIRTNotices(ctx)
	n := 0
	for _, r := range waiting {
		if r.ReleaseID == rel {
			f.closed[r.EventID] = actor
			n++
		}
	}
	return n, nil
}

type psirtClock struct{ now time.Time }

func (c *psirtClock) Now() time.Time { return c.now }

// flakyIdentity names releases from a map; a release in fail answers its error.
type flakyIdentity struct {
	names map[string]domain.RollupProductRef
	fail  map[string]error
}

func (f flakyIdentity) ReleaseIdentity(_ context.Context, id string) (domain.RollupProductRef, error) {
	if err := f.fail[id]; err != nil {
		return domain.RollupProductRef{}, err
	}
	if r, ok := f.names[id]; ok {
		return r, nil
	}
	return domain.RollupProductRef{}, errors.New("unknown release")
}

func notice(id, rel, cve, state, key string) app.PSIRTNotice {
	return app.PSIRTNotice{EventID: id, ReleaseID: rel, CVE: cve, AssociationState: state, StateKey: key,
		Evidence: "pkg:rpm/x@1 matched by the engine", VersionStatus: "affected", OccurredAt: intentEpoch, RecordedAt: intentEpoch}
}

func psirtRouted(store *intentStore) *app.DeliveryIntentService {
	return intentSvc(store, app.DeliveryIntentConfig{EvaluationAudience: "security",
		WebhookRoutes: map[string]string{app.WebhookPSIRTAssociated: "teams-sec"}})
}

// The owner's choice (2026-12-07): one summary per release per window, a Teams card when routed
// and a mail to the evaluation audience; nothing before the window; nothing twice.
func TestPSIRTDigest_OneSummaryPerReleasePerWindow(t *testing.T) {
	ctx := context.Background()
	clock := &psirtClock{now: intentEpoch}
	intents := newIntentStore()
	ps := newPSIRTStore()
	ident := flakyIdentity{names: map[string]domain.RollupProductRef{
		"rel-1": {Product: "P1", Project: "alpha", Version: "1.0"}, "rel-2": {Product: "P1", Project: "beta", Version: "2.0"}}}
	d := app.NewPSIRTDigest(ps, psirtRouted(intents), ident, &intentIDs{}, clock, 0)

	reann := notice("e4", "rel-1", "CVE-3", "match", "match")
	reann.Reannounced, reann.ReannounceReason = true, "VM check"
	esc := notice("e3", "rel-1", "CVE-2", "match", "verdict:affected@4")
	esc.PreviousVersionStatus = "not_affected"
	first := notice("e1", "rel-1", "CVE-1", "match", "match")
	first.RecordedAt = time.Time{} // stamped by Record
	for _, n := range []app.PSIRTNotice{
		first, notice("e2", "rel-1", "CVE-1", "candidate", "candidate:3"),
		esc, reann, notice("e5", "rel-2", "CVE-9", "match", "match"),
		notice("e1", "rel-1", "CVE-1", "match", "match"), // a redelivery keeps nothing new
		{EventID: "e6", ReleaseID: " ", CVE: "CVE-1"},    // no release: not kept
		{EventID: "e7", ReleaseID: "rel-1"},              // no CVE: not kept
	} {
		if err := d.Record(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if len(ps.rows) != 5 || ps.rows[0].RecordedAt != intentEpoch {
		t.Fatalf("kept %d rows, first %+v", len(ps.rows), ps.rows[0])
	}
	// Before the window: nothing.
	clock.now = intentEpoch.Add(59 * time.Minute)
	if p, err := d.Run(ctx); err != nil || p.Sent != 0 || len(intents.created) != 0 {
		t.Fatalf("before the window = %+v %v", p, err)
	}
	clock.now = intentEpoch.Add(time.Hour)
	p, err := d.Run(ctx)
	if err != nil || p.Sent != 2 || p.Waiting != 0 || len(intents.created) != 4 {
		t.Fatalf("run = %+v %v, %d intents", p, err, len(intents.created))
	}
	var hook, mail app.Intent
	for _, in := range intents.created {
		if in.ReleaseID != "rel-1" {
			continue
		}
		if in.Type == app.IntentWebhook {
			hook = in
		} else {
			mail = in
		}
	}
	s := hook.Snapshot
	if hook.Destination != "teams-sec" || s[app.SnapshotWebhookEvent] != app.WebhookPSIRTAssociated ||
		s[app.SnapshotPSIRTLabel] != "P1 / alpha v1.0" || s[app.SnapshotPSIRTCount] != "4" ||
		s[app.SnapshotPSIRTMatches] != "1" || s[app.SnapshotPSIRTConfirmed] != "1" || s[app.SnapshotPSIRTEscalations] != "1" ||
		s[app.SnapshotPSIRTToldAgain] != "1" || s[app.SnapshotPSIRTCVEs] != "CVE-1,CVE-2,CVE-3" ||
		!strings.HasPrefix(hook.OriginEventID, "psirt-digest:") {
		t.Fatalf("webhook = %+v", hook)
	}
	lines := strings.Split(s[app.SnapshotPSIRTLines], "\n")
	if len(lines) != 4 || lines[0] != "CVE-1: matched, version affected; pkg:rpm/x@1 matched by the engine" ||
		!strings.Contains(lines[1], "tied by a confirmed name") ||
		!strings.Contains(lines[2], "version verdict now affected (was not affected)") ||
		!strings.HasSuffix(lines[3], "sent again by an admin, reason: VM check") {
		t.Fatalf("lines = %q", lines)
	}
	if mail.Type != app.IntentEmail || mail.Destination != "security" || !mail.IsPSIRTSummaryNotification() ||
		mail.OriginEventID != hook.OriginEventID || mail.Snapshot[app.SnapshotPSIRTCount] != "4" {
		t.Fatalf("mail = %+v", mail)
	}
	if ps.sent["e1"] == "" || ps.sent["e1"] != ps.sent["e4"] || ps.sent["e5"] == ps.sent["e1"] {
		t.Fatalf("sent = %v", ps.sent)
	}
	// Nothing waiting: nothing sent again.
	if p, _ := d.Run(ctx); p.Sent != 0 {
		t.Fatalf("second run = %+v", p)
	}
	// A new tie after the summary starts a new window.
	later := notice("e8", "rel-1", "CVE-4", "match", "match")
	later.RecordedAt = time.Time{}
	if err := d.Record(ctx, later); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.Run(ctx); p.Sent != 0 {
		t.Fatalf("inside the new window = %+v", p)
	}
	clock.now = clock.now.Add(time.Hour)
	if p, _ := d.Run(ctx); p.Sent != 1 {
		t.Fatalf("after the new window = %+v", p)
	}
}

// D9: a release the Registry cannot name waits, says since when and why, is tried again after a
// growing pause, and is sent once it resolves. Unrouted, the mail alone goes.
func TestPSIRTDigest_WaitsNeverBlind(t *testing.T) {
	ctx := context.Background()
	clock := &psirtClock{now: intentEpoch}
	intents := newIntentStore()
	ps := newPSIRTStore()
	ident := flakyIdentity{names: map[string]domain.RollupProductRef{}, fail: map[string]error{"rel-1": errors.New("registry: 503")}}
	svc := intentSvc(intents, app.DeliveryIntentConfig{})
	d := app.NewPSIRTDigest(ps, svc, ident, &intentIDs{}, clock, time.Hour)
	if err := d.Record(ctx, notice("e1", "rel-1", "CVE-1", "match", "match")); err != nil {
		t.Fatal(err)
	}
	clock.now = intentEpoch.Add(time.Hour)
	p, err := d.Run(ctx)
	if err != nil || p.Sent != 0 || p.Waiting != 1 || len(intents.created) != 0 {
		t.Fatalf("first try = %+v %v", p, err)
	}
	f := ps.failures[0]
	if f.Attempts != 1 || !f.FirstFailedAt.Equal(clock.now) || f.Reason != "registry: 503" || f.NextAttemptAt.Sub(clock.now) != 5*time.Minute {
		t.Fatalf("failure = %+v", f)
	}
	// Inside the pause: not tried.
	clock.now = clock.now.Add(4 * time.Minute)
	if p, _ := d.Run(ctx); p.Waiting != 0 || len(ps.failures) != 1 {
		t.Fatalf("inside the pause = %+v", p)
	}
	// The pause doubles; the first failure time stays.
	first := f.FirstFailedAt
	for i, want := range []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour} {
		clock.now = ps.rows[0].NextAttemptAt
		if _, err := d.Run(ctx); err != nil {
			t.Fatal(err)
		}
		got := ps.failures[len(ps.failures)-1]
		if got.Attempts != i+2 || got.NextAttemptAt.Sub(clock.now) != want || !got.FirstFailedAt.Equal(first) {
			t.Fatalf("try %d = %+v", i+2, got)
		}
	}
	// The waiting read: age, tries, why, stuck.
	ws, err := d.Waiting(ctx)
	if err != nil || len(ws) != 1 || ws[0].Notices != 1 || ws[0].ResolveAttempts != 6 || !ws[0].Stuck ||
		ws[0].LastError != "registry: 503" || ws[0].FailingFor != clock.now.Sub(first) || ws[0].NextAttemptAt.IsZero() {
		t.Fatalf("waiting = %+v %v", ws, err)
	}
	// A new notice of the same release joins the wait; it does not reset the count.
	if err := d.Record(ctx, notice("e2", "rel-1", "CVE-2", "match", "match")); err != nil {
		t.Fatal(err)
	}
	// Registry answers: sent, mail only (no route).
	delete(ident.fail, "rel-1")
	ident.names["rel-1"] = domain.RollupProductRef{Product: "P1", Project: "alpha", Version: "1.0"}
	clock.now = ps.rows[0].NextAttemptAt
	p, err = d.Run(ctx)
	if err != nil || p.Sent != 1 || len(intents.created) != 1 || intents.created[0].Type != app.IntentEmail ||
		intents.created[0].Snapshot[app.SnapshotPSIRTCount] != "2" {
		t.Fatalf("resolved = %+v %v %+v", p, err, intents.created)
	}
	if ws, _ := d.Waiting(ctx); len(ws) != 0 {
		t.Fatalf("still waiting = %+v", ws)
	}
}

// D9: with a route by tag, a release whose tags cannot be read waits too; no route is chosen
// blind. With no Registry seam at all, nothing is sent either.
func TestPSIRTDigest_TagRouteAndNoSeam(t *testing.T) {
	ctx := context.Background()
	clock := &psirtClock{now: intentEpoch.Add(2 * time.Hour)}
	ident := flakyIdentity{names: map[string]domain.RollupProductRef{"rel-1": {Product: "P1", Project: "alpha", Version: "1.0"}}}
	cfg := app.DeliveryIntentConfig{WebhookRoutes: map[string]string{
		app.WebhookPSIRTAssociated: "teams", app.WebhookPSIRTAssociated + "#team:pay": "teams-pay"}}

	ps := newPSIRTStore()
	intents := newIntentStore()
	svc := intentSvc(intents, cfg).WithReleaseTags(tagReader{err: errors.New("tags down")})
	d := app.NewPSIRTDigest(ps, svc, ident, &intentIDs{}, clock, time.Hour)
	_ = d.Record(ctx, notice("e1", "rel-1", "CVE-1", "match", "match"))
	if p, err := d.Run(ctx); err != nil || p.Waiting != 1 || len(intents.created) != 0 || ps.failures[0].Reason != "tags down" {
		t.Fatalf("tags down = %+v %v", p, err)
	}

	ps2 := newPSIRTStore()
	intents2 := newIntentStore()
	svc2 := intentSvc(intents2, cfg).WithReleaseTags(tagReader{tags: []string{"team:pay"}})
	d2 := app.NewPSIRTDigest(ps2, svc2, ident, &intentIDs{}, clock, time.Hour)
	_ = d2.Record(ctx, notice("e1", "rel-1", "CVE-1", "match", "match"))
	if p, err := d2.Run(ctx); err != nil || p.Sent != 1 || intents2.created[0].Destination != "teams-pay" {
		t.Fatalf("tag route = %+v %v %+v", p, err, intents2.created)
	}

	ps3 := newPSIRTStore()
	d3 := app.NewPSIRTDigest(ps3, intentSvc(newIntentStore(), cfg), nil, &intentIDs{}, clock, time.Hour)
	_ = d3.Record(ctx, notice("e1", "rel-1", "CVE-1", "match", "match"))
	if p, err := d3.Run(ctx); err != nil || p.Waiting != 1 || ps3.failures[0].Reason != "no Registry read seam on this node" {
		t.Fatalf("no seam = %+v %v", p, err)
	}
}

// D9's second move: a person closes a release's waiting notices unsent, with a reason.
func TestPSIRTDigest_CloseUndeliverable(t *testing.T) {
	ctx := context.Background()
	ps := newPSIRTStore()
	d := app.NewPSIRTDigest(ps, intentSvc(newIntentStore(), app.DeliveryIntentConfig{}), nil, &intentIDs{}, &psirtClock{now: intentEpoch}, time.Hour)
	_ = d.Record(ctx, notice("e1", "rel-1", "CVE-1", "match", "match"))
	_ = d.Record(ctx, notice("e2", "rel-1", "CVE-2", "match", "match"))
	for _, c := range [][3]string{{" ", "key:a", "gone"}, {"rel-1", " ", "gone"}, {"rel-1", "key:a", " "}} {
		if _, err := d.CloseUndeliverable(ctx, c[0], c[1], c[2]); !errors.Is(err, app.ErrPSIRTResolveInvalid) {
			t.Fatalf("%q = %v", c, err)
		}
	}
	if _, err := d.CloseUndeliverable(ctx, "rel-9", "key:a", "gone"); !errors.Is(err, app.ErrPSIRTNothingWaiting) {
		t.Fatalf("nothing waiting = %v", err)
	}
	n, err := d.CloseUndeliverable(ctx, " rel-1 ", " key:a ", " release deleted ")
	if err != nil || n != 2 || ps.closeSeen != [3]string{"rel-1", "key:a", "release deleted"} {
		t.Fatalf("close = %d %v %v", n, err, ps.closeSeen)
	}
	if ws, _ := d.Waiting(ctx); len(ws) != 0 {
		t.Fatalf("waiting after close = %+v", ws)
	}
	ps.closeErr = errors.New("db down")
	if _, err := d.CloseUndeliverable(ctx, "rel-1", "key:a", "x"); err == nil {
		t.Fatal("store error swallowed")
	}
}

// Every store failure is returned, never swallowed.
func TestPSIRTDigest_StoreErrors(t *testing.T) {
	ctx := context.Background()
	clock := &psirtClock{now: intentEpoch.Add(2 * time.Hour)}
	ident := flakyIdentity{names: map[string]domain.RollupProductRef{"rel-1": {Product: "P1", Project: "alpha", Version: "1.0"}},
		fail: map[string]error{"rel-2": errors.New("down")}}
	boom := errors.New("boom")

	mk := func(intents *intentStore) (*fakePSIRTStore, *app.PSIRTDigest) {
		ps := newPSIRTStore()
		d := app.NewPSIRTDigest(ps, psirtRouted(intents), ident, &intentIDs{}, clock, time.Hour)
		_ = d.Record(ctx, notice("e1", "rel-1", "CVE-1", "match", "match"))
		return ps, d
	}
	ps, d := mk(newIntentStore())
	ps.recErr = boom
	if err := d.Record(ctx, notice("e9", "rel-1", "CVE-1", "match", "match")); !errors.Is(err, boom) {
		t.Fatalf("record = %v", err)
	}
	ps.listErr = boom
	if _, err := d.Run(ctx); !errors.Is(err, boom) {
		t.Fatalf("list = %v", err)
	}
	if _, err := d.Waiting(ctx); !errors.Is(err, boom) {
		t.Fatalf("waiting = %v", err)
	}
	ps, d = mk(newIntentStore())
	ps.markErr = boom
	if _, err := d.Run(ctx); !errors.Is(err, boom) {
		t.Fatalf("mark = %v", err)
	}
	failing := newIntentStore()
	failing.err = boom
	_, d = mk(failing)
	if _, err := d.Run(ctx); !errors.Is(err, boom) || !strings.Contains(err.Error(), "webhook") {
		t.Fatalf("webhook = %v", err)
	}
	// The mail fails after the webhook went: an unrouted digest with a failing store.
	ps = newPSIRTStore()
	d = app.NewPSIRTDigest(ps, intentSvc(failing, app.DeliveryIntentConfig{}), ident, &intentIDs{}, clock, time.Hour)
	_ = d.Record(ctx, notice("e1", "rel-1", "CVE-1", "match", "match"))
	if _, err := d.Run(ctx); !errors.Is(err, boom) || !strings.Contains(err.Error(), "mail") {
		t.Fatalf("mail = %v", err)
	}
	ps = newPSIRTStore()
	d = app.NewPSIRTDigest(ps, intentSvc(newIntentStore(), app.DeliveryIntentConfig{}), ident, &intentIDs{}, clock, time.Hour)
	_ = d.Record(ctx, notice("e1", "rel-2", "CVE-1", "match", "match"))
	ps.failErr = boom
	if _, err := d.Run(ctx); !errors.Is(err, boom) {
		t.Fatalf("failure record = %v", err)
	}
}

func TestPSIRTDigest_RunEvery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ps := newPSIRTStore()
	ps.listErr = errors.New("boom")
	d := app.NewPSIRTDigest(ps, intentSvc(newIntentStore(), app.DeliveryIntentConfig{}), nil, &intentIDs{}, &psirtClock{now: intentEpoch}, time.Hour)
	got := make(chan error, 1)
	go d.RunEvery(ctx, time.Millisecond, func(_ app.PSIRTDigestPass, err error) {
		select {
		case got <- err:
		default:
		}
	})
	if err := <-got; err == nil {
		t.Fatal("pass error not reported")
	}
	cancel()
	// Without a report func it runs too.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel2()
	d.RunEvery(ctx2, time.Millisecond, nil)
}

func TestPSIRTLine(t *testing.T) {
	for _, c := range []struct {
		n    app.PSIRTNotice
		want string
	}{
		{app.PSIRTNotice{CVE: "CVE-1", AssociationState: "match"}, "CVE-1: matched, version unknown"},
		{app.PSIRTNotice{CVE: "CVE-1", StateKey: "verdict:cannot_tell@2", VersionStatus: "cannot_tell"}, "CVE-1: version verdict now cannot tell (was unknown)"},
		{app.PSIRTNotice{CVE: "CVE-1", AssociationState: "candidate", Reannounced: true}, "CVE-1: tied by a confirmed name, not judged yet; sent again by an admin, reason: none given"},
	} {
		if got := app.PSIRTLine(c.n); got != c.want {
			t.Errorf("line = %q, want %q", got, c.want)
		}
	}
}

func TestEnqueuePSIRTSummaryMail_NoSubject(t *testing.T) {
	if _, err := intentSvc(newIntentStore(), app.DeliveryIntentConfig{}).EnqueuePSIRTSummaryMail(context.Background(), lineage(), "d", " ", nil); !errors.Is(err, app.ErrNoSubject) {
		t.Fatalf("no subject = %v", err)
	}
}

// The lists are capped; the count is whole.
func TestPSIRTDigest_Caps(t *testing.T) {
	ctx := context.Background()
	clock := &psirtClock{now: intentEpoch}
	intents := newIntentStore()
	ps := newPSIRTStore()
	ident := flakyIdentity{names: map[string]domain.RollupProductRef{"rel-1": {Product: "P1", Project: "alpha", Version: "1.0"}}}
	d := app.NewPSIRTDigest(ps, intentSvc(intents, app.DeliveryIntentConfig{}), ident, &intentIDs{}, clock, time.Hour)
	for i := 0; i < app.PSIRTSummaryLineLimit+5; i++ {
		id := string(rune('a'+i/26)) + string(rune('a'+i%26))
		_ = d.Record(ctx, notice("e"+id, "rel-1", "CVE-"+id, "match", "match"))
	}
	clock.now = clock.now.Add(time.Hour)
	if _, err := d.Run(ctx); err != nil {
		t.Fatal(err)
	}
	s := intents.created[0].Snapshot
	if s[app.SnapshotPSIRTCount] != "35" || len(strings.Split(s[app.SnapshotPSIRTLines], "\n")) != app.PSIRTSummaryLineLimit ||
		len(strings.Split(s[app.SnapshotPSIRTCVEs], ",")) != app.PSIRTSummaryLineLimit {
		t.Fatalf("caps = %v", s)
	}
}

// The owner's choice (2026-12-09): one PSIRT mail a day at a set time with every release, the
// Teams card at the summary's pace. A summary sends no mail; the daily mail carries the summaries
// of the day that ends at its slot, once, even after a restart.
func TestPSIRTDigest_DailyMail(t *testing.T) {
	ctx := context.Background()
	ist := time.FixedZone("IST", 5*3600+1800)
	clock := &psirtClock{now: intentEpoch} // 2026-10-02 15:00 IST
	intents := newIntentStore()
	svc := intentSvc(intents, app.DeliveryIntentConfig{EvaluationAudience: "security", PSIRTAudience: "psirt",
		WebhookRoutes: map[string]string{app.WebhookPSIRTAssociated: "teams-sec"}})
	ps := newPSIRTStore()
	ident := flakyIdentity{names: map[string]domain.RollupProductRef{
		"rel-1": {Product: "P1", Project: "alpha", Version: "1.0"}, "rel-2": {Product: "P1", Project: "beta", Version: "2.0"}}}
	d := app.NewPSIRTDigest(ps, svc, ident, &intentIDs{}, clock, 0).WithDailyMail(8, 0, ist)
	esc := notice("e3", "rel-1", "CVE-2", "match", "verdict:affected@4")
	esc.PreviousVersionStatus = "not_affected"
	for _, n := range []app.PSIRTNotice{notice("e1", "rel-1", "CVE-1", "match", "match"), esc,
		notice("e5", "rel-2", "CVE-9", "candidate", "candidate:3")} {
		if err := d.Record(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	// The hourly summary: webhooks only. Today's 08:00 slot is before them: no mail.
	clock.now = intentEpoch.Add(time.Hour)
	p, err := d.Run(ctx)
	if err != nil || p.Sent != 2 || p.DailyMail != 0 || len(intents.created) != 2 {
		t.Fatalf("summary run = %+v %v, %d intents", p, err, len(intents.created))
	}
	for _, in := range intents.created {
		if in.Type != app.IntentWebhook {
			t.Fatalf("a summary must not mail in daily mode: %+v", in)
		}
	}
	// The same slot again: not read again.
	reads := ps.sentReads
	if _, err := d.Run(ctx); err != nil || ps.sentReads != reads {
		t.Fatalf("same slot read again: %d -> %d, %v", reads, ps.sentReads, err)
	}
	// Next morning, 08:05 IST: one mail with both releases.
	clock.now = time.Date(2026, 10, 3, 8, 5, 0, 0, ist)
	p, err = d.Run(ctx)
	if err != nil || p.DailyMail != 3 || len(intents.created) != 3 {
		t.Fatalf("daily run = %+v %v, %d intents", p, err, len(intents.created))
	}
	mail := intents.created[2]
	s := mail.Snapshot
	if mail.Type != app.IntentEmail || mail.Destination != "psirt" || !mail.IsPSIRTDailyNotification() || mail.ReleaseID != "" ||
		mail.OriginEventID != "psirt-daily:2026-10-03" || s[app.SnapshotPSIRTDailyDay] != "2026-10-03" ||
		s[app.SnapshotPSIRTDailyReleases] != "2" || s[app.SnapshotPSIRTCount] != "3" || s[app.SnapshotPSIRTMatches] != "1" ||
		s[app.SnapshotPSIRTConfirmed] != "1" || s[app.SnapshotPSIRTEscalations] != "1" ||
		s[app.SnapshotPSIRTDailyFrom] != "2026-10-02T02:30:00Z" || s[app.SnapshotPSIRTDailyTo] != "2026-10-03T02:30:00Z" {
		t.Fatalf("daily mail = %+v", mail)
	}
	tables := app.DecodePSIRTTables(s[app.SnapshotPSIRTDailyTable])
	want := []app.PSIRTReleaseTable{
		{Release: "P1 / alpha v1.0", Changes: 2, Rows: []app.PSIRTTableRow{
			{CVE: "CVE-1", Components: "x", Version: "1", Verdict: "affected"},
			{CVE: "CVE-2", Components: "x", Version: "1", Verdict: "now affected (was not affected)"}}},
		{Release: "P1 / beta v2.0", Changes: 1, Rows: []app.PSIRTTableRow{
			{CVE: "CVE-9", Components: "x", Version: "1", Verdict: "tied by name, not judged"}}},
	}
	if fmt.Sprint(tables) != fmt.Sprint(want) {
		t.Fatalf("tables = %+v", tables)
	}
	// A restart (a new digest) in the same slot: the mail is keyed on the day, so not twice.
	again := app.NewPSIRTDigest(ps, svc, ident, &intentIDs{}, clock, 0).WithDailyMail(8, 0, ist)
	if p, err := again.Run(ctx); err != nil || p.DailyMail != 3 || len(intents.created) != 3 {
		t.Fatalf("restart = %+v %v, %d intents", p, err, len(intents.created))
	}
	// The day after, nothing was sent: no mail.
	clock.now = time.Date(2026, 10, 4, 9, 0, 0, 0, ist)
	if p, err := d.Run(ctx); err != nil || p.DailyMail != 0 || len(intents.created) != 3 {
		t.Fatalf("empty day = %+v %v", p, err)
	}
}

// A daily mail that cannot be read or recorded fails the pass and is tried again next pass; a
// nil zone is UTC.
func TestPSIRTDigest_DailyMailErrors(t *testing.T) {
	ctx := context.Background()
	clock := &psirtClock{now: time.Date(2026, 10, 3, 8, 5, 0, 0, time.UTC)}
	ps := newPSIRTStore()
	ps.rows = []app.PSIRTNotice{notice("e1", "rel-1", "CVE-1", "match", "match")}
	ps.sent["e1"] = "psirt-digest:x"
	ps.rows[0].SentAt = time.Date(2026, 10, 3, 1, 0, 0, 0, time.UTC)
	ps.sentErr = errors.New("db down")
	intents := newIntentStore()
	d := app.NewPSIRTDigest(ps, intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).WithDailyMail(8, 0, nil)
	if _, err := d.Run(ctx); err == nil || !strings.Contains(err.Error(), "read sent PSIRT notices") {
		t.Fatalf("read error = %v", err)
	}
	ps.sentErr = nil
	intents.err = errors.New("insert failed")
	if _, err := d.Run(ctx); err == nil || !strings.Contains(err.Error(), "enqueue PSIRT daily mail 2026-10-03") {
		t.Fatalf("enqueue error = %v", err)
	}
	intents.err = nil
	p, err := d.Run(ctx)
	if err != nil || p.DailyMail != 1 || len(intents.created) != 1 || intents.created[0].Destination != "security-decisions" ||
		app.DecodePSIRTTables(intents.created[0].Snapshot[app.SnapshotPSIRTDailyTable])[0].Release != "release rel-1" {
		t.Fatalf("retry = %+v %v %+v", p, err, intents.created)
	}
	if _, err := intentSvc(newIntentStore(), app.DeliveryIntentConfig{}).EnqueuePSIRTDailyMail(ctx, app.IntentLineage{}, " ", nil); !errors.Is(err, app.ErrNoSubject) {
		t.Fatalf("no key = %v", err)
	}
}

// Before the day's mail time the slot is yesterday's; a release with more ties than a summary
// lists says how many more.
func TestPSIRTDigest_DailyMailBeforeSlotAndCap(t *testing.T) {
	ctx := context.Background()
	clock := &psirtClock{now: time.Date(2026, 10, 3, 7, 0, 0, 0, time.UTC)}
	ps := newPSIRTStore()
	for i := 0; i < app.PSIRTDailyRowLimit+2; i++ {
		n := notice(fmt.Sprintf("e%02d", i), "rel-1", fmt.Sprintf("CVE-%d", i), "match", "match")
		// A version each, so every notice is its own row (one row per component version).
		n.Evidence = fmt.Sprintf("pkg:generic/x@%d matched by the engine", i)
		n.ReleaseLabel, n.SentAt = "P1 / alpha v1.0", time.Date(2026, 10, 2, 6, 0, 0, 0, time.UTC)
		ps.rows = append(ps.rows, n)
		ps.sent[n.EventID] = "psirt-digest:x"
	}
	intents := newIntentStore()
	d := app.NewPSIRTDigest(ps, intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).WithDailyMail(8, 0, time.UTC)
	p, err := d.Run(ctx)
	if err != nil || p.DailyMail != app.PSIRTDailyRowLimit+2 || len(intents.created) != 1 {
		t.Fatalf("run = %+v %v", p, err)
	}
	s := intents.created[0].Snapshot
	if tb := app.DecodePSIRTTables(s[app.SnapshotPSIRTDailyTable]); s[app.SnapshotPSIRTDailyDay] != "2026-10-02" ||
		len(tb) != 1 || len(tb[0].Rows) != app.PSIRTDailyRowLimit || tb[0].More != 2 || tb[0].Changes != app.PSIRTDailyRowLimit+2 {
		t.Fatalf("snapshot = %+v", s)
	}
}

// The table reads the component and its version from the evidence: a purl gives both (escaped
// parts read back), other evidence its first word; rows merge by component, version and verdict.
func TestPSIRTComponentOfAndTable(t *testing.T) {
	for _, c := range []struct{ in, name, version string }{
		{"pkg:rpm/rocky/glibc-common@2.28-251.el8_10.40?arch=x86_64&distro=rocky-8.10 matched by the engine", "glibc-common", "2.28-251.el8_10.40"},
		{"pkg:golang/stdlib@v1.26.3 matched by the engine", "stdlib", "v1.26.3"},
		{"pkg:npm/%40scope/a%2Bb@1.0.0#sub tied on rung 2 by x", "a+b", "1.0.0"},
		{"pkg:generic/noversion", "noversion", ""},
		{"openssl tied on rung 4 by redhat:openssl", "openssl", ""},
		{"pkg:generic/bad%zz@1", "bad%zz", "1"},
		{"", "", ""},
	} {
		if n, v := app.PSIRTComponentOf(c.in); n != c.name || v != c.version {
			t.Errorf("%q = %q %q", c.in, n, v)
		}
	}
	ev := func(id, cve, purl string) app.PSIRTNotice {
		n := notice(id, "rel-1", cve, "match", "match")
		n.Evidence = purl + " matched by the engine"
		return n
	}
	again := ev("e4", "CVE-1", "pkg:rpm/rocky/glibc@2.28?distro=rocky-8.9")
	again.Reannounced = true
	name := notice("e5", "rel-1", "CVE-0", "candidate", "candidate:3")
	name.Evidence = ""
	clock := &psirtClock{now: time.Date(2026, 10, 3, 8, 5, 0, 0, time.UTC)}
	ps := newPSIRTStore()
	for _, n := range []app.PSIRTNotice{ev("e1", "CVE-1", "pkg:rpm/rocky/glibc@2.28?distro=rocky-8.10"),
		ev("e2", "CVE-1", "pkg:rpm/rocky/glibc-common@2.28?distro=rocky-8.10"),
		ev("e3", "CVE-1", "pkg:rpm/rocky/glibc@2.28?distro=rocky-8.9"), again, name, ev("e6", "CVE-1", "pkg:rpm/rocky/glibc@2.27")} {
		n.SentAt, n.ReleaseLabel = time.Date(2026, 10, 3, 1, 0, 0, 0, time.UTC), "R"
		ps.rows = append(ps.rows, n)
		ps.sent[n.EventID] = "d"
	}
	intents := newIntentStore()
	d := app.NewPSIRTDigest(ps, intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).WithDailyMail(8, 0, time.UTC)
	if _, err := d.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := app.DecodePSIRTTables(intents.created[0].Snapshot[app.SnapshotPSIRTDailyTable])
	want := []app.PSIRTTableRow{
		{CVE: "CVE-0", Verdict: "tied by name, not judged"},
		{CVE: "CVE-1", Components: "glibc", Version: "2.27", Verdict: "affected"},
		{CVE: "CVE-1", Components: "glibc, glibc-common", Version: "2.28", Verdict: "affected"},
		{CVE: "CVE-1", Components: "glibc", Version: "2.28", Verdict: "affected; sent again"},
	}
	if len(got) != 1 || got[0].Changes != 6 || fmt.Sprint(got[0].Rows) != fmt.Sprint(want) {
		t.Fatalf("table = %+v", got)
	}
	if app.DecodePSIRTTables("not json") != nil {
		t.Fatal("bad json read as tables")
	}
}

// Owner's ask 2026-12-23: the CVEs that hit the same component version with the same verdict
// are one row, all its CVEs in the first column, in CVE number order.
func TestPSIRTTableGroupsCVEsByComponentVersionAndVerdict(t *testing.T) {
	ev := func(id, cve, purl string) app.PSIRTNotice {
		n := notice(id, "rel-1", cve, "match", "match")
		n.Evidence = purl + " matched by the engine"
		n.SentAt, n.ReleaseLabel = time.Date(2026, 10, 3, 1, 0, 0, 0, time.UTC), "R"
		return n
	}
	const stdlib, net = "pkg:golang/stdlib@1.27.4", "pkg:golang/golang.org/x/net@v0.61.0"
	ps := newPSIRTStore()
	for _, n := range []app.PSIRTNotice{
		ev("a", "CVE-2026-78661", net), ev("b", "CVE-2026-97044", stdlib), ev("c", "CVE-2026-97044", net),
		ev("d", "CVE-2026-97045", net), ev("e", "CVE-2026-97047", stdlib), ev("f", "CVE-2026-97047", net),
		ev("g", "CVE-2026-97048", stdlib), ev("h", "CVE-2026-97049", stdlib), ev("i", "CVE-2026-97050", stdlib),
		ev("j", "CVE-2026-97053", stdlib), ev("k", "CVE-2026-100001", stdlib),
		// An older year sorts first; a second component at the same version and first CVE sorts by name.
		ev("l", "CVE-2025-1", net), ev("m", "CVE-2026-97044", "pkg:golang/other@1.27.4"),
	} {
		ps.rows = append(ps.rows, n)
		ps.sent[n.EventID] = "d"
	}
	intents := newIntentStore()
	clock := &psirtClock{now: time.Date(2026, 10, 3, 8, 5, 0, 0, time.UTC)}
	d := app.NewPSIRTDigest(ps, intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).WithDailyMail(8, 0, time.UTC)
	if _, err := d.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := app.DecodePSIRTTables(intents.created[0].Snapshot[app.SnapshotPSIRTDailyTable])
	want := []app.PSIRTTableRow{
		{CVE: "CVE-2025-1, CVE-2026-78661, CVE-2026-97044, CVE-2026-97045, CVE-2026-97047", Components: "net", Version: "v0.61.0", Verdict: "affected"},
		{CVE: "CVE-2026-97044", Components: "other", Version: "1.27.4", Verdict: "affected"},
		{CVE: "CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, CVE-2026-97053, CVE-2026-100001", Components: "stdlib", Version: "1.27.4", Verdict: "affected"},
	}
	if len(got) != 1 || got[0].Changes != 13 || fmt.Sprint(got[0].Rows) != fmt.Sprint(want) {
		t.Fatalf("table = %+v", got)
	}
}

// fakeNews is the Knowledge read of new CVEs no release is tied to.
type fakeNews struct {
	list     []app.PSIRTNewCVE
	err      error
	from, to time.Time
}

func (f *fakeNews) NewUntiedCVEs(_ context.Context, from, to time.Time) ([]app.PSIRTNewCVE, error) {
	f.from, f.to = from, to
	return f.list, f.err
}

// The untied part (owner's choice 2026-12-11, "Critical and High"): a day with no ties but new
// untied CVEs still sends the mail; the list is capped; a failed read says so and never reads as
// "nothing new"; a day with neither sends nothing.
func TestPSIRTDigest_DailyMailNewCVEs(t *testing.T) {
	ctx := context.Background()
	slot := time.Date(2026, 10, 3, 8, 0, 0, 0, time.UTC)
	var many []app.PSIRTNewCVE
	for i := 0; i < app.PSIRTDailyNewLimit+3; i++ {
		many = append(many, app.PSIRTNewCVE{CVE: fmt.Sprintf("CVE-%03d", i), Severity: "HIGH", Score: 7.5, Published: slot.Add(-time.Hour)})
	}
	news := &fakeNews{list: many}
	intents := newIntentStore()
	clock := &psirtClock{now: slot.Add(5 * time.Minute)}
	d := app.NewPSIRTDigest(newPSIRTStore(), intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).
		WithDailyMail(8, 0, time.UTC).WithNewCVEs(news)
	p, err := d.Run(ctx)
	if err != nil || p.DailyMail != 0 || len(intents.created) != 1 {
		t.Fatalf("run = %+v %v (%d intents)", p, err, len(intents.created))
	}
	if !news.from.Equal(slot.AddDate(0, 0, -1)) || !news.to.Equal(slot) {
		t.Fatalf("window = %v..%v", news.from, news.to)
	}
	s := intents.created[0].Snapshot
	if got := app.DecodePSIRTNewCVEs(s[app.SnapshotPSIRTDailyNew]); len(got) != app.PSIRTDailyNewLimit || got[0].CVE != "CVE-000" ||
		s[app.SnapshotPSIRTDailyNewMore] != "3" || s[app.SnapshotPSIRTDailyNewNote] != "" {
		t.Fatalf("snapshot = %v", s)
	}
	if app.DecodePSIRTNewCVEs("not json") != nil {
		t.Fatal("bad json read as CVEs")
	}

	// Next day: the read fails and no tie was sent, so no mail; with a tie the mail goes and the
	// part says why it is missing.
	clock.now = clock.now.AddDate(0, 0, 1)
	news.list, news.err = nil, errors.New("knowledge down")
	if _, err := d.Run(ctx); err != nil || len(intents.created) != 1 {
		t.Fatalf("failed read alone sent a mail: %v %d", err, len(intents.created))
	}
	ps := newPSIRTStore()
	n := notice("e1", "rel-1", "CVE-1", "match", "match")
	n.SentAt = clock.now.Add(-time.Hour)
	ps.rows = append(ps.rows, n)
	ps.sent[n.EventID] = "d"
	again := app.NewPSIRTDigest(ps, intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).
		WithDailyMail(8, 0, time.UTC).WithNewCVEs(news)
	if _, err := again.Run(ctx); err != nil || len(intents.created) != 2 {
		t.Fatalf("run = %v %d", err, len(intents.created))
	}
	s = intents.created[1].Snapshot
	if s[app.SnapshotPSIRTDailyNewNote] != "could not be read from Knowledge: knowledge down" || s[app.SnapshotPSIRTDailyNew] != "" {
		t.Fatalf("snapshot = %v", s)
	}
}

// A payload with an HTML body keeps the text for every reader that is not a mail.
func TestHTMLPayloadRoundTrip(t *testing.T) {
	p := app.BuildHTMLPayload("  a \n subject ", []byte("text\n"), []byte("<p>x</p>\n"))
	subject, text, html := app.SplitHTMLPayload(p)
	if subject != "a subject" || string(text) != "text\n" || string(html) != "<p>x</p>\n" {
		t.Fatalf("split = %q %q %q", subject, text, html)
	}
	if s, b := app.SplitPayload(p); s != "a subject" || string(b) != "text\n" {
		t.Fatalf("plain split = %q %q", s, b)
	}
	if string(app.BuildHTMLPayload("s", []byte("t"), nil)) != string(app.BuildPayload("s", []byte("t"))) {
		t.Fatal("no HTML must build the plain payload")
	}
	// A length the body cannot hold, or no number at all, reads the whole body as text.
	for _, bad := range []string{"Subject: s\nX-Themis-HTML-Bytes: 99\n\nshort", "Subject: s\nX-Themis-HTML-Bytes: x\n\nshort"} {
		if s, text, html := app.SplitHTMLPayload([]byte(bad)); s != "s" || string(text) != "short" || html != nil {
			t.Fatalf("%q = %q %q %q", bad, s, text, html)
		}
	}
}

// fakeNameOnly is the Knowledge read of new CVEs tied by a name only.
type fakeNameOnly struct {
	list     []app.PSIRTNameOnlyCVE
	err      error
	from, to time.Time
}

func (f *fakeNameOnly) NameOnlyCVEs(_ context.Context, from, to time.Time) ([]app.PSIRTNameOnlyCVE, error) {
	f.from, f.to = from, to
	return f.list, f.err
}

// The name-only part (owner's ask 2026-12-28): a day with no tie told and no untied CVE still
// sends the mail when new CVEs wait for a person; the list is capped and the count stays whole;
// a failed read says so and alone sends nothing.
func TestPSIRTDigest_DailyMailNameOnlyCVEs(t *testing.T) {
	ctx := context.Background()
	slot := time.Date(2026, 10, 3, 8, 0, 0, 0, time.UTC)
	var many []app.PSIRTNameOnlyCVE
	for i := 0; i < app.PSIRTDailyNameOnlyLimit+2; i++ {
		many = append(many, app.PSIRTNameOnlyCVE{CVE: fmt.Sprintf("CVE-%03d", i), Severity: "High", Score: 7.5, Published: slot.Add(-time.Hour), Components: "P1: alpha"})
	}
	named := &fakeNameOnly{list: many}
	intents := newIntentStore()
	clock := &psirtClock{now: slot.Add(5 * time.Minute)}
	d := app.NewPSIRTDigest(newPSIRTStore(), intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).
		WithDailyMail(8, 0, time.UTC).WithNameOnlyCVEs(named)
	if _, err := d.Run(ctx); err != nil || len(intents.created) != 1 {
		t.Fatalf("run = %v (%d intents)", err, len(intents.created))
	}
	if !named.from.Equal(slot.AddDate(0, 0, -1)) || !named.to.Equal(slot) {
		t.Fatalf("window = %v..%v", named.from, named.to)
	}
	s := intents.created[0].Snapshot
	if got := app.DecodePSIRTNameOnlyCVEs(s[app.SnapshotPSIRTDailyNameOnly]); len(got) != app.PSIRTDailyNameOnlyLimit || got[0].Components != "P1: alpha" ||
		s[app.SnapshotPSIRTDailyNameOnlyMore] != "2" || s[app.SnapshotPSIRTDailyNameOnlyNote] != "" {
		t.Fatalf("snapshot = %v", s)
	}
	if app.DecodePSIRTNameOnlyCVEs("not json") != nil {
		t.Fatal("bad json read as CVEs")
	}

	// Next day: under the cap there is no "more"; the day after, the read fails and nothing else
	// is new, so no mail.
	clock.now = clock.now.AddDate(0, 0, 1)
	named.list = many[:1]
	if _, err := d.Run(ctx); err != nil || len(intents.created) != 2 {
		t.Fatalf("run = %v (%d intents)", err, len(intents.created))
	}
	if s := intents.created[1].Snapshot; s[app.SnapshotPSIRTDailyNameOnlyMore] != "" || len(app.DecodePSIRTNameOnlyCVEs(s[app.SnapshotPSIRTDailyNameOnly])) != 1 {
		t.Fatalf("snapshot = %v", s)
	}
	clock.now = clock.now.AddDate(0, 0, 1)
	named.list, named.err = nil, errors.New("knowledge down")
	if _, err := d.Run(ctx); err != nil || len(intents.created) != 2 {
		t.Fatalf("failed read alone sent a mail: %v %d", err, len(intents.created))
	}

	// With a tie told the mail goes, and the part says why it is missing.
	ps := newPSIRTStore()
	n := notice("e1", "rel-1", "CVE-1", "match", "match")
	n.SentAt = clock.now.Add(-time.Hour)
	ps.rows = append(ps.rows, n)
	ps.sent[n.EventID] = "d"
	again := app.NewPSIRTDigest(ps, intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).
		WithDailyMail(8, 0, time.UTC).WithNameOnlyCVEs(named)
	if _, err := again.Run(ctx); err != nil || len(intents.created) != 3 {
		t.Fatalf("run = %v %d", err, len(intents.created))
	}
	if s := intents.created[2].Snapshot; s[app.SnapshotPSIRTDailyNameOnlyNote] != "could not be read from Knowledge: knowledge down" || s[app.SnapshotPSIRTDailyNameOnly] != "" {
		t.Fatalf("snapshot = %v", s)
	}
}

// A tie told twice in one day, first by its confirmed name and then by the engine's match, is one
// row and one change; a name the engine has not judged, another version, another release and one
// an admin sent again all stay.
func TestPSIRTNameOnlyRowGoesWhenTheEngineJudged(t *testing.T) {
	tie := func(id, release, cve, state, version string) app.PSIRTNotice {
		key := state
		if state == "candidate" {
			key = "candidate:3"
		}
		n := notice(id, release, cve, state, key)
		n.Evidence = "pkg:generic/ffmpeg@" + version + " tied"
		n.SentAt, n.ReleaseLabel = time.Date(2026, 10, 3, 1, 0, 0, 0, time.UTC), release
		return n
	}
	again := tie("e7", "rel-2", "CVE-2026-1", "candidate", "3.4.14")
	again.Reannounced = true
	back := tie("e8", "rel-1", "CVE-2026-3", "candidate", "3.4.14") // tied by name again after the match
	back.OccurredAt = back.OccurredAt.Add(time.Hour)
	ps := newPSIRTStore()
	for _, n := range []app.PSIRTNotice{
		tie("e1", "rel-1", "CVE-2026-1", "candidate", "3.4.14"), tie("e2", "rel-1", "CVE-2026-1", "match", "3.4.14"),
		tie("e3", "rel-1", "CVE-2026-2", "candidate", "3.4.14"), tie("e4", "rel-1", "CVE-2026-1", "candidate", "4.0"),
		tie("e5", "rel-2", "CVE-2026-2", "match", "3.4.14"), tie("e6", "rel-2", "CVE-2026-1", "match", "3.4.14"), again,
		tie("e9", "rel-1", "CVE-2026-3", "match", "3.4.14"), back,
	} {
		ps.rows = append(ps.rows, n)
		ps.sent[n.EventID] = "d"
	}
	intents := newIntentStore()
	clock := &psirtClock{now: time.Date(2026, 10, 3, 8, 5, 0, 0, time.UTC)}
	d := app.NewPSIRTDigest(ps, intentSvc(intents, app.DeliveryIntentConfig{}), flakyIdentity{}, &intentIDs{}, clock, 0).WithDailyMail(8, 0, time.UTC)
	if _, err := d.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	snap := intents.created[0].Snapshot
	got := app.DecodePSIRTTables(snap[app.SnapshotPSIRTDailyTable])
	want := [][]app.PSIRTTableRow{
		{
			{CVE: "CVE-2026-1, CVE-2026-3", Components: "ffmpeg", Version: "3.4.14", Verdict: "affected"},
			{CVE: "CVE-2026-1", Components: "ffmpeg", Version: "4.0", Verdict: "tied by name, not judged"},
			{CVE: "CVE-2026-2, CVE-2026-3", Components: "ffmpeg", Version: "3.4.14", Verdict: "tied by name, not judged"},
		},
		{
			{CVE: "CVE-2026-1, CVE-2026-2", Components: "ffmpeg", Version: "3.4.14", Verdict: "affected"},
			{CVE: "CVE-2026-1", Components: "ffmpeg", Version: "3.4.14", Verdict: "tied by name, not judged; sent again"},
		},
	}
	if len(got) != 2 || got[0].Changes != 5 || got[1].Changes != 3 || snap[app.SnapshotPSIRTCount] != "8" ||
		fmt.Sprint(got[0].Rows) != fmt.Sprint(want[0]) || fmt.Sprint(got[1].Rows) != fmt.Sprint(want[1]) {
		t.Fatalf("count %s, tables = %+v", snap[app.SnapshotPSIRTCount], got)
	}
}
