package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// EDR-PSIRT-02 D6: a statement is recorded in normal form against the actor the edge resolved,
// a later one ends the one in force, and an invalid one records nothing.
func TestAlias_SetAndList(t *testing.T) {
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	ctx := context.Background()
	store := &candStore{}
	clock := &movingClock{now: now}
	svc := app.NewAliasService(store, clock).WithTies(nil)

	in := app.AliasInput{SourceVendor: " OpenSSL ", SourceName: "OpenSSL", ComponentIdentity: "pkg:rpm/distro/openssl-libs@3.0.7", State: "confirmed", Reason: " the same code "}
	res, err := svc.Set(ctx, in, "key:k1")
	if err != nil {
		t.Fatal(err)
	}
	a := res.Alias
	if a.ID == 0 || a.Pair != (domain.AliasPair{SourceVendor: "openssl", SourceName: "openssl", ComponentIdentity: "rpm/distro/openssl-libs"}) ||
		a.State != domain.AliasConfirmed || a.ActorID != "key:k1" || a.Reason != "the same code" || !a.SetAt.Equal(now) {
		t.Errorf("recorded = %+v", a)
	}
	// Nothing ties on this node: the statement is on record and the next pass applies it.
	if res.Applied {
		t.Error("applied without a matching")
	}

	clock.now = now.Add(time.Hour)
	in.State, in.Reason = "rejected", "another fork"
	if _, err := svc.Set(ctx, in, "key:k2"); err != nil {
		t.Fatal(err)
	}
	inForce, err := svc.List(ctx, false)
	if err != nil || len(inForce) != 1 || inForce[0].State != domain.AliasRejected {
		t.Errorf("in force = %+v, %v", inForce, err)
	}
	all, err := svc.List(ctx, true)
	if err != nil || len(all) != 2 || all[0].InForce() || all[0].EndedBy != "key:k2" || all[0].EndCause != domain.AliasEndSuperseded {
		t.Errorf("history = %+v, %v", all, err)
	}

	for name, bad := range map[string]app.AliasInput{
		"no reason":     {SourceName: "openssl", ComponentIdentity: "name:openssl", State: "confirmed"},
		"no such state": {SourceName: "openssl", ComponentIdentity: "name:openssl", State: "maybe", Reason: "x"},
	} {
		if _, err := svc.Set(ctx, bad, "key:k1"); !errors.Is(err, domain.ErrAliasInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(store.aliases) != 2 {
		t.Errorf("an invalid statement was recorded: %d rows", len(store.aliases))
	}

	store.failOn = "set"
	if _, err := svc.Set(ctx, in, "key:k1"); !errors.Is(err, errCandStore) {
		t.Errorf("store down = %v", err)
	}
	store.failOn = "list"
	if _, err := svc.List(ctx, false); !errors.Is(err, errCandStore) {
		t.Errorf("list with the store down = %v", err)
	}
}

// A statement takes effect on the stored ties at once when the matching has walked the estate;
// before that, or when the re-tie fails, it is on record and the next pass applies it.
func TestAlias_SetAppliesToTheStoredTies(t *testing.T) {
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	ctx := context.Background()
	matching, store, _, _, _ := candidateFixture(now)
	svc := app.NewAliasService(store, &movingClock{now: now}).WithTies(matching)
	in := app.AliasInput{SourceVendor: "openssl", SourceName: "openssl", ComponentIdentity: "name:openssl-libs", State: "confirmed", Reason: "checked the build"}

	res, err := svc.Set(ctx, in, "dev:unauthenticated")
	if err != nil || res.Applied {
		t.Fatalf("before the first pass: %+v, %v", res, err)
	}
	if _, err := matching.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	// The pass already read the statement.
	sameLines(t, "after the pass", store.ties()[:2], []string{"CVE-2026-1 r1 name:openssl-libs 3", "CVE-2026-1 r2 name:openssl-libs 3"})

	in.State, in.Reason = "rejected", "not the same code"
	res, err = svc.Set(ctx, in, "dev:unauthenticated")
	if err != nil || !res.Applied {
		t.Fatalf("after a pass: %+v, %v", res, err)
	}
	sameLines(t, "rejected", store.ties()[:2], []string{
		"CVE-2026-1 r1 name:openssl-libs 3 retired:alias_rejected",
		"CVE-2026-1 r2 name:openssl-libs 3 retired:alias_rejected",
	})
	// The statement wakes the loop once, however often it was made: the engine is asked about
	// the ties it raised without waiting out the period.
	select {
	case <-matching.NudgeC():
	default:
		t.Error("an alias statement did not nudge the loop")
	}
	select {
	case <-matching.NudgeC():
		t.Error("a burst of nudges is one pass")
	default:
	}

	// The re-tie fails: the statement is still recorded and returned.
	store.failOn = "apply"
	in.State = "proposed"
	res, err = svc.Set(ctx, in, "dev:unauthenticated")
	if err != nil || res.Applied || res.Alias.State != domain.AliasProposed {
		t.Errorf("re-tie down: %+v, %v", res, err)
	}
}
