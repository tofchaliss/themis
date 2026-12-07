package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

func TestAssociationStateKey(t *testing.T) {
	for rung, want := range map[int]string{1: "match", 2: "candidate:2", 3: "candidate:3", 4: "candidate:4", 0: "", 5: ""} {
		if got := domain.AssociationStateKey(rung); got != want {
			t.Errorf("AssociationStateKey(%d) = %q, want %q", rung, got, want)
		}
	}
	if got := domain.VerdictStateKey(domain.VersionAffected, 3); got != "verdict:affected@3" {
		t.Errorf("VerdictStateKey = %q", got)
	}
}

func TestAnnouncesAssociationState(t *testing.T) {
	for key, want := range map[string]bool{"match": true, "candidate:3": true, "candidate:2": false, "candidate:4": false, "": false} {
		if got := domain.AnnouncesAssociationState(key); got != want {
			t.Errorf("AnnouncesAssociationState(%q) = %t, want %t", key, got, want)
		}
	}
}

func TestVerdictEscalates(t *testing.T) {
	a, na, ct, u := domain.VersionAffected, domain.VersionNotAffected, domain.VersionCannotTell, domain.VersionUnknown
	cases := []struct {
		prev, next domain.VersionStatus
		want       bool
	}{
		{ct, a, true}, {na, a, true}, {u, a, true}, {a, a, false},
		{na, ct, true},
		{a, na, false}, {a, ct, false}, {ct, na, false}, {u, ct, false}, {ct, ct, false},
	}
	for _, c := range cases {
		if got := domain.VerdictEscalates(c.prev, c.next); got != c.want {
			t.Errorf("VerdictEscalates(%s, %s) = %t, want %t", c.prev, c.next, got, c.want)
		}
	}
}

func TestNewAssociationAnnounced(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.FixedZone("x", 3600))
	first := at.Add(-time.Hour)
	match := domain.Association{
		ID: 7, Key: domain.AssociationKey{CVE: "CVE-2026-0001", ReleaseID: "rel-a", ComponentKey: "pkg:rpm/acme/lib@1"},
		ComponentPURL: "pkg:rpm/acme/lib@1", Evidence: domain.Evidence{Rung: domain.RungMatch}, PreviousRung: 3, FirstAssociatedAt: first,
	}
	ev := domain.NewAssociationAnnounced(match, "fl-1", "match", domain.VersionAffected, "", at)
	if ev.AssociationState != "match" || ev.VersionStatus != "affected" || ev.Rung != 1 || ev.PreviousRung != 3 ||
		ev.Evidence != "pkg:rpm/acme/lib@1 matched by the engine" || !ev.OccurredAt.Equal(at) || ev.OccurredAt.Location() != time.UTC ||
		ev.FaultlineID != "fl-1" || ev.AssociationID != 7 || !ev.FirstAssociated.Equal(first) {
		t.Fatalf("match event = %+v", ev)
	}
	if ev := domain.NewAssociationAnnounced(match, "", "match", "", "", at); ev.VersionStatus != "unknown" {
		t.Errorf("a match with no word reads unknown, got %q", ev.VersionStatus)
	}

	cand := domain.Association{ID: 8, ComponentName: "lib", Evidence: domain.Evidence{Rung: domain.RungAlias, SourceVendor: "acme", SourceName: "lib"}}
	ev = domain.NewAssociationAnnounced(cand, "", "candidate:3", domain.VersionAffected, "", at)
	if ev.AssociationState != "candidate" || ev.VersionStatus != "unknown" || ev.Evidence != "lib tied on rung 3 by acme:lib" {
		t.Fatalf("candidate event = %+v", ev)
	}
	cand.Evidence = domain.Evidence{Rung: domain.RungName, SourceName: "lib"}
	if ev := domain.NewAssociationAnnounced(cand, "", "candidate:4", "", "", at); ev.Evidence != "lib tied on rung 4 by lib" {
		t.Errorf("a source with no vendor: %q", ev.Evidence)
	}
	cand.Evidence = domain.Evidence{Rung: domain.RungIdentity}
	if ev := domain.NewAssociationAnnounced(cand, "", "candidate:2", "", "", at); ev.Evidence != "lib tied on rung 2" {
		t.Errorf("no source: %q", ev.Evidence)
	}
}

func TestNewReannounceRequest(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.FixedZone("x", 3600))
	r, err := domain.NewReannounceRequest(7, " key:abc ", " the exposure changed ", at)
	if err != nil || r.AssociationID != 7 || r.ActorID != "key:abc" || r.Reason != "the exposure changed" || r.At.Location() != time.UTC {
		t.Fatalf("request = %+v, %v", r, err)
	}
	for _, c := range []struct {
		id            int64
		actor, reason string
	}{{0, "a", "r"}, {7, " ", "r"}, {7, "a", "  "}} {
		if _, err := domain.NewReannounceRequest(c.id, c.actor, c.reason, at); !errors.Is(err, domain.ErrReannounceInvalid) {
			t.Errorf("NewReannounceRequest(%d, %q, %q) = %v, want ErrReannounceInvalid", c.id, c.actor, c.reason, err)
		}
	}
}
