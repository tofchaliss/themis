package domain_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/domain"
)

// An alias statement is recorded in the ladder's own spelling, with who, when and why; a
// statement that could never take effect, or that says no reason, is refused.
func TestNewAliasStatement(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.FixedZone("x", 3600))
	a, err := domain.NewAliasStatement(" N/A ", "HTTP_Server", "pkg:rpm/distro/httpd@2.4.57?arch=x86_64", " Confirmed ", " same product ", " key:k1 ", at)
	if err != nil {
		t.Fatal(err)
	}
	want := domain.AliasPair{SourceName: "http-server", ComponentIdentity: "rpm/distro/httpd"}
	if a.Pair != want || a.State != domain.AliasConfirmed || a.Reason != "same product" || a.ActorID != "key:k1" || !a.SetAt.Equal(at) || a.SetAt.Location() != time.UTC {
		t.Errorf("statement = %+v", a)
	}
	if !a.InForce() {
		t.Error("a new statement is in force")
	}
	byName, err := domain.NewAliasStatement("Apache", "http_server", " Name:HTTPD ", "rejected", "not ours", "key:k1", at)
	if err != nil || byName.Pair != (domain.AliasPair{SourceVendor: "apache", SourceName: "http-server", ComponentIdentity: "name:httpd"}) {
		t.Errorf("identity by name = %+v, %v", byName, err)
	}
	for name, in := range map[string][6]string{
		"unknown state":  {"", "http_server", "name:httpd", "maybe", "why", "key:k1"},
		"short name":     {"", "ab", "name:httpd", "confirmed", "why", "key:k1"},
		"n/a name":       {"", "n/a", "name:httpd", "confirmed", "why", "key:k1"},
		"no identity":    {"", "http_server", " ", "confirmed", "why", "key:k1"},
		"no reason":      {"", "http_server", "name:httpd", "rejected", " ", "key:k1"},
		"no actor":       {"", "http_server", "name:httpd", "rejected", "why", ""},
		"nothing at all": {},
	} {
		if _, err := domain.NewAliasStatement(in[0], in[1], in[2], in[3], in[4], in[5], at); !errors.Is(err, domain.ErrAliasInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// Only a statement in force counts, and a pair nobody spoke about has no state.
func TestAliasBook(t *testing.T) {
	ended := alias(t, "apache", "http_server", "name:httpd", domain.AliasRejected)
	ended.EndedAt, ended.EndedBy, ended.EndCause = t0, "key:k2", domain.AliasEndSuperseded
	now := alias(t, "apache", "http_server", "name:httpd", domain.AliasConfirmed)
	book := domain.NewAliasBook([]domain.Alias{ended, now})
	if got := book.State(now.Pair); got != domain.AliasConfirmed {
		t.Errorf("state in force = %q", got)
	}
	if got := book.State(domain.AliasPair{SourceName: "other", ComponentIdentity: "name:x"}); got != "" {
		t.Errorf("state of an unknown pair = %q", got)
	}
	if ended.InForce() {
		t.Error("an ended statement is not in force")
	}
}

func assoc(id int64, cve, release, key string, rung int) domain.Association {
	return domain.Association{
		ID: id, Key: domain.AssociationKey{CVE: cve, ReleaseID: release, ComponentKey: key},
		ComponentName: "c", ComponentIdentity: "name:c", ProductID: "p1", ProductName: "P1",
		Evidence:          domain.Evidence{Rung: rung, MatchedOn: "c", Field: domain.FieldName, SourceName: "c"},
		FirstAssociatedAt: t0, RungSince: t0,
	}
}

func want(a domain.Association) domain.DesiredAssociation {
	return domain.DesiredAssociation{
		Key: a.Key, ComponentName: a.ComponentName, ComponentPURL: a.ComponentPURL, ComponentIdentity: a.ComponentIdentity,
		ProductID: a.ProductID, ProductName: a.ProductName, Evidence: a.Evidence,
	}
}

func set(ids ...string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, id := range ids {
		out[id] = struct{}{}
	}
	return out
}

// A pass creates what is new, keeps the id of what it knows, records a change of rung, and
// retires only where it really looked. Nothing is deleted.
func TestPlanAssociations(t *testing.T) {
	now := t0.Add(48 * time.Hour)
	same := assoc(1, "CVE-2026-0001", "r1", "name:a", domain.RungName)
	raised := assoc(2, "CVE-2026-0001", "r1", "name:b", domain.RungName)
	gone := assoc(3, "CVE-2026-0001", "r1", "name:c", domain.RungName)
	rejected := assoc(4, "CVE-2026-0001", "r1", "name:d", domain.RungName)
	unread := assoc(5, "CVE-2026-0001", "r2", "name:e", domain.RungName)
	lost := assoc(6, "CVE-2026-0001", "r9", "name:f", domain.RungName)
	back := assoc(7, "CVE-2026-0002", "r1", "name:g", domain.RungName)
	back.RetiredAt, back.RetireCause = t0.Add(time.Hour), domain.RetireNoLongerTied
	stillRetired := assoc(8, "CVE-2026-0002", "r1", "name:h", domain.RungName)
	stillRetired.RetiredAt, stillRetired.RetireCause = t0.Add(time.Hour), domain.RetireNoLongerTied
	renamed := assoc(9, "CVE-2026-0003", "r1", "name:i", domain.RungName)

	raisedTo := want(raised)
	raisedTo.Evidence = domain.Evidence{Rung: domain.RungMatch, MatchedOn: domain.MatchedOnEngine, Field: domain.FieldEngine}
	renamedTo := want(renamed)
	renamedTo.ProductName = "P1 renamed"
	fresh := want(assoc(0, "CVE-2026-0004", "r1", "name:j", domain.RungIdentity))

	scope := domain.AssociationScope{
		Checked:      set("r1"),
		Estate:       set("r1", "r2"),
		RejectedOnly: map[domain.AssociationKey]struct{}{rejected.Key: {}},
	}
	existing := []domain.Association{same, raised, gone, rejected, unread, lost, back, stillRetired, renamed}
	desired := []domain.DesiredAssociation{want(same), raisedTo, want(back), renamedTo, fresh, fresh}
	changes := domain.PlanAssociations(existing, desired, scope, now.In(time.FixedZone("x", 3600)))

	got := map[string]domain.AssociationChange{}
	var order []string
	for _, c := range changes {
		k := c.Association.Key.CVE + "/" + c.Association.Key.ReleaseID + "/" + c.Association.Key.ComponentKey
		got[k] = c
		order = append(order, k)
	}
	if fmt.Sprint(order) != "[CVE-2026-0001/r1/name:b CVE-2026-0001/r1/name:c CVE-2026-0001/r1/name:d CVE-2026-0001/r9/name:f CVE-2026-0002/r1/name:g CVE-2026-0003/r1/name:i CVE-2026-0004/r1/name:j]" {
		t.Fatalf("changes in key order = %v", order)
	}
	if c := got["CVE-2026-0001/r1/name:b"]; c.Kind != domain.ChangeUpdate || c.Association.ID != 2 || c.Association.Evidence.Rung != domain.RungMatch ||
		c.Association.PreviousRung != domain.RungName || !c.Association.RungSince.Equal(now) || !c.Association.FirstAssociatedAt.Equal(t0) {
		t.Errorf("raised = %+v", c)
	}
	if c := got["CVE-2026-0001/r1/name:c"]; c.Kind != domain.ChangeRetire || c.Association.RetireCause != domain.RetireNoLongerTied || !c.Association.RetiredAt.Equal(now) || c.Association.ID != 3 {
		t.Errorf("gone = %+v", c)
	}
	if c := got["CVE-2026-0001/r1/name:d"]; c.Kind != domain.ChangeRetire || c.Association.RetireCause != domain.RetireAliasRejected {
		t.Errorf("rejected = %+v", c)
	}
	if c := got["CVE-2026-0001/r9/name:f"]; c.Kind != domain.ChangeRetire || c.Association.RetireCause != domain.RetireReleaseGone {
		t.Errorf("release gone = %+v", c)
	}
	if c := got["CVE-2026-0002/r1/name:g"]; c.Kind != domain.ChangeUpdate || c.Association.ID != 7 || !c.Association.Active() || c.Association.RetireCause != "" ||
		c.Association.PreviousRung != 0 || !c.Association.RungSince.Equal(t0) {
		t.Errorf("reactivated = %+v", c)
	}
	if c := got["CVE-2026-0003/r1/name:i"]; c.Kind != domain.ChangeUpdate || c.Association.ProductName != "P1 renamed" || c.Association.PreviousRung != 0 {
		t.Errorf("renamed product = %+v", c)
	}
	if c := got["CVE-2026-0004/r1/name:j"]; c.Kind != domain.ChangeCreate || c.Association.ID != 0 || !c.Association.FirstAssociatedAt.Equal(now) ||
		!c.Association.RungSince.Equal(now) || c.Association.FirstAssociatedAt.Location() != time.UTC {
		t.Errorf("created = %+v", c)
	}

	// A pass that did not read the estate (an alias change, from the inventory kept in memory)
	// never calls a release gone.
	noEstate := domain.PlanAssociations([]domain.Association{lost, unread}, nil, domain.AssociationScope{Checked: set("r2")}, now)
	if len(noEstate) != 1 || noEstate[0].Association.ID != 5 || noEstate[0].Association.RetireCause != domain.RetireNoLongerTied {
		t.Errorf("without the estate = %+v", noEstate)
	}
}

// A statement's package identities are part of its content, between "modified" and
// "published" in the canonical bytes, and a statement that states none keeps the bytes it had
// before the field existed (so no stored record is re-digested by it).
func TestSourceStatement_Packages(t *testing.T) {
	st, err := domain.NewSourceStatement(domain.SourceStatement{
		Source: "cveorg", SourceID: "CVE-2026-0001", CVEs: []string{"CVE-2026-0001"},
		Modified: domain.CanonicalTime("2026-11-20T00:00:00Z"), Published: domain.CanonicalTime("2026-11-19T00:00:00Z"),
		Packages: []string{"pypi/b", "npm/a", "npm/a", ""},
	})
	if err != nil {
		t.Fatal(err)
	}
	const wantBytes = `{"cves":["CVE-2026-0001"],"modified":"2026-11-20T00:00:00Z","packages":["npm/a","pypi/b"],"published":"2026-11-19T00:00:00Z","source":"cveorg","source_id":"CVE-2026-0001","status":"published"}`
	if got := string(st.Canonical()); got != wantBytes {
		t.Errorf("canonical = %s", got)
	}
	back, err := domain.ParseSourceStatement(st.Canonical())
	if err != nil || fmt.Sprint(back.Packages) != "[npm/a pypi/b]" || back.Digest() != st.Digest() {
		t.Errorf("read back = %+v, %v", back, err)
	}
	st.Packages = nil
	if got := string(st.Canonical()); got != `{"cves":["CVE-2026-0001"],"modified":"2026-11-20T00:00:00Z","published":"2026-11-19T00:00:00Z","source":"cveorg","source_id":"CVE-2026-0001","status":"published"}` {
		t.Errorf("canonical without packages = %s", got)
	}
}
