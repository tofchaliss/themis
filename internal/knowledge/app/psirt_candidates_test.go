package app_test

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// candStore is Knowledge's own store as the matching and the alias list see it, in memory. It
// keeps ids the way the real one does: given once, never changed.
type candStore struct {
	lines   []app.IndexLineNames
	engine  []app.EngineTie
	aliases []domain.Alias
	rows    []domain.Association
	nextID  int64
	// failOn names the one call that fails: "names", "aliases", "engine", "associations",
	// "apply", "set" or "list".
	failOn  string
	applied int
}

var errCandStore = errors.New("store down")

func (s *candStore) fail(call string) error {
	if s.failOn == call {
		return errCandStore
	}
	return nil
}

func (s *candStore) IndexNames(context.Context) ([]app.IndexLineNames, error) {
	return s.lines, s.fail("names")
}

func (s *candStore) IndexEngineTies(context.Context) ([]app.EngineTie, error) {
	return s.engine, s.fail("engine")
}

func (s *candStore) AliasesInForce(context.Context) ([]domain.Alias, error) {
	var out []domain.Alias
	for _, a := range s.aliases {
		if a.InForce() {
			out = append(out, a)
		}
	}
	return out, s.fail("aliases")
}

func (s *candStore) Associations(context.Context) ([]domain.Association, error) {
	return append([]domain.Association(nil), s.rows...), s.fail("associations")
}

func (s *candStore) ApplyAssociationChanges(_ context.Context, changes []domain.AssociationChange) error {
	if err := s.fail("apply"); err != nil {
		return err
	}
	s.applied++
	for _, c := range changes {
		if c.Kind == domain.ChangeCreate {
			s.nextID++
			c.Association.ID = s.nextID
			s.rows = append(s.rows, c.Association)
			continue
		}
		for i := range s.rows {
			if s.rows[i].ID == c.Association.ID {
				s.rows[i] = c.Association
			}
		}
	}
	return nil
}

func (s *candStore) SetAlias(_ context.Context, a domain.Alias) (domain.Alias, error) {
	if err := s.fail("set"); err != nil {
		return domain.Alias{}, err
	}
	for i := range s.aliases {
		if s.aliases[i].Pair == a.Pair && s.aliases[i].InForce() {
			s.aliases[i].EndedAt, s.aliases[i].EndedBy, s.aliases[i].EndCause = a.SetAt, a.ActorID, domain.AliasEndSuperseded
		}
	}
	a.ID = int64(len(s.aliases) + 1)
	s.aliases = append(s.aliases, a)
	return a, nil
}

func (s *candStore) Aliases(_ context.Context, includeEnded bool) ([]domain.Alias, error) {
	var out []domain.Alias
	for _, a := range s.aliases {
		if includeEnded || a.InForce() {
			out = append(out, a)
		}
	}
	return out, s.fail("list")
}

// ties lists the store's rows as "cve release component rung[ retired:cause]", sorted.
func (s *candStore) ties() []string {
	var out []string
	for _, a := range s.rows {
		line := fmt.Sprintf("%s %s %s %d", a.Key.CVE, a.Key.ReleaseID, a.Key.ComponentKey, a.Evidence.Rung)
		if !a.Active() {
			line += " retired:" + a.RetireCause
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

func sameLines(t *testing.T, what string, got, want []string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s:\n got  %v\n want %v", what, got, want)
	}
}

const netPURL = "pkg:golang/example.org/x/net@v0.1.0"

// candidateFixture is the estate of psirtEstateFixture with an index that names three CVEs and
// an engine that matched one of them.
func candidateFixture(now time.Time) (*app.CandidateService, *candStore, *psirtEstate, *psirtSBOMs, *psirtInventory) {
	estate, sboms, inv := psirtEstateFixture()
	store := &candStore{
		lines: []app.IndexLineNames{
			{CVE: "CVE-2026-1", Affected: []string{"openssl:openssl"}},
			{CVE: "CVE-2026-2", Packages: []string{"golang/example.org/x/net"}},
			{CVE: "CVE-2026-3", Affected: []string{"xmlsoft:libxml2"}},
		},
		engine: []app.EngineTie{
			{CVE: "CVE-2026-3", ReleaseID: "r2", ComponentName: "libxml2"},
			{CVE: "CVE-2026-3", ReleaseID: "r4", ComponentName: "zlib", ComponentPURL: "pkg:rpm/distro/zlib@1.2"},
			{CVE: "CVE-2026-3", ReleaseID: "gone", ComponentName: "libxml2"},
		},
	}
	sbomsP, invP := &sboms, &inv
	return app.NewCandidateService(estate, sbomsP, invP, store, &movingClock{now: now}), store, estate, sbomsP, invP
}

// EDR-PSIRT-02 I7, owner choice of 2026-12-07: the names of a record that only names a CVE (a
// vendor advisory) are tied while the CVE is new, and not for an old CVE, whose own names still
// tie. When the CVE grows old the tie is retired like any tie that is no longer wanted.
func TestCandidates_AdvisoryNamesTieOnlyNewCVEs(t *testing.T) {
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	svc, store, _, _, _ := candidateFixture(now)
	advisory := []string{"vendor-a:openssl-libs"}
	store.engine = nil
	store.lines = []app.IndexLineNames{
		{CVE: "CVE-2026-10", NamedAffected: advisory},                                                             // no own record yet
		{CVE: "CVE-2026-11", NamedAffected: advisory, HasOwnRecord: true, OwnPublished: now.Add(-48 * time.Hour)}, // new
		{CVE: "CVE-2025-12", NamedAffected: advisory, HasOwnRecord: true, OwnPublished: now.AddDate(-1, 0, 0)},    // old
		{CVE: "CVE-2025-13", NamedAffected: advisory, HasOwnRecord: true},                                         // own record, no date
		{CVE: "CVE-2025-14", Affected: []string{"xmlsoft:libxml2"}, NamedAffected: advisory, NamedPackages: []string{"golang/example.org/x/net"},
			HasOwnRecord: true, OwnPublished: now.AddDate(-1, 0, 0)}, // old: its own names tie, the advisory's do not
		{CVE: "CVE-2026-15", NamedPackages: []string{"golang/example.org/x/net"}}, // a naming record's package identity, new
	}
	ctx := context.Background()
	if _, err := svc.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	sameLines(t, "advisory names", store.ties(), []string{
		"CVE-2025-14 r2 name:libxml2 4",
		"CVE-2026-10 r1 name:openssl-libs 4",
		"CVE-2026-10 r2 name:openssl-libs 4",
		"CVE-2026-11 r1 name:openssl-libs 4",
		"CVE-2026-11 r2 name:openssl-libs 4",
		"CVE-2026-15 r3 " + netPURL + " 2",
	})
	// The lines a pass was given are not changed by it.
	if l := store.lines[4]; len(l.Affected) != 1 || len(l.Packages) != 0 {
		t.Errorf("the pass changed a line: %+v", l)
	}

	// The CVE's own record arrives and says the CVE is old: the advisory's tie is retired.
	store.lines[0].HasOwnRecord, store.lines[0].OwnPublished = true, now.AddDate(-2, 0, 0)
	rep, err := svc.RunOnce(ctx)
	if err != nil || rep.Retired != 2 {
		t.Fatalf("second pass: %+v, %v", rep, err)
	}
	sameLines(t, "after the own record", store.ties(), []string{
		"CVE-2025-14 r2 name:libxml2 4",
		"CVE-2026-10 r1 name:openssl-libs 4 retired:no_longer_tied",
		"CVE-2026-10 r2 name:openssl-libs 4 retired:no_longer_tied",
		"CVE-2026-11 r1 name:openssl-libs 4",
		"CVE-2026-11 r2 name:openssl-libs 4",
		"CVE-2026-15 r3 " + netPURL + " 2",
	})
}

// EDR-PSIRT-02 I3: a pass walks the estate, ties the index to its components on the ladder and
// stores each tie. The engine's own match is rung 1, also for a release the pass could not
// read; a release the estate does not have ties nothing; a release with no SBOM is reported as
// not checked and never as "nothing found".
func TestCandidates_PassStoresTheTies(t *testing.T) {
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	svc, store, _, _, _ := candidateFixture(now)
	ctx := context.Background()

	rep, err := svc.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep != (app.CandidatePassReport{Releases: 4, Checked: 3, NotChecked: 1, Components: 4, Lines: 3, Ties: 5, Created: 5}) {
		t.Errorf("report = %+v", rep)
	}
	sameLines(t, "first pass", store.ties(), []string{
		"CVE-2026-1 r1 name:openssl-libs 4",
		"CVE-2026-1 r2 name:openssl-libs 4",
		"CVE-2026-2 r3 " + netPURL + " 2",
		"CVE-2026-3 r2 name:libxml2 1",
		"CVE-2026-3 r4 pkg:rpm/distro/zlib@1.2 1",
	})
	for _, a := range store.rows {
		if a.ProductID == "" || a.ProductName == "" || !a.FirstAssociatedAt.Equal(now) || a.ComponentIdentity == "" {
			t.Errorf("a tie without its product, its identity or its time: %+v", a)
		}
	}
	st := svc.Status()
	if !st.LastSuccessAt.Equal(now) || st.LastError != "" || st.Releases != 4 || st.Checked != 3 ||
		fmt.Sprintf("%+v", st.NotChecked) != "[{ReleaseID:r4 ProductID:p2 ProductName:product-b Reason:no_sbom}]" {
		t.Errorf("status = %+v", st)
	}
	// The status is a copy: a reader cannot change what the service keeps.
	st.NotChecked[0].Reason = "changed"
	if svc.Status().NotChecked[0].Reason != app.NotCheckedNoSBOM {
		t.Error("Status handed out its own slice")
	}

	// A second pass over the same world changes nothing, and gives no tie a second row.
	rep, err = svc.RunOnce(ctx)
	if err != nil || rep.Created+rep.Changed+rep.Retired != 0 || rep.Ties != 5 || len(store.rows) != 5 {
		t.Errorf("second pass: %+v, %v, rows %d", rep, err, len(store.rows))
	}
}

// What a later pass does to a stored tie: the rung follows the evidence, a tie nothing supports
// any more is retired where the pass looked, and a tie that comes back is the same row again.
func TestCandidates_LaterPassesMoveRetireAndReactivate(t *testing.T) {
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	svc, store, estate, sboms, _ := candidateFixture(now)
	ctx := context.Background()
	if _, err := svc.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	idOf := map[string]int64{}
	for _, a := range store.rows {
		idOf[a.Key.CVE+" "+a.Key.ReleaseID] = a.ID
	}

	// The engine lets go of r2's libxml2 (the name still ties it) and of r4's zlib (r4 was not
	// read, so its tie stays); the index no longer names CVE-2026-1.
	store.engine = nil
	store.lines = store.lines[1:]
	rep, err := svc.RunOnce(ctx)
	if err != nil || rep.Changed != 1 || rep.Retired != 2 || rep.Created != 0 || rep.Ties != 3 {
		t.Fatalf("pass 2: %+v, %v", rep, err)
	}
	sameLines(t, "pass 2", store.ties(), []string{
		"CVE-2026-1 r1 name:openssl-libs 4 retired:no_longer_tied",
		"CVE-2026-1 r2 name:openssl-libs 4 retired:no_longer_tied",
		"CVE-2026-2 r3 " + netPURL + " 2",
		"CVE-2026-3 r2 name:libxml2 4",
		"CVE-2026-3 r4 pkg:rpm/distro/zlib@1.2 1",
	})

	// The index names CVE-2026-1 again while r1 cannot be read: r2's tie is in force again under
	// its own id, r1's retired tie stays as it is.
	store.lines = append(store.lines, app.IndexLineNames{CVE: "CVE-2026-1", Affected: []string{"openssl:openssl"}})
	sboms.errFor = map[string]error{"r1": errors.New("evidence 503")}
	rep, err = svc.RunOnce(ctx)
	if err != nil || rep.Changed != 1 || rep.Retired != 0 || rep.Created != 0 || rep.Ties != 4 || rep.NotChecked != 2 {
		t.Fatalf("pass 3: %+v, %v", rep, err)
	}
	for _, a := range store.rows {
		if a.ID != idOf[a.Key.CVE+" "+a.Key.ReleaseID] {
			t.Errorf("a tie changed its id: %+v", a)
		}
	}
	if got := fmt.Sprintf("%+v", svc.Status().NotChecked); got != "[{ReleaseID:r1 ProductID:p1 ProductName:product-a Reason:inventory_unreadable} {ReleaseID:r4 ProductID:p2 ProductName:product-b Reason:no_sbom}]" {
		t.Errorf("not checked = %s", got)
	}

	// The estate loses r3 and r4: their ties are retired because the release is gone, also the
	// one of a release that was never read.
	delete(estate.releases, "r3")
	delete(estate.releases, "r4")
	sboms.errFor = nil
	if _, err := svc.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	sameLines(t, "pass 4", store.ties(), []string{
		"CVE-2026-1 r1 name:openssl-libs 4",
		"CVE-2026-1 r2 name:openssl-libs 4",
		"CVE-2026-2 r3 " + netPURL + " 2 retired:release_gone",
		"CVE-2026-3 r2 name:libxml2 4",
		"CVE-2026-3 r4 pkg:rpm/distro/zlib@1.2 1 retired:release_gone",
	})
}

// D4: a release that cannot be read is not checked, whatever the reason, and its stored ties
// are left alone.
func TestCandidates_UnreadableReleasesAreNotChecked(t *testing.T) {
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	svc, store, _, sboms, inv := candidateFixture(now)
	ctx := context.Background()
	if _, err := svc.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	sboms.errFor = map[string]error{"r1": errors.New("401")}
	inv.errFor = map[string]error{"e2": errors.New("500")}
	store.lines, store.engine = nil, nil
	rep, err := svc.RunOnce(ctx)
	if err != nil || rep.Checked != 1 || rep.NotChecked != 3 || rep.Retired != 1 || rep.Ties != 4 {
		t.Fatalf("report = %+v, %v", rep, err)
	}
	reasons := map[string]string{}
	for _, n := range svc.Status().NotChecked {
		reasons[n.ReleaseID] = n.Reason
	}
	if fmt.Sprint(reasons) != "map[r1:inventory_unreadable r2:inventory_unreadable r4:no_sbom]" {
		t.Errorf("reasons = %v", reasons)
	}
	// Only r3 was read, so only r3's tie could be found gone.
	sameLines(t, "after the pass", store.ties(), []string{
		"CVE-2026-1 r1 name:openssl-libs 4",
		"CVE-2026-1 r2 name:openssl-libs 4",
		"CVE-2026-2 r3 " + netPURL + " 2 retired:no_longer_tied",
		"CVE-2026-3 r2 name:libxml2 1",
		"CVE-2026-3 r4 pkg:rpm/distro/zlib@1.2 1",
	})
}

// A pass that cannot read the estate's releases, the index or the store fails as a whole and
// changes nothing; the status says why.
func TestCandidates_FailedPassChangesNothing(t *testing.T) {
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	ctx := context.Background()
	estate, sboms, inv := psirtEstateFixture()
	clock := &movingClock{now: now}

	for name, svc := range map[string]*app.CandidateService{
		"no estate":    app.NewCandidateService(nil, sboms, inv, &candStore{}, clock),
		"no sboms":     app.NewCandidateService(estate, nil, inv, &candStore{}, clock),
		"no inventory": app.NewCandidateService(estate, sboms, nil, &candStore{}, clock),
	} {
		if _, err := svc.RunOnce(ctx); !errors.Is(err, app.ErrCandidatesUnwired) || svc.Status().LastError == "" {
			t.Errorf("%s: %v, status %+v", name, err, svc.Status())
		}
	}

	down := errors.New("registry down")
	svc := app.NewCandidateService(&psirtEstate{err: down}, sboms, inv, &candStore{}, clock)
	if _, err := svc.RunOnce(ctx); !errors.Is(err, down) {
		t.Errorf("registry down = %v", err)
	}

	// A pass that runs out of time does not call the rest of the estate unreadable.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	store := &candStore{}
	if _, err := app.NewCandidateService(estate, sboms, inv, store, clock).RunOnce(cancelled); !errors.Is(err, context.Canceled) || store.applied != 0 {
		t.Errorf("cancelled pass = %v, applied %d", err, store.applied)
	}

	for _, call := range []string{"names", "aliases", "engine", "associations", "apply"} {
		svc, store, _, _, _ := candidateFixture(now)
		store.failOn = call
		if _, err := svc.RunOnce(ctx); !errors.Is(err, errCandStore) {
			t.Errorf("%s: %v", call, err)
		}
		if st := svc.Status(); st.LastError != errCandStore.Error() || !st.LastSuccessAt.IsZero() || len(store.rows) != 0 {
			t.Errorf("%s: status %+v, rows %d", call, st, len(store.rows))
		}
	}
}

// D6: an alias statement takes effect on the stored ties without a walk. Confirming raises the
// pair's ties to rung 3; rejecting retires the ties that rested on the name alone and says why;
// the engine's own match is no name, so a rejection does not touch it.
func TestCandidates_RetieAppliesAliasStatements(t *testing.T) {
	now := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	svc, store, estate, _, _ := candidateFixture(now)
	ctx := context.Background()
	state := func(s string) {
		a, err := domain.NewAliasStatement("openssl", "openssl", "name:openssl-libs", s, "checked the build", "key:k1", now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.SetAlias(ctx, a); err != nil {
			t.Fatal(err)
		}
	}

	// No walk has completed since the node started: there is no estate to tie to.
	if applied, err := svc.Retie(ctx); applied || err != nil {
		t.Fatalf("before the first pass: %v, %v", applied, err)
	}
	if _, err := svc.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	walks := estate.calls

	state(domain.AliasConfirmed)
	if applied, err := svc.Retie(ctx); !applied || err != nil {
		t.Fatalf("confirm: %v, %v", applied, err)
	}
	sameLines(t, "confirmed", store.ties()[:2], []string{"CVE-2026-1 r1 name:openssl-libs 3", "CVE-2026-1 r2 name:openssl-libs 3"})
	for _, a := range store.rows[:2] {
		if a.PreviousRung != domain.RungName || a.Evidence.Field != domain.FieldAlias {
			t.Errorf("the rung before is not recorded: %+v", a)
		}
	}

	// The engine matches r1's component itself: the rejection then retires r2's tie only.
	store.engine = append(store.engine, app.EngineTie{CVE: "CVE-2026-1", ReleaseID: "r1", ComponentName: "openssl-libs"})
	state(domain.AliasRejected)
	// A release that left the estate since the walk is not called gone by a re-tie.
	delete(estate.releases, "r3")
	if applied, err := svc.Retie(ctx); !applied || err != nil {
		t.Fatalf("reject: %v, %v", applied, err)
	}
	sameLines(t, "rejected", store.ties(), []string{
		"CVE-2026-1 r1 name:openssl-libs 1",
		"CVE-2026-1 r2 name:openssl-libs 3 retired:alias_rejected",
		"CVE-2026-2 r3 " + netPURL + " 2",
		"CVE-2026-3 r2 name:libxml2 1",
		"CVE-2026-3 r4 pkg:rpm/distro/zlib@1.2 1",
	})
	if estate.calls != walks {
		t.Errorf("a re-tie walked the estate (%d walks, want %d)", estate.calls, walks)
	}

	store.failOn = "apply"
	if applied, err := svc.Retie(ctx); applied || !errors.Is(err, errCandStore) {
		t.Errorf("store down: %v, %v", applied, err)
	}
}
