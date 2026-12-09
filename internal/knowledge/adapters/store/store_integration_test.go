//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

var testDSN string

func TestMain(m *testing.M) {
	if dsn := os.Getenv("THEMIS_TEST_DATABASE_DSN"); dsn != "" {
		testDSN = dsn
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "knowledge-store-*")
	if err != nil {
		panic(err)
	}
	cfg := embeddedpostgres.DefaultConfig().
		Username("themis").Password("themis").Database("themis").
		Version(embeddedpostgres.V16).Port(15522).
		DataPath(filepath.Join(dir, "data")).
		RuntimePath(filepath.Join(dir, "runtime")).
		BinariesPath(filepath.Join(dir, "bin")).
		StartParameters(map[string]string{"max_connections": "30"})
	db := embeddedpostgres.NewDatabase(cfg)
	if err := db.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "embedded postgres unavailable, skipping knowledge store integration tests: %v\n", err)
		os.Exit(0)
	}
	testDSN = "postgres://themis:themis@localhost:15522/themis?sslmode=disable"
	if err := migrateUp(testDSN); err != nil {
		_ = db.Stop()
		panic(err)
	}
	code := m.Run()
	_ = db.Stop()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func migrationsDir() string {
	path, _ := filepath.Abs("migrations")
	return "file://" + path
}

func migrateUp(dsn string) error {
	m, err := migrate.New(migrationsDir(), dsn)
	if err != nil {
		return err
	}
	defer m.Close()
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return err
	}
	return nil
}

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if testDSN == "" {
		t.Skip("no database")
	}
	pool, err := pgxpool.New(context.Background(), testDSN)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	truncate(t, pool)
	t.Cleanup(func() {
		truncate(t, pool)
		pool.Close()
	})
	return pool
}

func truncate(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	// correlated_releases is truncated with the rest so the KN-RECOR-1 ledger does not leak
	// between tests: left standing, it lets a re-discovery sweep in one test drain releases
	// another test had stamped — the sweep then counts work nobody in that test asked for.
	if _, err := pool.Exec(context.Background(), "TRUNCATE processed_events, knowledge_watch_state, faultline_matches, knowledge_outbox, faultline_proposals, faultlines, feed_health, correlated_releases, release_inventory_versions, active_verdict_generation, verdict_fence_audit, assessment_links, rating_validations, source_rating_events, source_ratings, rating_observation_seen, rating_observations, psirt_bulletin_history, psirt_bulletins, psirt_ingest_health, psirt_ingest_checkpoints, psirt_card_gathers, psirt_associations, psirt_aliases, psirt_index_lines, psirt_statement_cves, psirt_source_statements RESTART IDENTITY CASCADE"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
}

// recordCurrent records a match the way every caller of RecordMatch must since EDR-PSIRT-02 D9:
// with the card version and the inventory stamp the verdict was computed against. A test that
// is not about staleness has not captured them, so they are read here, as they stand. A test
// that names a card version keeps it, and is then responsible for the card being there.
func recordCurrent(ctx context.Context, st *store.Store, m app.Match) (bool, error) {
	if m.CardVersion == 0 {
		card, err := st.GetByID(ctx, m.FaultlineID)
		if err != nil {
			return false, err
		}
		m.CardVersion = card.Version()
	}
	if m.Inventory == (domain.InventoryStamp{}) {
		stamp, err := st.InventoryOf(ctx, m.ReleaseID)
		if err != nil {
			return false, err
		}
		m.Inventory = stamp
	}
	return st.RecordMatch(ctx, m)
}

// setCardVersion moves a card's version by hand: the cheapest way for a test to say "the card
// has learned something since" without inventing what it learned.
func setCardVersion(t *testing.T, pool *pgxpool.Pool, id domain.FaultlineID, version int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), "UPDATE faultlines SET version=$1 WHERE id=$2", version, string(id)); err != nil {
		t.Fatalf("set card version: %v", err)
	}
}

func count(t *testing.T, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

func cveID(t *testing.T, s string) value.CVEID {
	t.Helper()
	c, err := value.NewCVEID(s)
	if err != nil {
		t.Fatalf("cve: %v", err)
	}
	return c
}

func vulnFacts(t *testing.T, source string, sev value.Severity, ranges ...string) domain.Proposal {
	t.Helper()
	c, _ := value.NewCVSS(7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
	p, err := domain.NewVulnFactsProposal(source, time.Unix(1_700_000_000, 0), domain.VulnFacts{Severity: sev, CVSS: c, AffectedRanges: ranges})
	if err != nil {
		t.Fatalf("proposal: %v", err)
	}
	return p
}

// vulnFactsCarriers builds facts naming which products CARRY the flaw (EDR-CORRELATION-01 D4).
func vulnFactsCarriers(t *testing.T, source string, carriers ...string) domain.Proposal {
	t.Helper()
	c, _ := value.NewCVSS(7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
	p, err := domain.NewVulnFactsProposal(source, time.Unix(1_700_000_000, 0),
		domain.VulnFacts{Severity: value.SeverityHigh, CVSS: c, CarrierProducts: carriers})
	if err != nil {
		t.Fatalf("proposal: %v", err)
	}
	return p
}

// vulnFactsFixed builds facts whose fix version carries NO package — the pre-attribution shape a
// CPE-keyed source (NVD) still legitimately produces.
func vulnFactsFixed(t *testing.T, source string, fixed ...string) domain.Proposal {
	t.Helper()
	c, _ := value.NewCVSS(7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
	p, err := domain.NewVulnFactsProposal(source, time.Unix(1_700_000_000, 0),
		domain.VulnFacts{Severity: value.SeverityHigh, CVSS: c, Fixes: domain.UnattributedFixes(fixed)})
	if err != nil {
		t.Fatalf("proposal: %v", err)
	}
	return p
}

// vulnFactsFixedFor builds facts whose fix version IS attributed to a package.
func vulnFactsFixedFor(t *testing.T, source, pkg string, fixed ...string) domain.Proposal {
	t.Helper()
	c, _ := value.NewCVSS(7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
	fixes := make([]domain.FixedVersion, 0, len(fixed))
	for _, f := range fixed {
		fixes = append(fixes, domain.FixedVersion{Package: pkg, Version: f})
	}
	p, err := domain.NewVulnFactsProposal(source, time.Unix(1_700_000_000, 0),
		domain.VulnFacts{Severity: value.SeverityHigh, CVSS: c, Fixes: fixes})
	if err != nil {
		t.Fatalf("proposal: %v", err)
	}
	return p
}

type seqIDs struct{ n int64 }

func (s *seqIDs) NewID() string { return fmt.Sprintf("fl-%d", atomic.AddInt64(&s.n, 1)) }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now().UTC() }

// TestKnownCVEs proves the relevance-bound query returns exactly the CVEs that have a card.
func TestKnownCVEs(t *testing.T) {
	pool := newPool(t)
	st := store.New(pool)
	svc := service(pool)
	ctx := context.Background()

	if set, err := st.KnownCVEs(ctx); err != nil || len(set) != 0 {
		t.Fatalf("empty store: got (%v, %v), want (∅, nil)", set, err)
	}
	for _, id := range []string{"CVE-2024-10", "CVE-2024-11"} {
		if _, _, err := svc.FoldProposal(ctx, cveID(t, id), vulnFacts(t, "nvd", value.SeverityHigh)); err != nil {
			t.Fatalf("fold %s: %v", id, err)
		}
	}
	set, err := st.KnownCVEs(ctx)
	if err != nil {
		t.Fatalf("KnownCVEs: %v", err)
	}
	if len(set) != 2 {
		t.Fatalf("got %d CVEs, want 2: %v", len(set), set)
	}
	for _, id := range []string{"CVE-2024-10", "CVE-2024-11"} {
		if _, ok := set[id]; !ok {
			t.Errorf("known set missing %s", id)
		}
	}
}

func service(pool *pgxpool.Pool) *app.FaultlineService {
	return app.NewFaultlineService(store.New(pool), &seqIDs{}, realClock{}, domain.NewPrecedence("redhat", "nvd", "osv"), domain.NewTrustPolicy(nil))
}

func TestSaveAndReload(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	s := service(pool)
	st := store.New(pool)

	// Fold a proposal → creates the card.
	f, _, err := s.FoldProposal(ctx, cveID(t, "CVE-2024-1"), vulnFacts(t, "nvd", value.SeverityHigh, "<3.0"))
	if err != nil {
		t.Fatal(err)
	}
	id := f.ID()

	got, found, err := st.GetByCVE(ctx, "CVE-2024-1")
	if err != nil || !found {
		t.Fatalf("GetByCVE: found=%v err=%v", found, err)
	}
	if got.ID() != id || got.CVE().String() != "CVE-2024-1" || got.Stage() != domain.StageEnriched {
		t.Errorf("card = %+v", got)
	}
	if got.View().Severity != value.SeverityHigh || got.View().CVSS.Score() != 7.5 || len(got.View().AffectedRanges) != 1 {
		t.Errorf("view did not round-trip: %+v", got.View())
	}
	if len(got.Proposals()) != 1 {
		t.Errorf("proposals = %d, want 1", len(got.Proposals()))
	}

	byID, err := st.GetByID(ctx, id)
	if err != nil || byID.CVE().String() != "CVE-2024-1" {
		t.Errorf("GetByID = %+v, err=%v", byID, err)
	}

	if _, found, _ := st.GetByCVE(ctx, "CVE-9999-9"); found {
		t.Error("GetByCVE for unknown CVE should not be found")
	}
	if _, err := st.GetByID(ctx, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetByID(nope) = %v, want ErrNotFound", err)
	}
}

// TestSaveWritesOnlyTheNewTail pins the save-path cost (KN-SAVE-TAIL-1): every fold used to
// re-send the card's whole proposal history, so a fold cost one round trip per proposal ever
// held — measured on the VM as one RHEL host's correlation holding a write transaction for more
// than 13 minutes. A save now writes only the proposals above the stored maximum seq, so the
// history must still reload complete, in order, with contiguous seqs.
func TestSaveWritesOnlyTheNewTail(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	s := service(pool)
	st := store.New(pool)
	c := cveID(t, "CVE-2024-7")

	sources := []struct {
		src string
		sev value.Severity
	}{{"nvd", value.SeverityLow}, {"osv", value.SeverityMedium}, {"redhat", value.SeverityHigh}, {"nvd", value.SeverityCritical}}
	for _, p := range sources {
		if _, _, err := s.FoldProposal(ctx, c, vulnFacts(t, p.src, p.sev)); err != nil {
			t.Fatal(err)
		}
	}
	// A restatement of the latest nvd value writes nothing at all.
	if _, recorded, err := s.FoldProposal(ctx, c, vulnFacts(t, "nvd", value.SeverityCritical)); err != nil || recorded {
		t.Fatalf("restatement: recorded=%v err=%v", recorded, err)
	}

	got, found, err := st.GetByCVE(ctx, c.String())
	if err != nil || !found {
		t.Fatalf("GetByCVE: found=%v err=%v", found, err)
	}
	ps := got.Proposals()
	if len(ps) != len(sources) {
		t.Fatalf("proposals reloaded = %d, want %d", len(ps), len(sources))
	}
	for i, p := range ps {
		if p.Source() != sources[i].src {
			t.Errorf("proposal %d source = %q, want %q (order lost)", i, p.Source(), sources[i].src)
		}
	}
	if n := count(t, pool, "SELECT count(*) FROM faultline_proposals WHERE seq BETWEEN 0 AND $1", len(sources)-1); n != len(sources) {
		t.Errorf("seqs not contiguous from 0: %d rows in [0,%d]", n, len(sources)-1)
	}
}

func TestViewChangeEmitsOneEvent(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	s := service(pool)

	// Create → Created + Enriched (2 events).
	if _, _, err := s.FoldProposal(ctx, cveID(t, "CVE-2024-2"), vulnFacts(t, "nvd", value.SeverityHigh)); err != nil {
		t.Fatal(err)
	}
	// Duplicate fold → no view change → no new event.
	if _, _, err := s.FoldProposal(ctx, cveID(t, "CVE-2024-2"), vulnFacts(t, "nvd", value.SeverityHigh)); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox"); n != 2 {
		t.Errorf("outbox notes = %d, want 2 (created + enriched, none on the duplicate)", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventFaultlineEnriched); n != 1 {
		t.Errorf("enriched events = %d, want 1", n)
	}
	// The verbatim restatement is NOT persisted (KN-PROPOSAL-BLOAT-1). This asserted 2 before,
	// and that reading produced 28,128 exploit-signal rows across 239 cards holding 221 distinct
	// payloads. Append-only is intact — every DISTINCT value a source reports is still kept in
	// order, and nothing is ever mutated or removed; what is dropped is a restatement carrying no
	// information but a timestamp.
	if n := count(t, pool, "SELECT count(*) FROM faultline_proposals"); n != 1 {
		t.Errorf("proposals persisted = %d, want 1 — a source repeating itself is not an observation", n)
	}
}

func TestOptimisticConcurrency_StaleUpdateRejected(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	prec := domain.NewPrecedence("nvd")

	f, _ := domain.NewFaultline("fl-x", cveID(t, "CVE-2024-3"))
	f.FoldProposal(vulnFacts(t, "nvd", value.SeverityHigh), prec, domain.NewTrustPolicy(nil)) // version 1
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatal(err)
	}

	// A save with a stale expected version is rejected.
	f.FoldProposal(vulnFacts(t, "osv", value.SeverityMedium), prec, domain.NewTrustPolicy(nil)) // version 2
	if err := st.Save(ctx, f, false, 0, nil); !errors.Is(err, app.ErrConcurrent) {
		t.Errorf("stale update err = %v, want ErrConcurrent", err)
	}
	// With the correct expected version it succeeds.
	if err := st.Save(ctx, f, false, 1, nil); err != nil {
		t.Fatalf("current update: %v", err)
	}
}

func TestConcurrentEnrichConverges(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	s := service(pool)
	c := cveID(t, "CVE-2024-4")

	const workers = 8
	var wg sync.WaitGroup
	errs := make([]error, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, _, errs[i] = s.FoldProposal(ctx, c, vulnFacts(t, fmt.Sprintf("src-%d", i), value.SeverityMedium))
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
	}
	// Exactly one card, all proposals folded, version reflects every fold — no lost update.
	if n := count(t, pool, "SELECT count(*) FROM faultlines WHERE cve = 'CVE-2024-4'"); n != 1 {
		t.Errorf("faultlines = %d, want 1", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM faultline_proposals"); n != workers {
		t.Errorf("proposals = %d, want %d", n, workers)
	}
	var version int
	if err := pool.QueryRow(ctx, "SELECT version FROM faultlines WHERE cve = 'CVE-2024-4'").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != workers {
		t.Errorf("version = %d, want %d (one bump per fold)", version, workers)
	}
}

// fakePublisher lives in publisher_test.go — shared by the relay tests in this package.

func TestRelay_DeliverAndRetry(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	// One fold → 2 outbox notes (created + enriched).
	if _, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2024-5"), vulnFacts(t, "nvd", value.SeverityHigh)); err != nil {
		t.Fatal(err)
	}

	pub := &fakePublisher{failFirst: true}
	relay := store.NewRelay(pool, pub, 10)

	// First pass: the first note fails, the second delivers.
	if n, err := relay.DeliverPending(ctx); err != nil || n != 1 {
		t.Fatalf("pass 1: n=%d err=%v, want 1/nil", n, err)
	}
	if got := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE sent_at IS NULL"); got != 1 {
		t.Errorf("unsent after pass 1 = %d, want 1", got)
	}
	// Second pass: the retried note delivers.
	if n, err := relay.DeliverPending(ctx); err != nil || n != 1 {
		t.Fatalf("pass 2: n=%d err=%v, want 1/nil", n, err)
	}
	if got := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE sent_at IS NULL"); got != 0 {
		t.Errorf("unsent after pass 2 = %d, want 0", got)
	}
	if len(pub.delivered) != 2 {
		t.Errorf("delivered %d notes, want 2", len(pub.delivered))
	}
}

func exploitSig(t *testing.T, source string, epss float64, kev, pub bool) domain.Proposal {
	t.Helper()
	p, err := domain.NewExploitSignalProposal(source, time.Unix(1_700_000_000, 0), domain.ExploitSignal{EPSS: epss, KEV: kev, ExploitPublic: pub})
	if err != nil {
		t.Fatalf("exploit proposal: %v", err)
	}
	return p
}

func applic(t *testing.T, source, pkg, status string) domain.Proposal {
	t.Helper()
	p, err := domain.NewApplicabilityProposal(source, time.Unix(1_700_000_000, 0), domain.Applicability{Package: pkg, Status: status})
	if err != nil {
		t.Fatalf("applicability proposal: %v", err)
	}
	return p
}

// TestCodecAllKinds round-trips all three proposal kinds + the full view through the DB.
func TestCodecAllKinds(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	prec := domain.NewPrecedence("nvd")

	f, _ := domain.NewFaultline("fl-codec", cveID(t, "CVE-2024-7"))
	f.FoldProposal(vulnFacts(t, "nvd", value.SeverityHigh, "<3.0"), prec, domain.NewTrustPolicy(nil))
	f.FoldProposal(exploitSig(t, "kev", 0.5, true, true), prec, domain.NewTrustPolicy(nil))
	f.FoldProposal(applic(t, "redhat", "openssl", "not_affected"), prec, domain.NewTrustPolicy(nil))
	if err := st.Save(ctx, f, true, 0, nil); err != nil {
		t.Fatal(err)
	}

	got, found, err := st.GetByCVE(ctx, "CVE-2024-7")
	if err != nil || !found {
		t.Fatalf("reload: err=%v found=%v", err, found)
	}
	if len(got.Proposals()) != 3 {
		t.Fatalf("proposals = %d, want 3", len(got.Proposals()))
	}
	v := got.View()
	if v.EPSS != 0.5 || !v.KEV || !v.ExploitPublic || len(v.Applicabilities) != 1 {
		t.Errorf("view kinds not reconstructed: %+v", v)
	}
	kinds := map[domain.ProposalKind]int{}
	for _, p := range got.Proposals() {
		kinds[p.Kind()]++
	}
	if kinds[domain.KindVulnFacts] != 1 || kinds[domain.KindExploitSignal] != 1 || kinds[domain.KindApplicability] != 1 {
		t.Errorf("proposal kinds did not round-trip: %v", kinds)
	}
}

// TestDuplicateCreateIsConcurrent proves a same-CVE create race maps to ErrConcurrent.
func TestDuplicateCreateIsConcurrent(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	prec := domain.NewPrecedence("nvd")

	a, _ := domain.NewFaultline("fl-a", cveID(t, "CVE-2024-6"))
	a.FoldProposal(vulnFacts(t, "nvd", value.SeverityHigh), prec, domain.NewTrustPolicy(nil))
	if err := st.Save(ctx, a, true, 0, nil); err != nil {
		t.Fatal(err)
	}

	b, _ := domain.NewFaultline("fl-b", cveID(t, "CVE-2024-6")) // same CVE, different id
	b.FoldProposal(vulnFacts(t, "osv", value.SeverityLow), prec, domain.NewTrustPolicy(nil))
	if err := st.Save(ctx, b, true, 0, nil); !errors.Is(err, app.ErrConcurrent) {
		t.Errorf("duplicate create err = %v, want ErrConcurrent", err)
	}
}

func TestPurge(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	if _, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2024-10"), vulnFacts(t, "nvd", value.SeverityHigh)); err != nil {
		t.Fatal(err)
	}
	_ = store.NewRelay(pool, &fakePublisher{}, 0) // batch<=0 → default
	if err := store.New(pool).Purge(ctx); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n := count(t, pool, "SELECT count(*) FROM faultlines"); n != 0 {
		t.Errorf("faultlines after purge = %d, want 0", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox"); n != 0 {
		t.Errorf("outbox after purge = %d, want 0", n)
	}
}

// TestLoad_MalformedRows exercises the reconstruction error branches by inserting rows
// that bypass the domain.
func TestLoad_MalformedRows(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)

	// A view whose CVSS score is out of range → unmarshalView error.
	if _, err := pool.Exec(ctx, `INSERT INTO faultlines (id,cve,stage,version,view,created_at,updated_at)
		VALUES ('bad-view','CVE-2024-8','created',1,'{"cvss_score":99}'::jsonb, now(), now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetByID(ctx, "bad-view"); err == nil {
		t.Error("bad view: want reconstruction error")
	}

	// A valid card with a proposal of an unknown kind → unmarshalProposal error.
	if _, err := pool.Exec(ctx, `INSERT INTO faultlines (id,cve,stage,version,view,created_at,updated_at)
		VALUES ('good','CVE-2024-9','created',1,'{"cvss_score":0}'::jsonb, now(), now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO faultline_proposals (faultline_id,seq,source,observed_at,kind,payload)
		VALUES ('good',0,'nvd', now(), 'bogus', '{}'::jsonb)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetByID(ctx, "good"); err == nil {
		t.Error("bad proposal kind: want reconstruction error")
	}
}

func TestRecordMatch(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)

	f, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2024-11"), vulnFacts(t, "nvd", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	id := f.ID()

	m := app.Match{
		ReleaseID: "rel-1", FaultlineID: id, CVE: "CVE-2024-11",
		Component: app.InventoryComponent{PURL: "pkg:deb/debian/openssl@3.0"}, OccurredAt: time.Now().UTC(),
	}
	created, err := recordCurrent(ctx, st, m)
	if err != nil || !created {
		t.Fatalf("first match: created=%v err=%v", created, err)
	}

	var stage string
	if err := pool.QueryRow(ctx, "SELECT stage FROM faultlines WHERE id=$1", string(id)).Scan(&stage); err != nil {
		t.Fatal(err)
	}
	if stage != "correlated" {
		t.Errorf("stage after match = %s, want correlated", stage)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentMatched); n != 1 {
		t.Errorf("ComponentMatched events = %d, want 1", n)
	}

	// Idempotent: the same occurrence records no new match and emits no new event.
	created2, err := recordCurrent(ctx, st, m)
	if err != nil || created2 {
		t.Errorf("duplicate match: created=%v err=%v, want false/nil", created2, err)
	}
	if n := count(t, pool, "SELECT count(*) FROM faultline_matches"); n != 1 {
		t.Errorf("match rows = %d, want 1", n)
	}
}

// The occurrence-verdict lifecycle on one match row (EDR-VERDICT-01 D2/D6): recorded with its
// verdict and stamp; a re-judgement that CHANGES the state updates the row and emits
// ComponentVerdictChanged; one that confirms it advances the stamp silently; the row is never
// duplicated and never deleted.
func TestRecordMatch_VerdictLifecycle(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)

	f, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2024-47"), vulnFacts(t, "nvd", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	m := app.Match{
		ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2024-47",
		Component:   app.InventoryComponent{PURL: "pkg:rpm/rhel/openssl@1.0.2k-10.el8", Version: "1.0.2k-10.el8", Ecosystem: "rpm"},
		Verdict:     domain.OpenVerdict(),
		CardVersion: 1, OccurredAt: time.Now().UTC(),
	}
	if created, err := recordCurrent(ctx, st, m); err != nil || !created {
		t.Fatalf("first match: created=%v err=%v", created, err)
	}
	var state string
	var stamp int64
	row := func() {
		t.Helper()
		if err := pool.QueryRow(ctx,
			"SELECT verdict_state, verdict_card_version FROM faultline_matches WHERE component_purl=$1",
			m.Component.PURL).Scan(&state, &stamp); err != nil {
			t.Fatal(err)
		}
	}
	row()
	// Stamped with the version the card is LEFT at: the first match advanced it to Correlated,
	// and that advance is the recording transaction's own (EDR-PSIRT-02 D9).
	if state != "open" || stamp != 2 {
		t.Fatalf("recorded verdict = %s@%d, want open@2", state, stamp)
	}

	// Re-judged against a newer card with the SAME conclusion: stamp advances, no event.
	setCardVersion(t, pool, f.ID(), 3)
	m.CardVersion = 3
	if created, err := recordCurrent(ctx, st, m); err != nil || created {
		t.Fatalf("stamp refresh: created=%v err=%v, want false/nil", created, err)
	}
	row()
	if state != "open" || stamp != 3 {
		t.Errorf("after confirm = %s@%d, want open@3", state, stamp)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentVerdictChanged); n != 0 {
		t.Errorf("verdict events after a confirming re-judgement = %d, want 0", n)
	}

	// A re-judgement that CHANGES the state: row updated in place, ONE change event queued.
	setCardVersion(t, pool, f.ID(), 4)
	m.CardVersion = 4
	m.Verdict = domain.ClearedVendorFix(domain.VerdictGradeObserved, "vendor fix 1.0.2k-16.el8 present")
	if created, err := recordCurrent(ctx, st, m); err != nil || created {
		t.Fatalf("re-judgement: created=%v err=%v, want false/nil (no new row)", created, err)
	}
	row()
	if state != "cleared_vendor_fix" || stamp != 4 {
		t.Errorf("after clearance = %s@%d, want cleared_vendor_fix@4", state, stamp)
	}
	if n := count(t, pool, "SELECT count(*) FROM faultline_matches"); n != 1 {
		t.Errorf("match rows = %d, want 1 — a re-judgement must never duplicate the occurrence", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentVerdictChanged); n != 1 {
		t.Errorf("ComponentVerdictChanged events = %d, want exactly 1", n)
	}
}

type stubInventory struct{ inv app.Inventory }

func (s stubInventory) GetInventory(context.Context, string) (app.Inventory, error) {
	return s.inv, nil
}

// The KN-VERDICT-1 healing loop end-to-end on a real store (EDR-VERDICT-01 D6): a match
// recorded BEFORE its card had any fix bounds — the measured P1 shape — is found by the
// stale query after the bounds fold, re-judged through the bridge, cleared in place with the
// change event queued, and the second sweep finds nothing. This is the integration-level half
// of the binding validation criterion.
func TestReverdictSweep_FullLoop(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)

	// A discovery-era card: severity known, NO fixes yet.
	f, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2025-47273"), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	shadow := app.InventoryComponent{PURL: "pkg:pypi/setuptools@39.2.0", Name: "setuptools", Version: "39.2.0", Ecosystem: "pypi"}
	rpm := app.InventoryComponent{
		PURL: "pkg:rpm/rhel/platform-python-setuptools@39.2.0-9.el8_10", Name: "platform-python-setuptools",
		Version: "39.2.0-9.el8_10", Ecosystem: "rpm", Source: "python-setuptools",
	}
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2025-47273",
		Component: shadow, Verdict: domain.OpenVerdict(), CardVersion: f.Version(),
		OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCorrelatedRelease(ctx, "rel-1", "ev-1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// Months later, the vendor bounds arrive (the Red Hat sweep folds them) — the card's
	// version moves past the row's stamp, which is all the queue there is.
	if _, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2025-47273"),
		vulnFactsFixedFor(t, "redhat", "python-setuptools", "0:39.2.0-9.el8_10")); err != nil {
		t.Fatal(err)
	}
	stale, err := st.StaleVerdictOccurrences(ctx, domain.VerdictGeneration, 10)
	if err != nil || len(stale) != 1 || stale[0].Component.PURL != shadow.PURL || !stale[0].Current.IsOpen() {
		t.Fatalf("stale = %+v err=%v, want the one open pre-bounds row", stale, err)
	}
	// The ledger + fallback readers answer from the same store.
	if ev, found, err := st.EvidenceForRelease(ctx, "rel-1"); err != nil || !found || ev != "ev-1" {
		t.Fatalf("ledger = %q/%v/%v, want ev-1", ev, found, err)
	}
	if _, found, err := st.EvidenceForRelease(ctx, "rel-ghost"); err != nil || found {
		t.Fatalf("unknown release must be found=false, got %v/%v", found, err)
	}
	if comps, err := st.MatchComponentsForRelease(ctx, "rel-1"); err != nil || len(comps) != 1 {
		t.Fatalf("release components = %+v err=%v, want the one recorded occurrence", comps, err)
	}

	rs := app.NewReverdictService(st, st, st,
		stubInventory{inv: app.Inventory{Components: []app.InventoryComponent{shadow, rpm}}},
		st, st, realClock{}, 0)
	rejudged, changed, _, err := rs.Sweep(ctx)
	if err != nil || rejudged != 1 || changed != 1 {
		t.Fatalf("sweep = %d/%d/%v, want 1 re-judged, 1 changed", rejudged, changed, err)
	}
	var state, grade, reason string
	var stamp int64
	if err := pool.QueryRow(ctx,
		"SELECT verdict_state, verdict_grade, verdict_reason, verdict_card_version FROM faultline_matches WHERE component_purl=$1",
		shadow.PURL).Scan(&state, &grade, &reason, &stamp); err != nil {
		t.Fatal(err)
	}
	cur, err := st.GetByID(ctx, f.ID())
	if err != nil {
		t.Fatal(err)
	}
	if state != "cleared_vendor_fix" || grade != "inferred" || reason == "" || stamp != int64(cur.Version()) {
		t.Errorf("row after sweep = %s/%s/%q@%d (card v%d), want an inferred clearance stamped current", state, grade, reason, stamp, cur.Version())
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentVerdictChanged); n != 1 {
		t.Errorf("ComponentVerdictChanged events = %d, want 1", n)
	}

	// Idempotent: everything is stamped current, so the next sweep reads nothing and writes nothing.
	rejudged, changed, _, err = rs.Sweep(ctx)
	if err != nil || rejudged != 0 || changed != 0 {
		t.Errorf("second sweep = %d/%d/%v, want 0/0/nil", rejudged, changed, err)
	}
}

func TestCVEsNeedingRefresh(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)

	prec := domain.NewPrecedence("nvd", "osv")
	pol := domain.NewTrustPolicy(nil)
	// Two cards: one already carries an "nvd" Proposal, the other only "osv".
	a, _ := domain.NewFaultline("fl-nvd", cveID(t, "CVE-2024-0001"))
	a.FoldProposal(vulnFacts(t, "nvd", value.SeverityHigh), prec, pol)
	if err := st.Save(ctx, a, true, 0, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := domain.NewFaultline("fl-osv", cveID(t, "CVE-2024-0002"))
	b.FoldProposal(vulnFacts(t, "osv", value.SeverityMedium), prec, pol)
	if err := st.Save(ctx, b, true, 0, nil); err != nil {
		t.Fatal(err)
	}

	// A staleness window wider than the fixture's observed_at (2023-11-14), so nothing already
	// enriched counts as stale and only never-enriched cards come back.
	const neverStale = 20 * 365 * 24 * time.Hour
	got, err := st.CVEsNeedingRefresh(ctx, "nvd", neverStale, 10)
	if err != nil {
		t.Fatalf("CVEsMissingSource: %v", err)
	}
	if len(got) != 1 || got[0] != "CVE-2024-0002" {
		t.Fatalf("got %v, want only the card with no nvd Proposal", got)
	}
	// A settled estate returns nothing, so a sweep costs one query and no fetches.
	if none, err := st.CVEsNeedingRefresh(ctx, "osv", neverStale, 10); err != nil {
		t.Fatalf("CVEsMissingSource: %v", err)
	} else if len(none) != 1 || none[0] != "CVE-2024-0001" {
		t.Fatalf("got %v, want only the card with no osv Proposal", none)
	}
	// A ZERO staleness window makes everything due — this is the refresh half (NVD-REFRESH-1):
	// an already-enriched card must come back once its facts age out, or the sweep would report
	// an empty queue while carrying stale scores and live cards for withdrawn CVEs.
	if all, err := st.CVEsNeedingRefresh(ctx, "nvd", 0, 10); err != nil || len(all) != 2 {
		t.Fatalf("got %v err=%v, want BOTH cards due when nothing is fresh", all, err)
	}
	// Never-enriched sorts first, so a large estate drains front-to-back.
	if all, _ := st.CVEsNeedingRefresh(ctx, "nvd", 0, 10); all[0] != "CVE-2024-0002" {
		t.Errorf("first due = %q, want the never-enriched card", all[0])
	}
	// A superseded card is excluded: the lifecycle is terminal, so re-fetching it would spend
	// requests to learn nothing and keep a retired card in rotation forever.
	b.Supersede()
	if err := st.Save(ctx, b, false, b.Version()-1, nil); err != nil {
		t.Fatalf("supersede save: %v", err)
	}
	if due, err := st.CVEsNeedingRefresh(ctx, "nvd", 0, 10); err != nil || len(due) != 1 || due[0] != "CVE-2024-0001" {
		t.Fatalf("got %v err=%v, want the superseded card excluded", due, err)
	}

	// A non-positive limit does no work at all rather than fetching everything.
	if zero, err := st.CVEsNeedingRefresh(ctx, "nvd", time.Hour, 0); err != nil || zero != nil {
		t.Fatalf("limit 0 = %v err=%v, want nil", zero, err)
	}
}

func TestAffectedReleasesAndReconcile(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)

	f, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2024-12"), vulnFacts(t, "nvd", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	id := f.ID()
	for _, rel := range []string{"rel-b", "rel-a"} { // inserted out of order
		if _, err := recordCurrent(ctx, st, app.Match{
			ReleaseID: rel, FaultlineID: id, CVE: "CVE-2024-12",
			Component: app.InventoryComponent{PURL: "pkg:deb/debian/openssl@3.0"}, OccurredAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	rels, err := st.AffectedReleases(ctx, string(id))
	if err != nil || len(rels) != 2 || rels[0] != "rel-a" || rels[1] != "rel-b" {
		t.Errorf("affected releases = %v err=%v, want sorted [rel-a rel-b]", rels, err)
	}
	if empty, _ := st.AffectedReleases(ctx, "no-such-card"); len(empty) != 0 {
		t.Errorf("affected releases for unknown card = %v, want empty", empty)
	}

	// Simulate a crash that left the card un-correlated despite having matches, then
	// reconcile: state-based recovery advances it to Correlated (D11).
	if _, err := pool.Exec(ctx, "UPDATE faultlines SET stage='enriched' WHERE id=$1", string(id)); err != nil {
		t.Fatal(err)
	}
	n, err := st.ReconcileStuckStages(ctx)
	if err != nil || n != 1 {
		t.Errorf("reconcile fixed = %d err=%v, want 1", n, err)
	}
	var stage string
	if err := pool.QueryRow(ctx, "SELECT stage FROM faultlines WHERE id=$1", string(id)).Scan(&stage); err != nil {
		t.Fatal(err)
	}
	if stage != "correlated" {
		t.Errorf("stage after reconcile = %s, want correlated", stage)
	}
	// A second reconcile is a no-op — nothing stuck.
	if n, _ := st.ReconcileStuckStages(ctx); n != 0 {
		t.Errorf("second reconcile fixed = %d, want 0", n)
	}
}

func TestMigration_DownUp(t *testing.T) {
	if testDSN == "" {
		t.Skip("no database")
	}
	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := m.Down(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("down: %v", err)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("up: %v", err)
	}
	pool, err := pgxpool.New(context.Background(), testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(context.Background(), "SELECT 1 FROM faultlines LIMIT 0"); err != nil {
		t.Fatalf("faultlines table missing after down/up: %v", err)
	}
}

// CardsNeedingAttribution drives the re-attribution sweep (KN-FIX-2): cards holding fix versions
// with no package, paired with a component detailed enough to ask a feed about again.
func TestCardsNeedingAttribution(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)

	// Card A: unattributed fixes + a fully-detailed match → eligible.
	a, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2024-21"), vulnFactsFixed(t, "nvd", "1.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-1", FaultlineID: a.ID(), CVE: "CVE-2024-21", OccurredAt: time.Now().UTC(),
		Component: app.InventoryComponent{
			PURL: "pkg:rpm/rocky/python3-ply@3.9", Name: "python3-ply",
			Version: "3.9", Ecosystem: "rpm", Source: "python-ply",
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Card B: fixes ALREADY attributed → nothing to do, must not be returned.
	b, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2024-22"), vulnFactsFixedFor(t, "osv", "openssl", "3.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-1", FaultlineID: b.ID(), CVE: "CVE-2024-22", OccurredAt: time.Now().UTC(),
		Component: app.InventoryComponent{PURL: "pkg:rpm/rocky/openssl@3.0", Name: "openssl", Ecosystem: "rpm"},
	}); err != nil {
		t.Fatal(err)
	}

	// Card C: unattributed, but its match predates migration 000005 and carries a PURL alone.
	// A component we cannot re-query is one we must not guess about, so it is skipped.
	c, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2024-23"), vulnFactsFixed(t, "nvd", "9.9.9"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-1", FaultlineID: c.ID(), CVE: "CVE-2024-23", OccurredAt: time.Now().UTC(),
		Component: app.InventoryComponent{PURL: "pkg:rpm/rocky/legacy@1.0"}, // no ecosystem
	}); err != nil {
		t.Fatal(err)
	}

	got, err := st.CardsNeedingAttribution(ctx, 10)
	if err != nil {
		t.Fatalf("CardsNeedingAttribution: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("cards = %+v, want exactly the unattributed one with a re-queryable component", got)
	}
	if got[0].CVE != "CVE-2024-21" {
		t.Errorf("cve = %q, want CVE-2024-21", got[0].CVE)
	}
	// The source package is the point: it is the only key that joins python3-ply to python-ply.
	if got[0].Component.Source != "python-ply" || got[0].Component.Ecosystem != "rpm" {
		t.Errorf("component = %+v, want the full detail needed to re-query", got[0].Component)
	}
}

// MatchesForFaultline is what lets a card correct classes stamped before its carrier attribution
// arrived (EDR-CORRELATION-01 D4). It must return the FULL component, not just an id: the class
// is recomputed from the component's package, so a row that lost `source` on the way back would
// silently reclassify a carrier as scope.
func TestMatchesForFaultline(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)

	f, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2019-10086"), vulnFacts(t, "nvd", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	id := f.ID()

	for _, m := range []app.Match{
		{ReleaseID: "rel-1", FaultlineID: id, CVE: "CVE-2019-10086", OccurredAt: time.Now().UTC(),
			Component: app.InventoryComponent{
				PURL: "pkg:rpm/rocky/javapackages-filesystem@5.3.0", Name: "javapackages-filesystem",
				Version: "5.3.0", Ecosystem: "rpm", Source: "javapackages-tools",
			}},
		{ReleaseID: "rel-2", FaultlineID: id, CVE: "CVE-2019-10086", OccurredAt: time.Now().UTC(),
			Component: app.InventoryComponent{
				PURL: "pkg:rpm/rocky/apache-commons-beanutils@1.9.3", Name: "apache-commons-beanutils",
				Version: "1.9.3", Ecosystem: "rpm", Source: "apache-commons-beanutils",
			}},
	} {
		if _, err := recordCurrent(ctx, st, m); err != nil {
			t.Fatalf("record: %v", err)
		}
	}

	occ, err := st.MatchesForFaultline(ctx, string(id))
	if err != nil {
		t.Fatalf("MatchesForFaultline: %v", err)
	}
	if len(occ) != 2 {
		t.Fatalf("occurrences = %d, want 2", len(occ))
	}
	// Ordered by release then purl, so a re-announcement is deterministic.
	if occ[0].ReleaseID != "rel-1" || occ[1].ReleaseID != "rel-2" {
		t.Errorf("order = %s,%s, want rel-1,rel-2", occ[0].ReleaseID, occ[1].ReleaseID)
	}
	if occ[0].Component.Source != "javapackages-tools" || occ[0].Component.Name != "javapackages-filesystem" {
		t.Errorf("component round-trip lost detail: %+v", occ[0].Component)
	}
	// A card nobody has matched yields nothing rather than an error.
	empty, err := st.MatchesForFaultline(ctx, "no-such-card")
	if err != nil || len(empty) != 0 {
		t.Errorf("unmatched card: occ=%v err=%v, want empty/nil", empty, err)
	}
}

// A dedup hit is a new observation of the same occurrence: corrected component detail overlays
// the recorded row (KN-SCAN-4a) and resets the verdict stamp to 0 so the catch-up sweep
// re-judges it with the corrected identity. An empty incoming field never blanks a recorded
// one, and unchanged detail keeps the fast stamp-refresh path event-free. Measured motivation:
// 492 occurrences recorded with source "Managed by the Package Manager" that a corrected
// re-upload deduped against and could never heal.
func TestRecordMatch_OverlaysCorrectedDetail(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)

	f, _, err := service(pool).FoldProposal(ctx, cveID(t, "CVE-2024-48"), vulnFacts(t, "nvd", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	m := app.Match{
		ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2024-48",
		Component: app.InventoryComponent{
			PURL: "pkg:rpm/rocky/binutils@2.30-128.el8_10", Name: "binutils",
			Version: "2.30-128.el8_10", Ecosystem: "rpm",
			Source: "Managed by the Package Manager", // the poisoned recording
		},
		Verdict:     domain.OpenVerdict(),
		CardVersion: 1, OccurredAt: time.Now().UTC(),
	}
	if created, err := recordCurrent(ctx, st, m); err != nil || !created {
		t.Fatalf("first match: created=%v err=%v", created, err)
	}

	var src, eco string
	var stamp int64
	row := func() {
		t.Helper()
		if err := pool.QueryRow(ctx,
			"SELECT component_source, component_ecosystem, verdict_card_version FROM faultline_matches WHERE component_purl=$1",
			m.Component.PURL).Scan(&src, &eco, &stamp); err != nil {
			t.Fatal(err)
		}
	}

	// The corrected re-scan: same purl, corrected source. The row is healed in place — no new
	// row — and its stamp resets to 0 so the sweep re-judges under the corrected identity.
	corrected := m
	corrected.Component.Source = "binutils"
	corrected.CardVersion = 2
	if created, err := recordCurrent(ctx, st, corrected); err != nil || created {
		t.Fatalf("corrected re-scan: created=%v err=%v, want false/nil (overlay, not a twin)", created, err)
	}
	if n := count(t, pool, "SELECT count(*) FROM faultline_matches"); n != 1 {
		t.Fatalf("match rows = %d, want 1 — corrected detail must overlay, never duplicate", n)
	}
	row()
	if src != "binutils" {
		t.Errorf("source after overlay = %q, want binutils", src)
	}
	if stamp != 0 {
		t.Errorf("stamp after detail correction = %d, want 0 (invite the re-verdict sweep)", stamp)
	}

	// A later, poorer observation with an EMPTY source must not blank the healed attribution;
	// unchanged detail rides the ordinary stamp-refresh path.
	poorer := corrected
	poorer.Component.Source = ""
	setCardVersion(t, pool, f.ID(), 5)
	poorer.CardVersion = 5
	if _, err := recordCurrent(ctx, st, poorer); err != nil {
		t.Fatal(err)
	}
	row()
	if src != "binutils" {
		t.Errorf("source after empty observation = %q, want binutils (never blank a recorded field)", src)
	}
	if stamp != 5 {
		t.Errorf("stamp after unchanged-detail confirm = %d, want 5", stamp)
	}
	if eco != "rpm" {
		t.Errorf("ecosystem = %q, want rpm untouched throughout", eco)
	}

	// No verdict-change events rode any of this: detail correction is not a verdict change.
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentVerdictChanged); n != 0 {
		t.Errorf("ComponentVerdictChanged events = %d, want 0", n)
	}
}

// The re-classification sweep end-to-end on a real store (EDR-CORRELATION-01 D3/D4,
// KN-CLAIM-1): a card whose stamps lag is found, its recorded occurrences are re-announced with
// classes computed by the CURRENT rules, the stamps advance inside the same transaction, and
// the next sweep finds nothing.
//
// The measured shape it reproduces: spring-core matched a spring_framework CVE and was
// classified `scope` by the old containment rule, so the Finding left the triage queue. Nothing
// re-correlates a stable estate, and a rules fix advances no card version — so without this
// sweep the correction would apply only to matches that do not exist yet.
func TestReclassifySweep_FullLoop(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)

	f, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2023-31122"),
		vulnFactsCarriers(t, "nvd", "spring_framework"))
	if err != nil {
		t.Fatal(err)
	}
	carrier := app.InventoryComponent{
		PURL: "pkg:maven/org.springframework/spring-core@5.3.0", Name: "spring-core",
		Version: "5.3.0", Ecosystem: "maven",
	}
	bystander := app.InventoryComponent{
		PURL: "pkg:maven/com.other/unrelated@1.0", Name: "unrelated", Version: "1.0", Ecosystem: "maven",
	}
	for _, c := range []app.InventoryComponent{carrier, bystander} {
		if _, err := recordCurrent(ctx, st, app.Match{
			ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2023-31122",
			Component: c, Verdict: domain.OpenVerdict(),
			OccurredAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Every card starts unstamped, so the first sweep sees it. A card with no matches must NOT
	// be listed — it would spend the batch on a no-op.
	if _, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2019-10086"),
		vulnFactsCarriers(t, "nvd", "commons-beanutils")); err != nil {
		t.Fatal(err)
	}
	stale, err := st.StaleClassificationCards(ctx, domain.ClassifierGeneration, 10)
	if err != nil {
		t.Fatalf("stale cards: %v", err)
	}
	if len(stale) != 1 || stale[0].ID != f.ID() {
		t.Fatalf("stale = %+v, want only the card that HAS matches", stale)
	}

	// Recording the first match promoted the card to `correlated` and bumped its version, so
	// the live version is NOT the one the fold returned. The sweep re-reads the card for
	// exactly this reason and stamps what it actually classified; a test that stamped the stale
	// value would leave the card permanently stale and hide the convergence bug.
	liveVersion := stale[0].Version

	before := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentMatched)
	notes := []app.OutboxNote{{
		EventType:  app.EventComponentMatched,
		Event:      domain.NewComponentMatched(f, "rel-1", nil, time.Now().UTC()),
		OccurredAt: time.Now().UTC(),
	}}
	if err := st.StampReclassified(ctx, f.ID(), liveVersion, domain.ClassifierGeneration, notes); err != nil {
		t.Fatalf("stamp: %v", err)
	}
	if got := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentMatched); got != before+1 {
		t.Errorf("ComponentMatched events = %d, want %d — the note must be queued with the stamp", got, before+1)
	}
	// The stamp must not disturb the aggregate: bumping version here would make every sweep
	// look like a card change to the re-verdict sweep and to this sweep's own selector.
	var version, reVersion, reGeneration int
	if err := pool.QueryRow(ctx,
		`SELECT version, reclassified_version, reclassified_generation FROM faultlines WHERE id=$1`,
		string(f.ID())).Scan(&version, &reVersion, &reGeneration); err != nil {
		t.Fatal(err)
	}
	if version != liveVersion {
		t.Errorf("card version = %d, want %d unchanged — the stamp must not touch the aggregate", version, liveVersion)
	}
	if reVersion != liveVersion || reGeneration != domain.ClassifierGeneration {
		t.Errorf("stamps = %d/%d, want %d/%d", reVersion, reGeneration, liveVersion, domain.ClassifierGeneration)
	}

	// Stamped current: the sweep converges.
	if again, aerr := st.StaleClassificationCards(ctx, domain.ClassifierGeneration, 10); aerr != nil || len(again) != 0 {
		t.Fatalf("second pass = %+v err=%v, want empty — the sweep must converge", again, aerr)
	}
	// A RULES change advances no card version, and the generation stamp is the only thing that
	// can see it. This is the mechanism that made both 2026-09 carrier fixes ship invisible.
	next, err := st.StaleClassificationCards(ctx, domain.ClassifierGeneration+1, 10)
	if err != nil || len(next) != 1 {
		t.Fatalf("after a generation bump = %+v err=%v, want the card back", next, err)
	}
}

// KN-VERDICT-2 on a real store: a row judged against the CURRENT card version but by an OLDER
// generation of the judgement logic must read as stale.
//
// This is the defect the stamp closes. Deploying a binary that changes judgeOccurrence or
// FixesFor re-judged NOTHING — every row was version-current, the sweep honestly reported
// `rejudged:0`, and the new rule's effect waited on unrelated feed drift. Measured on KN-FIX-4
// (2026-09-10), where the operator reset stamps by hand twice.
func TestStaleVerdictOccurrences_LogicGenerationCountsAsStaleness(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)

	f, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2025-47273"), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	comp := app.InventoryComponent{
		PURL: "pkg:pypi/setuptools@39.2.0", Name: "setuptools", Version: "39.2.0", Ecosystem: "pypi",
	}
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2025-47273",
		Component: comp, Verdict: domain.OpenVerdict(),
		OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	// Bring the row's card-version stamp fully current, so the ONLY thing that can make it
	// stale below is the generation.
	var cardVersion int
	if err := pool.QueryRow(ctx, "SELECT version FROM faultlines WHERE id=$1", string(f.ID())).Scan(&cardVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		"UPDATE faultline_matches SET verdict_card_version=$1 WHERE faultline_id=$2", cardVersion, string(f.ID())); err != nil {
		t.Fatal(err)
	}

	// RecordMatch stamped the current generation, so at that generation the row is current.
	current, err := st.StaleVerdictOccurrences(ctx, domain.VerdictGeneration, 10)
	if err != nil {
		t.Fatalf("stale at current generation: %v", err)
	}
	if len(current) != 0 {
		t.Fatalf("stale = %+v, want empty — the row is version- and generation-current", current)
	}

	// A shipped logic change bumps the constant, and THAT is what makes the row stale again.
	next, err := st.StaleVerdictOccurrences(ctx, domain.VerdictGeneration+1, 10)
	if err != nil {
		t.Fatalf("stale after a generation bump: %v", err)
	}
	if len(next) != 1 || next[0].Component.PURL != comp.PURL {
		t.Errorf("stale after a generation bump = %+v, want the one row back", next)
	}
}

// The re-verdict sweep must CONVERGE, not merely re-judge correctly (measured live 2026-09-17,
// the first VM run of KN-VERDICT-2).
//
// A row that is version-current but generation-stale satisfied neither `CardVersion > oldStamp`
// nor `detailChanged`, so RecordMatch ran no UPDATE at all and verdict_generation stayed behind.
// Observed on the VM: `rejudged:200 changed:0` every two minutes while stale sat at 1558 of
// 1569 — every verdict correct, zero progress, and no path to convergence.
//
// The assertion that matters is therefore the SECOND query: a confirming re-judgement under new
// logic must leave the row current, because "the conclusion did not change" is itself the fact
// worth recording.
func TestRecordMatch_ConfirmingRejudgementAdvancesTheLogicGeneration(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)

	f, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2025-47273"), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	comp := app.InventoryComponent{
		PURL: "pkg:pypi/setuptools@39.2.0", Name: "setuptools", Version: "39.2.0", Ecosystem: "pypi",
	}
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2025-47273",
		Component: comp, Verdict: domain.OpenVerdict(), OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate the measured shape: the row is fully current on the card version, and behind
	// only on the logic generation — which is what every row looks like the moment a changed
	// verdict rule is deployed.
	var cardVersion int
	if err := pool.QueryRow(ctx, "SELECT version FROM faultlines WHERE id=$1", string(f.ID())).Scan(&cardVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE faultline_matches SET verdict_card_version=$1, verdict_generation=0
		WHERE faultline_id=$2`, cardVersion, string(f.ID())); err != nil {
		t.Fatal(err)
	}
	stale, err := st.StaleVerdictOccurrences(ctx, domain.VerdictGeneration, 10)
	if err != nil || len(stale) != 1 {
		t.Fatalf("stale = %+v err=%v, want the one generation-stale row", stale, err)
	}

	// Re-judge it to the SAME conclusion, exactly as the sweep does.
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2025-47273",
		Component: comp, Verdict: domain.OpenVerdict(), CardVersion: cardVersion,
		OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	var gotGeneration int
	if err := pool.QueryRow(ctx,
		"SELECT verdict_generation FROM faultline_matches WHERE faultline_id=$1", string(f.ID())).Scan(&gotGeneration); err != nil {
		t.Fatal(err)
	}
	if gotGeneration != domain.VerdictGeneration {
		t.Errorf("verdict_generation = %d, want %d — a confirming re-judgement must advance the stamp",
			gotGeneration, domain.VerdictGeneration)
	}
	// The sweep must now find nothing. Without this the loop spins on the same rows forever.
	after, err := st.StaleVerdictOccurrences(ctx, domain.VerdictGeneration, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Errorf("stale after a confirming re-judgement = %+v, want empty — the sweep must CONVERGE", after)
	}
}

// KN-SCAN-4(b) on a real store: the duplicate-identity repair, reproducing the measured P1
// shape — a scanner report recorded httpd under `app:httpd@<version>` while the SBOM path had
// already recorded the same component under its canonical rpm purl on the same (release, card).
// Measured 2026-09-17: 87 such rows, and in 87 of 87 cases the canonical row already existed.
func TestRetireDuplicateIdentity_FullLoop(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)

	f, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2023-31122"),
		vulnFactsCarriers(t, "nvd", "http_server"))
	if err != nil {
		t.Fatal(err)
	}
	const rawPURL = "app:httpd@2.4.37-65.module+el8.10.0+40257+286895ef.9"
	const goodPURL = "pkg:rpm/rocky/httpd@2.4.37-65.module+el8.10.0+40257+286895ef.9"
	canonical := app.InventoryComponent{
		PURL: goodPURL, Name: "httpd", Version: "2.4.37-65.module+el8.10.0+40257+286895ef.9", Ecosystem: "rpm",
	}
	raw := app.InventoryComponent{
		PURL: rawPURL, Name: "httpd", Version: "2.4.37-65.module+el8.10.0+40257+286895ef.9",
	}
	// An UNRELATED raw row with no canonical twin — it must NOT be listed, because it may be the
	// only record of something real and retiring it would delete evidence, not a duplicate.
	lonely := app.InventoryComponent{PURL: "app:inhouse-agent@3.1.0", Name: "inhouse-agent", Version: "3.1.0"}
	for _, c := range []app.InventoryComponent{canonical, raw, lonely} {
		if _, err := recordCurrent(ctx, st, app.Match{
			ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2023-31122",
			Component: c, Verdict: domain.OpenVerdict(), OccurredAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	dups, err := st.DuplicateIdentityRows(ctx, 10)
	if err != nil {
		t.Fatalf("list duplicates: %v", err)
	}
	if len(dups) != 1 || dups[0].PURL != rawPURL {
		t.Fatalf("duplicates = %+v, want only the raw httpd row (the twinless one must not be listed)", dups)
	}

	before := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentRetired)
	ev := domain.NewComponentRetired(f, "rel-1", rawPURL, domain.RetiredDuplicateIdentity, time.Now().UTC())
	done, err := st.RetireMatch(ctx, dups[0], time.Now().UTC(), ev)
	if err != nil || !done {
		t.Fatalf("retire = %v/%v, want true/nil", done, err)
	}
	if got := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentRetired); got != before+1 {
		t.Errorf("retirement events = %d, want %d — the event must be queued with the mark", got, before+1)
	}
	// MARKED, never deleted: the row stays, so the audit trail keeps every occurrence recorded.
	if n := count(t, pool, "SELECT count(*) FROM faultline_matches WHERE component_purl=$1", rawPURL); n != 1 {
		t.Errorf("rows for the retired purl = %d, want 1 — retirement is a projection change, not an erasure", n)
	}

	// Idempotent: a second retirement touches nothing and queues no second event.
	again, err := st.RetireMatch(ctx, dups[0], time.Now().UTC(), ev)
	if err != nil || again {
		t.Errorf("second retire = %v/%v, want false/nil — already retired is a no-op", again, err)
	}
	if got := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentRetired); got != before+1 {
		t.Errorf("retirement events = %d after a re-run, want %d — no second assertion", got, before+1)
	}
	// Converged: the listing excludes retired rows, so the sweep finds nothing on a re-run.
	if left, lerr := st.DuplicateIdentityRows(ctx, 10); lerr != nil || len(left) != 0 {
		t.Errorf("second listing = %+v err=%v, want empty — the repair must converge", left, lerr)
	}
	// And the retired row leaves every ACTIVE projection: no re-judgement, no re-announcement.
	stale, err := st.StaleVerdictOccurrences(ctx, domain.VerdictGeneration+1, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range stale {
		if row.Component.PURL == rawPURL {
			t.Error("a retired occurrence must never be re-judged")
		}
	}
	occ, err := st.MatchesForFaultline(ctx, string(f.ID()))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range occ {
		if o.Component.PURL == rawPURL {
			t.Error("a retired occurrence must never be re-announced")
		}
	}
}

func applicabilityProp(t *testing.T, source, pkg, family, major string) domain.Proposal {
	t.Helper()
	p, err := domain.NewApplicabilityProposal(source, time.Unix(1_700_000_000, 0), domain.Applicability{
		Package: pkg, Status: "not_affected", Justification: "vulnerable_code_not_present",
		Scope: value.ProductScope{Family: family, Major: major},
	})
	if err != nil {
		t.Fatalf("applicability proposal: %v", err)
	}
	return p
}

// TestApplicabilityScopeSurvivesReload is the CONVERGENCE assertion for the scope round trip
// (EDR-VEX-02 D5). Asserting only that the scope comes back would have passed even while the
// system re-announced the same enrichment on every fold, so this asserts the thing that actually
// broke: after the scope is stored, re-folding the identical statement produces NO new event, and
// the reloaded card still carries the scope the vendor stated.
//
// Measured before the fix: 1844 stored statements, every one with an empty scope, because the
// store codec dropped the field and the fold recomputed it as changed each time.
func TestApplicabilityScopeSurvivesReload(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	s := service(pool)
	c := cveID(t, "CVE-2024-77")

	if _, _, err := s.FoldProposal(ctx, c, applicabilityProp(t, "redhat", "httpd", value.FamilyEnterpriseLinux, "8")); err != nil {
		t.Fatalf("first fold: %v", err)
	}
	after := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventFaultlineEnriched)

	// The scope is on the stored view, not recomputed from nothing on the next load.
	if n := count(t, pool,
		`SELECT count(*) FROM faultlines
		  WHERE jsonb_typeof(view -> 'applicabilities') = 'array'
		    AND EXISTS (
		      SELECT 1 FROM jsonb_array_elements(view -> 'applicabilities') a
		       WHERE a ->> 'scope_family' = $1 AND a ->> 'scope_major' = '8')`,
		value.FamilyEnterpriseLinux); n != 1 {
		t.Fatalf("cards with a persisted scope = %d, want 1 (the codec dropped Scope)", n)
	}

	// Re-folding the identical statement must be a no-op. Before the fix the reloaded view had an
	// empty scope, the fold recomputed it, and the aggregate fired FaultlineEnriched again — every
	// single time, forever.
	for i := 0; i < 3; i++ {
		if _, _, err := s.FoldProposal(ctx, c, applicabilityProp(t, "redhat", "httpd", value.FamilyEnterpriseLinux, "8")); err != nil {
			t.Fatalf("refold %d: %v", i, err)
		}
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventFaultlineEnriched); n != after {
		t.Errorf("enriched events = %d after 3 identical refolds, want %d — a dropped field reports a view change that did not happen", n, after)
	}

	// A DIFFERENT scope for the same package is a distinct statement and DOES change the view
	// (D7): a vendor saying "not affected in 8" and "not affected in 9" made two assertions.
	if _, _, err := s.FoldProposal(ctx, c, applicabilityProp(t, "redhat", "httpd", value.FamilyEnterpriseLinux, "9")); err != nil {
		t.Fatalf("second scope fold: %v", err)
	}
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventFaultlineEnriched); n != after+1 {
		t.Errorf("enriched events = %d after a new scope, want %d — a second scope is a second statement", n, after+1)
	}
}

// KN-GO-3: the one-time range repair walks every card, in id order.
func TestAllFaultlineIDs(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	prec := domain.NewPrecedence("nvd")
	if ids, err := st.AllFaultlineIDs(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("empty estate: %v %v", ids, err)
	}
	for i, id := range []string{"fl-b", "fl-a"} {
		f, _ := domain.NewFaultline(domain.FaultlineID(id), cveID(t, "CVE-2024-"+string(rune('1'+i))))
		f.FoldProposal(vulnFacts(t, "nvd", value.SeverityHigh), prec, domain.NewTrustPolicy(nil))
		if err := st.Save(ctx, f, true, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := st.AllFaultlineIDs(ctx)
	if err != nil || len(ids) != 2 || ids[0] != "fl-a" || ids[1] != "fl-b" {
		t.Fatalf("ids = %v err=%v, want [fl-a fl-b]", ids, err)
	}
}

// GUI-16: the newest cards first, each loaded whole, the limit honoured.
func TestRecentFaultlines(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)
	for _, c := range []string{"CVE-2024-31", "CVE-2024-32", "CVE-2024-33"} {
		if _, _, err := svc.FoldProposal(ctx, cveID(t, c), vulnFacts(t, "nvd", value.SeverityHigh)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond) // distinct created_at
	}
	rows, err := st.RecentFaultlines(ctx, 2)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows = %d err %v, want 2", len(rows), err)
	}
	if rows[0].Faultline.CVE().String() != "CVE-2024-33" || rows[1].Faultline.CVE().String() != "CVE-2024-32" {
		t.Errorf("order = %s, %s; want newest first", rows[0].Faultline.CVE(), rows[1].Faultline.CVE())
	}
	if rows[0].CreatedAt.IsZero() || !rows[0].CreatedAt.After(rows[1].CreatedAt) || len(rows[0].Faultline.Proposals()) != 1 {
		t.Errorf("row = %+v", rows[0])
	}
	all, err := st.RecentFaultlines(ctx, 0)
	if err != nil || len(all) < 3 {
		t.Errorf("default limit: %d err %v", len(all), err)
	}
}

// D10 / KN-OPEN-REASON-1 (2026-10-26): a re-judgement that keeps the STATE but changes the
// PREMISE writes the new reason and emits ComponentVerdictChanged, so Governance — which the
// drawer reads — mirrors it. Before this, the same-conclusion branch wrote only the stamps:
// every pre-D10 open row would have kept its empty reason forever, and the generation bump
// that exists precisely to rewrite history would have rewritten nothing visible.
func TestRecordMatch_ReasonOnlyChangeIsWrittenAndMirrored(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)

	f, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2025-47273"), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	comp := app.InventoryComponent{
		PURL: "pkg:rpm/redhat/mysql-libs@8.0.46-1.module+el8.10.0+1+a", Name: "mysql-libs",
		Version: "8.0.46-1.module+el8.10.0+1+a", Ecosystem: "rpm",
	}
	record := func(reason string) {
		t.Helper()
		v := domain.OpenVerdict()
		v.Reason = reason
		if _, err := recordCurrent(ctx, st, app.Match{
			ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: "CVE-2025-47273",
			Component: comp, Verdict: v, OccurredAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	record("") // a pre-D10 row: open, no premise
	before := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventComponentVerdictChanged)

	record("installed 8.0.46-1.module+el8.10.0+1+a is below every el8 fix for mysql-libs: 0:8.4.11-1.module+el8.10.0+2+b")

	var gotState, gotReason string
	if err := pool.QueryRow(ctx,
		"SELECT verdict_state, verdict_reason FROM faultline_matches WHERE faultline_id=$1", string(f.ID())).Scan(&gotState, &gotReason); err != nil {
		t.Fatal(err)
	}
	if gotState != string(domain.VerdictOpen) || !strings.Contains(gotReason, "below every el8 fix") {
		t.Errorf("row = %q / %q, want still open with the new premise written", gotState, gotReason)
	}
	after := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventComponentVerdictChanged)
	if after != before+1 {
		t.Errorf("verdict-changed events = %d, want %d — a new premise must reach Governance", after, before+1)
	}
	var payload string
	if err := pool.QueryRow(ctx, "SELECT payload::text FROM knowledge_outbox WHERE event_type=$1 ORDER BY occurred_at DESC LIMIT 1",
		app.EventComponentVerdictChanged).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, "below every el8 fix") || !strings.Contains(payload, `"VerdictState"`) || !strings.Contains(payload, `"open"`) {
		t.Errorf("the event must carry the open state and the premise, got %s", payload)
	}

	// The same premise again is a plain dedup: no write, no event.
	record("installed 8.0.46-1.module+el8.10.0+1+a is below every el8 fix for mysql-libs: 0:8.4.11-1.module+el8.10.0+2+b")
	if n := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type = $1", app.EventComponentVerdictChanged); n != after {
		t.Errorf("an unchanged premise emitted %d extra event(s)", n-after)
	}
}

// The fix-available fact end-to-end on a real store (EDR-INCIDENT-01 D1): an open occurrence
// judged under the current logic records the bounds it is behind; when the card later learns a
// bound the row is still below, the sweep's re-judgement announces exactly that bound, once; a
// restatement announces nothing; and a row that predates the recording (an older logic
// generation) has its bounds written silently — the upgrade must not announce history.
func TestRecordMatch_FixPublishedOnNewBound(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)
	const cve = "CVE-2026-31337"

	f, _, err := svc.FoldProposal(ctx, cveID(t, cve), vulnFacts(t, "osv", value.SeverityHigh))
	if err != nil {
		t.Fatal(err)
	}
	kernel := app.InventoryComponent{PURL: "pkg:rpm/redhat/kernel@4.18.0-553.el8_10", Name: "kernel", Version: "4.18.0-553.el8_10", Ecosystem: "rpm"}
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-1", FaultlineID: f.ID(), CVE: cve, Component: kernel,
		Verdict: domain.OpenVerdict(), CardVersion: f.Version(), OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCorrelatedRelease(ctx, "rel-1", "ev-1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rs := app.NewReverdictService(st, st, st, stubInventory{inv: app.Inventory{Components: []app.InventoryComponent{kernel}}}, st, st, realClock{}, 0)
	published := func() int {
		return count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventFixPublished)
	}
	behind := func() []string {
		t.Helper()
		var b []string
		if err := pool.QueryRow(ctx, "SELECT verdict_behind FROM faultline_matches WHERE component_purl=$1", kernel.PURL).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return b
	}

	// The vendor ships the first fix; the install is below it → announced, once, naming it.
	if _, _, err := svc.FoldProposal(ctx, cveID(t, cve), vulnFactsFixedFor(t, "redhat", "kernel", "0:4.18.0-553.72.1.el8_10")); err != nil {
		t.Fatal(err)
	}
	if rejudged, changed, _, err := rs.Sweep(ctx); err != nil || rejudged != 1 || changed != 0 {
		t.Fatalf("sweep after first fix = %d/%d/%v, want 1 re-judged, 0 changed (still open)", rejudged, changed, err)
	}
	if got := behind(); len(got) != 1 || got[0] != "0:4.18.0-553.72.1.el8_10" {
		t.Errorf("behind after first fix = %v", got)
	}
	if n := published(); n != 1 {
		t.Fatalf("FixPublished after first fix = %d, want 1", n)
	}
	var payload string
	if err := pool.QueryRow(ctx, "SELECT payload FROM knowledge_outbox WHERE event_type=$1 ORDER BY occurred_at DESC LIMIT 1", app.EventFixPublished).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var ev domain.FixPublished
	if err := json.Unmarshal([]byte(payload), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.ReleaseID != "rel-1" || ev.CVE != cve || ev.Package != "kernel" || ev.Ecosystem != "rpm" ||
		len(ev.Fixes) != 1 || ev.Fixes[0] != "0:4.18.0-553.72.1.el8_10" || ev.Component.PURL != kernel.PURL || !ev.Component.VerdictState.IsOpen() {
		t.Errorf("FixPublished payload = %+v", ev)
	}

	// A second, newer bound: announced, and only the NEW one is named.
	if _, _, err := svc.FoldProposal(ctx, cveID(t, cve), vulnFactsFixedFor(t, "redhat", "kernel", "0:4.18.0-553.80.1.el8_10")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := rs.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := published(); n != 2 {
		t.Fatalf("FixPublished after second fix = %d, want 2", n)
	}
	if err := pool.QueryRow(ctx, "SELECT payload FROM knowledge_outbox WHERE event_type=$1 ORDER BY occurred_at DESC LIMIT 1", app.EventFixPublished).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(payload), &ev); err != nil {
		t.Fatal(err)
	}
	if len(ev.Fixes) != 1 || ev.Fixes[0] != "0:4.18.0-553.80.1.el8_10" {
		t.Errorf("second FixPublished names %v, want only the new bound", ev.Fixes)
	}
	if got := behind(); len(got) != 2 {
		t.Errorf("behind after second fix = %v, want both", got)
	}

	// Nothing new: a confirming re-judgement announces nothing.
	if _, _, _, err := rs.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := published(); n != 2 {
		t.Errorf("FixPublished after a confirming sweep = %d, want still 2", n)
	}

	// The upgrade shape: a row last judged BEFORE bounds were recorded never recorded its
	// bounds. Its first judgement after that writes them and announces NOTHING. The line is
	// the generation that introduced bounds, not "the previous generation": a later generation
	// that changes nothing about bounds must not silence the fixes that arrive during its own
	// catch-up (the next block).
	if _, err := pool.Exec(ctx, "UPDATE faultline_matches SET verdict_generation=$1, verdict_behind='{}' WHERE component_purl=$2",
		domain.BehindRecordedFrom-1, kernel.PURL); err != nil {
		t.Fatal(err)
	}
	if rejudged, _, _, err := rs.Sweep(ctx); err != nil || rejudged != 1 {
		t.Fatalf("upgrade sweep = %d/%v, want the one generation-stale row", rejudged, err)
	}
	if got := behind(); len(got) != 2 {
		t.Errorf("behind after the upgrade sweep = %v, want both bounds recorded", got)
	}
	if n := published(); n != 2 {
		t.Errorf("FixPublished after the upgrade sweep = %d, want still 2 — history is not news", n)
	}
	// A row judged under an OLDER generation that already recorded bounds (every row, the day a
	// new generation ships): a bound that arrives before the catch-up reaches the row is news.
	if _, err := pool.Exec(ctx, "UPDATE faultline_matches SET verdict_generation=$1 WHERE component_purl=$2",
		domain.BehindRecordedFrom, kernel.PURL); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.FoldProposal(ctx, cveID(t, cve), vulnFactsFixedFor(t, "redhat", "kernel", "0:4.18.0-553.90.1.el8_10")); err != nil {
		t.Fatal(err)
	}
	if rejudged, _, _, err := rs.Sweep(ctx); err != nil || rejudged != 1 {
		t.Fatalf("catch-up sweep = %d/%v, want the one row", rejudged, err)
	}
	if n := published(); n != 3 {
		t.Errorf("FixPublished for a bound that arrived during a generation catch-up = %d, want 3", n)
	}
	// And a cleared row records the empty set.
	patched := app.InventoryComponent{PURL: "pkg:rpm/redhat/kernel@4.18.0-553.80.1.el8_10", Name: "kernel", Version: "4.18.0-553.80.1.el8_10", Ecosystem: "rpm"}
	if _, err := recordCurrent(ctx, st, app.Match{
		ReleaseID: "rel-2", FaultlineID: f.ID(), CVE: cve, Component: patched,
		Verdict: domain.ClearedVendorFix(domain.VerdictGradeObserved, "vendor fix present"), OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	var b []string
	if err := pool.QueryRow(ctx, "SELECT verdict_behind FROM faultline_matches WHERE component_purl=$1", patched.PURL).Scan(&b); err != nil || len(b) != 0 {
		t.Errorf("cleared row behind = %v/%v, want the empty set", b, err)
	}

	// EDR-REBUILD-01 D30: the release read serves the recorded verdict of each live row.
	open1, err := st.ReleaseMatchVerdicts(ctx, "rel-1")
	if err != nil || len(open1) != 1 {
		t.Fatalf("rel-1 verdicts = %+v err %v", open1, err)
	}
	if v := open1[0]; v.CVE != cve || v.PURL != kernel.PURL || v.Version != kernel.Version || v.Ecosystem != "rpm" ||
		!v.State.IsOpen() || len(v.Behind) != 3 || v.FaultlineID != string(f.ID()) {
		t.Errorf("rel-1 verdict = %+v", v)
	}
	if cleared, err := st.ReleaseMatchVerdicts(ctx, "rel-2"); err != nil || len(cleared) != 1 ||
		cleared[0].State != domain.VerdictClearedVendorFix || len(cleared[0].Behind) != 0 {
		t.Errorf("rel-2 verdicts = %+v err %v", cleared, err)
	}
	if none, err := st.ReleaseMatchVerdicts(ctx, "rel-none"); err != nil || len(none) != 0 {
		t.Errorf("unknown release = %+v err %v", none, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE faultline_matches SET retired_at=now() WHERE release_id='rel-1'"); err != nil {
		t.Fatal(err)
	}
	if retired, err := st.ReleaseMatchVerdicts(ctx, "rel-1"); err != nil || len(retired) != 0 {
		t.Errorf("a retired row must not be served: %+v err %v", retired, err)
	}
}

// EDR-INCIDENT-01 D2: an advisory names the cards whose `fixed` statements carry it, in CVE
// order, matched case-insensitively; an advisory no card carries is an empty list.
func TestFaultlinesByAdvisory(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)
	fixed := func(pkg, advisory string) domain.Proposal {
		p, err := domain.NewApplicabilityProposal("redhat", time.Unix(1_700_000_000, 0), domain.Applicability{
			Package: pkg, Status: "fixed", Justification: "fixed in " + pkg,
			Scope:    value.ProductScope{Family: value.FamilyEnterpriseLinux, Major: "8"},
			Advisory: advisory, FixedVersion: pkg + "-0:1-1.el8",
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for cve, adv := range map[string]string{"CVE-2026-9002": "RHSA-2026:7001", "CVE-2026-9001": "RHSA-2026:7001", "CVE-2026-9003": "RHSA-2026:7002"} {
		if _, _, err := svc.FoldProposal(ctx, cveID(t, cve), fixed("kernel", adv)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.FaultlinesByAdvisory(ctx, "RHSA-2026:7001")
	if err != nil || len(got) != 2 || got[0].CVE().String() != "CVE-2026-9001" || got[1].CVE().String() != "CVE-2026-9002" {
		t.Fatalf("by advisory = %d err %v", len(got), err)
	}
	if len(got[0].Proposals()) != 1 || got[0].View().Applicabilities[0].Advisory != "RHSA-2026:7001" {
		t.Errorf("card not loaded whole: %+v", got[0])
	}
	if got, err := st.FaultlinesByAdvisory(ctx, "RHSA-2026:7002"); err != nil || len(got) != 1 {
		t.Errorf("second advisory = %d err %v", len(got), err)
	}
	if got, err := st.FaultlinesByAdvisory(ctx, "RHSA-2026:0000"); err != nil || len(got) != 0 {
		t.Errorf("unseen advisory = %d err %v", len(got), err)
	}
}

// TestWithdrawal_RetireRepointRestore — EDR-EVIDENCE-01 D11 end to end at the store: the
// release stops being judged from the withdrawn SBOM, the occurrences it alone named retire with
// the restorable reason and one note each, and a document in force that names a component again
// restores it with one ComponentRestored note. A duplicate retirement is never restored.
func TestWithdrawal_RetireRepointRestore(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	st := store.New(pool)
	svc := service(pool)
	f, _, err := svc.FoldProposal(ctx, cveID(t, "CVE-2026-111497"), vulnFactsCarriers(t, "nvd", "brotli"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := st.AdvanceInventory(ctx, "rel-w", "ev-wrong", now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO correlated_releases (release_id, evidence_id, last_discovered_at) VALUES ('rel-w','ev-wrong',$1)`, now); err != nil {
		t.Fatal(err)
	}
	brotli := app.InventoryComponent{PURL: "pkg:rpm/redhat/brotli@1.0.6-4.el8_10", Name: "brotli", Version: "1.0.6-4.el8_10", Ecosystem: "rpm"}
	nss := app.InventoryComponent{PURL: "pkg:rpm/redhat/nss@3.90.0-6.el8_9", Name: "nss", Version: "3.90.0-6.el8_9", Ecosystem: "rpm"}
	dup := app.InventoryComponent{PURL: "app:brotli@1.0.6-4.el8_10", Name: "brotli", Version: "1.0.6-4.el8_10"}
	for _, c := range []app.InventoryComponent{brotli, nss, dup} {
		if _, err := recordCurrent(ctx, st, app.Match{ReleaseID: "rel-w", FaultlineID: f.ID(), CVE: "CVE-2026-111497",
			Component: c, Verdict: domain.OpenVerdict(), DetectionOrigin: app.OriginDiscovery, OccurredAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if done, err := st.RetireMatch(ctx, app.DuplicateIdentityRow{ReleaseID: "rel-w", FaultlineID: f.ID(), PURL: dup.PURL}, now,
		domain.NewComponentRetired(f, "rel-w", dup.PURL, domain.RetiredDuplicateIdentity, now)); err != nil || !done {
		t.Fatalf("retire duplicate: %v/%v", done, err)
	}

	active, err := st.ActiveOccurrences(ctx, "rel-w")
	if err != nil || len(active) != 2 || active[0].DetectionOrigin != app.OriginDiscovery {
		t.Fatalf("active = %+v err=%v, want the two live rows", active, err)
	}
	if err := st.RepointRelease(ctx, "rel-w", "ev-wrong", "", now); err != nil {
		t.Fatal(err)
	}
	stamp, err := st.InventoryOf(ctx, "rel-w")
	if err != nil || stamp.Version != 2 || stamp.EvidenceID != "" {
		t.Errorf("stamp = %+v err=%v, want version 2 judging from no SBOM", stamp, err)
	}
	if n := count(t, pool, `SELECT count(*) FROM correlated_releases WHERE release_id='rel-w' AND evidence_id=''`); n != 1 {
		t.Error("the re-discovery ledger still names the withdrawn SBOM")
	}
	// Repointing a release judged from ANOTHER SBOM changes nothing.
	if err := st.RepointRelease(ctx, "rel-w", "ev-unrelated", "ev-x", now); err != nil {
		t.Fatal(err)
	}
	if again, _ := st.InventoryOf(ctx, "rel-w"); again != stamp {
		t.Errorf("stamp moved to %+v on an unrelated repoint", again)
	}

	retiredBefore := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentRetired)
	for _, o := range active {
		ev := domain.NewComponentRetired(f, "rel-w", o.PURL, domain.RetiredEvidenceWithdrawn, now)
		if done, err := st.RetireWithdrawn(ctx, "rel-w", o, now, ev); err != nil || !done {
			t.Fatalf("retire %s: %v/%v", o.PURL, done, err)
		}
		if done, err := st.RetireWithdrawn(ctx, "rel-w", o, now, ev); err != nil || done {
			t.Fatalf("second retire %s: %v/%v, want a no-op", o.PURL, done, err)
		}
	}
	if got := count(t, pool, "SELECT count(*) FROM knowledge_outbox WHERE event_type=$1", app.EventComponentRetired); got != retiredBefore+2 {
		t.Errorf("retirement notes = %d, want %d", got, retiredBefore+2)
	}
	if n := count(t, pool, `SELECT count(*) FROM faultline_matches WHERE release_id='rel-w' AND retired_reason=$1`, domain.RetiredEvidenceWithdrawn); n != 2 {
		t.Errorf("withdrawn rows = %d, want 2", n)
	}

	// The right SBOM arrives and still lists nss: its assessment restores the row. brotli moved
	// to a new build, a new purl, so the old row stays retired.
	if _, err := st.AdvanceInventory(ctx, "rel-w", "ev-right", now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []app.InventoryComponent{nss, dup} {
		if _, err := recordCurrent(ctx, st, app.Match{ReleaseID: "rel-w", FaultlineID: f.ID(), CVE: "CVE-2026-111497",
			Component: c, Verdict: domain.OpenVerdict(), DetectionOrigin: app.OriginDiscovery, OccurredAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, pool, `SELECT count(*) FROM faultline_matches WHERE component_purl=$1 AND retired_at IS NULL AND retired_reason=''`, nss.PURL); n != 1 {
		t.Error("nss was not restored by an assessment from the SBOM in force")
	}
	if n := count(t, pool, `SELECT count(*) FROM faultline_matches WHERE component_purl=$1 AND retired_at IS NOT NULL`, brotli.PURL); n != 1 {
		t.Error("the old brotli row must stay retired: nothing in force names it")
	}
	if n := count(t, pool, `SELECT count(*) FROM faultline_matches WHERE component_purl=$1 AND retired_reason=$2`, dup.PURL, domain.RetiredDuplicateIdentity); n != 1 {
		t.Error("a duplicate retirement must never be restored")
	}
	if n := count(t, pool, `SELECT count(*) FROM knowledge_outbox WHERE event_type=$1 AND payload->>'PURL'=$2 AND payload->>'CVE'='CVE-2026-111497'`, app.EventComponentRestored, nss.PURL); n != 1 {
		t.Errorf("restore notes = %d, want 1", n)
	}
}

// TestMatchRetiredReasonMigrationReversible — 000021 up → down → up: the reason column goes and
// comes back, and the up backfills every retired row as a duplicate (the only reason that existed).
func TestMatchRetiredReasonMigrationReversible(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `INSERT INTO faultlines (id, cve, stage, version, view, created_at, updated_at)
		VALUES ('fl-m21','CVE-2026-2121','created',1,'{}',now(),now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO faultline_matches (release_id, faultline_id, component_purl, matched_at, retired_at)
		VALUES ('rel-m21','fl-m21','app:x@1',now(),now())`); err != nil {
		t.Fatal(err)
	}
	m, err := migrate.New(migrationsDir(), testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		upErr := m.Up()
		m.Close()
		if upErr != nil && !errors.Is(upErr, migrate.ErrNoChange) {
			t.Fatalf("restore: %v", upErr)
		}
	})
	if err := m.Migrate(20); err != nil {
		t.Fatalf("down to 000020: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM information_schema.columns WHERE table_name='faultline_matches' AND column_name='retired_reason'`); n != 0 {
		t.Error("retired_reason survived the down migration")
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("up again: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM faultline_matches WHERE faultline_id='fl-m21' AND retired_reason='duplicate_identity'`); n != 1 {
		t.Error("the up migration must backfill the existing retirement as a duplicate")
	}
}
