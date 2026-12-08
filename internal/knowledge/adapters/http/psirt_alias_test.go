package http_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	knhttp "github.com/themis-project/themis/internal/knowledge/adapters/http"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/platform/auth"
)

type aliasOut struct {
	ID                int64      `json:"id"`
	SourceVendor      *string    `json:"source_vendor"`
	SourceName        string     `json:"source_name"`
	ComponentIdentity string     `json:"component_identity"`
	State             string     `json:"state"`
	ActorID           string     `json:"actor_id"`
	SetAt             *time.Time `json:"set_at"`
	Reason            string     `json:"reason"`
	EndedAt           *time.Time `json:"ended_at"`
	EndedBy           *string    `json:"ended_by"`
	EndCause          *string    `json:"end_cause"`
}

// aliasServer serves the alert and the alias list over one store and one matching.
func aliasServer(t *testing.T) (*httptest.Server, *psirtMem, *fakePublishedSrc) {
	t.Helper()
	src := &fakePublishedSrc{rows: []app.PublishedCVE{{CVE: "CVE-2026-1", Published: time.Unix(1_700_000_000, 0).UTC(), Severity: "critical", Score: 9.8}}}
	svc, matching, mem := psirtWithMatching(fakeWorldIndex{src: src}, true)
	repo := fakeRepo{card: sampleCard(t), found: true}
	h := knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).
		WithPSIRT(svc).WithAliases(app.NewAliasService(mem, feedClock{}).WithTies(matching))
	srv := httptest.NewServer(asKey(h.Router()))
	t.Cleanup(srv.Close)
	return srv, mem, src
}

// EDR-PSIRT-02 D6: an admin states an alias; the actor is the key and never the body; the
// statement takes effect on the stored matches at once and the kept alert answers are dropped;
// a later statement ends the one in force and both stay readable.
func TestPSIRTAliases_SetAndList(t *testing.T) {
	srv, _, src := aliasServer(t)
	u := srv.URL + "/psirt/aliases"
	matchKind := func() string {
		t.Helper()
		_, body := get(t, srv.URL+"/psirt/alerts")
		var out struct {
			Alerts []struct {
				Matches []struct {
					Kind string `json:"kind"`
				} `json:"matches"`
			} `json:"alerts"`
		}
		if err := json.Unmarshal(body, &out); err != nil || len(out.Alerts) != 1 {
			t.Fatalf("alerts: %v: %s", err, body)
		}
		if len(out.Alerts[0].Matches) == 0 {
			return ""
		}
		return out.Alerts[0].Matches[0].Kind
	}
	if matchKind() != "name" || src.calls != 1 {
		t.Fatalf("before any statement the tie is on the name rung (index reads %d)", src.calls)
	}

	confirm := `{"source_vendor":"Acme","source_name":"libfoo","component_identity":"name:libfoo","state":"confirmed","reason":"the same code","actor_id":"somebody-else"}`
	s, raw := call(t, http.MethodPost, u, auth.ScopeAdmin, confirm)
	var res struct {
		Alias          aliasOut `json:"alias"`
		MatchesUpdated bool     `json:"matches_updated"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || s != http.StatusCreated {
		t.Fatalf("confirm: status %d, %v: %s", s, err, raw)
	}
	a := res.Alias
	if a.ID == 0 || a.SourceVendor == nil || *a.SourceVendor != "acme" || a.SourceName != "libfoo" || a.ComponentIdentity != "name:libfoo" ||
		a.State != "confirmed" || a.ActorID != "key:k-admin" || a.SetAt == nil || a.Reason != "the same code" ||
		a.EndedAt != nil || a.EndedBy != nil || a.EndCause != nil || !res.MatchesUpdated {
		t.Errorf("recorded = %+v, updated %v", a, res.MatchesUpdated)
	}
	if matchKind() != "alias" || src.calls != 2 {
		t.Errorf("the next read shows the confirmed tie (index reads %d)", src.calls)
	}

	// Auth off on this node: there is no principal, and the record says so.
	reject := `{"source_vendor":"acme","source_name":"libfoo","component_identity":"name:libfoo","state":"rejected","reason":"another libfoo"}`
	s, raw = call(t, http.MethodPost, u, "", reject)
	if err := json.Unmarshal(raw, &res); err != nil || s != http.StatusCreated || res.Alias.ActorID != "dev:unauthenticated" || res.Alias.State != "rejected" {
		t.Fatalf("reject with auth off: status %d, %v: %s", s, err, raw)
	}
	if matchKind() != "" {
		t.Error("a rejected name ties nothing any more")
	}

	var list []aliasOut
	s, raw = call(t, http.MethodGet, u, auth.ScopeRead, "")
	if err := json.Unmarshal(raw, &list); err != nil || s != http.StatusOK || len(list) != 1 || list[0].State != "rejected" {
		t.Errorf("in force: status %d, %v: %s", s, err, raw)
	}
	s, raw = call(t, http.MethodGet, u+"?history=true", auth.ScopeRead, "")
	if err := json.Unmarshal(raw, &list); err != nil || s != http.StatusOK || len(list) != 2 {
		t.Fatalf("history: status %d, %v: %s", s, err, raw)
	}
	if e := list[0]; e.State != "confirmed" || e.EndedAt == nil || e.EndedBy == nil || *e.EndedBy != "dev:unauthenticated" || e.EndCause == nil || *e.EndCause != "superseded" {
		t.Errorf("the ended statement = %+v", e)
	}
}

// The write floor is admin and nothing less: a product-scoped key is write-capable and must
// still be refused, because an alias changes matching for every product. Refusals and
// failures record nothing.
func TestPSIRTAliases_RefusalsAndFailures(t *testing.T) {
	srv, mem, _ := aliasServer(t)
	u := srv.URL + "/psirt/aliases"
	ok := `{"source_name":"libfoo","component_identity":"name:libfoo","state":"confirmed","reason":"the same code"}`
	for name, tc := range map[string]struct {
		scope, body string
		want        int
	}{
		"product key": {auth.ProductScopePrefix + "p1", ok, http.StatusForbidden},
		"read key":    {auth.ScopeRead, ok, http.StatusForbidden},
		"bad body":    {auth.ScopeAdmin, `{`, http.StatusBadRequest},
		"no reason":   {auth.ScopeAdmin, `{"source_name":"libfoo","component_identity":"name:libfoo","state":"confirmed"}`, http.StatusBadRequest},
		"bad state":   {auth.ScopeAdmin, `{"source_name":"libfoo","component_identity":"name:libfoo","state":"maybe","reason":"x"}`, http.StatusBadRequest},
	} {
		if s, raw := call(t, http.MethodPost, u, tc.scope, tc.body); s != tc.want {
			t.Errorf("%s: status %d, want %d: %s", name, s, tc.want, raw)
		}
	}
	if len(mem.aliases) != 0 {
		t.Errorf("a refused statement was recorded: %+v", mem.aliases)
	}

	mem.err = errors.New("db down")
	if s, _ := call(t, http.MethodPost, u, auth.ScopeAdmin, ok); s != http.StatusInternalServerError {
		t.Errorf("store down on write = %d, want 500", s)
	}
	if s, _ := call(t, http.MethodGet, u, auth.ScopeRead, ""); s != http.StatusInternalServerError {
		t.Errorf("store down on read = %d, want 500", s)
	}

	// A node without the alias list says so on both routes.
	repo := fakeRepo{card: sampleCard(t), found: true}
	bare := httptest.NewServer(knhttp.NewHandler(app.NewReadService(repo, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{})).Router())
	defer bare.Close()
	if s, _ := call(t, http.MethodGet, bare.URL+"/psirt/aliases", "", ""); s != http.StatusServiceUnavailable {
		t.Errorf("list, not wired = %d, want 503", s)
	}
	if s, _ := call(t, http.MethodPost, bare.URL+"/psirt/aliases", "", ok); s != http.StatusServiceUnavailable {
		t.Errorf("set, not wired = %d, want 503", s)
	}
}

// PSIRT-BULLETIN-ACTOR-1: the person the dashboard names beside its key is recorded on the
// alias statement as that key's statement.
func TestPSIRTAliases_OperatorNamedByTheDashboard(t *testing.T) {
	srv, _, _ := aliasServer(t)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/psirt/aliases", strings.NewReader(
		`{"source_name":"libfoo","component_identity":"name:libfoo","state":"confirmed","reason":"same"}`))
	req.Header.Set("X-Test-Scope", auth.ScopeAdmin)
	req.Header.Set(auth.OperatorHeader, "alice")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var res struct {
		Alias aliasOut `json:"alias"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil || resp.StatusCode != http.StatusCreated || res.Alias.ActorID != "key:k-admin operator:alice" {
		t.Fatalf("status %d, actor %q, %v", resp.StatusCode, res.Alias.ActorID, err)
	}
}
