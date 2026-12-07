package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	knhttp "github.com/themis-project/themis/internal/knowledge/adapters/http"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
	"github.com/themis-project/themis/internal/platform/auth"
)

type announceMem struct {
	got domain.ReannounceRequest
	ev  domain.AssociationAnnounced
	err error
}

func (m *announceMem) Reannounce(_ context.Context, r domain.ReannounceRequest) (domain.AssociationAnnounced, error) {
	m.got = r
	return m.ev, m.err
}

func announceServer(t *testing.T, mem *announceMem) *httptest.Server {
	t.Helper()
	h := knhttp.NewHandler(app.NewReadService(&fakeRepo{}, fakeProjection{}), app.NewFeedHealthService(fakeFeedStore{}, feedClock{}))
	if mem != nil {
		h = h.WithAnnounce(app.NewAnnounceService(mem, feedClock{}))
	}
	srv := httptest.NewServer(asKey(h.Router()))
	t.Cleanup(srv.Close)
	return srv
}

// EDR-PSIRT-02 D9 operation 1: a person tells one tie's state again, admin only, with a
// reason, recorded against the key that asked.
func TestReannouncePSIRTAssociation(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	mem := &announceMem{ev: domain.AssociationAnnounced{
		AssociationID: 7, ReleaseID: "rel-a", FaultlineID: "fl-1", CVE: "CVE-2026-0001", AssociationState: "match", Rung: 1,
		StateKey: "match", Evidence: "pkg:rpm/acme/lib@1 matched by the engine", VersionStatus: "affected", OccurredAt: at,
	}}
	srv := announceServer(t, mem)
	u := srv.URL + "/psirt/associations/7/announce"
	s, raw := call(t, http.MethodPost, u, auth.ScopeAdmin, `{"reason":"the exposure changed","actor_id":"somebody-else"}`)
	var out struct {
		AssociationID int64  `json:"association_id"`
		StateKey      string `json:"state_key"`
		FaultlineID   string `json:"faultline_id"`
		Evidence      string `json:"evidence"`
		VersionStatus string `json:"version_status"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || s != http.StatusOK {
		t.Fatalf("announce: status %d, %v: %s", s, err, raw)
	}
	if out.AssociationID != 7 || out.StateKey != "match" || out.FaultlineID != "fl-1" || out.Evidence == "" || out.VersionStatus != "affected" {
		t.Errorf("announce = %+v", out)
	}
	if mem.got.AssociationID != 7 || mem.got.ActorID != "key:k-admin" || mem.got.Reason != "the exposure changed" {
		t.Errorf("request = %+v", mem.got)
	}

	// A candidate with no card states neither.
	mem.ev = domain.AssociationAnnounced{AssociationID: 8, AssociationState: "candidate", Rung: 3, StateKey: "candidate:3", VersionStatus: "unknown"}
	if s, raw = call(t, http.MethodPost, srv.URL+"/psirt/associations/8/announce", auth.ScopeAdmin, `{"reason":"why"}`); s != http.StatusOK {
		t.Fatalf("candidate: status %d: %s", s, raw)
	}
	var cand map[string]any
	if err := json.Unmarshal(raw, &cand); err != nil || cand["faultline_id"] != nil || cand["evidence"] != nil {
		t.Errorf("candidate = %s", raw)
	}
}

func TestReannouncePSIRTAssociation_Refusals(t *testing.T) {
	mem := &announceMem{}
	srv := announceServer(t, mem)
	u := srv.URL + "/psirt/associations/7/announce"
	for name, c := range map[string]struct {
		scope, body string
		err         error
		want        int
	}{
		"a read key":  {auth.ScopeRead, `{"reason":"why"}`, nil, http.StatusForbidden},
		"not JSON":    {auth.ScopeAdmin, `{`, nil, http.StatusBadRequest},
		"no reason":   {auth.ScopeAdmin, `{"reason":" "}`, nil, http.StatusBadRequest},
		"no such tie": {auth.ScopeAdmin, `{"reason":"why"}`, app.ErrAssociationNotFound, http.StatusNotFound},
		"retired":     {auth.ScopeAdmin, `{"reason":"why"}`, app.ErrAssociationRetired, http.StatusConflict},
		"store down":  {auth.ScopeAdmin, `{"reason":"why"}`, errors.New("db down"), http.StatusInternalServerError},
	} {
		mem.err = c.err
		if s, raw := call(t, http.MethodPost, u, c.scope, c.body); s != c.want {
			t.Errorf("%s: status %d, want %d: %s", name, s, c.want, raw)
		}
	}
	if s, raw := call(t, http.MethodPost, announceServer(t, nil).URL+"/psirt/associations/7/announce", auth.ScopeAdmin, `{"reason":"why"}`); s != http.StatusServiceUnavailable {
		t.Errorf("unwired: status %d: %s", s, raw)
	}
}
