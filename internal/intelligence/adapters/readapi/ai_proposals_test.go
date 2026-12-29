package readapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/intelligence/adapters/readapi"
	"github.com/themis-project/themis/internal/intelligence/app"
)

func TestAIProposalsKeepsOnlyTheAIs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("X-API-Key") != "k":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/v1/findings/f1":
			_, _ = w.Write([]byte(`{"proposals":[
			  {"proposer_kind":"system","stance":"not_affected","status":"accepted","raised_at":"2026-12-29T10:00:00Z"},
			  {"proposer_kind":"ai","stance":"affected","status":"rejected","raised_at":"2026-12-29T11:00:00Z"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := readapi.NewPrecedentClient(srv.URL, srv.Client()).WithAPIKey("k")

	got, err := c.AIProposals(context.Background(), "f1")
	want := []app.AIProposal{{Stance: "affected", Status: "rejected", RaisedAt: time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC)}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("proposals = %+v, err = %v", got, err)
	}
	if got, err := c.AIProposals(context.Background(), "gone"); err != nil || got != nil {
		t.Errorf("a missing finding: %+v, %v", got, err)
	}
	if _, err := c.WithAPIKey("").AIProposals(context.Background(), "f1"); err == nil {
		t.Error("a refused read must be an error, never an empty answer")
	}
}
