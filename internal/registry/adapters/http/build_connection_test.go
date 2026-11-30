package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/platform/auth"
	reghttp "github.com/themis-project/themis/internal/registry/adapters/http"
	"github.com/themis-project/themis/internal/registry/adapters/http/gen"
	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

type memConnections struct {
	recs map[string][]domain.BuildConnectionRecord
	err  error
}

func (m *memConnections) AppendBuildConnection(_ context.Context, r domain.BuildConnectionRecord) (domain.BuildConnectionRecord, error) {
	if m.err != nil {
		return domain.BuildConnectionRecord{}, m.err
	}
	r.Revision = len(m.recs[r.ProductID]) + 1
	m.recs[r.ProductID] = append([]domain.BuildConnectionRecord{r}, m.recs[r.ProductID]...)
	return r, nil
}

func (m *memConnections) BuildConnectionHistory(_ context.Context, id string) ([]domain.BuildConnectionRecord, error) {
	return m.recs[id], m.err
}

func (m *memConnections) CurrentBuildConnections(context.Context) ([]domain.BuildConnectionRecord, error) {
	var out []domain.BuildConnectionRecord
	for _, h := range m.recs {
		if !h[0].Removed {
			out = append(out, h[0])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProductID < out[j].ProductID })
	return out, m.err
}

func connectionServer(t *testing.T, repo app.Repository, store app.BuildConnectionStore, p *auth.Principal) *httptest.Server {
	t.Helper()
	svc := app.NewRegistryService(repo, &seqIDs{})
	if store != nil {
		svc.WithBuildConnections(store, func() time.Time { return time.Unix(1_700_000_000, 0) })
	}
	inner := reghttp.NewHandler(svc).Router()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p != nil {
			r = r.WithContext(auth.WithPrincipal(r.Context(), *p))
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const connBody = `{"connection":{"server_url":"https://ci.example/","jobs":{"team/build":{"parameters":{"BRANCH":{"rule":"branch","required":true},"KIND":{"rule":"enum","values":["full","quick"]}}}}},"actor":"alice"}`

// D47: a Product's connection is stored as a revision, read back with its history, listed for
// the connector, and a removal takes it off that list.
func TestBuildConnection_StoreReadListRemove(t *testing.T) {
	e := seedEstate(t)
	admin := auth.Principal{KeyID: "k-a", Name: "admin", Scopes: []string{auth.ScopeAdmin}}
	srv := connectionServer(t, e.repo, &memConnections{recs: map[string][]domain.BuildConnectionRecord{}}, &admin)
	url := srv.URL + "/products/" + e.p1 + "/build-connection"

	var none gen.BuildConnectionHistory
	if code := getJSON(t, url, &none); code != 200 || none.Current != nil || len(none.History) != 0 {
		t.Fatalf("nothing stored = %d %+v", code, none)
	}
	code, body := put(t, url, connBody)
	var rec gen.BuildConnectionRecord
	if code != http.StatusOK || json.Unmarshal(body, &rec) != nil || rec.Revision != 1 || rec.ProductId != e.p1 || rec.Removed ||
		rec.Actor != "alice" || rec.Via == nil || *rec.Via != "admin" || rec.Sha256 == nil || len(*rec.Sha256) != 64 || rec.Connection == nil ||
		rec.Connection.ServerUrl != "https://ci.example" {
		t.Fatalf("put = %d %s", code, body)
	}
	job := rec.Connection.Jobs["team/build"]
	if p := job.Parameters["BRANCH"]; p.Rule != "branch" || p.Required == nil || !*p.Required {
		t.Errorf("parameter BRANCH: %s", body)
	}
	if p := job.Parameters["KIND"]; p.Values == nil || len(*p.Values) != 2 {
		t.Errorf("parameter KIND: %s", body)
	}

	var hist gen.BuildConnectionHistory
	if code := getJSON(t, url, &hist); code != 200 || hist.Current == nil || hist.Current.Revision != 1 || len(hist.History) != 1 {
		t.Fatalf("history = %d %+v", code, hist)
	}
	var list gen.BuildConnectionList
	if code := getJSON(t, srv.URL+"/build-connections", &list); code != 200 || len(list.Connections) != 1 || list.Connections[0].ProductId != e.p1 {
		t.Fatalf("list = %d %+v", code, list)
	}

	code, body = del(t, url+"?actor=bob")
	var gone gen.BuildConnectionRecord
	if code != http.StatusOK || json.Unmarshal(body, &gone) != nil || !gone.Removed || gone.Revision != 2 || gone.Connection != nil || gone.Sha256 != nil {
		t.Fatalf("removal = %d %s", code, body)
	}
	if code := getJSON(t, srv.URL+"/build-connections", &list); code != 200 || len(list.Connections) != 0 {
		t.Errorf("list after removal = %d %+v", code, list)
	}
	if code, _ := del(t, url+"?actor=bob"); code != http.StatusNotFound {
		t.Errorf("second removal = %d", code)
	}
}

func TestBuildConnection_Refusals(t *testing.T) {
	e := seedEstate(t)
	store := &memConnections{recs: map[string][]domain.BuildConnectionRecord{}}
	srv := connectionServer(t, e.repo, store, nil)
	url := srv.URL + "/products/" + e.p1 + "/build-connection"

	bad := map[string]string{
		"not json":      `{`,
		"no actor":      strings.Replace(connBody, `,"actor":"alice"`, "", 1),
		"no connection": `{"actor":"alice"}`,
		"plain http":    `{"connection":{"server_url":"http://ci.example","jobs":{"a":{"parameters":{}}}},"actor":"alice"}`,
		"no jobs":       `{"connection":{"server_url":"https://ci.example","jobs":{}},"actor":"alice"}`,
		"unknown field": `{"connection":{"server_url":"https://ci.example","token":"x","jobs":{"a":{"parameters":{}}}},"actor":"alice"}`,
		"secret name":   `{"connection":{"server_url":"https://ci.example","jobs":{"a":{"parameters":{"API_TOKEN":{"rule":"text"}}}}},"actor":"alice"}`,
		"over the body": `{"connection":{"server_url":"https://ci.example/` + strings.Repeat("x", 130*1024) + `","jobs":{}},"actor":"alice"}`,
	}
	for name, body := range bad {
		if code, raw := put(t, url, body); code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, code, raw)
		}
	}
	// With auth off no key name is recorded.
	code, raw := put(t, url, connBody)
	var rec gen.BuildConnectionRecord
	if code != http.StatusOK || json.Unmarshal(raw, &rec) != nil || rec.Via != nil {
		t.Errorf("auth off = %d %s", code, raw)
	}
	if code, _ := put(t, srv.URL+"/products/missing/build-connection", connBody); code != http.StatusNotFound {
		t.Errorf("unknown product = %d", code)
	}
	if code, _ := del(t, url+"?actor=%20"); code != http.StatusBadRequest {
		t.Errorf("removal without actor = %d", code)
	}
	if code, _ := del(t, url); code != http.StatusBadRequest {
		t.Errorf("removal with no actor parameter = %d", code)
	}
	if code := getJSON(t, srv.URL+"/products/missing/build-connection", nil); code != http.StatusNotFound {
		t.Errorf("unknown product read = %d", code)
	}
	store.err = errors.New("db")
	if code, _ := put(t, url, connBody); code != http.StatusInternalServerError {
		t.Errorf("store error on put = %d", code)
	}
	if code := getJSON(t, srv.URL+"/build-connections", nil); code != http.StatusInternalServerError {
		t.Errorf("store error on list = %d", code)
	}
	unwired := connectionServer(t, e.repo, nil, nil)
	if code := getJSON(t, unwired.URL+"/products/"+e.p1+"/build-connection", nil); code != http.StatusServiceUnavailable {
		t.Errorf("unwired = %d", code)
	}

	// A key scoped to another product cannot write or remove this product's connection, and
	// the key of the product itself can.
	foreign := productKey(e.alpha)
	scoped := connectionServer(t, e.repo, &memConnections{recs: map[string][]domain.BuildConnectionRecord{}}, &foreign)
	code, raw = put(t, scoped.URL+"/products/"+e.p1+"/build-connection", connBody)
	wantForbidden(t, "foreign put", code, raw)
	code, raw = del(t, scoped.URL+"/products/"+e.p1+"/build-connection?actor=alice")
	wantForbidden(t, "foreign delete", code, raw)
	if code, raw := put(t, scoped.URL+"/products/"+e.alpha+"/build-connection", connBody); code != http.StatusOK {
		t.Errorf("own product put = %d %s", code, raw)
	}
}
