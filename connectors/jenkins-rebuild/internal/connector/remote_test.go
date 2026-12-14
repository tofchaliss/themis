package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// remoteConfig is a configuration whose rules come from Themis (D47).
func remoteConfig(t *testing.T, change func(m map[string]any)) Config {
	t.Helper()
	raw := configWith(t, func(m map[string]any) {
		delete(m, "allow")
		delete(m, "jobs")
		m["themis"].(map[string]any)["connections_url"] = "https://themis.example/registry/api/v1/build-connections"
		if change != nil {
			change(m)
		}
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfig_RulesFromThemis(t *testing.T) {
	cfg := remoteConfig(t, nil)
	if time.Duration(cfg.ConnectionsRefresh) != DefaultConnectionsRefresh {
		t.Errorf("default refresh = %s", time.Duration(cfg.ConnectionsRefresh))
	}
	themis := func(field string, v any) func(map[string]any) {
		return func(m map[string]any) { m["themis"].(map[string]any)[field] = v }
	}
	bad := map[string]func(map[string]any){
		"allow beside the url": func(m map[string]any) {
			m["allow"] = []any{map[string]any{"product_id": "p", "project_id": "q", "jobs": []any{"build"}}}
		},
		"jobs beside the url": func(m map[string]any) { m["jobs"] = map[string]any{"build": map[string]any{}} },
		"plain http":          themis("connections_url", "http://themis.example/x"),
		"refresh too short":   func(m map[string]any) { m["connections_refresh"] = "1s" },
	}
	for name, change := range bad {
		raw := configWith(t, func(m map[string]any) {
			delete(m, "allow")
			delete(m, "jobs")
			m["themis"].(map[string]any)["connections_url"] = "https://themis.example/x"
			change(m)
		})
		if _, err := ParseConfig(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseConfig(configWith(t, themis("connections_key_env", "RKEY"))); err == nil {
		t.Error("a key for the rules without the address of the rules: accepted")
	}

	// The key of the rules read is the status key unless an own one is named.
	env := map[string]string{"SIGN": "s", "KEY": "k", "TOKEN": "t"}
	get := func(k string) string { return env[k] }
	if s, err := cfg.LoadSecrets(get); err != nil || s.ConnectionsKey != "k" {
		t.Errorf("shared key: %+v %v", s, err)
	}
	own := remoteConfig(t, themis("connections_key_env", "RKEY"))
	if _, err := own.LoadSecrets(get); err == nil || !strings.Contains(err.Error(), "RKEY") {
		t.Errorf("an empty own key must be named: %v", err)
	}
	env["RKEY"] = "r"
	if s, err := own.LoadSecrets(get); err != nil || s.ConnectionsKey != "r" || s.ThemisAPIKey != "k" {
		t.Errorf("own key: %+v %v", s, err)
	}
}

// A build server over plain http is accepted, and said: on /status and by the flag the start
// log uses. The loopback address and https are not flagged.
func TestPlainHTTPBuildServerIsAcceptedAndShown(t *testing.T) {
	jenkins := func(u string) func(map[string]any) {
		return func(m map[string]any) { m["jenkins"].(map[string]any)["url"] = u }
	}
	for u, want := range map[string]bool{"http://ci.example:8080": true, "https://ci.example": false, "http://127.0.0.1:8080": false} {
		cfg, err := ParseConfig(configWith(t, jenkins(u)))
		if err != nil || cfg.PlainHTTPBuildServer() != want {
			t.Errorf("%s: plain http = %v, want %v (%v)", u, cfg.PlainHTTPBuildServer(), want, err)
		}
	}
	r := newRig(t)
	r.cfg.Jenkins.URL = "http://ci.example:8080"
	if !statusOf(t, r.instance("plain")).PlainHTTPBuildServer || statusOf(t, r.c).PlainHTTPBuildServer {
		t.Error("/status must show plain http for this instance only")
	}
}

func TestSameServer(t *testing.T) {
	same := [][2]string{
		{"https://ci.example", "https://ci.example/"},
		{"https://CI.Example/jenkins/", "https://ci.example/jenkins"},
		{" https://ci.example:8443 ", "https://ci.example:8443"},
	}
	for _, p := range same {
		if !sameServer(p[0], p[1]) {
			t.Errorf("%q and %q are the same server", p[0], p[1])
		}
	}
	other := [][2]string{
		{"https://ci.example", "https://ci2.example"},
		{"https://ci.example", "http://ci.example"},
		{"https://ci.example/a", "https://ci.example/b"},
		{"https://ci.example", "https://ci.example:8443"},
		{"", ""}, {"::", "::"}, {"ci.example", "ci.example"},
	}
	for _, p := range other {
		if sameServer(p[0], p[1]) {
			t.Errorf("%q and %q are not the same server", p[0], p[1])
		}
	}
}

const twoConnections = `{"connections":[
	{"product_id":"prod-1","revision":3,"connection":{"server_url":"https://ci.example/","jobs":{
		"team/build-image":{"parameters":{"BRANCH":{"rule":"branch","required":true},"PUSH":{"rule":"bool"},"RETRIES":{"rule":"int"}}}}}},
	{"product_id":"prod-2","revision":1,"connection":{"server_url":"https://other-ci.example","jobs":{"x/y":{"parameters":{}}}}},
	{"product_id":"prod-3","revision":1,"connection":{"server_url":"https://ci.example","jobs":{"bad name!":{"parameters":{}}}}},
	{"product_id":"prod-4","revision":1,"connection":{"server_url":"https://ci.example","jobs":{"a":{"parameters":{"THEMIS_ATTEMPT":{"rule":"text"}}}}}},
	{"product_id":"prod-5","revision":1,"connection":{"server_url":"https://ci.example","jobs":{"a":{"parameters":{"X":{"rule":"shell"}}}}}},
	{"product_id":"prod-6","revision":1,"connection":{"server_url":"https://ci.example","jobs":{}}},
	{"product_id":"","revision":1,"connection":{"server_url":"https://ci.example","jobs":{"a":{"parameters":{}}}}}
]}`

// The reader keeps the connections of its own build server, sends the key, and leaves out a
// Product whose connection it cannot use, without holding back the others.
func TestThemisRules_Fetch(t *testing.T) {
	var gotKey string
	answer, status := twoConnections, http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-API-Key")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	src := NewThemisRules(srv.URL, "read-key", "https://ci.example", time.Second)
	ctx := context.Background()

	rules, err := src.Fetch(ctx)
	if err != nil || gotKey != "read-key" {
		t.Fatalf("fetch: %v key %q", err, gotKey)
	}
	if rules.Source != RulesFromThemis || rules.Products() != 1 || len(rules.Jobs()) != 1 || rules.Jobs()[0] != "team/build-image" {
		t.Fatalf("rules: %d products, jobs %v", rules.Products(), rules.Jobs())
	}
	if len(rules.Skipped) != 4 || rules.Skipped["prod-3"] == "" || rules.Skipped["prod-4"] == "" || rules.Skipped["prod-5"] == "" || rules.Skipped["prod-6"] == "" {
		t.Errorf("skipped: %v", rules.Skipped)
	}
	// Rules from Themis are per Product: any Project of it, no other Product.
	if _, ok := rules.schema("prod-1", "any-project", "team/build-image"); !ok {
		t.Error("the product's job must be allowed for each of its projects")
	}
	if _, ok := rules.schema("prod-2", "p", "x/y"); ok {
		t.Error("a product of another build server must not be allowed here")
	}
	if _, ok := rules.schema("prod-1", "p", "team/other"); ok {
		t.Error("a job that is not named must not be allowed")
	}
	again, _ := src.Fetch(ctx)
	if !rules.same(again) || rules.same(nil) {
		t.Error("the same answer must give the same rules")
	}

	for name, c := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"refused key":     {http.StatusForbidden, `{}`, "refused the key"},
		"server error":    {http.StatusInternalServerError, `{}`, "500"},
		"not json":        {http.StatusOK, `<html>`, "not the expected JSON"},
		"no list":         {http.StatusOK, `{}`, "not the expected JSON"},
		"too large":       {http.StatusOK, `{"connections":[],"pad":"` + strings.Repeat("x", maxRulesBytes) + `"}`, "larger than"},
		"unauthenticated": {http.StatusUnauthorized, `{}`, "refused the key"},
	} {
		answer, status = c.body, c.status
		if _, err := src.Fetch(ctx); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	srv.Close()
	if _, err := src.Fetch(ctx); err == nil {
		t.Error("an unreachable themis must be an error")
	}
	if _, err := (&ThemisRules{URL: "://bad", Client: http.DefaultClient}).Fetch(ctx); err == nil {
		t.Error("a bad address must be an error")
	}
}

type fakeSource struct {
	mu    sync.Mutex
	rules *Rules
	err   error
}

func (f *fakeSource) Fetch(context.Context) (*Rules, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rules, f.err
}

func (f *fakeSource) set(r *Rules, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules, f.err = r, err
}

func productRules(product string, jobs ...string) *Rules {
	e := ruleEntry{ProductID: product, Jobs: map[string]JobSchema{}}
	for _, j := range jobs {
		e.Jobs[j] = JobSchema{Parameters: map[string]ParamRule{
			"BRANCH": {Rule: RuleBranch, Required: true}, "PUSH": {Rule: RuleBool}, "RETRIES": {Rule: RuleInt}}}
	}
	return newRules(RulesFromThemis, []ruleEntry{e}, nil)
}

func remoteRig(t *testing.T, src RulesSource) *rig {
	t.Helper()
	store, err := OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{cfg: remoteConfig(t, nil), store: store, builder: newBuilder(), reporter: &fakeReporter{}, clock: &clock{t: t0}}
	r.c = r.instance("worker-a").WithRulesSource(src)
	return r
}

func statusOf(t *testing.T, c *Connector) Status {
	t.Helper()
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/status", nil))
	var st Status
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// D47: the connector does not start without its rules; once it has them, a request for an
// allowed job goes through, and a change made in Themis is in force after the next read.
func TestRulesFromThemis_StartAllowChange(t *testing.T) {
	ctx := context.Background()
	src := &fakeSource{err: errors.New("themis down")}
	r := remoteRig(t, src)

	if err := r.c.CheckCredential(ctx); err == nil {
		t.Fatal("no rules read: the connector must not start")
	}
	if r.c.Jobs() != nil {
		t.Errorf("jobs before any rules: %v", r.c.Jobs())
	}
	// Before any rules every request is refused, never passed.
	r.receive(t, eventBody("intent-0", t0, goodBuild))
	if rec := r.record(t, "intent-0"); rec.State != StateRefused || !strings.Contains(rec.Reason, "no rules") {
		t.Fatalf("without rules = %+v", rec)
	}
	if st := statusOf(t, r.c); st.Rules.Source != RulesFromThemis || st.Rules.Error == "" || st.Rules.LoadedAt != nil {
		t.Errorf("status without rules = %+v", st.Rules)
	}

	src.set(productRules("prod-1", "team/build-image"), nil)
	if err := r.c.CheckCredential(ctx); err != nil {
		t.Fatalf("start with rules: %v", err)
	}
	if st := statusOf(t, r.c); st.Rules.Products != 1 || st.Rules.Jobs != 1 || st.Rules.Error != "" || st.Rules.LoadedAt == nil {
		t.Errorf("status with rules = %+v", st.Rules)
	}
	r.receive(t, eventBody("intent-1", t0, goodBuild))
	r.c.Recover(ctx)
	if rec := r.record(t, "intent-1"); rec.State != StateSubmitted {
		t.Fatalf("allowed request = %+v", rec)
	}

	// The person takes the job out in the GUI: after the next read it is refused.
	src.set(productRules("prod-1", "team/other"), nil)
	if err := r.c.RefreshRules(ctx); err != nil {
		t.Fatal(err)
	}
	r.receive(t, eventBody("intent-2", t0, goodBuild))
	if rec := r.record(t, "intent-2"); rec.State != StateRefused {
		t.Fatalf("after the change = %+v", rec)
	}
	// The connection is removed: nothing is left, and that needs no credential check.
	r.builder.credErr = errors.New("must not be asked")
	src.set(newRules(RulesFromThemis, nil, nil), nil)
	if err := r.c.RefreshRules(ctx); err != nil {
		t.Fatalf("empty rules: %v", err)
	}
	if st := statusOf(t, r.c); st.Rules.Products != 0 || st.Rules.Jobs != 0 {
		t.Errorf("status with empty rules = %+v", st.Rules)
	}
}

// A read that fails, or new rules the credential does not fit, leave the rules in force as
// they were. The reason shows on /status and clears with the next good read.
func TestRulesFromThemis_FailClosedKeepsOldRules(t *testing.T) {
	ctx := context.Background()
	src := &fakeSource{rules: productRules("prod-1", "team/build-image")}
	r := remoteRig(t, src)
	if err := r.c.CheckCredential(ctx); err != nil {
		t.Fatal(err)
	}
	loaded := statusOf(t, r.c).Rules.LoadedAt

	src.set(nil, errors.New("themis down"))
	r.clock.add(time.Minute)
	if err := r.c.RefreshRules(ctx); err == nil {
		t.Fatal("a failed read must be an error")
	}
	st := statusOf(t, r.c)
	if st.Rules.Jobs != 1 || st.Rules.Error == "" || st.Rules.LoadedAt == nil || !st.Rules.LoadedAt.Equal(*loaded) {
		t.Fatalf("after a failed read = %+v", st.Rules)
	}

	// New rules name a job the credential cannot see: they do not come in force.
	src.set(productRules("prod-1", "team/build-image", "team/secret"), nil)
	r.builder.credErr = errors.New("the credential check failed: the allow-listed job \"team/secret\" is not visible")
	if err := r.c.RefreshRules(ctx); err == nil {
		t.Fatal("rules the credential does not fit must be an error")
	}
	if jobs := r.c.Jobs(); len(jobs) != 1 || jobs[0] != "team/build-image" {
		t.Fatalf("jobs in force = %v", jobs)
	}
	r.receive(t, eventBody("intent-1", t0, goodBuild))
	if rec := r.record(t, "intent-1"); rec.State != StateReceived {
		t.Fatalf("the old rules must still allow = %+v", rec)
	}

	// A broad credential is accepted for new rules only by the setting, as at start.
	r.builder.credErr = ErrBroadCredential
	if err := r.c.RefreshRules(ctx); !errors.Is(err, ErrBroadCredential) {
		t.Fatalf("broad credential: %v", err)
	}
	r.cfg.Jenkins.AcceptBroadCredential = true
	accepting := r.instance("worker-b").WithRulesSource(src)
	if err := accepting.RefreshRules(ctx); err != nil || !statusOf(t, accepting).BroadCredentialAccepted {
		t.Fatalf("accepted by setting: %v", err)
	}
	// The credential fits again: the exception is no longer shown.
	r.builder.credErr = nil
	src.set(productRules("prod-1", "team/build-image"), nil)
	if err := accepting.RefreshRules(ctx); err != nil || statusOf(t, accepting).BroadCredentialAccepted {
		t.Fatalf("narrow again: %v", err)
	}

	r.builder.credErr = nil
	r.clock.add(time.Minute)
	if err := r.c.RefreshRules(ctx); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(t, r.c); st.Rules.Error != "" || !st.Rules.LoadedAt.After(*loaded) {
		t.Errorf("after a good read = %+v", st.Rules)
	}
}

// The worker reads the rules again on its timer.
func TestRulesFromThemis_RunRefreshes(t *testing.T) {
	src := &fakeSource{rules: productRules("prod-1", "team/build-image")}
	store, err := OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := remoteConfig(t, nil)
	cfg.ConnectionsRefresh = Duration(10 * time.Millisecond)
	c := New(cfg, testSecret, store, newBuilder(), &fakeReporter{}, "worker-a", nil).WithRulesSource(src)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(c.Jobs()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if jobs := c.Jobs(); len(jobs) != 1 {
		t.Fatalf("the worker did not read the rules: %v", jobs)
	}
}

func TestFileRules_StatusAndProjectScope(t *testing.T) {
	r := newRig(t)
	st := statusOf(t, r.c)
	if st.Rules.Source != RulesFromFile || st.Rules.Products != 1 || st.Rules.Jobs != 1 || st.Rules.LoadedAt != nil {
		t.Errorf("status = %+v", st.Rules)
	}
	rules := r.cfg.fileRules()
	if _, ok := rules.schema("prod-1", "proj-2", "team/build-image"); ok {
		t.Error("rules from the file stay per project")
	}
	if jobs := r.c.Jobs(); len(jobs) != 1 || jobs[0] != "team/build-image" {
		t.Errorf("jobs = %v", jobs)
	}
}

// Only the seven names the connector fills are reserved (owner, 2026-12-14): a job may take
// THEMIS_URL from the build profile like any other parameter.
func TestOnlySevenThemisNamesAreReserved(t *testing.T) {
	for name := range reservedParams {
		if !reservedParam(name) {
			t.Errorf("%s must be reserved", name)
		}
	}
	if len(reservedParams) != 7 || reservedParam("THEMIS_URL") || reservedParam("THEMIS_BUILD_ID_PREFIX") {
		t.Fatalf("reserved = %v", reservedParams)
	}
	rules := newRules(RulesFromThemis, []ruleEntry{{ProductID: "prod-1", Jobs: map[string]JobSchema{"team/build-image": {Parameters: map[string]ParamRule{
		"BRANCH": {Rule: RuleBranch}, "THEMIS_URL": {Rule: RuleText}}}}}}, nil)
	if err := checkJobs(rules.entries[0].Jobs); err != nil {
		t.Fatalf("a schema with THEMIS_URL: %v", err)
	}
	cfg := remoteConfig(t, nil)
	_, params, err := cfg.authorize(rules, mustEvent(t, eventBody("i", t0, `{"job":"team/build-image","parameters":{"BRANCH":"main","THEMIS_URL":"http://themis.example:8081"}}`)), t0)
	if err != nil || params["THEMIS_URL"] != "http://themis.example:8081" || params["THEMIS_INTENT_ID"] != "i" {
		t.Fatalf("authorize: %v %v", params, err)
	}
}

func mustEvent(t *testing.T, body []byte) Event {
	t.Helper()
	ev, err := ParseEvent(body)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}
