package connector

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// claimMargin is added to the end of a claim before another worker may ask the build system
// about it (D39 item 4): the old worker's call is over by then.
const claimMargin = 10 * time.Second

// questionTries is how often the question "is there a build with this intent id" may fail to
// be asked before the request is reported as uncertain.
const questionTries = 3

// maxEventBytes bounds one request body.
const maxEventBytes = 4 << 20

// Connector is one running instance.
type Connector struct {
	cfg      Config
	secret   string
	store    Store
	builder  Builder
	reporter Reporter
	now      func() time.Time
	owner    string
	log      *slog.Logger
	kick     chan struct{}
	// broad is true when the instance runs under the exception of D33 item 4.
	broad atomic.Bool
	// rules is the set in force. It is replaced as a whole, never changed (D47).
	rules atomic.Pointer[Rules]
	// source is set when the rules come from Themis; nil when they come from the file.
	source RulesSource
	// rulesState is what /status shows about the last read of the rules.
	rulesState atomic.Pointer[rulesState]
}

type rulesState struct {
	LoadedAt time.Time
	Error    string
}

// New wires an instance. owner names it in a claim; two instances must not share a name.
func New(cfg Config, secret string, store Store, builder Builder, reporter Reporter, owner string, log *slog.Logger) *Connector {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c := &Connector{cfg: cfg, secret: secret, store: store, builder: builder, reporter: reporter,
		now: time.Now, owner: owner, log: log, kick: make(chan struct{}, 1)}
	if cfg.Themis.ConnectionsURL == "" {
		c.rules.Store(cfg.fileRules())
	}
	c.rulesState.Store(&rulesState{})
	return c
}

// WithRulesSource makes the connector read its rules from Themis (D47) instead of the file.
func (c *Connector) WithRulesSource(src RulesSource) *Connector {
	c.source = src
	c.rules.Store(nil)
	return c
}

// Jobs returns the jobs of the rules in force.
func (c *Connector) Jobs() []string {
	if r := c.rules.Load(); r != nil {
		return r.Jobs()
	}
	return nil
}

// WithClock replaces the clock (tests).
func (c *Connector) WithClock(now func() time.Time) *Connector {
	c.now = now
	return c
}

// CheckCredential runs the startup check of D33. It fails closed: the caller must not serve
// when it returns an error. Only a credential that is too broad can be accepted, and only by
// the explicit setting; a check that could not be run is never accepted.
//
// With rules from Themis it reads them first: a connector that could not read its rules once
// does not start, because it would refuse every request without anybody seeing why.
func (c *Connector) CheckCredential(ctx context.Context) error {
	if c.source != nil {
		return c.RefreshRules(ctx)
	}
	return c.checkCredential(ctx, c.rules.Load().Jobs())
}

func (c *Connector) checkCredential(ctx context.Context, jobs []string) error {
	err := c.builder.CheckCredential(ctx, jobs)
	if errors.Is(err, ErrBroadCredential) && c.cfg.Jenkins.AcceptBroadCredential {
		c.broad.Store(true)
		c.log.Warn("the build-system credential is broader than the allow-list and was accepted by configuration; the allow-list of this connector is the only limit",
			"detail", err.Error())
		return nil
	}
	if err == nil {
		c.broad.Store(false)
	}
	return err
}

// RefreshRules reads the rules from Themis and puts them in force (D47). It fails closed in
// two ways. A read that fails keeps the rules in force, so a Themis that is down for a while
// neither widens nor empties them. And changed rules come in force only after the credential
// check of D33 has passed for the new set of jobs; until then the old ones stay. The reason is
// logged and shown on /status either way.
func (c *Connector) RefreshRules(ctx context.Context) error {
	fail := func(err error) error {
		old := c.rulesState.Load()
		c.rulesState.Store(&rulesState{LoadedAt: old.LoadedAt, Error: err.Error()})
		c.log.Error("the rules from themis were not put in force; the rules in force stay", "error", err.Error())
		return err
	}
	next, err := c.source.Fetch(ctx)
	if err != nil {
		return fail(err)
	}
	cur := c.rules.Load()
	if !next.same(cur) {
		// No job at all means nothing can be started, so there is nothing to check.
		if jobs := next.Jobs(); len(jobs) > 0 {
			if err := c.checkCredential(ctx, jobs); err != nil {
				return fail(err)
			}
		}
		c.rules.Store(next)
		c.log.Info("rules from themis in force", "products", next.Products(), "jobs", next.Jobs(), "skipped", next.Skipped)
		if next.Products() == 0 {
			c.log.Warn("no product names this build server in its build connection; every request is refused until one does")
		}
	}
	c.rulesState.Store(&rulesState{LoadedAt: c.now().UTC()})
	return nil
}

// Receive handles one delivery of an event: signature, record, answer. It returns the HTTP
// status. A success answer is a promise that the request ends in submitted, refused or
// uncertain and that Themis is told (D37 item 1).
func (c *Connector) Receive(signature string, body []byte) (status int, message string) {
	if !VerifySignature(signature, body, c.secret) {
		return http.StatusUnauthorized, "the signature does not match"
	}
	ev, err := ParseEvent(body)
	if err != nil {
		return http.StatusBadRequest, err.Error()
	}
	now := c.now().UTC()
	rec := Record{IntentID: ev.ID, State: StateReceived, ReceivedAt: now, UpdatedAt: now}
	job, params, err := c.cfg.authorize(c.rules.Load(), ev, now)
	if err != nil {
		// A refusal is recorded and reported; it is not an attempt (D20).
		rec.State, rec.Reason = StateRefused, err.Error()
	} else {
		rec.Job, rec.Params = job, params
	}
	stored, created, err := c.store.Put(rec)
	if err != nil {
		c.log.Error("the request could not be stored", "intent_id", ev.ID, "error", err.Error())
		return http.StatusServiceUnavailable, "the request could not be stored"
	}
	if !created {
		// The same event id again: acknowledged, and nothing new is submitted (D12 item 2).
		return http.StatusAccepted, "already recorded as " + stored.State
	}
	c.log.Info("request recorded", "intent_id", ev.ID, "state", rec.State, "job", rec.Job, "reason", rec.Reason)
	select {
	case c.kick <- struct{}{}:
	default:
	}
	return http.StatusAccepted, "recorded as " + rec.State
}

// Recover is one pass of the recovery worker (D37 item 2): it carries every record forward by
// the table of D37 and repeats the reports Themis has not confirmed.
func (c *Connector) Recover(ctx context.Context) {
	recs, err := c.store.List()
	if err != nil {
		c.log.Error("the store could not be read", "error", err.Error())
		return
	}
	for _, rec := range recs {
		if ctx.Err() != nil {
			return
		}
		switch rec.State {
		case StateReceived:
			c.submit(ctx, rec.IntentID)
		case StateSubmitting:
			c.question(ctx, rec)
		}
		c.report(ctx, rec.IntentID)
	}
	if n, err := c.store.Prune(c.now().UTC().Add(-time.Duration(c.cfg.Retention))); err != nil {
		c.log.Error("old records could not be removed", "error", err.Error())
	} else if n > 0 {
		c.log.Info("old reported records removed", "count", n)
	}
}

// submit claims a received record and makes the one call to the build system.
func (c *Connector) submit(ctx context.Context, intentID string) {
	now := c.now().UTC()
	rec, ok, err := c.store.Claim(intentID, c.owner, now, time.Duration(c.cfg.ClaimTTL))
	if err != nil || !ok {
		return // another worker holds it, or it has moved on
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(c.cfg.CallTimeout))
	defer cancel()
	ref, err := c.builder.Submit(callCtx, rec.Job, rec.Params)
	var refused *RefusedError
	switch {
	case err == nil:
		c.outcome(rec, StateSubmitted, ref, "")
	case errors.As(err, &refused):
		c.outcome(rec, StateRefused, "", refused.Reason)
	default:
		// The result is not known. The record stays in submitting; after the claim ends the
		// build system is asked, and never called again blindly (D12 item 3).
		c.log.Warn("the call to the build system ended without an answer; the build system will be asked", "intent_id", intentID, "error", err.Error())
	}
}

// question handles a record found in submitting: once its claim is over, ask the build system
// for a build that carries the intent id (D37 item 3).
func (c *Connector) question(ctx context.Context, rec Record) {
	now := c.now().UTC()
	taken, ok, err := c.store.TakeOver(rec.IntentID, c.owner, now, now.Add(-claimMargin), time.Duration(c.cfg.ClaimTTL))
	if err != nil || !ok {
		return // the claim is still running, or another worker took it
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(c.cfg.CallTimeout))
	defer cancel()
	ref, found, complete, err := c.builder.Find(callCtx, taken.Job, taken.IntentID, taken.ReceivedAt)
	switch {
	case err != nil && taken.ClaimCounter <= questionTries:
		c.log.Warn("the build system could not be asked; it is asked again after this claim", "intent_id", taken.IntentID, "error", err.Error())
	case err != nil:
		c.outcome(taken, StateUncertain, "", "the build system could not be asked whether it has a build for this request")
	case found:
		c.outcome(taken, StateSubmitted, ref, "")
	case complete:
		// The build system has none, and that answer may be believed: back to received, and
		// the build is submitted (D37 item 3, D39 item 5).
		if ok, err := c.store.Release(taken.IntentID, taken.ClaimCounter, now); err == nil && ok {
			c.submit(ctx, taken.IntentID)
		}
	default:
		c.outcome(taken, StateUncertain, "", "no build with this request id was found, and the search cannot rule one out")
	}
}

// outcome writes the outcome record under the claim counter (D39 item 3).
func (c *Connector) outcome(rec Record, state, ref, reason string) {
	ok, err := c.store.Outcome(rec.IntentID, rec.ClaimCounter, state, ref, reason, c.now().UTC())
	switch {
	case err != nil:
		c.log.Error("the outcome could not be stored", "intent_id", rec.IntentID, "state", state, "error", err.Error())
	case !ok:
		c.log.Warn("the outcome was not written: this worker no longer holds the claim", "intent_id", rec.IntentID, "state", state)
	default:
		c.log.Info("request ended", "intent_id", rec.IntentID, "state", state, "build_ref", ref, "reason", reason)
	}
}

// report tells Themis the end state of one record, until Themis confirms it (D37 item 4).
func (c *Connector) report(ctx context.Context, intentID string) {
	rec, found, err := c.store.Get(intentID)
	if err != nil || !found || !rec.ended() || rec.Reported {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(c.cfg.CallTimeout))
	defer cancel()
	if err := c.reporter.Report(callCtx, rec); err != nil {
		c.log.Warn("the status call was not confirmed; it is sent again", "intent_id", intentID, "state", rec.State, "error", err.Error())
		return
	}
	if err := c.store.MarkReported(intentID, rec.State, c.now().UTC()); err != nil {
		c.log.Error("the confirmed report could not be noted", "intent_id", intentID, "error", err.Error())
	}
}

// Run is the recovery worker: one pass at start, then on every new request and on a timer,
// until ctx ends.
func (c *Connector) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Duration(c.cfg.RecoveryInterval))
	defer ticker.Stop()
	// A nil channel never fires: with rules from the file there is nothing to read again.
	var refresh <-chan time.Time
	if c.source != nil {
		t := time.NewTicker(time.Duration(c.cfg.ConnectionsRefresh))
		defer t.Stop()
		refresh = t.C
	}
	for {
		c.Recover(ctx)
		select {
		case <-ctx.Done():
			return
		case <-c.kick:
		case <-ticker.C:
		case <-refresh:
			callCtx, cancel := context.WithTimeout(ctx, 2*time.Duration(c.cfg.CallTimeout))
			_ = c.RefreshRules(callCtx) // logged and shown on /status
			cancel()
		}
	}
}

// Status is what GET /status serves: counts only, no request content.
type Status struct {
	States     map[string]int `json:"states"`
	Unreported int            `json:"unreported"`
	// BroadCredentialAccepted is the exception of D33 item 4, shown as long as it is in force.
	BroadCredentialAccepted bool `json:"broad_credential_accepted"`
	// PlainHTTPBuildServer is true while the build server is reached over plain http: its
	// user and token are then not protected on the network.
	PlainHTTPBuildServer bool `json:"plain_http_build_server"`
	// Rules says where the rules come from and what is in force (D47). No job name of another
	// Product's is shown to anybody who should not see it: /status carries counts only.
	Rules RulesStatus `json:"rules"`
}

// RulesStatus is the rules part of /status.
type RulesStatus struct {
	Source   string `json:"source"`
	Products int    `json:"products"`
	Jobs     int    `json:"jobs"`
	// LoadedAt is the last successful read from Themis; absent with rules from the file.
	LoadedAt *time.Time `json:"loaded_at,omitempty"`
	// Error is why the last read was not put in force. The rules before it are still in force.
	Error string `json:"error,omitempty"`
	// Skipped counts the Products whose connection could not be used.
	Skipped int `json:"skipped,omitempty"`
}

func (c *Connector) rulesStatus() RulesStatus {
	out := RulesStatus{Source: RulesFromFile}
	if c.source != nil {
		out.Source = RulesFromThemis
	}
	if r := c.rules.Load(); r != nil {
		out.Products, out.Jobs, out.Skipped = r.Products(), len(r.Jobs()), len(r.Skipped)
	}
	st := c.rulesState.Load()
	out.Error = st.Error
	if !st.LoadedAt.IsZero() {
		at := st.LoadedAt
		out.LoadedAt = &at
	}
	return out
}

// Handler serves the three addresses of the connector.
func (c *Connector) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /events", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEventBytes))
		if err != nil {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"message": "the request is too large"})
			return
		}
		status, msg := c.Receive(r.Header.Get(SignatureHeader), body)
		writeJSON(w, status, map[string]string{"message": msg})
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		recs, err := c.store.List()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"message": "the store could not be read"})
			return
		}
		st := Status{States: map[string]int{}, BroadCredentialAccepted: c.broad.Load(), PlainHTTPBuildServer: c.cfg.PlainHTTPBuildServer(), Rules: c.rulesStatus()}
		for _, rec := range recs {
			st.States[rec.State]++
			if rec.ended() && !rec.Reported {
				st.Unreported++
			}
		}
		writeJSON(w, http.StatusOK, st)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
