package http

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/intelligence/adapters/http/gen"
	"github.com/themis-project/themis/internal/intelligence/app"
)

type fakeMonitor struct {
	rep  app.MonitoringReport
	err  error
	days int
}

func (f *fakeMonitor) Report(_ context.Context, days int) (app.MonitoringReport, error) {
	f.days = days
	f.rep.Days = days
	return f.rep, f.err
}

func TestGetMonitoringReport(t *testing.T) {
	sec, conf := 12.5, 0.8
	used := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	m := &fakeMonitor{rep: app.MonitoringReport{
		MaxP95Seconds: 30, MaxErrorPercent: 2, FindingsUnread: 1,
		Totals:    app.AICallTotals{Calls: 4, Failed: 1, Cut: 1, RecommendP95Seconds: &sec},
		Groups:    []app.AICallGroup{{Capability: "recommend_position", PromptVersion: "p1", Model: "m", Calls: 4, Answered: 2, Declined: 1, Failed: 1, Cut: 1, P95Seconds: &sec, LastUsed: used}},
		Decisions: []app.AIDecisionGroup{{PromptVersion: "p1", Proposed: 2, Accepted: 1, Waiting: 1, ConfidenceAccepted: &conf}},
		Warnings:  []app.AIWarning{{Code: app.WarnCut, Message: "cut"}},
	}}
	rr := getSimilar(t, NewHandler(nil, nil).WithMonitor(m), "/monitoring?days=30")
	var got gen.Monitoring
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || rr.Code != http.StatusOK {
		t.Fatalf("status %d, err %v", rr.Code, err)
	}
	want := gen.Monitoring{
		Days: 30, MaxP95Seconds: 30, MaxErrorPercent: 2, FindingsUnread: 1, Calls: 4, Failed: 1, Cut: 1, RecommendP95Seconds: &sec,
		Prompts:   []gen.PromptUse{{Capability: "recommend_position", PromptVersion: "p1", Model: "m", Calls: 4, Answered: 2, Declined: 1, Failed: 1, Cut: 1, P95Seconds: &sec, LastUsed: used}},
		Decisions: []gen.PromptDecisions{{PromptVersion: "p1", Proposed: 2, Accepted: 1, Waiting: 1, ConfidenceAccepted: &conf}},
		Warnings:  []gen.MonitoringWarning{{Code: gen.Cut, Message: "cut"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestGetMonitoringEdges(t *testing.T) {
	m := &fakeMonitor{}
	h := NewHandler(nil, nil).WithMonitor(m)
	rr := getSimilar(t, h, "/monitoring")
	if rr.Code != http.StatusOK || m.days != 7 || strings.Contains(rr.Body.String(), "null") {
		t.Errorf("default: status %d, days %d, body %s", rr.Code, m.days, rr.Body)
	}
	for _, days := range []string{"0", "91", "x"} {
		if rr := getSimilar(t, h, "/monitoring?days="+days); rr.Code != http.StatusBadRequest {
			t.Errorf("days=%s: status %d", days, rr.Code)
		}
	}
	m.err = errors.New("db password in here")
	if rr := getSimilar(t, h, "/monitoring"); rr.Code != http.StatusInternalServerError || strings.Contains(rr.Body.String(), "password") {
		t.Errorf("failure: status %d, body %s", rr.Code, rr.Body)
	}
	if rr := getSimilar(t, NewHandler(nil, nil), "/monitoring"); rr.Code != http.StatusNotFound {
		t.Errorf("no database: status %d", rr.Code)
	}
}
