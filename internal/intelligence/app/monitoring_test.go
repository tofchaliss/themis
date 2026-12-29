package app

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

type fakeMonitoringLog struct {
	totals                          AICallTotals
	groups                          []AICallGroup
	answers                         []AIAnswer
	totalsErr, groupsErr, answerErr error
	since                           time.Time
}

func (f *fakeMonitoringLog) CallTotals(_ context.Context, since time.Time) (AICallTotals, error) {
	f.since = since
	return f.totals, f.totalsErr
}
func (f *fakeMonitoringLog) CallGroups(context.Context, time.Time) ([]AICallGroup, error) {
	return f.groups, f.groupsErr
}
func (f *fakeMonitoringLog) Answers(context.Context, time.Time) ([]AIAnswer, error) {
	return f.answers, f.answerErr
}

type proposalFunc func(id string) ([]AIProposal, error)

func (f proposalFunc) AIProposals(_ context.Context, id string) ([]AIProposal, error) { return f(id) }

var monitoringNow = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func monitoringService(log MonitoringLog, p proposalFunc) *MonitoringService {
	s := NewMonitoringService(log, p, 0, 0)
	s.now = func() time.Time { return monitoringNow }
	return s
}

func TestMonitoringReportJoinsDecisionsToThePromptThatAnswered(t *testing.T) {
	at := monitoringNow.Add(-time.Hour)
	old := at.AddDate(0, 0, -7)
	log := &fakeMonitoringLog{
		groups: []AICallGroup{{Capability: "recommend_position", Calls: 5}},
		answers: []AIAnswer{
			{FindingID: "f1", Stance: "affected", PromptVersion: "new", Confidence: 0.9, At: at},
			{FindingID: "f1", Stance: "affected", PromptVersion: "old", Confidence: 0.5, At: at.Add(-10 * time.Minute)},
			{FindingID: "f2", Stance: "not_affected", PromptVersion: "new", Confidence: 0.7, At: at},
			{FindingID: "f3", Stance: "affected", PromptVersion: "new", Confidence: 0.8, At: at},
			{FindingID: "f4", Stance: "affected", PromptVersion: "tie", Confidence: 0.8, At: at},
			{FindingID: "f5", Stance: "affected", PromptVersion: "edge", Confidence: 0.8, At: old},
		},
	}
	raised := at.Add(time.Second)
	got, err := monitoringService(log, func(id string) ([]AIProposal, error) {
		switch id {
		case "f1":
			return []AIProposal{
				{Stance: "affected", Status: "accepted", RaisedAt: raised},
				{Stance: "affected", Status: "rejected", RaisedAt: raised.Add(-10 * time.Minute)},
				{Stance: "not_affected", Status: "accepted", RaisedAt: raised},             // no such answer
				{Stance: "affected", Status: "accepted", RaisedAt: raised.Add(-time.Hour)}, // before either answer
			}, nil
		case "f2":
			return []AIProposal{{Stance: "not_affected", Status: "accepted", RaisedAt: raised}}, nil
		case "f3":
			return []AIProposal{{Stance: "affected", Status: "proposed", RaisedAt: raised}}, nil
		case "f4":
			return []AIProposal{{Stance: "affected", Status: "proposed", RaisedAt: raised}}, nil
		}
		return []AIProposal{{Stance: "affected", Status: "accepted", RaisedAt: old.Add(-2 * time.Hour)},
			{Stance: "affected", Status: "accepted", RaisedAt: old.Add(-5 * time.Second)}}, nil
	}).Report(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if want := monitoringNow.AddDate(0, 0, -7); !log.since.Equal(want) {
		t.Errorf("since = %v, want %v", log.since, want)
	}
	f := func(v float64) *float64 { return &v }
	want := []AIDecisionGroup{
		{PromptVersion: "new", Proposed: 3, Accepted: 2, Waiting: 1, ConfidenceAccepted: f((0.9 + 0.7) / 2)},
		{PromptVersion: "old", Proposed: 1, Rejected: 1, ConfidenceRejected: f(0.5)},
		{PromptVersion: "tie", Proposed: 1, Waiting: 1},
	}
	// f5's proposal is raised before the period starts, so it is not counted.
	if !reflect.DeepEqual(got.Decisions, want) {
		t.Errorf("decisions = %+v\nwant %+v", got.Decisions, want)
	}
	if got.FindingsUnread != 0 || len(got.Groups) != 1 || got.Warnings != nil {
		t.Errorf("report = %+v", got)
	}
	if got.MaxP95Seconds != DefaultMaxP95Seconds || got.MaxErrorPercent != DefaultMaxErrorPercent {
		t.Errorf("limits = %d s, %d%%", got.MaxP95Seconds, got.MaxErrorPercent)
	}
}

func TestMonitoringCountsTheFindingsItCouldNotRead(t *testing.T) {
	log := &fakeMonitoringLog{}
	for i := range maxDecisionFindings + 3 {
		log.answers = append(log.answers, AIAnswer{FindingID: fmt.Sprint(i), At: monitoringNow})
	}
	got, err := monitoringService(log, func(id string) ([]AIProposal, error) {
		if id == "0" {
			return nil, errors.New("governance is down")
		}
		return nil, nil
	}).Report(context.Background(), 1)
	if err != nil || got.FindingsUnread != 4 || len(got.Decisions) != 0 {
		t.Errorf("unread = %d, decisions = %v, err = %v; want 3 over the ceiling plus 1 failed", got.FindingsUnread, got.Decisions, err)
	}
}

func TestMonitoringWarnings(t *testing.T) {
	p95 := func(v float64) *float64 { return &v }
	for name, tc := range map[string]struct {
		totals AICallTotals
		want   []string
	}{
		"no calls":    {AICallTotals{}, nil},
		"on the line": {AICallTotals{Calls: 100, Failed: 2, RecommendP95Seconds: p95(30)}, nil},
		"all four": {AICallTotals{Calls: 100, Failed: 3, Cut: 1, BudgetRefused: 1, RecommendP95Seconds: p95(30.2)},
			[]string{WarnCut, WarnFailures, WarnSlow, WarnBudget}},
	} {
		got, err := monitoringService(&fakeMonitoringLog{totals: tc.totals}, nil).Report(context.Background(), 7)
		if err != nil {
			t.Fatal(err)
		}
		var codes []string
		for _, w := range got.Warnings {
			codes = append(codes, w.Code)
		}
		if !reflect.DeepEqual(codes, tc.want) {
			t.Errorf("%s: warnings = %v, want %v", name, codes, tc.want)
		}
	}
}

func TestMonitoringReportFailsWhenTheLogCannotBeRead(t *testing.T) {
	boom := errors.New("boom")
	for _, log := range []*fakeMonitoringLog{{totalsErr: boom}, {groupsErr: boom}, {answerErr: boom}} {
		if _, err := monitoringService(log, nil).Report(context.Background(), 7); !errors.Is(err, boom) {
			t.Errorf("err = %v, want the log's own", err)
		}
	}
}
