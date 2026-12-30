package delivery_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/communication/adapters/delivery"
	"github.com/themis-project/themis/internal/communication/app"
)

type quietTriage struct{}

func (quietTriage) AITriageSince(context.Context, time.Time) (app.AITriageDay, error) {
	return app.AITriageDay{}, nil
}

// EDR-AITRIAGE-01 D9: the worker runs the daily AI first look mail and says what a pass did.
func TestWorker_AITriageSummary(t *testing.T) {
	h := newHarness(t, testConfig())
	w := h.worker.WithAITriageSummary(app.NewAITriageSummary(quietTriage{}, h.svc, fixedClock{}, 8, 0, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	cancel()
	<-done

	w.ReportAITriageForTest(false, errors.New("governance down"))
	w.ReportAITriageForTest(true, nil)
	w.ReportAITriageForTest(false, nil)
	for _, m := range []string{"AI first look daily mail failed; tried again in an hour", "AI first look daily mail recorded"} {
		if !hasMessage(h.logs, m) {
			t.Errorf("not logged: %s", m)
		}
	}
}

// The mail time: none set = 08:00 UTC; "off" = no mail; a wrong time or zone is refused by name.
func TestAITriageDailyMailConfig(t *testing.T) {
	h, m, loc, ok, err := delivery.ConfigFromEnv().AITriageDailyMail()
	if !ok || err != nil || h != 8 || m != 0 || loc != time.UTC {
		t.Fatalf("default = %d:%d %v %t %v", h, m, loc, ok, err)
	}
	t.Setenv("THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_AT", "OFF")
	if _, _, _, ok, err := delivery.ConfigFromEnv().AITriageDailyMail(); ok || err != nil {
		t.Fatalf("off = %t %v", ok, err)
	}
	t.Setenv("THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_AT", "09:15")
	t.Setenv("THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_TZ", "Asia/Kolkata")
	if h, m, loc, ok, err := delivery.ConfigFromEnv().AITriageDailyMail(); !ok || err != nil || h != 9 || m != 15 || loc.String() != "Asia/Kolkata" {
		t.Fatalf("set = %d:%d %v %t %v", h, m, loc, ok, err)
	}
	t.Setenv("THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_TZ", "Nowhere/Town")
	if _, _, _, ok, err := delivery.ConfigFromEnv().AITriageDailyMail(); ok || err == nil || !strings.Contains(err.Error(), "AI_TRIAGE_MAIL_TZ") {
		t.Fatalf("bad zone = %t %v", ok, err)
	}
	t.Setenv("THEMIS_COMMUNICATION_AI_TRIAGE_MAIL_AT", "9am")
	if _, _, _, ok, err := delivery.ConfigFromEnv().AITriageDailyMail(); ok || err == nil || !strings.Contains(err.Error(), "AI_TRIAGE_MAIL_AT") {
		t.Fatalf("bad time = %t %v", ok, err)
	}
}
