package delivery_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/communication/adapters/delivery"
	"github.com/themis-project/themis/internal/communication/app"
)

type noPSIRT struct{}

func (noPSIRT) RecordPSIRTNotice(context.Context, app.PSIRTNotice) error { return nil }
func (noPSIRT) WaitingPSIRTNotices(context.Context) ([]app.PSIRTNotice, error) {
	return nil, nil
}
func (noPSIRT) MarkPSIRTNoticesSent(context.Context, []string, string, time.Time) error { return nil }
func (noPSIRT) RecordPSIRTResolveFailure(context.Context, app.PSIRTResolveFailure) error {
	return nil
}
func (noPSIRT) ClosePSIRTNoticesUndeliverable(context.Context, string, string, string, time.Time) (int, error) {
	return 0, nil
}

// EDR-PSIRT-02 D9: the worker runs the PSIRT summary and says what each pass did; a release
// that waits is said as an error, so it is seen.
func TestWorker_PSIRTSummary(t *testing.T) {
	h := newHarness(t, testConfig())
	d := app.NewPSIRTDigest(noPSIRT{}, h.svc, nil, &seqIDs{}, fixedClock{}, 0)
	w := h.worker.WithPSIRTDigest(d)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	cancel()
	<-done

	w.ReportPSIRTForTest(app.PSIRTDigestPass{}, errors.New("db down"))
	w.ReportPSIRTForTest(app.PSIRTDigestPass{Sent: 2, Waiting: 1}, nil)
	w.ReportPSIRTForTest(app.PSIRTDigestPass{}, nil)
	for _, m := range []string{"PSIRT summary pass failed", "PSIRT summaries sent", "PSIRT summaries waiting"} {
		if !hasMessage(h.logs, m) {
			t.Errorf("not logged: %s", m)
		}
	}
}

func TestPSIRTDigestIntervalConfig(t *testing.T) {
	if cfg := delivery.ConfigFromEnv(); cfg.PSIRTDigestInterval != time.Hour {
		t.Fatalf("default = %s", cfg.PSIRTDigestInterval)
	}
	t.Setenv("THEMIS_COMMUNICATION_PSIRT_DIGEST_INTERVAL", "30m")
	if cfg := delivery.ConfigFromEnv(); cfg.PSIRTDigestInterval != 30*time.Minute {
		t.Fatalf("env = %s", cfg.PSIRTDigestInterval)
	}
	w := delivery.NewWorker(delivery.Config{}, nil, nil, nil, nil)
	if w.ConfigForTest().PSIRTDigestInterval != time.Hour {
		t.Fatalf("defaulted = %s", w.ConfigForTest().PSIRTDigestInterval)
	}
}
