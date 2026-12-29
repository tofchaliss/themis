package observability_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/themis-project/themis/internal/platform/observability"
)

// scrape renders the registry the way Prometheus would read it.
func scrape(t *testing.T, m *observability.Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape status = %d, want 200", rec.Code)
	}
	return rec.Body.String()
}

// The distinction the NVD-WATCH-1 defect turned on: a poll that read part of its window and
// reported success. `truncated` must be its own series, or "healthy" can once again mean
// "saw 5% of the window".
func TestMetrics_FeedPollOutcomesAreDistinctSeries(t *testing.T) {
	m := observability.NewMetrics("knowledge")
	m.RecordFeedPoll("nvd", observability.FeedPollComplete)
	m.RecordFeedPoll("nvd", observability.FeedPollTruncated)
	m.RecordFeedPoll("nvd", observability.FeedPollTruncated)
	m.RecordFeedPoll("osv", observability.FeedPollFailed)

	body := scrape(t, m)
	for _, want := range []string{
		`themis_feed_polls_total{outcome="complete",service="knowledge",source="nvd"} 1`,
		`themis_feed_polls_total{outcome="truncated",service="knowledge",source="nvd"} 2`,
		`themis_feed_polls_total{outcome="failed",service="knowledge",source="osv"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q", want)
		}
	}
}

// `folded: 0` is ambiguous alone — either the feed returned nothing, or it returned plenty and
// none of it was about us. Those need opposite responses, so they are two series.
func TestMetrics_DiscoveredAndFoldedAreCountedSeparately(t *testing.T) {
	m := observability.NewMetrics("knowledge")
	m.RecordFeedRecords("nvd", observability.FeedRecordsDiscovered, 356223)
	m.RecordFeedRecords("nvd", observability.FeedRecordsFolded, 0) // no-op: nothing folded
	m.RecordFeedRecords("nvd", observability.FeedRecordsFolded, 3)

	body := scrape(t, m)
	if !strings.Contains(body, `themis_feed_records_total{service="knowledge",source="nvd",stage="discovered"} 356223`) {
		t.Error("discovered count missing")
	}
	if !strings.Contains(body, `themis_feed_records_total{service="knowledge",source="nvd",stage="folded"} 3`) {
		t.Error("folded count missing")
	}
}

func TestMetrics_AIInvocationsCountedByReason(t *testing.T) {
	m := observability.NewMetrics("intelligence")
	m.RecordAIInvocation("recommend_position", "ok", true)
	m.RecordAIInvocation("recommend_position", "business_invalid", false)

	body := scrape(t, m)
	for _, want := range []string{
		`themis_ai_invocations_total{capability="recommend_position",produced="true",reason="ok",service="intelligence"} 1`,
		`themis_ai_invocations_total{capability="recommend_position",produced="false",reason="business_invalid",service="intelligence"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q", want)
		}
	}
}

// Status is bucketed by class, never by exact code: an unbounded label is the classic way to
// take down a metrics backend, and alerts are written against classes anyway.
func TestMetrics_HTTPStatusIsBucketedByClass(t *testing.T) {
	m := observability.NewMetrics("governance")
	for _, code := range []int{200, 204, 404, 500, 503, 302, 100} {
		m.RecordHTTPRequest(http.MethodGet, "/findings/{id}", code, 10*time.Millisecond)
	}
	body := scrape(t, m)
	for _, want := range []string{`status="2xx"} 2`, `status="4xx"} 1`, `status="5xx"} 2`, `status="3xx"} 1`, `status="other"} 1`} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q", want)
		}
	}
	if !strings.Contains(body, `themis_http_request_duration_seconds_count{method="GET",route="/findings/{id}",service="governance"} 7`) {
		t.Error("latency histogram missing or not keyed by route template")
	}
}

// Every recorder is nil-safe, so a unit test that never called Setup records nothing rather
// than panicking. Instrumentation must never be able to break the code it observes.
func TestMetrics_NilReceiverIsSafe(t *testing.T) {
	var m *observability.Metrics
	m.RecordFeedPoll("nvd", observability.FeedPollComplete)
	m.RecordFeedRecords("nvd", observability.FeedRecordsFolded, 1)
	m.RecordAIInvocation("c", "ok", true)
	m.RecordAICall(observability.AICall{Capability: "c", Model: "m"})
	m.RecordHTTPRequest(http.MethodGet, "/x", 200, time.Second)

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("nil handler status = %d, want 404", rec.Code)
	}
}

// A zero count must CREATE the series, not be skipped. "This feed discovered nothing" and "this
// feed has never been polled" are different operational states, and an absent time series
// cannot express the first — skipping zeroes reintroduces, one level down, exactly the
// ambiguity these counters were added to remove.
//
// Found on the VM: the first deploy of these metrics showed no themis_feed_records_total at all
// after a successful NVD poll, because the count was zero and both the recorder and its caller
// skipped it.
func TestMetrics_ZeroCountStillCreatesTheSeries(t *testing.T) {
	m := observability.NewMetrics("knowledge")
	m.RecordFeedRecords("nvd", observability.FeedRecordsDiscovered, 0)
	m.RecordFeedRecords("nvd", observability.FeedRecordsRelevant, 0)

	body := scrape(t, m)
	for _, want := range []string{
		`themis_feed_records_total{service="knowledge",source="nvd",stage="discovered"} 0`,
		`themis_feed_records_total{service="knowledge",source="nvd",stage="relevant"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q — a zero must still appear", want)
		}
	}
}

// PSIRT-ENRICH-METRIC-1: the queue gauge holds the LAST pass's length, all three states every
// time, so a drained queue reads 0 and not "no data"; a negative is refused.
func TestMetrics_PSIRTEnrichQueueIsAGauge(t *testing.T) {
	m := observability.NewMetrics("knowledge")
	m.SetPSIRTEnrichQueue(40, 3, 2)
	m.SetPSIRTEnrichQueue(7, 0, 1)
	m.SetPSIRTEnrichQueue(-1, 5, 5) // refused: keeps 7, 0, 1

	body := scrape(t, m)
	for _, want := range []string{
		`themis_psirt_enrichment_queue{service="knowledge",state="pending"} 7`,
		`themis_psirt_enrichment_queue{service="knowledge",state="recheck"} 0`,
		`themis_psirt_enrichment_queue{service="knowledge",state="failing"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q", want)
		}
	}
	var none *observability.Metrics
	none.SetPSIRTEnrichQueue(1, 1, 1) // nil-safe
}

// The cut counter exists at 0 from the first call, so an alert on its increase sees the first
// cut; a call that never reached a model leaves no speed behind.
func TestMetrics_AICallSpeedTokensAndCuts(t *testing.T) {
	m := observability.NewMetrics("intelligence")
	m.RecordAICall(observability.AICall{Capability: "no_model"})
	call := observability.AICall{Capability: "c", Model: "m", Duration: 45 * time.Second, PromptTokens: 2000, OutputTokens: 60}
	m.RecordAICall(call)
	if body := scrape(t, m); !strings.Contains(body, `themis_ai_prompt_cut_total{capability="c",model="m",service="intelligence"} 0`) ||
		strings.Contains(body, "no_model") {
		t.Errorf("after one whole call:\n%s", body)
	}
	call.PromptCut = true
	m.RecordAICall(call)
	body := scrape(t, m)
	for _, want := range []string{
		`themis_ai_prompt_cut_total{capability="c",model="m",service="intelligence"} 1`,
		`themis_ai_tokens_total{capability="c",kind="prompt",model="m",service="intelligence"} 4000`,
		`themis_ai_tokens_total{capability="c",kind="output",model="m",service="intelligence"} 120`,
		`themis_ai_invocation_duration_seconds_bucket{capability="c",model="m",service="intelligence",le="30"} 0`,
		`themis_ai_invocation_duration_seconds_bucket{capability="c",model="m",service="intelligence",le="60"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q", want)
		}
	}
}
