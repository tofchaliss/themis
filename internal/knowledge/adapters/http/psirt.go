package http

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/adapters/http/gen"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// WithPSIRT wires the PSIRT early alert (EDR-PSIRT-01 P2).
func (h *Handler) WithPSIRT(p *app.PSIRTService) *Handler {
	h.psirt = p
	return h
}

// psirtCache memoizes one alert answer per (window, floor) for publishedCacheTTL: a page
// reload must not re-read the index and re-match the estate. A transport economy, not a rule.
type psirtCache struct {
	mu   sync.Mutex
	at   map[string]time.Time
	rows map[string]app.PSIRTResult
	now  func() time.Time
}

func (c *psirtCache) get(key string) (app.PSIRTResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	if at, ok := c.at[key]; ok && now().Sub(at) < publishedCacheTTL {
		return c.rows[key], true
	}
	return app.PSIRTResult{}, false
}

func (c *psirtCache) put(key string, res app.PSIRTResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	if c.at == nil {
		c.at, c.rows = map[string]time.Time{}, map[string]app.PSIRTResult{}
	}
	c.at[key], c.rows[key] = now(), res
}

func psirtKey(floor string, days int) string { return floor + "/" + strconv.Itoa(days) }

// The view the Overview opens with: High and above, the default window.
const psirtWarmFloor = "high"

// PSIRTEstateRefreshAge is how old the kept product inventory may get before WarmPSIRT walks
// the estate again. It is about half of app.PSIRTEstateTTL, so one failed refresh still leaves
// a read a copy inside its time.
const PSIRTEstateRefreshAge = 8 * time.Minute

// WarmPSIRT does, ahead of any page read, the two things a read with nothing in memory would
// have to wait for (backlog PSIRT-COLD-READ-1): it walks the product inventory when the kept
// copy is getting old, and it computes the answer of the view the Overview opens with and
// keeps it as a read would. The composition root calls it on a period shorter than
// publishedCacheTTL, so that answer never runs out between two calls. It changes nothing a
// read would not do itself: the same service, the same memory, only earlier. A failed walk is
// returned, and the answer is still computed, from the copy kept or with the inventory marked
// as not read.
func (h *Handler) WarmPSIRT(ctx context.Context) error {
	if h.psirt == nil {
		return nil
	}
	walkErr := h.psirt.RefreshEstate(ctx, PSIRTEstateRefreshAge)
	res, err := h.psirt.Alerts(ctx, app.PublishedDefaultDays, psirtWarmFloor)
	if err != nil {
		return errors.Join(walkErr, err)
	}
	h.psirtCache.put(psirtKey(psirtWarmFloor, app.PublishedDefaultDays), res)
	return walkErr
}

// GetPSIRTAlerts handles GET /psirt/alerts. It reads the stored world index and walks no
// source (EDR-PSIRT-02 I1). An unwired alert is a 503; an index that cannot be read is a 502. A
// node whose ingest worker is off still answers 200, with fed=false: "not fed" is a fact the
// page states, not an error.
func (h *Handler) GetPSIRTAlerts(w http.ResponseWriter, r *http.Request, params gen.GetPSIRTAlertsParams) {
	if h.psirt == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no PSIRT alert wired",
			"this node does not serve the PSIRT alert")
		return
	}
	days := 0
	if params.Days != nil {
		days = *params.Days
	}
	if days <= 0 {
		days = app.PublishedDefaultDays
	}
	if days > app.PublishedMaxDays {
		days = app.PublishedMaxDays
	}
	floor := "high"
	if params.MinSeverity != nil {
		switch m := strings.ToLower(strings.TrimSpace(*params.MinSeverity)); m {
		case "critical", "high", "medium", "low":
			floor = m
		case "":
		default:
			writeProblem(w, http.StatusBadRequest, "invalid min_severity", "min_severity is one of critical, high, medium, low")
			return
		}
	}
	key := psirtKey(floor, days)
	res, hit := h.psirtCache.get(key)
	if !hit {
		var err error
		res, err = h.psirt.Alerts(r.Context(), days, floor)
		if err != nil {
			writeProblem(w, http.StatusBadGateway, "cannot read the PSIRT alert", err.Error())
			return
		}
		h.psirtCache.put(key, res)
	}
	out := gen.PSIRTAlerts{
		Alerts:            make([]gen.PSIRTAlert, 0, len(res.Alerts)),
		EstateUnavailable: res.EstateUnavailable,
		Fed:               res.Fed,
		Coverage:          make([]gen.PSIRTSourceCoverage, 0, len(res.Coverage)),
		IssueTypeTable:    domain.IssueTypeTableVersion,
	}
	if e := res.Enrichment; e != nil {
		out.Enrichment = &gen.PSIRTEnrichment{Source: e.Source, Pending: e.Pending, Failing: e.Failing, LastSuccessAt: timeptr(e.LastSuccessAt)}
		if e.LastError != "" {
			out.Enrichment.LastError = strptr(e.LastError)
		}
	}
	for _, c := range res.Coverage {
		item := gen.PSIRTSourceCoverage{
			Source: c.Source, Status: gen.PSIRTSourceCoverageStatus(c.Status),
			CoveredFrom: timeptr(c.CoveredFrom), CoveredUpTo: timeptr(c.CoveredUpTo), ChangesUpTo: timeptr(c.ChangesUpTo),
			LastSuccessAt: timeptr(c.LastSuccessAt),
		}
		if c.LastError != "" {
			item.LastError = strptr(c.LastError)
		}
		out.Coverage = append(out.Coverage, item)
	}
	byCVE := h.bulletinsByCVE(r.Context())
	for _, a := range res.Alerts {
		item := gen.PSIRTAlert{
			Cve: a.CVE, Published: a.Published, Carded: a.Carded,
			OriginalScore: float32(a.Score), OriginalSeverity: string(value.SeverityFromCVSSScore(a.Score)), ScoreSource: a.ScoreSource,
			Matches: make([]gen.PSIRTMatch, 0, len(a.Matches)),
			Sources: make([]gen.PSIRTAlertSource, 0, len(a.Sources)),
		}
		for _, src := range a.Sources {
			one := gen.PSIRTAlertSource{
				Source: src.Source, SourceId: src.SourceID, Status: src.Status,
				Published: timeptr(src.Published), Modified: timeptr(src.Modified),
				FirstSeenAt: timeptr(src.FirstSeenAt), LastSeenAt: timeptr(src.LastSeenAt),
			}
			if src.Score > 0 {
				score := float32(src.Score)
				one.Score = &score
			}
			if src.Severity != "" {
				one.Severity = strptr(src.Severity)
			}
			item.Sources = append(item.Sources, one)
		}
		if a.FirstNamedBy != "" {
			item.FirstNamedBy = strptr(a.FirstNamedBy)
			item.FirstNamedAt = timeptr(a.FirstNamedAt)
		}
		if a.Summary != "" {
			item.Summary = strptr(a.Summary)
		}
		if !a.Modified.IsZero() {
			m := a.Modified
			item.Modified = &m
		}
		if len(a.Weaknesses) > 0 {
			cwes := append([]string(nil), a.Weaknesses...)
			item.Cwes = &cwes
			item.IssueType = strptr(domain.IssueType(cwes))
		}
		if len(a.Affected) > 0 {
			aff := append([]string(nil), a.Affected...)
			item.AffectedProducts = &aff
		}
		for _, m := range a.Matches {
			item.Matches = append(item.Matches, gen.PSIRTMatch{ProductId: m.ProductID, ProductName: m.ProductName, Component: m.Component, MatchedOn: m.MatchedOn})
		}
		if ref, ok := byCVE[a.CVE]; ok {
			item.Bulletin = &ref
		}
		out.Alerts = append(out.Alerts, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// timeptr is a time for an optional wire field: nil when the time was never stated.
func timeptr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
