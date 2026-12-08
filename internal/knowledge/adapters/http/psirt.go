package http

import (
	"context"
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

// psirtCache memoizes one alert answer per (window, floor, days) for publishedCacheTTL: a page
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

// clear forgets every kept answer: an alias statement changed the ties they show.
func (c *psirtCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at, c.rows = nil, nil
}

func psirtKey(window, floor string, days int) string {
	return window + "/" + floor + "/" + strconv.Itoa(days)
}

// The view the Overview opens with: High and above, the default window.
const psirtWarmFloor = "high"

// WarmPSIRT computes, ahead of any page read, the answer of the view the Overview opens with
// and keeps it as a read would (backlog PSIRT-COLD-READ-1). The composition root calls it on a
// period shorter than publishedCacheTTL, so that answer never runs out between two calls. It
// changes nothing a read would not do itself: the same service, the same memory, only earlier.
// Since EDR-PSIRT-02 I3 a read walks no inventory, so there is no walk to do ahead: the ties
// are stored by the background matching.
func (h *Handler) WarmPSIRT(ctx context.Context) error {
	if h.psirt == nil {
		return nil
	}
	res, err := h.psirt.Alerts(ctx, app.PublishedDefaultDays, psirtWarmFloor)
	if err != nil {
		return err
	}
	h.psirtCache.put(psirtKey(app.WindowPublished, psirtWarmFloor, app.PublishedDefaultDays), res)
	return nil
}

// MatchPSIRT returns one pass of the background matching as the composition root runs it
// (EDR-PSIRT-02 I3): the pass itself, and then, when it changed a tie, the kept alert answers
// are dropped so that the next read shows the ties as they are now.
func (h *Handler) MatchPSIRT(c *app.CandidateService) func(ctx context.Context) (app.CandidatePassReport, error) {
	return func(ctx context.Context) (app.CandidatePassReport, error) {
		rep, err := c.RunOnce(ctx)
		if err == nil && rep.Created+rep.Changed+rep.Retired > 0 {
			h.psirtCache.clear()
		}
		return rep, err
	}
}

// GetPSIRTAlerts handles GET /psirt/alerts. It reads the stored world index and the stored
// ties (EDR-PSIRT-02 I1, I3): it walks no source and no inventory. An unwired alert is a 503; an index that cannot be read is a 502. A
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
		case "critical", "high", "medium", "low", app.SeverityUnscored:
			floor = m
		case "":
		default:
			writeProblem(w, http.StatusBadRequest, "invalid min_severity", "min_severity is one of critical, high, medium, low, unscored")
			return
		}
	}
	window := app.WindowPublished
	if params.Window != nil {
		switch v := strings.ToLower(strings.TrimSpace(*params.Window)); v {
		case app.WindowPublished, app.WindowUpdated, app.WindowAssociated:
			window = v
		case "":
		default:
			writeProblem(w, http.StatusBadRequest, "invalid window", "window is one of published, updated, associated")
			return
		}
	}
	key := psirtKey(window, floor, days)
	res, hit := h.psirtCache.get(key)
	if !hit {
		var err error
		res, err = h.psirt.AlertsIn(r.Context(), app.AlertQuery{Days: days, MinSeverity: floor, Window: window})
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
	shown := gen.PSIRTAlertsWindow(window)
	out.Window = &shown
	if e := res.Enrichment; e != nil {
		out.Enrichment = &gen.PSIRTEnrichment{Source: e.Source, Pending: e.Pending, Failing: e.Failing, LastSuccessAt: timeptr(e.LastSuccessAt)}
		if e.LastError != "" {
			out.Enrichment.LastError = strptr(e.LastError)
		}
	}
	if m := res.Matching; m != nil {
		out.Matching = &gen.PSIRTMatching{
			LastSuccessAt: timeptr(m.LastSuccessAt), Releases: m.Releases, Checked: m.Checked,
			NotChecked: make([]gen.PSIRTReleaseNotChecked, 0, len(m.NotChecked)),
		}
		if m.LastError != "" {
			out.Matching.LastError = strptr(m.LastError)
		}
		for _, n := range m.NotChecked {
			out.Matching.NotChecked = append(out.Matching.NotChecked, gen.PSIRTReleaseNotChecked{
				ReleaseId: n.ReleaseID, ProductId: n.ProductID, ProductName: n.ProductName,
				Reason: gen.PSIRTReleaseNotCheckedReason(n.Reason),
			})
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
		// Known exploited is stated for a carded CVE only: exploit signals are gathered for
		// cards, so for any other CVE "false" would be a claim nobody made.
		if a.Carded {
			known := a.KnownExploited
			item.KnownExploited = &known
		}
		if a.Incomplete {
			item.Incomplete = &a.Incomplete
		}
		if a.NamedOnly {
			item.NamedOnly = &a.NamedOnly
		}
		if a.VendorSeverity != "" {
			item.VendorSeverity = strptr(a.VendorSeverity)
			item.VendorSeveritySource = strptr(a.VendorSeveritySource)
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
			item.Matches = append(item.Matches, toGenPSIRTMatch(m))
		}
		if ref, ok := byCVE[a.CVE]; ok {
			item.Bulletin = &ref
		}
		out.Alerts = append(out.Alerts, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func toGenPSIRTMatch(m app.PSIRTMatch) gen.PSIRTMatch {
	out := gen.PSIRTMatch{
		ProductId: m.ProductID, ProductName: m.ProductName, Component: m.Component, MatchedOn: m.MatchedOn,
		Rung: m.Rung, Kind: gen.PSIRTMatchKind(m.Kind), ReleaseIds: append([]string{}, m.ReleaseIDs...),
		FirstAssociatedAt: timeptr(m.FirstAssociatedAt),
	}
	if m.ComponentIdentity != "" {
		out.ComponentIdentity = strptr(m.ComponentIdentity)
	}
	// The source pair is stated only where a name was what matched: it is what an alias
	// statement about this match would be about.
	if m.SourceName != "" {
		out.SourceName = strptr(m.SourceName)
		out.SourceVendor = strptr(m.SourceVendor)
	}
	// The engine's word about the version (EDR-PSIRT-02 D5). The status is always stated, so a
	// reader never has to tell "not asked" from "an older node": unknown says it.
	status := gen.PSIRTMatchVersionStatus(m.VersionStatus)
	out.VersionStatus = &status
	if m.ReasonCode != "" {
		code := gen.PSIRTMatchReasonCode(m.ReasonCode)
		out.ReasonCode = &code
	}
	if m.Pending != "" {
		pending := gen.PSIRTMatchPending(m.Pending)
		out.Pending = &pending
	}
	out.CheckedAt = timeptr(m.CheckedAt)
	if m.CheckRequested {
		out.CheckRequested = &m.CheckRequested
	}
	return out
}

// timeptr is a time for an optional wire field: nil when the time was never stated.
func timeptr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// GetPSIRTAssociations handles GET /psirt/associations: the stored ties in force of one CVE,
// one row per component of a release (EDR-PSIRT-02 step I5 reads them from Governance). Stored
// rows only: no source is asked. It is not kept in the alert's memory: the caller is a case
// being opened or refreshed, which must see the ties as they are now.
func (h *Handler) GetPSIRTAssociations(w http.ResponseWriter, r *http.Request, params gen.GetPSIRTAssociationsParams) {
	if h.psirt == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no PSIRT alert wired",
			"this node does not serve the PSIRT alert")
		return
	}
	cve, err := value.NewCVEID(strings.TrimSpace(params.Cve))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid cve", "cve is a CVE id, for example CVE-2026-0001")
		return
	}
	ties, err := h.psirt.Ties(r.Context(), cve.String())
	if err != nil {
		writeProblem(w, http.StatusBadGateway, "cannot read the PSIRT ties", err.Error())
		return
	}
	out := gen.PSIRTAssociations{Cve: cve.String(), Ties: make([]gen.PSIRTTie, 0, len(ties))}
	for _, t := range ties {
		item := gen.PSIRTTie{
			AssociationId: int64ptr(t.AssociationID), ReleaseId: t.ReleaseID, ProductId: t.ProductID, ProductName: t.ProductName, ComponentKey: t.ComponentKey,
			Rung: t.Rung, Kind: gen.PSIRTTieKind(t.Kind), VersionStatus: gen.PSIRTTieVersionStatus(t.VersionStatus),
			FirstAssociatedAt: t.FirstAssociatedAt,
		}
		if t.ComponentName != "" {
			item.ComponentName = strptr(t.ComponentName)
		}
		if t.ComponentPURL != "" {
			item.ComponentPurl = strptr(t.ComponentPURL)
		}
		if t.ComponentIdentity != "" {
			item.ComponentIdentity = strptr(t.ComponentIdentity)
		}
		if t.ReasonCode != "" {
			code := gen.PSIRTTieReasonCode(t.ReasonCode)
			item.ReasonCode = &code
		}
		if t.Pending != "" {
			pending := gen.PSIRTTiePending(t.Pending)
			item.Pending = &pending
		}
		out.Ties = append(out.Ties, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// GetPSIRTRecords handles GET /psirt/records: the source records in force that name one CVE,
// each in its source's own words (EDR-PSIRT-02 step I9). Governance reads them to propose joins
// into a Security Issue; nothing here joins anything. Stored rows only: no source is asked.
func (h *Handler) GetPSIRTRecords(w http.ResponseWriter, r *http.Request, params gen.GetPSIRTRecordsParams) {
	if h.psirt == nil {
		writeProblem(w, http.StatusServiceUnavailable, "no PSIRT alert wired",
			"this node does not serve the PSIRT alert")
		return
	}
	cve, err := value.NewCVEID(strings.TrimSpace(params.Cve))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid cve", "cve is a CVE id, for example CVE-2026-0001")
		return
	}
	records, err := h.psirt.Records(r.Context(), cve.String())
	if err != nil {
		writeProblem(w, http.StatusBadGateway, "cannot read the PSIRT records", err.Error())
		return
	}
	out := gen.PSIRTRecords{Cve: cve.String(), Records: make([]gen.PSIRTRecord, 0, len(records))}
	for _, rec := range records {
		item := gen.PSIRTRecord{
			Source: rec.Source, SourceId: rec.SourceID, Own: rec.Own, Status: rec.Status,
			PublishedAt: timeptr(rec.Published), ModifiedAt: timeptr(rec.Modified),
		}
		if rec.Score > 0 {
			score := rec.Score
			item.Score = &score
		}
		if rec.Severity != "" {
			item.Severity = strptr(rec.Severity)
		}
		out.Records = append(out.Records, item)
	}
	writeJSON(w, http.StatusOK, out)
}
