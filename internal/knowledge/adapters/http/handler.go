// Package http exposes the Knowledge context's read API over REST, implementing the
// oapi-codegen server interface (package gen) over the read service. Read-only: cards
// evolve via feeds/correlation, not this API. Renders a Problem error envelope.
package http

import (
	"encoding/json"
	"errors"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/themis-project/themis/internal/kernel/value"
	"net/http"
	"sync"
	"time"

	"github.com/themis-project/themis/internal/knowledge/adapters/http/gen"
	"github.com/themis-project/themis/internal/knowledge/adapters/store"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// Handler implements gen.ServerInterface over the Knowledge read service and the feed-health
// service.
type Handler struct {
	read   *app.ReadService
	health *app.FeedHealthService
	gather *app.GatherService // nil / sourceless ⇒ POST /faultlines/gather refuses honestly
	// published serves GET /faultlines/published-recently (GUI-16 layer 2); nil ⇒ 503. The
	// cache keeps a page reload from re-asking NVD: the answer is ephemeral either way.
	published      *app.PublishedService
	publishedCache publishedCache
	// scanner serves the on-demand unresolved-components query (EDR-IDENTITY-01 D6). nil ⇒ the
	// endpoint refuses honestly rather than answering "none", which would read as "all clear".
	scanner *app.ScannerReportService
	// sanity serves the fan-out guard's flags (KN-SANITY-1). nil ⇒ GET /sanity answers an empty
	// list with a header saying the guard is not wired, never "all clear" by accident.
	sanity app.SanityReader
	// ratings serves GET /faultlines/{id}/ratings (EDR-SCORING-01 S2). nil ⇒ 503.
	ratings *app.RatingService
	// psirt serves GET /psirt/alerts (EDR-PSIRT-01 P2). nil ⇒ 503.
	psirt      *app.PSIRTService
	psirtCache psirtCache
	// bulletins serves the PSIRT bulletin register (EDR-PSIRT-01 revision 3). nil ⇒ 503.
	bulletins *app.BulletinService
	// aliases serves the PSIRT alias list (EDR-PSIRT-02 D6). nil ⇒ 503.
	aliases *app.AliasService
	// fence serves the judging-generation fence (EDR-PSIRT-02 D9). nil ⇒ 503.
	fence *app.FenceService
	// judge serves POST /psirt/checks (EDR-PSIRT-02 D5). nil ⇒ 503.
	judge *app.CandidateJudgeService
	// announce serves POST /psirt/associations/{id}/announce (EDR-PSIRT-02 D9). nil ⇒ 503.
	announce *app.AnnounceService
}

// WithSanity wires the fan-out guard's flag reader (KN-SANITY-1).
func (h *Handler) WithSanity(r app.SanityReader) *Handler {
	h.sanity = r
	return h
}

// GetSanityFlags lists the fan-out guard's standing flags (KN-SANITY-1).
func (h *Handler) GetSanityFlags(w http.ResponseWriter, r *http.Request) {
	if h.sanity == nil {
		w.Header().Set("X-Themis-Sanity", "not-wired")
		writeJSON(w, http.StatusOK, []gen.SanityFlag{})
		return
	}
	flags, err := h.sanity.SuspectFanouts(r.Context())
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read sanity flags", err.Error())
		return
	}
	out := make([]gen.SanityFlag, 0, len(flags))
	for _, f := range flags {
		out = append(out, gen.SanityFlag{
			ReleaseId: f.ReleaseID, Purl: f.PURL, Version: strptr(f.Version), Ecosystem: strptr(f.Ecosystem),
			Cves: f.CVEs, Reason: f.Reason, FlaggedAt: f.FlaggedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// NewHandler builds a Handler.
func NewHandler(read *app.ReadService, health *app.FeedHealthService) *Handler {
	return &Handler{read: read, health: health}
}

// WithPublished wires the live latest-published read (GUI-16 layer 2).
func (h *Handler) WithPublished(p *app.PublishedService) *Handler {
	h.published = p
	return h
}

// publishedCache is a per-window memo with a short life (publishedCacheTTL). It lives in the
// adapter because it is a transport economy, not a rule: the app's answer is unchanged.
type publishedCache struct {
	mu   sync.Mutex
	at   map[int]time.Time
	rows map[int][]app.PublishedCVE
	now  func() time.Time
}

const publishedCacheTTL = 5 * time.Minute

func (c *publishedCache) get(days int) ([]app.PublishedCVE, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	if at, ok := c.at[days]; ok && now().Sub(at) < publishedCacheTTL {
		return c.rows[days], true
	}
	return nil, false
}

func (c *publishedCache) put(days int, rows []app.PublishedCVE) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	if c.at == nil {
		c.at, c.rows = map[int]time.Time{}, map[int][]app.PublishedCVE{}
	}
	c.at[days], c.rows[days] = now(), rows
}

// GetPublishedRecently handles GET /faultlines/published-recently (GUI-16 layer 2): a live,
// unstored read. No source is a 503; a failing source is a 502 (the upstream, not Themis,
// could not answer).
func (h *Handler) GetPublishedRecently(w http.ResponseWriter, r *http.Request, params gen.GetPublishedRecentlyParams) {
	if !h.published.Enabled() {
		writeProblem(w, http.StatusServiceUnavailable, "no published source wired",
			"this node has no per-CVE source configured for the latest-published read")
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
	rows, hit := h.publishedCache.get(days)
	if !hit {
		var err error
		rows, _, err = h.published.LatestPublished(r.Context(), days)
		if err != nil {
			writeProblem(w, http.StatusBadGateway, "cannot read the latest published CVEs", err.Error())
			return
		}
		h.publishedCache.put(days, rows)
	}
	out := make([]gen.PublishedCVE, 0, len(rows))
	for _, p := range rows {
		item := gen.PublishedCVE{Cve: p.CVE, Published: p.Published, Carded: p.Carded}
		if p.Summary != "" {
			item.Summary = strptr(p.Summary)
		}
		if p.Severity != "" {
			item.Severity = strptr(p.Severity)
		}
		if p.Score > 0 {
			item.CvssScore = f32ptr(p.Score)
		}
		if !p.Modified.IsZero() {
			m := p.Modified
			item.Modified = &m
		}
		if len(p.Weaknesses) > 0 {
			cwes := append([]string(nil), p.Weaknesses...)
			item.Cwes = &cwes
			item.IssueType = strptr(domain.IssueType(cwes))
			item.IssueTypeTable = strptr(domain.IssueTypeTableVersion)
		}
		if len(p.Affected) > 0 {
			aff := append([]string(nil), p.Affected...)
			item.AffectedProducts = &aff
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// WithGather wires the on-demand per-CVE gather (G-AI-1) and returns the handler for chaining.
func (h *Handler) WithGather(g *app.GatherService) *Handler {
	h.gather = g
	return h
}

// WithScanner wires the scanner-report service for the unresolved-components query (D6) and
// returns the handler for chaining.
func (h *Handler) WithScanner(s *app.ScannerReportService) *Handler {
	h.scanner = s
	return h
}

// Router returns an http.Handler serving the Knowledge routes; mount it under the
// OpenAPI base path (/api/v1).
func (h *Handler) Router() http.Handler { return gen.Handler(h) }

// GatherCVE handles POST /faultlines/gather — the on-demand, operator-triggered per-CVE fetch
// (G-AI-1). Gathering Is Not Knowing: everything folds as ordinary source Proposals.
func (h *Handler) GatherCVE(w http.ResponseWriter, r *http.Request) {
	if !h.gather.Enabled() {
		writeProblem(w, http.StatusServiceUnavailable, "no gather source wired",
			"this node has no per-CVE source configured for on-demand gathering")
		return
	}
	var req gen.GatherCVEJSONRequestBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid request body", err.Error())
		return
	}
	res, err := h.gather.GatherCVE(r.Context(), req.Cve)
	if err != nil {
		if errors.Is(err, app.ErrInvalidCVE) {
			writeProblem(w, http.StatusBadRequest, "invalid cve", err.Error())
			return
		}
		writeProblem(w, http.StatusInternalServerError, "gather failed", err.Error())
		return
	}
	type sourceOut struct {
		Source    string `json:"source"`
		Found     bool   `json:"found"`
		Recorded  bool   `json:"recorded"`
		Withdrawn bool   `json:"withdrawn"`
		Error     string `json:"error,omitempty"`
	}
	out := struct {
		CVE         string      `json:"cve"`
		FaultlineID string      `json:"faultline_id,omitempty"`
		Sources     []sourceOut `json:"sources"`
	}{CVE: res.CVE, FaultlineID: res.FaultlineID, Sources: make([]sourceOut, 0, len(res.Sources))}
	for _, sg := range res.Sources {
		out.Sources = append(out.Sources, sourceOut{
			Source: sg.Source, Found: sg.Found, Recorded: sg.Recorded, Withdrawn: sg.Withdrawn, Error: sg.Err,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// GetFaultlineById handles GET /faultlines/{id}.
func (h *Handler) GetFaultlineById(w http.ResponseWriter, r *http.Request, id string) {
	f, err := h.read.GetByID(r.Context(), domain.FaultlineID(id))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeProblem(w, http.StatusNotFound, "faultline not found", err.Error())
			return
		}
		writeProblem(w, http.StatusInternalServerError, "cannot read faultline", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toView(f))
}

// GetFaultlineByCVE handles GET /faultlines?cve=.
func (h *Handler) GetFaultlineByCVE(w http.ResponseWriter, r *http.Request, params gen.GetFaultlineByCVEParams) {
	f, found, err := h.read.GetByCVE(r.Context(), params.Cve)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read faultline", err.Error())
		return
	}
	if !found {
		writeProblem(w, http.StatusNotFound, "faultline not found", "no card for "+params.Cve)
		return
	}
	writeJSON(w, http.StatusOK, toView(f))
}

// GetFaultlinesByAdvisory handles GET /faultlines/by-advisory?id= (EDR-INCIDENT-01 D2): the
// cards whose vendor statements carry the advisory. A blank id is a 400, an unwired lookup a
// 503, nothing found an empty list.
func (h *Handler) GetFaultlinesByAdvisory(w http.ResponseWriter, r *http.Request, params gen.GetFaultlinesByAdvisoryParams) {
	cards, err := h.read.ByAdvisory(r.Context(), params.Id)
	if err != nil {
		switch {
		case errors.Is(err, app.ErrInvalidAdvisory):
			writeProblem(w, http.StatusBadRequest, "invalid advisory id", err.Error())
		case errors.Is(err, app.ErrAdvisoryUnavailable):
			writeProblem(w, http.StatusServiceUnavailable, "advisory lookup unavailable", err.Error())
		default:
			writeProblem(w, http.StatusInternalServerError, "cannot read faultlines by advisory", err.Error())
		}
		return
	}
	out := make([]gen.FaultlineView, 0, len(cards))
	for _, f := range cards {
		out = append(out, toView(f))
	}
	writeJSON(w, http.StatusOK, out)
}

// GetReleaseFixVerdicts handles GET /releases/{releaseId}/fix-verdicts (EDR-REBUILD-01 D30): the
// recorded fix standing of every live occurrence of the release. A blank id is a 400, an unwired
// read a 503, a release with no match an empty list.
func (h *Handler) GetReleaseFixVerdicts(w http.ResponseWriter, r *http.Request, releaseID string) {
	rows, err := h.read.ReleaseFixVerdicts(r.Context(), releaseID)
	if err != nil {
		switch {
		case errors.Is(err, app.ErrInvalidRelease):
			writeProblem(w, http.StatusBadRequest, "invalid release id", err.Error())
		case errors.Is(err, app.ErrFixVerdictsUnavailable):
			writeProblem(w, http.StatusServiceUnavailable, "fix verdicts unavailable", err.Error())
		default:
			writeProblem(w, http.StatusInternalServerError, "cannot read fix verdicts", err.Error())
		}
		return
	}
	out := make([]gen.FixVerdict, 0, len(rows))
	for _, v := range rows {
		behind := v.Behind
		if behind == nil {
			behind = []string{}
		}
		out = append(out, gen.FixVerdict{
			FaultlineId: v.FaultlineID, Cve: v.CVE, Purl: v.PURL, Version: v.Version,
			Ecosystem: v.Ecosystem, State: string(v.State), Fix: gen.FixVerdictFix(v.Fix), Behind: behind,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// GetRecentFaultlines handles GET /faultlines/recent — the newest cards by creation time
// (GUI-16). Paging rules are the app's; an unwired lister is a 503, never an empty page.
func (h *Handler) GetRecentFaultlines(w http.ResponseWriter, r *http.Request, params gen.GetRecentFaultlinesParams) {
	limit := 0
	if params.Limit != nil {
		limit = *params.Limit
	}
	rows, err := h.read.Recent(r.Context(), limit)
	if err != nil {
		if errors.Is(err, app.ErrRecentUnavailable) {
			writeProblem(w, http.StatusServiceUnavailable, "recent faultlines unavailable", err.Error())
			return
		}
		writeProblem(w, http.StatusInternalServerError, "cannot list recent faultlines", err.Error())
		return
	}
	out := make([]gen.RecentFaultline, 0, len(rows))
	for _, rf := range rows {
		out = append(out, gen.RecentFaultline{CreatedAt: rf.CreatedAt, Card: toView(rf.Faultline)})
	}
	writeJSON(w, http.StatusOK, out)
}

// GetFaultlineReleases handles GET /faultlines/{id}/releases.
func (h *Handler) GetFaultlineReleases(w http.ResponseWriter, r *http.Request, id string) {
	rels, err := h.read.AffectedReleases(r.Context(), id)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read affected releases", err.Error())
		return
	}
	if rels == nil {
		rels = []string{}
	}
	writeJSON(w, http.StatusOK, rels)
}

// GetFeedHealth handles GET /feeds — the tier-aware feed-health snapshot (B1).
func (h *Handler) GetFeedHealth(w http.ResponseWriter, r *http.Request) {
	rep, err := h.health.Report(r.Context())
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "cannot read feed health", err.Error())
		return
	}
	entries := make([]gen.FeedHealthEntry, 0, len(rep.Feeds))
	for _, e := range rep.Feeds {
		last := e.LastSuccessAt
		entries = append(entries, gen.FeedHealthEntry{
			Source:              strptr(e.Source),
			Tier:                intptr(e.Tier),
			Status:              strptr(e.Status),
			ConsecutiveFailures: intptr(e.ConsecutiveFailures),
			LastSuccessAt:       last,
		})
	}
	stale := rep.SignalsStale
	degraded := rep.DegradedFeeds
	writeJSON(w, http.StatusOK, gen.FeedHealthReport{
		SignalsStale:  &stale,
		Feeds:         &entries,
		DegradedFeeds: &degraded,
	})
}

// --- mappers + helpers -----------------------------------------------------

func toView(f domain.Faultline) gen.FaultlineView {
	v := f.View()
	id, cve, stage := string(f.ID()), f.CVE().String(), string(f.Stage())
	ranges, fixes := v.AffectedRanges, v.FixedVersions
	carriers := v.CarrierProducts
	kev, pub := v.KEV, v.ExploitPublic
	ev := gen.EnterpriseView{
		Severity:                strptr(string(v.Severity)),
		CvssScore:               f32ptr(v.CVSS.Score()),
		CvssVector:              strptr(v.CVSS.Vector()),
		SeveritySource:          strptr(v.SeveritySource),
		Summary:                 strptr(v.Summary),
		SummarySource:           strptr(v.SummarySource),
		AffectedRanges:          &ranges,
		AffectedRangeStatements: statementsOut(v.RangeStatements),
		FixedVersions:           &fixes,
		Fixes:                   fixesOut(v.Fixes),
		Epss:                    f32ptr(v.EPSS),
		Kev:                     &kev,
		KevAdded:                dateptr(v.KEVAdded),
		KevDue:                  dateptr(v.KEVDue),
		KevRansomware:           boolptrIf(v.KEVRansomware),
		ExploitPublic:           &pub,
		Priority:                strptr(v.Priority()),
		Score:                   intptr(v.Score()),
		// The carrier side of the correlation (EDR-ATTRIBUTION-01 D10). Knowledge has always
		// held it and used it to classify claims; it never left the context, so a consumer
		// could see that NO component matched a carrier but could not say WHICH carrier went
		// unmatched. Emitting it costs nothing and is the difference between "attribution gap"
		// as a label and as a statement a reviewer can act on.
		CarrierProducts: &carriers,
	}
	// Omitted when no range evidence contributed — absent reads as "nothing to say", which
	// is exactly right, and keeps a card with no ranges byte-identical on the wire.
	if v.RangeTrust != "" {
		rt := gen.EnterpriseViewRangeTrust(v.RangeTrust)
		ev.RangeTrust = &rt
	}
	apps := make([]gen.Applicability, 0, len(v.Applicabilities))
	for _, a := range v.Applicabilities {
		a := a
		status := gen.ApplicabilityStatus(a.Status)
		app0 := gen.Applicability{Package: strptr(a.Package), Status: &status, Justification: strptr(a.Justification)}
		if a.Advisory != "" {
			app0.Advisory = strptr(a.Advisory)
		}
		if a.FixedVersion != "" {
			app0.FixedVersion = strptr(a.FixedVersion)
		}
		// The vendor-stated scope (EDR-VEX-02 D5). Emitted as two flat fields so a consumer
		// cannot mistake a partially-populated object for an established scope: both empty means
		// the vendor supplied no readable scope, which reads as applicability `unknown`.
		if a.Scope.Family != "" {
			app0.ScopeFamily = strptr(a.Scope.Family)
		}
		if a.Scope.Major != "" {
			app0.ScopeMajor = strptr(a.Scope.Major)
		}
		apps = append(apps, app0)
	}
	ev.Applicabilities = &apps
	props := make([]gen.ProposalProvenance, 0, len(f.Proposals()))
	for _, p := range f.Proposals() {
		at := p.ObservedAt()
		props = append(props, gen.ProposalProvenance{
			Source: strptr(p.Source()), Kind: strptr(string(p.Kind())), ObservedAt: &at,
		})
	}
	return gen.FaultlineView{Id: &id, Cve: &cve, Stage: &stage, View: &ev, Proposals: &props}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	writeJSON(w, status, gen.Problem{Title: &title, Detail: &detail})
}

func strptr(s string) *string { return &s }

func f32ptr(f float64) *float32 { v := float32(f); return &v }

func intptr(i int) *int { return &i }

// fixesOut renders the package-attributed fixes. Omitted when empty so a card with nothing to
// say is byte-identical on the wire to one written before the field existed.
func fixesOut(fixes []domain.FixedVersion) *[]gen.FixedVersion {
	if len(fixes) == 0 {
		return nil
	}
	out := make([]gen.FixedVersion, 0, len(fixes))
	for _, f := range fixes {
		pkg, ver := f.Package, f.Version
		fv := gen.FixedVersion{Package: &pkg, Version: &ver}
		// Omitted when unknown, so a card whose sources never said stays byte-identical on the
		// wire — and so a consumer can tell "generic" apart from "not stated" (KN-FIX-3).
		if f.Ecosystem != "" {
			eco := f.Ecosystem
			fv.Ecosystem = &eco
		}
		// The rpm vendor that built the bound, when a source said (EDR-VERDICT-01 D12).
		if f.Vendor != "" {
			vendor := f.Vendor
			fv.Vendor = &vendor
		}
		// The advisory that shipped the build, when a source named one (EDR-VEX-02 D25).
		if f.Advisory != "" {
			advisory := f.Advisory
			fv.Advisory = &advisory
		}
		out = append(out, fv)
	}
	return &out
}

// GetUnresolvedComponents answers "which components did this scanner report NAME but not
// IDENTIFY?" (EDR-IDENTITY-01 D6).
//
// Recomputed on demand from immutable evidence rather than read from a stored count, so the
// answer cannot drift from the behaviour it describes — see app.UnresolvedComponents. The
// endpoint exists because a correct answer nobody can see is indistinguishable from a wrong one,
// and these observations are neither findings nor bystanders: they are evidence Themis holds and
// cannot yet identify.
func (h *Handler) GetUnresolvedComponents(w http.ResponseWriter, r *http.Request, evidenceId string) {
	if h.scanner == nil {
		writeProblem(w, http.StatusInternalServerError, "scanner ingestion not wired",
			"this node cannot resolve component identity")
		return
	}
	rep, err := h.scanner.UnresolvedComponents(r.Context(), evidenceId)
	switch {
	case errors.Is(err, app.ErrNoSuchEvidence):
		writeProblem(w, http.StatusNotFound, "no such evidence", evidenceId)
		return
	case errors.Is(err, app.ErrNotScannerReport):
		writeProblem(w, http.StatusConflict, "not a scanner report",
			"only a scanner report carries observations to resolve")
		return
	case err != nil:
		writeProblem(w, http.StatusInternalServerError, "cannot compute unresolved components", err.Error())
		return
	}
	comps := make([]gen.UnresolvedComponent, 0, len(rep.Unresolved))
	for _, u := range rep.Unresolved {
		c := gen.UnresolvedComponent{
			Name:    u.Name,
			Version: u.Version,
			Reason:  gen.UnresolvedComponentReason(u.Reason),
		}
		if u.Ecosystem != "" {
			c.Ecosystem = strptr(u.Ecosystem)
		}
		if u.Origin != "" {
			c.Origin = strptr(u.Origin)
		}
		// Verbatim and unmodified — never synthesized (D3). Empty when the report offered none,
		// which is a different observation from offering something unusable.
		if u.RawPURL != "" {
			c.ObservedPurl = strptr(u.RawPURL)
		}
		comps = append(comps, c)
	}
	writeJSON(w, http.StatusOK, gen.UnresolvedComponentsReport{
		EvidenceId: rep.EvidenceID,
		ReleaseId:  rep.ReleaseID,
		Resolved:   rep.Resolved,
		Unresolved: len(rep.Unresolved),
		Components: comps,
	})
}

func statementsOut(in []value.RangeStatement) *[]gen.RangeStatement {
	if len(in) == 0 {
		return nil
	}
	out := make([]gen.RangeStatement, 0, len(in))
	for _, st := range in {
		rs := gen.RangeStatement{Range: st.Range}
		if st.Ecosystem != "" {
			e := st.Ecosystem
			rs.Ecosystem = &e
		}
		if st.Package != "" {
			p := st.Package
			rs.Package = &p
		}
		out = append(out, rs)
	}
	return &out
}

// dateptr renders a KEV date for the wire; zero (not stated) is omitted.
func dateptr(t time.Time) *openapi_types.Date {
	if t.IsZero() {
		return nil
	}
	return &openapi_types.Date{Time: t.UTC()}
}

// boolptrIf omits a false flag, so "not stated" and "not known" share the absent shape.
func boolptrIf(b bool) *bool {
	if !b {
		return nil
	}
	return &b
}
