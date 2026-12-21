// Package knowledge is the Governance context's client for Knowledge's Faultline read API.
// It reads a CVE card's reconciled enrichment over HTTP and implements the app
// FaultlineKnowledgeReader port, so the FindingAssessment Domain Projection (EDR-TRUST-01
// T10) can carry what is known about the CVE alongside the Finding.
//
// It never imports the Knowledge context or touches its tables (Book III §3.5) — the two
// collaborate solely via events and this read API.
package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
	"github.com/themis-project/themis/internal/kernel/value"
)

// Client reads Faultline enrichment from a Knowledge service.
type Client struct {
	baseURL string
	http    *http.Client
}

// NewClient builds a client against the Knowledge base URL (e.g. http://knowledge:8085).
func NewClient(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), http: hc}
}

// faultlineResponse mirrors Knowledge's FaultlineView wire shape. Governance decodes into
// its own types rather than importing Knowledge's.
type faultlineResponse struct {
	ID   string `json:"id"`
	CVE  string `json:"cve"`
	View struct {
		Severity       string   `json:"severity"`
		Summary        string   `json:"summary"`
		CVSSScore      float64  `json:"cvss_score"`
		EPSS           float64  `json:"epss"`
		KEV            bool     `json:"kev"`
		ExploitPublic  bool     `json:"exploit_public"`
		AffectedRanges []string `json:"affected_ranges"`
		FixedVersions  []string `json:"fixed_versions"`
		// CarrierProducts — which products the sources say CARRY the flaw (EDR-ATTRIBUTION-01
		// D10). Knowledge classified this Finding's components against exactly these; carrying
		// them lets Governance state BOTH SIDES of an unresolved attribution ("carrier
		// http_server · installed httpd") instead of only the verdict that nothing matched.
		CarrierProducts []string `json:"carrier_products"`
		// Fixes is the PACKAGE-ATTRIBUTED form of the same data (KN-FIX-1). `fixed_versions`
		// is a flat union across every package the CVE affects, so it cannot answer "what do I
		// upgrade THIS component to" — reading it produced a recommendation citing another
		// package's version (AI-GROUND-1).
		Fixes []struct {
			Package   string `json:"package"`
			Version   string `json:"version"`
			Ecosystem string `json:"ecosystem"` // absent = source did not say → filters nothing
			Vendor    string `json:"vendor"`    // absent = not stated; display only
			Advisory  string `json:"advisory"`  // absent = no source named one; display only
		} `json:"fixes"`
		RangeTrust string `json:"range_trust"`
		// AffectedRangeStatements are the ranges with their world (KN-RANGE-ECO-1).
		AffectedRangeStatements []struct {
			Ecosystem string `json:"ecosystem"`
			Package   string `json:"package"`
			Range     string `json:"range"`
		} `json:"affected_range_statements"`
		// Applicabilities are the vendor VEX statements the card holds, WITH the product scope
		// the vendor stated (EDR-VEX-02 D5). Carried so Governance can determine whether each
		// one covers this release and SHOW that determination beside the vendor's own words —
		// without which a blocked statement would be invisible (D2).
		Applicabilities []struct {
			Package       string `json:"package"`
			Status        string `json:"status"`
			Justification string `json:"justification"`
			ScopeFamily   string `json:"scope_family"`
			ScopeMajor    string `json:"scope_major"`
			Advisory      string `json:"advisory"`
			FixedVersion  string `json:"fixed_version"`
		} `json:"applicabilities"`
	} `json:"view"`
}

// GetFaultline fetches a Faultline's reconciled enrichment.
func (c *Client) GetFaultline(ctx context.Context, faultlineID string) (app.FaultlineKnowledge, error) {
	url := c.baseURL + "/api/v1/faultlines/" + faultlineID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return app.FaultlineKnowledge{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return app.FaultlineKnowledge{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return app.FaultlineKnowledge{}, fmt.Errorf("knowledge: faultline %s: status %d", faultlineID, resp.StatusCode)
	}
	var body faultlineResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return app.FaultlineKnowledge{}, err
	}
	return toKnowledge(body), nil
}

// toKnowledge maps the wire shape into Governance's own view type.
func toKnowledge(body faultlineResponse) app.FaultlineKnowledge {
	fixes := make([]app.FixedVersion, 0, len(body.View.Fixes))
	for _, f := range body.View.Fixes {
		fixes = append(fixes, app.FixedVersion{Package: f.Package, Version: f.Version, Ecosystem: f.Ecosystem, Vendor: f.Vendor, Advisory: f.Advisory})
	}
	apps := make([]app.Applicability, 0, len(body.View.Applicabilities))
	for _, a := range body.View.Applicabilities {
		apps = append(apps, app.Applicability{
			Package: a.Package, Status: a.Status, Justification: a.Justification,
			Scope:    value.ProductScope{Family: a.ScopeFamily, Major: a.ScopeMajor},
			Advisory: a.Advisory, FixedVersion: a.FixedVersion,
		})
	}
	var statements []value.RangeStatement
	for _, st := range body.View.AffectedRangeStatements {
		statements = append(statements, value.RangeStatement{Ecosystem: st.Ecosystem, Package: st.Package, Range: st.Range})
	}
	return app.FaultlineKnowledge{
		RangeStatements: statements,
		FaultlineID:     body.ID,
		CVE:             body.CVE,
		Summary:         body.View.Summary,
		Severity:        body.View.Severity,
		CVSSScore:       body.View.CVSSScore,
		EPSS:            body.View.EPSS,
		KEV:             body.View.KEV,
		ExploitPublic:   body.View.ExploitPublic,
		AffectedRanges:  body.View.AffectedRanges,
		FixedVersions:   body.View.FixedVersions,
		CarrierProducts: body.View.CarrierProducts,
		Fixes:           fixes,
		RangeTrust:      value.TrustClass(body.View.RangeTrust),
		Applicabilities: apps,
	}
}

// --- Watch resolution (EDR-INCIDENT-01 D2) ------------------------------------------------

var _ app.WatchKnowledge = (*Client)(nil)

// FaultlineByCVE fetches the card for a CVE; found=false on 404 (no card).
func (c *Client) FaultlineByCVE(ctx context.Context, cve string) (app.FaultlineKnowledge, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/faultlines?cve="+url.QueryEscape(cve), nil)
	if err != nil {
		return app.FaultlineKnowledge{}, false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return app.FaultlineKnowledge{}, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return app.FaultlineKnowledge{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return app.FaultlineKnowledge{}, false, fmt.Errorf("knowledge: faultline by cve %s: status %d", cve, resp.StatusCode)
	}
	var body faultlineResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return app.FaultlineKnowledge{}, false, err
	}
	return toKnowledge(body), true, nil
}

// FaultlinesByAdvisory fetches the cards whose vendor statements carry the advisory; an advisory
// Knowledge has not seen is an empty list.
func (c *Client) FaultlinesByAdvisory(ctx context.Context, advisory string) ([]app.FaultlineKnowledge, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/faultlines/by-advisory?id="+url.QueryEscape(advisory), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("knowledge: faultlines by advisory %s: status %d", advisory, resp.StatusCode)
	}
	var bodies []faultlineResponse
	if err := json.NewDecoder(resp.Body).Decode(&bodies); err != nil {
		return nil, err
	}
	out := make([]app.FaultlineKnowledge, 0, len(bodies))
	for _, b := range bodies {
		out = append(out, toKnowledge(b))
	}
	return out, nil
}

// --- Release fix verdicts (EDR-REBUILD-01 D30) --------------------------------------------

var _ app.ReleaseFixVerdictReader = (*Client)(nil)

// ReleaseFixVerdicts fetches Knowledge's recorded fix standing for every live occurrence of one
// release. Governance never orders version strings for the rebuild policy; this is the answer
// it reads instead. A fix value this client does not know reads as unknown, which is never a
// known fix.
func (c *Client) ReleaseFixVerdicts(ctx context.Context, releaseID string) ([]app.ReleaseFixVerdict, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/api/v1/releases/"+url.PathEscape(releaseID)+"/fix-verdicts", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("knowledge: fix verdicts of release %s: status %d", releaseID, resp.StatusCode)
	}
	var rows []struct {
		FaultlineID string   `json:"faultline_id"`
		PURL        string   `json:"purl"`
		Fix         string   `json:"fix"`
		Behind      []string `json:"behind"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		return nil, err
	}
	out := make([]app.ReleaseFixVerdict, 0, len(rows))
	for _, r := range rows {
		v := app.ReleaseFixVerdict{FaultlineID: r.FaultlineID, PURL: r.PURL, Fix: domain.RebuildFixUnknown}
		switch domain.RebuildFixVerdict(r.Fix) {
		case domain.RebuildFixKnown:
			// A known fix names the bound it is about. One that names none cannot be shown or
			// audited, so it stays unknown.
			if len(r.Behind) > 0 {
				v.Fix, v.FixedVersions = domain.RebuildFixKnown, r.Behind
			}
		case domain.RebuildFixOtherStream:
			// Same rule as a known fix: it must name the bounds it is about.
			if len(r.Behind) > 0 {
				v.Fix, v.FixedVersions = domain.RebuildFixOtherStream, r.Behind
			}
		case domain.RebuildFixNone:
			v.Fix = domain.RebuildFixNone
		}
		out = append(out, v)
	}
	return out, nil
}
