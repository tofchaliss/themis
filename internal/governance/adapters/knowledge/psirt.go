package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/themis-project/themis/internal/governance/app"
)

// --- PSIRT ties of one CVE (EDR-PSIRT-02 step I5) ------------------------------------------

var _ app.CaseCandidates = (*Client)(nil)

// PSIRTTies fetches the stored ties in force of one CVE from Knowledge: the engine's matches
// and the candidates, one row per component of a release. A PSIRT case reads them when it
// gathers the exposures of its issue. Governance compares no name and no version itself: the
// rung and the version status are Knowledge's words, carried as they are.
func (c *Client) PSIRTTies(ctx context.Context, cve string) ([]app.PSIRTTie, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/api/v1/psirt/associations?cve="+url.QueryEscape(cve), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("knowledge: PSIRT ties of %s: status %d", cve, resp.StatusCode)
	}
	var body struct {
		Ties []struct {
			ReleaseID     string `json:"release_id"`
			ProductID     string `json:"product_id"`
			ProductName   string `json:"product_name"`
			ComponentKey  string `json:"component_key"`
			ComponentName string `json:"component_name"`
			ComponentPURL string `json:"component_purl"`
			Kind          string `json:"kind"`
			VersionStatus string `json:"version_status"`
		} `json:"ties"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	out := make([]app.PSIRTTie, 0, len(body.Ties))
	for _, t := range body.Ties {
		out = append(out, app.PSIRTTie{
			ReleaseID: t.ReleaseID, ProductID: t.ProductID, ProductName: t.ProductName,
			ComponentKey: t.ComponentKey, ComponentName: t.ComponentName, ComponentPURL: t.ComponentPURL,
			Kind: t.Kind, VersionStatus: t.VersionStatus,
		})
	}
	return out, nil
}

// --- PSIRT records naming one CVE (EDR-PSIRT-02 step I9) ------------------------------------

var _ app.IssueRecords = (*Client)(nil)

// PSIRTRecords fetches the source records in force that name one CVE from Knowledge, each in
// its source's own words. A Security Issue reads them to PROPOSE joins: a record that names a
// CVE is that source's statement, and a person approves every join (D12).
func (c *Client) PSIRTRecords(ctx context.Context, cve string) ([]app.PSIRTRecord, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/api/v1/psirt/records?cve="+url.QueryEscape(cve), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("knowledge: PSIRT records of %s: status %d", cve, resp.StatusCode)
	}
	var body struct {
		Records []struct {
			Source      string     `json:"source"`
			SourceID    string     `json:"source_id"`
			Own         bool       `json:"own"`
			Score       float64    `json:"score"`
			Severity    string     `json:"severity"`
			PublishedAt *time.Time `json:"published_at"`
		} `json:"records"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	out := make([]app.PSIRTRecord, 0, len(body.Records))
	for _, r := range body.Records {
		rec := app.PSIRTRecord{Source: r.Source, SourceID: r.SourceID, Own: r.Own, Score: r.Score, Severity: r.Severity}
		if r.PublishedAt != nil {
			rec.Published = r.PublishedAt.UTC()
		}
		out = append(out, rec)
	}
	return out, nil
}
