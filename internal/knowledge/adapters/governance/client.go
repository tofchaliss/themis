// Package governance is the Knowledge context's client for Governance's read API: what the
// Security Issues and their cases point at, which the retention of the PSIRT index must never
// prune (EDR-PSIRT-02 O1, O5; PSIRT-RETAIN-1). It implements the app PSIRTReferenceSource port,
// never imports the Governance context and never touches its tables (Book III §3.5).
package governance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/themis-project/themis/internal/knowledge/app"
)

// Client reads Governance.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// NewClient builds a client against the Governance base URL (e.g. http://governance:8083).
func NewClient(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), http: hc}
}

// WithAPIKey makes every read carry `X-API-Key` (EDR-SECURITY-01 F1); a read-scoped key is
// enough. Empty leaves the reads unauthenticated (auth-off development).
func (c *Client) WithAPIKey(apiKey string) *Client {
	c.apiKey = strings.TrimSpace(apiKey)
	return c
}

var _ app.PSIRTReferenceSource = (*Client)(nil)

type references struct {
	CVEs       []string `json:"cves"`
	Advisories []struct {
		Source string `json:"source"`
		Key    string `json:"key"`
	} `json:"advisories"`
}

// PSIRTReferences reads GET /api/v1/psirt/references. Any failure is an error, never an empty
// answer: an unread reference must not read as "nothing points at it".
func (c *Client) PSIRTReferences(ctx context.Context) (app.PSIRTReferences, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/psirt/references", nil)
	if err != nil {
		return app.PSIRTReferences{}, err
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return app.PSIRTReferences{}, fmt.Errorf("governance: psirt references: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		hint := ""
		switch {
		case resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden:
		case c.apiKey == "":
			hint = " — this read sent no X-API-Key; set THEMIS_API_KEY on this node (a read-scoped key is enough)"
		default:
			hint = " — this read sent an X-API-Key Governance refused; check THEMIS_API_KEY is current and has read scope"
		}
		return app.PSIRTReferences{}, fmt.Errorf("governance: psirt references: status %d%s", resp.StatusCode, hint)
	}
	var body references
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return app.PSIRTReferences{}, fmt.Errorf("governance: psirt references: %w", err)
	}
	out := app.PSIRTReferences{CVEs: body.CVEs}
	for _, a := range body.Advisories {
		out.Advisories = append(out.Advisories, app.AdvisoryRef{Source: a.Source, ID: a.Key})
	}
	return out, nil
}
