// Package evidence is the Knowledge context's client for Evidence's read API (D4): it
// reads a release's canonical inventory over HTTP and implements the app InventoryReader
// port. It never imports the Evidence context or touches its tables (Book III §3.5) —
// the two collaborate solely via the read API.
package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/knowledge/app"
)

// Client reads inventories from an Evidence service.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// NewClient builds a client against the Evidence base URL (e.g. http://evidence:8081).
func NewClient(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), http: hc}
}

// WithAPIKey makes every read carry `X-API-Key` (the inbound-edge credential of
// EDR-SECURITY-01 F1). An empty key leaves the reads unauthenticated, which is the auth-off
// development case.
//
// Knowledge's reads used to send no credential at all, which made Evidence's inbound auth
// unswitchable: with `THEMIS_AUTH_DATABASE_DSN` set on the Evidence node every inventory read
// answers 401, and correlation then opens no Finding for an uploaded SBOM — the whole pipeline
// stops at its first hop (measured on the enterprise VM, 2026-10-13, which is why Evidence was
// still running AUTH DISABLED). A READ-ONLY key is enough; this client performs no write.
func (c *Client) WithAPIKey(apiKey string) *Client {
	c.apiKey = strings.TrimSpace(apiKey)
	return c
}

// newRequest builds one read-API GET, carrying the key when there is one. Every read in this
// client goes through it, so "does this seam authenticate" has one answer rather than three.
func (c *Client) newRequest(ctx context.Context, url string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	return req, nil
}

// credentialHint names the likely cause of a 401/403 in the error itself. These errors reach a
// bus reader's log, where "status 401" reads as a broken Evidence rather than an unset variable.
func (c *Client) credentialHint(status int) string {
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return ""
	}
	if c.apiKey == "" {
		return " — this read sent no X-API-Key; set THEMIS_API_KEY on this node (a read-scoped key is enough)"
	}
	return " — this read sent an X-API-Key Evidence refused; check THEMIS_API_KEY is current and has read scope"
}

type inventoryResponse struct {
	Components []struct {
		Purl      string `json:"purl"`
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
		Source    string `json:"source"`
	} `json:"components"`
	// Dependencies carries Evidence's normalized relationship edges. Knowledge consumes ONLY
	// the ownership edges (`ownership-by-file-overlap` — Syft's file-overlap proof that one
	// package installed another's files): they are the Observed-grade evidence of the
	// EDR-VERDICT-01 D3 bridge. A depends_on edge is not ownership and is ignored here.
	Dependencies []struct {
		From         string `json:"from"`
		To           string `json:"to"`
		Relationship string `json:"relationship"`
	} `json:"dependencies"`
}

// GetInventory fetches the canonical inventory for an Evidence id via Evidence's read
// API and maps it into the Knowledge-local shape.
func (c *Client) GetInventory(ctx context.Context, evidenceID string) (app.Inventory, error) {
	url := c.baseURL + "/api/v1/evidence/" + evidenceID + "/inventory"
	req, err := c.newRequest(ctx, url)
	if err != nil {
		return app.Inventory{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return app.Inventory{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return app.Inventory{}, fmt.Errorf("evidence: inventory %s: status %d%s",
			evidenceID, resp.StatusCode, c.credentialHint(resp.StatusCode))
	}

	var body inventoryResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return app.Inventory{}, err
	}
	inv := app.Inventory{Components: make([]app.InventoryComponent, 0, len(body.Components))}
	for _, comp := range body.Components {
		inv.Components = append(inv.Components, app.InventoryComponent{
			PURL: comp.Purl, Name: comp.Name, Version: comp.Version, Ecosystem: comp.Ecosystem, Source: comp.Source,
		})
	}
	for _, dep := range body.Dependencies {
		if dep.Relationship != "ownership-by-file-overlap" || dep.From == "" || dep.To == "" {
			continue
		}
		if inv.Owners == nil {
			inv.Owners = map[string]string{}
		}
		inv.Owners[dep.To] = dep.From // owned PURL -> owning PURL (the rpm)
	}
	return inv, nil
}

type documentResponse struct {
	Kind     string `json:"kind"`
	Document string `json:"document"`
}

// GetDocument fetches an evidence document's raw bytes + kind via Evidence's read API — the
// read path Knowledge uses to parse an uploaded VEX (EDR-VEX-01 D2/D6).
func (c *Client) GetDocument(ctx context.Context, evidenceID string) ([]byte, string, error) {
	url := c.baseURL + "/api/v1/evidence/" + evidenceID + "/document"
	req, err := c.newRequest(ctx, url)
	if err != nil {
		return nil, "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("evidence: document %s: status %d%s",
			evidenceID, resp.StatusCode, c.credentialHint(resp.StatusCode))
	}
	var body documentResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, "", err
	}
	return []byte(body.Document), body.Kind, nil
}

type factsResponse struct {
	Kind             string `json:"kind"`
	SubjectReleaseID string `json:"subject_release_id"`
}

// EvidenceFacts fetches a document's kind and subject release via Evidence's read API
// (EDR-IDENTITY-01 D6). found=false for an unknown id.
//
// It exists so the unresolved-components query needs only the evidence id an operator already
// holds — the upload returns it. The release id is required to resolve identity (the candidate
// twins are the RELEASE's components), and Evidence already knows it, so asking the caller to
// supply it would be asking for something the system can look up.
func (c *Client) EvidenceFacts(ctx context.Context, evidenceID string) (kind, releaseID string, found bool, err error) {
	url := c.baseURL + "/api/v1/evidence/" + evidenceID
	req, rerr := c.newRequest(ctx, url)
	if rerr != nil {
		return "", "", false, rerr
	}
	resp, derr := c.http.Do(req)
	if derr != nil {
		return "", "", false, derr
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return "", "", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", false, fmt.Errorf("evidence: facts %s: status %d%s",
			evidenceID, resp.StatusCode, c.credentialHint(resp.StatusCode))
	}
	var body factsResponse
	if jerr := json.NewDecoder(resp.Body).Decode(&body); jerr != nil {
		return "", "", false, jerr
	}
	return body.Kind, body.SubjectReleaseID, true, nil
}

type evidenceSummary struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	FiledAt time.Time `json:"filed_at"`
	// WithdrawnAt is set on a document withdrawn after upload (EDR-EVIDENCE-01 D11). Such a
	// document no longer describes its release, so no read here ever picks it.
	WithdrawnAt *time.Time `json:"withdrawn_at,omitempty"`
}

// SBOMForRelease resolves a release to its most recently filed SBOM via Evidence's list read
// (KN-SCAN-RACE-1) — the identity-candidate fallback for a scanner report that arrives before
// the SBOM's correlation has completed. found=false when the release has no SBOM at all.
//
// It picks the newest by `filed_at` itself rather than trusting the list's order, so the
// answer does not depend on how Evidence happens to sort.
func (c *Client) SBOMForRelease(ctx context.Context, releaseID string) (string, bool, error) {
	list, err := c.listLive(ctx, releaseID)
	if err != nil {
		return "", false, err
	}
	var best evidenceSummary
	found := false
	for _, e := range list {
		if e.Kind != "sbom" {
			continue
		}
		if !found || e.FiledAt.After(best.FiledAt) {
			best, found = e, true
		}
	}
	return best.ID, found, nil
}

// LiveDocuments lists the documents of a release still in force — filed and not withdrawn
// (EDR-EVIDENCE-01 D11). Implements app.ReleaseDocuments.
func (c *Client) LiveDocuments(ctx context.Context, releaseID string) ([]app.LiveDocument, error) {
	list, err := c.listLive(ctx, releaseID)
	if err != nil {
		return nil, err
	}
	out := make([]app.LiveDocument, 0, len(list))
	for _, e := range list {
		out = append(out, app.LiveDocument{ID: e.ID, Kind: e.Kind, FiledAt: e.FiledAt})
	}
	return out, nil
}

// listLive reads Evidence's list for a release and drops every withdrawn document.
func (c *Client) listLive(ctx context.Context, releaseID string) ([]evidenceSummary, error) {
	u := c.baseURL + "/api/v1/evidence?release=" + url.QueryEscape(releaseID)
	req, err := c.newRequest(ctx, u)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("evidence: list for release %s: status %d%s",
			releaseID, resp.StatusCode, c.credentialHint(resp.StatusCode))
	}
	var list []evidenceSummary
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, err
	}
	live := list[:0]
	for _, e := range list {
		if e.WithdrawnAt == nil {
			live = append(live, e)
		}
	}
	return live, nil
}
