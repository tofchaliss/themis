// Package knowledge is the Communication context's client for Knowledge's read API: it reads the
// PSIRT alert (GET /psirt/alerts) for the daily PSIRT mail's list of new CVEs no release is
// tied to (EDR-PSIRT-02 section 26, owner's ask 2026-12-11) and its list of new CVEs tied by a
// name only (26.3, 2026-12-28). The JSON contract is the only coupling; no Knowledge package is
// imported. It implements app.PSIRTNewCVEReader and app.PSIRTNameOnlyReader.
package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/themis-project/themis/internal/communication/app"
)

// defaultTimeout bounds one read; the alert is one indexed query on Knowledge.
const defaultTimeout = 30 * time.Second

// Client reads Knowledge's PSIRT alert.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

var (
	_ app.PSIRTNewCVEReader   = (*Client)(nil)
	_ app.PSIRTNameOnlyReader = (*Client)(nil)
)

// NewClient builds a client against the Knowledge base URL (e.g. "http://localhost:8085"). A nil
// http.Client falls back to one with a timeout, never to http.DefaultClient.
func NewClient(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), http: hc}
}

// WithAPIKey makes every read carry X-API-Key; a read-scoped key is enough.
func (c *Client) WithAPIKey(apiKey string) *Client {
	c.apiKey = strings.TrimSpace(apiKey)
	return c
}

type alertsView struct {
	Alerts            []alertView `json:"alerts"`
	EstateUnavailable bool        `json:"estate_unavailable"`
}

type alertView struct {
	CVE              string      `json:"cve"`
	Published        time.Time   `json:"published"`
	Summary          string      `json:"summary"`
	OriginalScore    float64     `json:"original_score"`
	OriginalSeverity string      `json:"original_severity"`
	VendorSeverity   string      `json:"vendor_severity"`
	Matches          []matchView `json:"matches"`
}

type matchView struct {
	ProductName string `json:"product_name"`
	Component   string `json:"component"`
	Rung        int    `json:"rung"`
}

// rungNameOnly is the rung of a tie that rests on a name alone (EDR-PSIRT-02 D4): nothing is
// fetched or judged for it until a person asks.
const rungNameOnly = 4

// alerts reads the alert of the whole days that cover the time back to `from`. days counts back
// from now; the callers cut the window exactly.
func (c *Client) alerts(ctx context.Context, from time.Time) ([]alertView, error) {
	days := int(math.Ceil(time.Since(from).Hours() / 24))
	if days < 1 {
		days = 1
	}
	if days > 30 {
		days = 30
	}
	q := url.Values{"days": {fmt.Sprint(days)}, "min_severity": {"high"}, "window": {"published"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/psirt/alerts?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		hint := ""
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			hint = " (set THEMIS_API_KEY to a key Knowledge accepts)"
		}
		return nil, fmt.Errorf("knowledge PSIRT alert: status %d%s", resp.StatusCode, hint)
	}
	var v alertsView
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return nil, fmt.Errorf("knowledge PSIRT alert: %w", err)
	}
	// Without the estate every CVE reads as untied: that is not "tied to nothing", so the part
	// is reported missing rather than listing them all.
	if v.EstateUnavailable {
		return nil, fmt.Errorf("knowledge PSIRT alert: the estate could not be read, so no CVE can be called untied")
	}
	return v.Alerts, nil
}

// severityOf is the alert's severity word: the score's, or else the vendor's, first letter upper.
func severityOf(a alertView) string {
	sev := strings.ToLower(strings.TrimSpace(a.OriginalSeverity))
	if a.OriginalScore <= 0 {
		sev = strings.ToLower(strings.TrimSpace(a.VendorSeverity))
	}
	if sev != "" {
		sev = strings.ToUpper(sev[:1]) + sev[1:]
	}
	return sev
}

// NewUntiedCVEs reads the CVEs published in (from, to] at High or above (a score, or else a
// vendor's word) with no match to any component, highest score first, then by CVE.
func (c *Client) NewUntiedCVEs(ctx context.Context, from, to time.Time) ([]app.PSIRTNewCVE, error) {
	alerts, err := c.alerts(ctx, from)
	if err != nil {
		return nil, err
	}
	var out []app.PSIRTNewCVE
	for _, a := range alerts {
		if len(a.Matches) > 0 || !a.Published.After(from) || a.Published.After(to) {
			continue
		}
		out = append(out, app.PSIRTNewCVE{CVE: a.CVE, Severity: severityOf(a), Score: a.OriginalScore, Published: a.Published.UTC(), Summary: oneLine(a.Summary, 200)})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].CVE < out[j].CVE
	})
	return out, nil
}

// NameOnlyCVEs reads the CVEs published in (from, to] at High or above whose every match is by
// name only (rung 4), highest score first, then by CVE. A CVE with any stronger match is left
// out: the engine answers for it, or already did, and the release's table tells it.
func (c *Client) NameOnlyCVEs(ctx context.Context, from, to time.Time) ([]app.PSIRTNameOnlyCVE, error) {
	alerts, err := c.alerts(ctx, from)
	if err != nil {
		return nil, err
	}
	var out []app.PSIRTNameOnlyCVE
	for _, a := range alerts {
		if len(a.Matches) == 0 || !a.Published.After(from) || a.Published.After(to) {
			continue
		}
		names := map[string]bool{}
		nameOnly := true
		for _, m := range a.Matches {
			if m.Rung != rungNameOnly {
				nameOnly = false
				break
			}
			names[componentLabel(m)] = true
		}
		if !nameOnly {
			continue
		}
		list := make([]string, 0, len(names))
		for n := range names {
			list = append(list, n)
		}
		sort.Strings(list)
		out = append(out, app.PSIRTNameOnlyCVE{CVE: a.CVE, Severity: severityOf(a), Score: a.OriginalScore, Published: a.Published.UTC(), Components: oneLine(strings.Join(list, ", "), 200)})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].CVE < out[j].CVE
	})
	return out, nil
}

// componentLabel names a match as "product: component"; the component alone without a product.
func componentLabel(m matchView) string {
	if p := strings.TrimSpace(m.ProductName); p != "" {
		return p + ": " + m.Component
	}
	return m.Component
}

// oneLine folds a summary to one line of at most n runes.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
