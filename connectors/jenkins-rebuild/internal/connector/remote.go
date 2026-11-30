package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// The rules of the connector: which Product may start which job with which parameters
// (D18 item 1, D31). They come from ONE of two places, never both:
//
//   - the configuration file (`allow` and `jobs`), read once at start; or
//   - Themis (D47): a person sets the build connection of a Product in the GUI, and the
//     connector reads the connections whose build server is its own, at start and then on a
//     timer.
//
// Either way the connector applies them itself, on every request. Themis decides nothing here.

// The two sources of rules, as shown on /status.
const (
	RulesFromFile   = "file"
	RulesFromThemis = "themis"
)

// maxRulesBytes bounds the answer of Themis to the rules question.
const maxRulesBytes = 8 << 20

// ruleEntry is the jobs one Product may start. ProjectID is "" for every Project of the
// Product (rules from Themis are per Product), or one Project (rules from the file).
type ruleEntry struct {
	ProductID string               `json:"product_id"`
	ProjectID string               `json:"project_id,omitempty"`
	Revision  int                  `json:"revision,omitempty"`
	Jobs      map[string]JobSchema `json:"jobs"`
}

// Rules is one immutable set of rules. A change is a new set.
type Rules struct {
	Source  string
	entries []ruleEntry
	// Skipped names the Products whose connection was not usable, with the reason. They start
	// nothing; the others are not held back by them.
	Skipped map[string]string
	print   string
}

func newRules(source string, entries []ruleEntry, skipped map[string]string) *Rules {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ProductID != entries[j].ProductID {
			return entries[i].ProductID < entries[j].ProductID
		}
		return entries[i].ProjectID < entries[j].ProjectID
	})
	raw, _ := json.Marshal(entries) // texts, numbers and maps always marshal
	return &Rules{Source: source, entries: entries, Skipped: skipped, print: string(raw)}
}

// schema returns the parameter schema of the job when the Project of the Product may start it.
func (r *Rules) schema(productID, projectID, job string) (JobSchema, bool) {
	for _, e := range r.entries {
		if e.ProductID != productID || (e.ProjectID != "" && e.ProjectID != projectID) {
			continue
		}
		if s, ok := e.Jobs[job]; ok {
			return s, true
		}
	}
	return JobSchema{}, false
}

// Jobs returns every job of the rules, sorted, once.
func (r *Rules) Jobs() []string {
	seen := map[string]bool{}
	for _, e := range r.entries {
		for j := range e.Jobs {
			seen[j] = true
		}
	}
	out := make([]string, 0, len(seen))
	for j := range seen {
		out = append(out, j)
	}
	sort.Strings(out)
	return out
}

// Products counts the Products that may start a job.
func (r *Rules) Products() int {
	seen := map[string]bool{}
	for _, e := range r.entries {
		seen[e.ProductID] = true
	}
	return len(seen)
}

// same says whether two sets allow exactly the same.
func (r *Rules) same(o *Rules) bool { return o != nil && r.print == o.print }

// fileRules turns the allow-list of the configuration file into rules.
func (c Config) fileRules() *Rules {
	entries := make([]ruleEntry, 0, len(c.Allow))
	for _, a := range c.Allow {
		e := ruleEntry{ProductID: a.ProductID, ProjectID: a.ProjectID, Jobs: map[string]JobSchema{}}
		for _, j := range a.Jobs {
			e.Jobs[j] = c.Jobs[j]
		}
		entries = append(entries, e)
	}
	return newRules(RulesFromFile, entries, nil)
}

// checkJobs applies to one set of jobs the checks every rule must pass, wherever it came from.
func checkJobs(jobs map[string]JobSchema) error {
	if len(jobs) == 0 {
		return fmt.Errorf("it names no job")
	}
	for job, schema := range jobs {
		if _, err := jobPath(job); err != nil {
			return err
		}
		for name, rule := range schema.Parameters {
			if !paramName.MatchString(name) || strings.HasPrefix(name, reservedPrefix) {
				return fmt.Errorf("job %q: parameter name %q is not allowed", job, name)
			}
			if err := rule.valid(); err != nil {
				return fmt.Errorf("job %q parameter %q: %w", job, name, err)
			}
		}
	}
	return nil
}

// sameServer says whether two addresses name the same build server: scheme and host without
// regard to case, and the path without a trailing slash.
func sameServer(a, b string) bool {
	norm := func(raw string) (string, bool) {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Host == "" {
			return "", false
		}
		return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.Path, "/"), true
	}
	x, okx := norm(a)
	y, oky := norm(b)
	return okx && oky && x == y
}

// RulesSource answers the rules in force.
type RulesSource interface {
	Fetch(ctx context.Context) (*Rules, error)
}

// ThemisRules reads the build connections from Themis (D47) and keeps those of one build
// server. The key is sent in the header and never logged.
type ThemisRules struct {
	URL    string
	APIKey string
	// Server is the address of the build server of this connector (jenkins.url).
	Server string
	Client *http.Client
}

// NewThemisRules wires the reader.
func NewThemisRules(url, apiKey, server string, timeout time.Duration) *ThemisRules {
	return &ThemisRules{URL: url, APIKey: apiKey, Server: server, Client: &http.Client{Timeout: timeout}}
}

// Fetch reads the connections once. An answer that cannot be read as a whole is an error: the
// caller then keeps the rules it has.
func (t *ThemisRules) Fetch(ctx context.Context) (*Rules, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", t.APIKey)
	resp, err := t.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the build connections could not be read from themis: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRulesBytes+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("the build connections could not be read from themis: %w", err)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("themis refused the key for the build connections (%d); it needs a key that may read", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("themis answered the build connections question with %d", resp.StatusCode)
	case len(raw) > maxRulesBytes:
		return nil, fmt.Errorf("the build connections answer is larger than %d bytes", maxRulesBytes)
	}
	var body struct {
		Connections *[]struct {
			ProductID  string `json:"product_id"`
			Revision   int    `json:"revision"`
			Connection struct {
				ServerURL string               `json:"server_url"`
				Jobs      map[string]JobSchema `json:"jobs"`
			} `json:"connection"`
		} `json:"connections"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Connections == nil {
		return nil, fmt.Errorf("the build connections answer of themis is not the expected JSON")
	}
	var entries []ruleEntry
	skipped := map[string]string{}
	for _, c := range *body.Connections {
		if c.ProductID == "" || !sameServer(c.Connection.ServerURL, t.Server) {
			continue // another build server, so another connector
		}
		if err := checkJobs(c.Connection.Jobs); err != nil {
			skipped[c.ProductID] = err.Error()
			continue
		}
		entries = append(entries, ruleEntry{ProductID: c.ProductID, Revision: c.Revision, Jobs: c.Connection.Jobs})
	}
	return newRules(RulesFromThemis, entries, skipped), nil
}
