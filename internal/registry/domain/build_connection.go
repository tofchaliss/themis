package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The build connection of a Product (EDR-REBUILD-01 D47): which build server builds the
// Product's images, which jobs on it the Product may start, and which parameters each job
// takes. A build connector reads it and applies it; a person sets it in the GUI.
//
// A Product has ONE build connection, so one build server (owner rule, 2026-11-30). It holds
// no secret: the credential of the build server stays with the connector. Connections are
// recorded, never edited: every change is a new record with its actor and revision, a removal
// is a record too, and the current value is the latest record.

// Bounds of one connection.
const (
	MaxBuildConnectionBytes = 64 * 1024
	MaxBuildConnectionJobs  = 50
	MaxBuildJobParameters   = 50
	MaxBuildParamLen        = 1024
	MaxBuildEnumValues      = 50
)

// The value rules a parameter may use (D31). The connector implements each of them.
const (
	BuildRuleBranch       = "branch"
	BuildRuleImageTag     = "image_tag"
	BuildRuleRegistryPath = "registry_path"
	BuildRuleEnum         = "enum"
	BuildRuleBool         = "bool"
	BuildRuleInt          = "int"
	BuildRuleText         = "text"
)

// buildReservedParams are the parameters the connector sets itself from the signed request
// (owner, 2026-12-14: only these seven; THEMIS_URL and the like are ordinary parameters).
var buildReservedParams = map[string]bool{
	"THEMIS_INTENT_ID": true, "THEMIS_PRODUCT_ID": true, "THEMIS_PROJECT_ID": true, "THEMIS_RELEASE_ID": true,
	"THEMIS_PRIOR_SBOM_ID": true, "THEMIS_ATTEMPT": true, "THEMIS_TARGETED_CVES": true,
}

var buildRules = map[string]bool{
	BuildRuleBranch: true, BuildRuleImageTag: true, BuildRuleRegistryPath: true, BuildRuleEnum: true,
	BuildRuleBool: true, BuildRuleInt: true, BuildRuleText: true,
}

var (
	buildJobSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	buildParamName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	buildEnumValue  = regexp.MustCompile(`^[A-Za-z0-9 _.,:@/+=-]{1,128}$`)
)

// ErrInvalidBuildConnection is returned for a connection that breaks a rule above, or for a
// record without an actor.
var ErrInvalidBuildConnection = errors.New("registry: invalid build connection")

// BuildParamRule is the check of one job parameter.
type BuildParamRule struct {
	Rule     string   `json:"rule"`
	MaxLen   int      `json:"max_len,omitempty"`
	Required bool     `json:"required,omitempty"`
	Values   []string `json:"values,omitempty"`
}

// BuildJob names every parameter a job takes. A parameter not named is refused by the
// connector, not dropped.
type BuildJob struct {
	Parameters map[string]BuildParamRule `json:"parameters"`
}

// BuildConnection is the value a person sets.
type BuildConnection struct {
	// ServerURL is the build server, https or http.
	ServerURL string `json:"server_url"`
	// Jobs are the jobs the Product may start, by the name the build server gives them
	// (folders with "/"), each with its parameters.
	Jobs map[string]BuildJob `json:"jobs"`
}

func invalidConnection(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidBuildConnection, fmt.Sprintf(format, args...))
}

// checkServerURL accepts an https or http address with no user, query or fragment. Plain http
// is accepted on the owner's word (2026-11-30): build servers inside a closed network often
// have no certificate. The credential of the build server then travels unprotected between
// the connector and that server, so the GUI and the connector both say so (D47).
func checkServerURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", invalidConnection("server_url must be an address like https://ci.example")
	}
	switch {
	case u.Scheme != "https" && u.Scheme != "http":
		return "", invalidConnection("server_url must start with https:// or http://")
	case u.User != nil:
		return "", invalidConnection("server_url must not carry a user name or a password; credentials stay with the connector")
	case u.RawQuery != "" || u.Fragment != "":
		return "", invalidConnection("server_url must not carry a query or a fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func checkJobName(name string) error {
	for _, seg := range strings.Split(name, "/") {
		if !buildJobSegment.MatchString(seg) || seg == "." || seg == ".." {
			return invalidConnection("job name %q is not allowed: letters, digits, '.', '_' and '-', folders with '/'", name)
		}
	}
	return nil
}

func (r BuildParamRule) check(job, name string) error {
	switch {
	case !buildParamName.MatchString(name):
		return invalidConnection("job %q: parameter name %q is not allowed", job, name)
	case buildReservedParams[name]:
		return invalidConnection("job %q: parameter %q is set by the connector itself", job, name)
	case secretLikeKey(name):
		return invalidConnection("job %q: parameter %q is named like a secret; credentials stay on the build side", job, name)
	case !buildRules[r.Rule]:
		return invalidConnection("job %q parameter %q: unknown rule %q (known: branch, image_tag, registry_path, enum, bool, int, text)", job, name, r.Rule)
	case r.MaxLen < 0 || r.MaxLen > MaxBuildParamLen:
		return invalidConnection("job %q parameter %q: max_len must be between 0 and %d", job, name, MaxBuildParamLen)
	case r.Rule == BuildRuleEnum && len(r.Values) == 0:
		return invalidConnection("job %q parameter %q: rule enum needs values", job, name)
	case r.Rule != BuildRuleEnum && len(r.Values) > 0:
		return invalidConnection("job %q parameter %q: values belong to rule enum only", job, name)
	case len(r.Values) > MaxBuildEnumValues:
		return invalidConnection("job %q parameter %q: at most %d values", job, name, MaxBuildEnumValues)
	}
	for _, v := range r.Values {
		if !buildEnumValue.MatchString(v) {
			return invalidConnection("job %q parameter %q: the value %q is not allowed", job, name, v)
		}
	}
	return nil
}

// NormalizeBuildConnection checks a connection and returns it in the one form that is stored,
// served and hashed: known fields only, keys in sorted order, the address without a trailing
// slash.
func NormalizeBuildConnection(raw []byte) ([]byte, error) {
	if len(raw) > MaxBuildConnectionBytes {
		return nil, invalidConnection("%d bytes, at most %d", len(raw), MaxBuildConnectionBytes)
	}
	var c BuildConnection
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, invalidConnection("it must be a JSON object with server_url and jobs (%v)", err)
	}
	var err error
	if c.ServerURL, err = checkServerURL(c.ServerURL); err != nil {
		return nil, err
	}
	if len(c.Jobs) == 0 || len(c.Jobs) > MaxBuildConnectionJobs {
		return nil, invalidConnection("it needs between 1 and %d jobs", MaxBuildConnectionJobs)
	}
	for name, job := range c.Jobs {
		if err := checkJobName(name); err != nil {
			return nil, err
		}
		if len(job.Parameters) > MaxBuildJobParameters {
			return nil, invalidConnection("job %q: at most %d parameters", name, MaxBuildJobParameters)
		}
		if job.Parameters == nil {
			job.Parameters = map[string]BuildParamRule{}
			c.Jobs[name] = job
		}
		for pname, rule := range job.Parameters {
			if err := rule.check(name, pname); err != nil {
				return nil, err
			}
		}
	}
	out, _ := json.Marshal(c) // a struct of strings, ints, bools and maps always marshals
	return out, nil
}

// BuildConnectionRecord is one recorded change of a Product's build connection. Immutable.
type BuildConnectionRecord struct {
	ProductID string
	// Revision counts the changes of this Product's connection from 1. The store assigns it.
	Revision int
	// Connection is the normalized JSON; nil on a removal.
	Connection []byte
	Removed    bool
	Actor      string
	// Via is the name of the API key that made the change, when auth is on.
	Via string
	At  time.Time
}

// SHA256 is the hex digest of the stored bytes, "" for a removal.
func (r BuildConnectionRecord) SHA256() string {
	if r.Removed {
		return ""
	}
	sum := sha256.Sum256(r.Connection)
	return hex.EncodeToString(sum[:])
}

func newBuildConnectionRecord(productID, actor, via string, at time.Time) (BuildConnectionRecord, error) {
	switch {
	case strings.TrimSpace(productID) == "":
		return BuildConnectionRecord{}, invalidConnection("empty product id")
	case strings.TrimSpace(actor) == "":
		return BuildConnectionRecord{}, invalidConnection("an actor is required")
	}
	return BuildConnectionRecord{ProductID: productID, Actor: strings.TrimSpace(actor), Via: strings.TrimSpace(via), At: at.UTC()}, nil
}

// NewBuildConnectionRecord validates and builds the record of a new connection value.
func NewBuildConnectionRecord(productID string, raw []byte, actor, via string, at time.Time) (BuildConnectionRecord, error) {
	rec, err := newBuildConnectionRecord(productID, actor, via, at)
	if err != nil {
		return BuildConnectionRecord{}, err
	}
	if rec.Connection, err = NormalizeBuildConnection(raw); err != nil {
		return BuildConnectionRecord{}, err
	}
	return rec, nil
}

// NewBuildConnectionRemoval builds the record that takes a Product's connection away.
func NewBuildConnectionRemoval(productID, actor, via string, at time.Time) (BuildConnectionRecord, error) {
	rec, err := newBuildConnectionRecord(productID, actor, via, at)
	if err != nil {
		return BuildConnectionRecord{}, err
	}
	rec.Removed = true
	return rec, nil
}
