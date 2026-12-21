package readapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/themis-project/themis/internal/intelligence/domain"
)

// AssessmentClient fetches the FindingAssessment **Domain Projection** from Governance
// (GET /api/v1/findings/{id}/assessment). It implements app.ProjectionReader.
//
// This is the runtime's only business read, and it composes nothing: one business-named
// projection, produced by the context that owns the Finding Selection Type. The runtime does
// not know which contexts contributed to it (Governance's own aggregate plus Knowledge's read
// API, as it happens) and issues no follow-up reads to complete it.
//
// It replaces the pair of gathering clients that used to fetch a Finding from Governance and
// a Faultline from Knowledge and compose them here — which made the runtime a participant in
// business orchestration (EDR-TRUST-01 T10 rule 1).
type AssessmentClient struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// NewAssessmentClient builds a client against the Governance base URL (e.g.
// "http://governance:8083"). A nil http.Client falls back to http.DefaultClient.
func NewAssessmentClient(baseURL string, hc *http.Client) *AssessmentClient {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &AssessmentClient{baseURL: strings.TrimRight(baseURL, "/"), http: hc}
}

// WithAPIKey makes every projection read carry `X-API-Key` (EDR-SECURITY-01 F1). An empty key
// leaves the reads unauthenticated — the auth-off development case.
//
// A READ-ONLY key is enough for this client. The node's own key may be write-capable because
// the autonomous push writes a Proposal (see ProposalWriter); the credential is one per node,
// and this seam simply uses it for a read.
func (c *AssessmentClient) WithAPIKey(apiKey string) *AssessmentClient {
	c.apiKey = strings.TrimSpace(apiKey)
	return c
}

// get performs one read-API GET and decodes the body, or reports the status with the
// credential hint. Every read in this client goes through it, so "does this seam
// authenticate" has one answer rather than three.
func (c *AssessmentClient) get(ctx context.Context, url, what string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d%s", what, resp.StatusCode, credentialHint(c.apiKey, resp.StatusCode, "Governance"))
	}
	return json.NewDecoder(resp.Body).Decode(into)
}

// assessmentResponse mirrors Governance's FindingAssessment wire shape.
type assessmentResponse struct {
	Finding struct {
		ID          string `json:"id"`
		ReleaseID   string `json:"release_id"`
		FaultlineID string `json:"faultline_id"`
		CVE         string `json:"cve"`
		Stage       string `json:"stage"`
		Components  []struct {
			PURL       string `json:"purl"`
			ClaimClass string `json:"claim_class"`
			// The occurrence verdict (EDR-VERDICT-01 D5). Governance always sent the full
			// component; decoding ONLY purl+claim_class here was the AI-REC-1 defect — the
			// Gateway grounded a recommendation on a copy the estate had already cleared.
			VerdictState  string `json:"verdict_state"`
			VerdictGrade  string `json:"verdict_grade"`
			VerdictReason string `json:"verdict_reason"`
		} `json:"components"`
	} `json:"finding"`
	Knowledge struct {
		FaultlineID       string   `json:"faultline_id"`
		CVE               string   `json:"cve"`
		Summary           string   `json:"summary"`
		Severity          string   `json:"severity"`
		CVSSScore         float64  `json:"cvss_score"`
		EPSS              float64  `json:"epss"`
		KEV               bool     `json:"kev"`
		ExploitPublic     bool     `json:"exploit_public"`
		AffectedRanges    []string `json:"affected_ranges"`
		FixedVersions     []string `json:"fixed_versions"`
		UnattributedFixes int      `json:"unattributed_fixes"`
		// The package-attributed selection (AI-FIX-DATA-1). Governance always sent it; decoding
		// only the bare `fixed_versions` left the model unable to tell whose build was whose.
		Fixes []struct {
			Package string `json:"package"`
			Version string `json:"version"`
			Vendor  string `json:"vendor"`
			// The one advisory Governance chose for what is installed (EDR-VEX-02 D25).
			Advisory string `json:"advisory"`
		} `json:"fixes"`
	} `json:"knowledge"`
	// The vendor's statements with Themis's determination per release (EDR-VEX-02 D2) — the
	// advisory id and the build it shipped live here, and nowhere else in the projection.
	VendorStatements []struct {
		Package         string `json:"package"`
		Status          string `json:"status"`
		Justification   string `json:"justification"`
		Advisory        string `json:"advisory"`
		FixedVersion    string `json:"fixed_version"`
		ScopeMajor      string `json:"scope_major"`
		Applicability   string `json:"applicability"`
		CoversComponent bool   `json:"covers_component"`
	} `json:"vendor_statements"`
}

// GetAssessment fetches the projection for one Finding.
func (c *AssessmentClient) GetAssessment(ctx context.Context, findingID string) (domain.FindingAssessment, error) {
	url := c.baseURL + "/api/v1/findings/" + findingID + "/assessment"
	var body assessmentResponse
	if err := c.get(ctx, url, "readapi: assessment "+findingID, &body); err != nil {
		return domain.FindingAssessment{}, err
	}

	purls := make([]string, 0, len(body.Finding.Components))
	claims := make([]string, 0, len(body.Finding.Components))
	vstates := make([]string, 0, len(body.Finding.Components))
	vgrades := make([]string, 0, len(body.Finding.Components))
	vreasons := make([]string, 0, len(body.Finding.Components))
	for _, comp := range body.Finding.Components {
		purls = append(purls, comp.PURL)
		claims = append(claims, comp.ClaimClass)
		vstates = append(vstates, comp.VerdictState)
		vgrades = append(vgrades, comp.VerdictGrade)
		vreasons = append(vreasons, comp.VerdictReason)
	}
	fixes := make([]domain.AttributedFix, 0, len(body.Knowledge.Fixes))
	for _, f := range body.Knowledge.Fixes {
		fixes = append(fixes, domain.AttributedFix{Package: f.Package, Version: f.Version, Vendor: f.Vendor, Advisory: f.Advisory})
	}
	statements := make([]domain.VendorStatementView, 0, len(body.VendorStatements))
	for _, v := range body.VendorStatements {
		statements = append(statements, domain.VendorStatementView{
			Package: v.Package, Status: v.Status, Justification: v.Justification,
			Advisory: v.Advisory, FixedVersion: v.FixedVersion, ScopeMajor: v.ScopeMajor,
			Applicability: v.Applicability, CoversComponent: v.CoversComponent,
		})
	}
	return domain.FindingAssessment{
		VendorStatements: statements,
		Finding: domain.FindingView{
			ID: body.Finding.ID, ReleaseID: body.Finding.ReleaseID,
			FaultlineID: body.Finding.FaultlineID, CVE: body.Finding.CVE,
			Stage: body.Finding.Stage, Components: purls, ClaimClasses: claims,
			VerdictStates: vstates, VerdictGrades: vgrades, VerdictReasons: vreasons,
		},
		Knowledge: domain.FaultlineView{
			ID: body.Knowledge.FaultlineID, CVE: body.Knowledge.CVE,
			Summary:  body.Knowledge.Summary,
			Severity: body.Knowledge.Severity, CVSSScore: body.Knowledge.CVSSScore,
			EPSS: body.Knowledge.EPSS, KEV: body.Knowledge.KEV,
			ExploitPublic:     body.Knowledge.ExploitPublic,
			AffectedRanges:    body.Knowledge.AffectedRanges,
			FixedVersions:     body.Knowledge.FixedVersions,
			UnattributedFixes: body.Knowledge.UnattributedFixes,
			Fixes:             fixes,
		},
	}, nil
}

// posturePayload mirrors Governance's release-posture wire shape.
type posturePayload struct {
	FindingID         string `json:"finding_id"`
	FaultlineID       string `json:"faultline_id"`
	CVE               string `json:"cve"`
	Stance            string `json:"stance"`
	ResidualPriority  int    `json:"residual_priority"`
	EffectivePriority int    `json:"effective_priority"`
	Components        []struct {
		PURL       string `json:"purl"`
		Name       string `json:"name"`
		Version    string `json:"version"`
		Ecosystem  string `json:"ecosystem"`
		Source     string `json:"source"`
		ClaimClass string `json:"claim_class"`
		// VerdictState — `cleared_vendor_fix` means these files already carry the vendor's fix
		// (EDR-VERDICT-01 D8); absent on rows predating the field, which reads as open.
		VerdictState string `json:"verdict_state"`
	} `json:"components"`
	// Fixes are the versions published for THIS Finding's own components (PLAN-3). The runtime
	// decodes them for ONE reason (EDR-CORRELATION-01 D8 step 1): a distro module-stream fix
	// carries a build marker (`.module+el8.4.0+570+c2eaf144`), which is the only signal in the
	// projection that several packages are one `dnf module update` rather than several jobs.
	//
	// It does NOT make them upgrade targets in the prompt. The plan still never states a fix
	// version, because a model told a version is a target will recommend upgrading to the build
	// already installed.
	Fixes []struct {
		Package string `json:"package"`
		Version string `json:"version"`
	} `json:"fixes"`
}

// GetReleasePosture fetches the release-scoped Domain Projection from Governance
// (GET /api/v1/releases/{id}/posture) — every Finding on the Release with its priority and
// components, produced by the context that owns the Release's security view.
//
// One read, like the Finding projection beside it: the runtime does not fetch per-Finding detail
// to complete it, which is exactly the orchestration T10 rule 1 forbids. Anything the plan needs
// and the posture lacks is a gap in the projection, to be closed in Governance where a dashboard
// benefits equally — not patched here with a second call.
func (c *AssessmentClient) GetReleasePosture(ctx context.Context, releaseID string) (domain.ReleasePosture, error) {
	url := c.baseURL + "/api/v1/releases/" + releaseID + "/posture"
	var body []posturePayload
	if err := c.get(ctx, url, "governance: release posture "+releaseID, &body); err != nil {
		return domain.ReleasePosture{}, err
	}

	out := domain.ReleasePosture{ReleaseID: releaseID, Entries: make([]domain.PostureEntry, 0, len(body))}
	for _, e := range body {
		out.Entries = append(out.Entries, toPostureEntry(e))
	}
	return out, nil
}

// toPostureEntry maps one wire posture row to the domain shape — shared by the posture read
// and the comparison read, whose buckets are the same rows.
func toPostureEntry(e posturePayload) domain.PostureEntry {
	entry := domain.PostureEntry{
		FindingID: e.FindingID, FaultlineID: e.FaultlineID, CVE: e.CVE, Stance: e.Stance,
		ResidualPriority: e.ResidualPriority, EffectivePriority: e.EffectivePriority,
	}
	for _, c := range e.Components {
		entry.Components = append(entry.Components, domain.PostureComponent{
			PURL: c.PURL, Name: c.Name, Version: c.Version, Ecosystem: c.Ecosystem, Source: c.Source,
			ClaimClass: c.ClaimClass, VerdictState: c.VerdictState,
		})
	}
	for _, f := range e.Fixes {
		entry.Fixes = append(entry.Fixes, domain.PostureFix{Package: f.Package, Version: f.Version})
	}
	return entry
}

// comparisonPayload mirrors Governance's ReleaseComparison wire shape (EDR-GOVERNANCE-01 D16).
type comparisonPayload struct {
	BaselineReleaseID  string           `json:"baseline_release_id"`
	CandidateReleaseID string           `json:"candidate_release_id"`
	Fixed              []posturePayload `json:"fixed"`
	New                []posturePayload `json:"new"`
	Persisting         []posturePayload `json:"persisting"`
}

// GetReleaseComparison fetches the cross-release diff from Governance
// (GET /api/v1/releases/{baseline}/compare/{candidate}) for compare_releases@v1 (AI-CMP-1).
// One read, buckets and ordering decided server-side (T10). Governance's honesty guard rides
// along: a 422 (a side has no evidence) or 502 (Evidence unreachable) surfaces as an error —
// the gateway turns it into an honest no-grounding outcome rather than narrating around it.
func (c *AssessmentClient) GetReleaseComparison(ctx context.Context, baselineID, candidateID string) (domain.ReleaseComparison, error) {
	url := c.baseURL + "/api/v1/releases/" + baselineID + "/compare/" + candidateID
	var body comparisonPayload
	if err := c.get(ctx, url, "governance: compare "+baselineID+" vs "+candidateID, &body); err != nil {
		return domain.ReleaseComparison{}, err
	}
	out := domain.ReleaseComparison{BaselineID: body.BaselineReleaseID, CandidateID: body.CandidateReleaseID}
	for _, e := range body.Fixed {
		out.Fixed = append(out.Fixed, toPostureEntry(e))
	}
	for _, e := range body.New {
		out.New = append(out.New, toPostureEntry(e))
	}
	for _, e := range body.Persisting {
		out.Persisting = append(out.Persisting, toPostureEntry(e))
	}
	return out, nil
}
