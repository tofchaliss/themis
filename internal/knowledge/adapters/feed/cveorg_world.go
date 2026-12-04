package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// CVE.org as the second source of the PSIRT world index (EDR-PSIRT-02 D3.7, step I2). The
// enrichment queue asks it about one CVE at a time and stores the answer as CVE.org's OWN source
// record, beside NVD's and never merged into it (D2).

// CVEOrgSourceName is the source key of a CVE.org record in the world index.
const CVEOrgSourceName = "cveorg"

// Record reads the CVE.org record of one CVE as a slim source statement. found is false when
// CVE.org holds no record for the id (404) or one that is neither published nor rejected (a
// reserved id says nothing yet). A refusal or a transport failure is an error, never "not found".
func (c *CVEOrgClient) Record(ctx context.Context, cve string) (domain.SourceStatement, bool, error) {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	body, _, found, err := c.get(ctx, cve)
	if err != nil || !found {
		return domain.SourceStatement{}, false, err
	}
	st, ok, err := CVEOrgSourceStatement(body)
	if err != nil {
		return domain.SourceStatement{}, false, fmt.Errorf("cveorg: %s: %w", cve, err)
	}
	return st, ok, nil
}

// CVEOrgSourceStatement is the slim, source-stated content of one CVE JSON 5 record: its id
// (also the one CVE it names), its dates, whether it is rejected, the CNA's English
// description, the highest base score any container of the record states, the CNA's CWE ids
// and the CNA's affected products. ok is false for a record without an id or in a state that
// states nothing. Exported for its test.
//
// One score per source record (D2), and a CVE.org record can hold several: the CNA's and each
// ADP's, in several CVSS versions. The highest is taken, which is what the alert read before
// this step (owner A: the highest stated score is the alert's original score). Which assessor
// stated it is kept by the ratings record of EDR-SCORING-01, not by this slim line.
func CVEOrgSourceStatement(body []byte) (domain.SourceStatement, bool, error) {
	var rec cveOrgRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return domain.SourceStatement{}, false, fmt.Errorf("invalid json: %w", err)
	}
	id := strings.ToUpper(strings.TrimSpace(rec.CVEMetadata.CVEID))
	status := ""
	switch strings.ToUpper(strings.TrimSpace(rec.CVEMetadata.State)) {
	case "PUBLISHED":
		status = domain.SourceStatusPublished
	case "REJECTED":
		status = domain.SourceStatusRejected
	}
	if id == "" || status == "" {
		return domain.SourceStatement{}, false, nil
	}
	score := 0.0
	for _, c := range append([]cveOrgContainer{rec.Containers.CNA}, rec.Containers.ADP...) {
		for _, m := range c.Metrics {
			for _, x := range []*cveOrgCVSS{m.V40, m.V31, m.V30, m.V20} {
				if x != nil && x.BaseScore > score {
					score = x.BaseScore
				}
			}
		}
	}
	severity := ""
	if score > 0 {
		severity = string(value.SeverityFromCVSSScore(score))
	}
	cna := rec.Containers.CNA
	var cwes, affected []string
	for _, p := range cna.ProblemTypes {
		for _, d := range p.Descriptions {
			cwes = append(cwes, d.CWEID)
		}
	}
	var packages []string
	for _, a := range cna.Affected {
		affected = append(affected, cveOrgProduct(a.Vendor, a.Product, a.PackageName))
		if id := cveOrgPackageIdentity(a.CollectionURL, a.PackageName, a.PackageURL); id != "" {
			packages = append(packages, id)
		}
	}
	summary := ""
	for _, d := range cna.Descriptions {
		if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
			summary = d.Value
			break
		}
		if summary == "" {
			summary = d.Value
		}
	}
	// CVE.org states its times in UTC and leaves the zone out on older records, as NVD does.
	st, err := domain.NewSourceStatement(domain.SourceStatement{
		Source: CVEOrgSourceName, SourceID: id, CVEs: []string{id},
		Published: domain.CanonicalTime(nvdZoned(rec.CVEMetadata.DatePublished)),
		Modified:  domain.CanonicalTime(nvdZoned(rec.CVEMetadata.DateUpdated)),
		Status:    status, Summary: summary, Score: score, Severity: severity,
		CWEs: domain.NormalizeCWEs(cwes...), Affected: affected, Packages: packages,
	})
	return st, err == nil, nil
}

// cveOrgCollections maps the host of a CVE.org `collectionURL` to the purl type of the
// packages it holds. Only registries whose package names read straight into a purl are here:
// a collection this table does not know states no package identity, and the record then ties
// by name like any other.
var cveOrgCollections = map[string]string{
	"registry.npmjs.org":    "npm",
	"www.npmjs.com":         "npm",
	"npmjs.com":             "npm",
	"pypi.org":              "pypi",
	"pypi.python.org":       "pypi",
	"repo.maven.apache.org": "maven",
	"repo1.maven.org":       "maven",
	"search.maven.org":      "maven",
	"central.sonatype.com":  "maven",
	"pkg.go.dev":            "golang",
	"proxy.golang.org":      "golang",
	"crates.io":             "cargo",
	"rubygems.org":          "gem",
	"packagist.org":         "composer",
	"www.nuget.org":         "nuget",
	"nuget.org":             "nuget",
	"api.nuget.org":         "nuget",
}

// cveOrgPackageIdentity reads the package identity a CVE.org `affected` entry states, in the
// form the PSIRT ladder compares (domain.PackageIdentity): the entry's own purl when it gives
// one, else its package name in the registry its collection URL names. A Maven name is
// "group:artifact"; without the group there is no identity. "" when the entry states none.
func cveOrgPackageIdentity(collectionURL, packageName, packageURL string) string {
	if id := domain.PackageIdentity(packageURL); id != "" {
		return id
	}
	name := strings.TrimSpace(packageName)
	u, err := url.Parse(strings.TrimSpace(collectionURL))
	if err != nil || name == "" {
		return ""
	}
	typ, known := cveOrgCollections[strings.ToLower(u.Hostname())]
	if !known {
		return ""
	}
	if typ == "maven" {
		group, artifact, ok := strings.Cut(name, ":")
		if !ok {
			return ""
		}
		name = group + "/" + artifact
	}
	return domain.PackageIdentity("pkg:" + typ + "/" + name)
}
