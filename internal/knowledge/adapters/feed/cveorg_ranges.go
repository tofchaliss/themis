package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// CVE.org as a range source for the card fetch (EDR-PSIRT-02 section 16, PSIRT-GATHER-RANGE-1).
// For a CVE of the last weeks NVD often states no version range yet, and the engine then answers
// "cannot tell". The CNA's own record usually states the affected versions on the day the CVE is
// published. This file reads them into range statements. It reads nothing else of the record:
// the ratings are EDR-SCORING-01's and the slim world line is cveorg_world.go's.
//
// The translation takes the safe side throughout. A product whose record says something a range
// statement cannot express gets NO statement, so the engine keeps answering "cannot tell" about
// it; it never gets a narrower range than the record states, because a version outside a stored
// range reads "not affected".

// cveOrgVersion is one entry of a CVE JSON 5 `affected[].versions` list.
type cveOrgVersion struct {
	Version         string            `json:"version"`
	Status          string            `json:"status"`
	VersionType     string            `json:"versionType"`
	LessThan        string            `json:"lessThan"`
	LessThanOrEqual string            `json:"lessThanOrEqual"`
	Changes         []json.RawMessage `json:"changes"`
}

// cveOrgACL translates one CVE JSON 5 record into a vuln-facts Proposal that states the CNA's
// affected ranges and nothing else: no severity (so it never contests the headline) and no fix.
// A record that is not published, or states no range this file can express, translates to
// nothing.
type cveOrgACL struct{}

func (cveOrgACL) Source() string { return CVEOrgSourceName }

func (a cveOrgACL) Translate(raw []byte) ([]Translated, error) {
	var rec cveOrgRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("cveorg: invalid json: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(rec.CVEMetadata.State), "PUBLISHED") {
		return nil, nil
	}
	statements := cveOrgRangeStatements(rec.Containers.CNA)
	if len(statements) == 0 {
		return nil, nil
	}
	cve, err := firstCVE(rec.CVEMetadata.CVEID)
	if err != nil {
		return nil, err
	}
	// The record's own time, so the same record folds to the same Proposal however often it is
	// read, and a later revision of the record replaces this statement (the reconciliation
	// keeps each source's latest range statement).
	at := domain.ParseSourceTime(nvdZoned(rec.CVEMetadata.DateUpdated)).Instant
	if at.IsZero() {
		at = domain.ParseSourceTime(nvdZoned(rec.CVEMetadata.DatePublished)).Instant
	}
	p, err := domain.NewVulnFactsProposal(a.Source(), at, domain.VulnFacts{
		Severity: value.SeverityUnknown, RangeStatements: statements,
	})
	if err != nil {
		return nil, fmt.Errorf("cveorg: %s: %w", cve.String(), err)
	}
	return []Translated{{CVE: cve, Proposal: p}}, nil
}

// VulnsForCVE reads the affected ranges the CVE.org record of one CVE states, as the per-CVE
// source the gather asks. Found is false when CVE.org holds no record, the record is not
// published, or it states no range this file can express. A rejected record is not reported as
// a withdrawal here: retiring a card is the business of the sources that describe the CVE.
func (c *CVEOrgClient) VulnsForCVE(ctx context.Context, cve value.CVEID) (app.CVEFacts, error) {
	body, _, found, err := c.get(ctx, cve.String())
	if err != nil || !found {
		return app.CVEFacts{}, err
	}
	out, err := cveOrgACL{}.Translate(body)
	if err != nil {
		return app.CVEFacts{}, err
	}
	if len(out) == 0 {
		return app.CVEFacts{}, nil
	}
	return app.CVEFacts{Proposal: app.ProposalFor{CVE: out[0].CVE, Proposal: out[0].Proposal}, Found: true}, nil
}

var _ app.CVEVulnSource = (*CVEOrgClient)(nil)

// cveOrgRangeStatements reads the CNA's `affected` entries into range statements.
//
// One entry names a product and lists versions. Its ranges are taken only when every affected
// version of the entry can be expressed (cveOrgEntryRanges). An entry that cannot be expressed
// spoils its product: every statement for that product name is dropped, also the ones another
// entry of the record stated, because half of what a record says about a product is a narrower
// range than the record states.
//
// The world of a statement is what the entry says: the purl type when it gives a purl or a
// registry this package knows, else none. A CNA writes a product name as it likes ("Acme
// Widget", "ACME_Widget") and the engine compares names as they are spelled, so each statement
// is stored once per spelling of the name: as written, in lower case, and in the spelling the
// PSIRT ladder compares (domain.NormalizeProductName). A name that is absent or "n/a" names no
// product, and its ranges are not taken: a range with no world would speak about every
// component.
func cveOrgRangeStatements(cna cveOrgContainer) []value.RangeStatement {
	set := map[value.RangeStatement]struct{}{}
	spoiled := map[string]bool{}
	for _, a := range cna.Affected {
		var names []string
		for _, n := range []string{a.PackageName, a.Product} {
			if n = strings.TrimSpace(n); n != "" && !strings.EqualFold(n, "n/a") {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			continue
		}
		ranges, ok := cveOrgEntryRanges(a.DefaultStatus, a.Versions)
		if !ok {
			for _, n := range names {
				spoiled[domain.NormalizeProductName(n)] = true
			}
			continue
		}
		eco := cveOrgEcosystem(a.CollectionURL, a.PackageURL)
		for _, n := range names {
			for _, spelling := range []string{n, strings.ToLower(n), domain.NormalizeProductName(n)} {
				for _, r := range ranges {
					set[value.RangeStatement{Ecosystem: eco, Package: spelling, Range: r}] = struct{}{}
				}
			}
		}
	}
	out := make([]value.RangeStatement, 0, len(set))
	for st := range set {
		if !spoiled[domain.NormalizeProductName(st.Package)] {
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.Range < b.Range
	})
	return out
}

// cveOrgEntryRanges reads the versions of one `affected` entry into constraint groups. ok is
// false when the entry says something a list of affected ranges cannot express:
//
//   - its default status is "affected": every version it does not list is affected, which is
//     the complement of what it lists;
//   - an affected version is a git commit, carries a wildcard, lists status changes inside the
//     range, or is not a version this package can compare.
//
// Versions the entry marks unaffected or unknown add nothing. An absent or "unknown" default
// status is read as NVD reads the same records: what the CNA does not list as affected is not
// claimed to be. A single affected version is an exact-version group.
func cveOrgEntryRanges(defaultStatus string, versions []cveOrgVersion) (ranges []string, ok bool) {
	if strings.EqualFold(strings.TrimSpace(defaultStatus), "affected") {
		return nil, false
	}
	for _, v := range versions {
		if !strings.EqualFold(strings.TrimSpace(v.Status), "affected") {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(v.VersionType), "git") || len(v.Changes) > 0 {
			return nil, false
		}
		lower, lt, lte := strings.TrimSpace(v.Version), strings.TrimSpace(v.LessThan), strings.TrimSpace(v.LessThanOrEqual)
		if lt == "" && lte == "" {
			if !cveOrgVersionLike(lower) {
				return nil, false
			}
			ranges = append(ranges, lower)
			continue
		}
		if (lt != "" && !cveOrgVersionLike(lt)) || (lte != "" && !cveOrgVersionLike(lte)) {
			return nil, false
		}
		switch strings.ToLower(lower) {
		case "", "0", "*", "-", "n/a", "unspecified", "unknown":
			lower = "" // "from the beginning": the group has an upper bound only
		default:
			if !cveOrgVersionLike(lower) {
				return nil, false
			}
		}
		ranges = append(ranges, value.BuildConstraintGroup(lower, "", lte, lt))
	}
	return ranges, true
}

// cveOrgVersionLike reports whether a bound is a version the comparators can read: it starts
// with a digit and holds no blank, no comma (the separator inside a constraint group) and no
// wildcard.
func cveOrgVersionLike(s string) bool {
	return s != "" && s[0] >= '0' && s[0] <= '9' && !strings.ContainsAny(s, " \t,*")
}

// cveOrgEcosystem is the purl type an `affected` entry states: its purl's own, else the one of
// the registry its collection URL names. "" when the entry states neither, which is most of
// them.
func cveOrgEcosystem(collectionURL, packageURL string) string {
	if p := strings.TrimSpace(packageURL); strings.HasPrefix(strings.ToLower(p), "pkg:") {
		if t, _, found := strings.Cut(p[len("pkg:"):], "/"); found && t != "" {
			return strings.ToLower(t)
		}
	}
	if u, err := url.Parse(strings.TrimSpace(collectionURL)); err == nil {
		return cveOrgCollections[strings.ToLower(u.Hostname())]
	}
	return ""
}
