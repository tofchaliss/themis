package domain_test

import (
	"errors"
	"testing"

	"github.com/themis-project/themis/internal/kernel/value"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// EDR-PSIRT-02 O8: one code per verdict, from the strongest evidence down, and every code
// belongs to exactly one version status.
func TestReasonCodeFor(t *testing.T) {
	open := domain.OpenVerdict()
	behind := domain.OccurrenceVerdict{State: domain.VerdictOpen, Behind: []string{"1.2-3.el8"}}
	cleared := domain.ClearedVendorFix(domain.VerdictGradeObserved, "fix present")
	readable := domain.VersionEvidence{VersionReadable: true}
	cases := []struct {
		name    string
		verdict domain.OccurrenceVerdict
		ev      domain.VersionEvidence
		want    domain.VerdictReasonCode
		status  domain.VersionStatus
	}{
		{"a clearance outranks a range that says affected", cleared,
			domain.VersionEvidence{Range: value.RangeInRange, AnyRange: true, VersionReadable: true},
			domain.ReasonVendorFixPresent, domain.VersionNotAffected},
		{"the vendor bound outranks a range that excludes", behind,
			domain.VersionEvidence{Range: value.RangeOutOfRange, AnyRange: true, VersionReadable: true},
			domain.ReasonBelowVendorFix, domain.VersionAffected},
		{"in range", open, domain.VersionEvidence{Range: value.RangeInRange, AnyRange: true, VersionReadable: true},
			domain.ReasonInRange, domain.VersionAffected},
		{"out of range, the state untouched", open,
			domain.VersionEvidence{Range: value.RangeOutOfRange, AnyRange: true, VersionReadable: true, SourceMatched: true},
			domain.ReasonOutOfRange, domain.VersionNotAffected},
		{"no range decides, the source matched", open,
			domain.VersionEvidence{AnyRange: true, VersionReadable: true, SourceMatched: true},
			domain.ReasonSourceMatched, domain.VersionAffected},
		{"a version nobody can read", open, domain.VersionEvidence{AnyRange: true},
			domain.ReasonVersionUnreadable, domain.VersionCannotTell},
		{"the card states no range", open, readable, domain.ReasonNoRange, domain.VersionCannotTell},
		{"ranges for other worlds only", open, domain.VersionEvidence{AnyRange: true, VersionReadable: true},
			domain.ReasonNoRangeForWorld, domain.VersionCannotTell},
	}
	for _, tc := range cases {
		got := domain.ReasonCodeFor(tc.verdict, tc.ev)
		if got != tc.want || got.Status() != tc.status {
			t.Errorf("%s: code %q (%q), want %q (%q)", tc.name, got, got.Status(), tc.want, tc.status)
		}
	}
	// A status is never guessed from a missing or foreign reason.
	for _, c := range []domain.VerdictReasonCode{"", "from_a_newer_writer"} {
		if c.Status() != domain.VersionUnknown {
			t.Errorf("code %q reads as %q", c, c.Status())
		}
	}
}

// D9: the digest identifies content and nothing else; the generation is minted on new inputs or
// a moved verdict, and never on an unchanged recalculation.
func TestAssessmentInput_DigestAndMint(t *testing.T) {
	in := domain.AssessmentInput{CardVersion: 3, LogicGeneration: 6, EvidenceID: "ev-1",
		PURL: "pkg:rpm/distro/zlib@1.2", Name: "zlib", Version: "1.2", Ecosystem: "rpm", Source: "zlib"}
	base := in.Digest()
	if base != in.Digest() || len(base) != 64 {
		t.Fatalf("digest not stable: %q", base)
	}
	changes := map[string]func(*domain.AssessmentInput){
		"card version": func(i *domain.AssessmentInput) { i.CardVersion++ },
		"logic":        func(i *domain.AssessmentInput) { i.LogicGeneration++ },
		"evidence":     func(i *domain.AssessmentInput) { i.EvidenceID = "ev-2" },
		"purl":         func(i *domain.AssessmentInput) { i.PURL += "x" },
		"name":         func(i *domain.AssessmentInput) { i.Name += "x" },
		"version":      func(i *domain.AssessmentInput) { i.Version = "2.0" },
		"ecosystem":    func(i *domain.AssessmentInput) { i.Ecosystem = "apk" },
		"source":       func(i *domain.AssessmentInput) { i.Source = "" },
	}
	for name, change := range changes {
		moved := in
		change(&moved)
		if moved.Digest() == base {
			t.Errorf("%s did not move the digest", name)
		}
	}
	// No two different input sets spell the same bytes: a value moved between two fields.
	a := domain.AssessmentInput{Name: "ab", Version: "c"}
	b := domain.AssessmentInput{Name: "a", Version: "bc"}
	if a.Digest() == b.Digest() {
		t.Error("field boundaries are not part of the digest")
	}

	if domain.MintsGeneration(base, base, domain.VerdictOpen, domain.VerdictOpen) {
		t.Error("an unchanged recalculation minted")
	}
	if !domain.MintsGeneration("", base, domain.VerdictOpen, domain.VerdictOpen) {
		t.Error("a first assessment did not mint")
	}
	// A return to earlier inputs repeats a digest; the verdict that moved is what mints.
	if !domain.MintsGeneration(base, base, domain.VerdictClearedVendorFix, domain.VerdictOpen) {
		t.Error("a moved verdict did not mint")
	}
}

// D9, revision 19: startup has one order of evaluation and the pin is read first.
func TestFence_StartupAction(t *testing.T) {
	cases := []struct {
		name        string
		fence       domain.Fence
		implemented int
		want        domain.FenceAction
	}{
		{"behind, not pinned: the deployment transition", domain.Fence{Generation: 10}, 11, domain.FenceAdvance},
		{"equal", domain.Fence{Generation: 11}, 11, domain.FenceAssess},
		{"the estate moved past this binary", domain.Fence{Generation: 12}, 11, domain.FenceRefuse},
		{"pinned, equal: the rollback target assesses", domain.Fence{Generation: 11, Pinned: true}, 11, domain.FenceAssess},
		{"pinned, greater: held below this binary", domain.Fence{Generation: 11, Pinned: true}, 12, domain.FenceRefuse},
		{"pinned, less: below the fence as always", domain.Fence{Generation: 11, Pinned: true}, 10, domain.FenceRefuse},
	}
	for _, tc := range cases {
		if got := tc.fence.StartupAction(tc.implemented); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	f := domain.Fence{Generation: 11, Pinned: true}
	if !f.AdmitsCommit(11) || f.AdmitsCommit(12) || f.AdmitsCommit(10) {
		t.Error("only the fence's own generation may commit")
	}
}

// D9: a lowering checks the expected generation, never raises, and pins; clearing the pin moves
// nothing. A refused change returns the fence as it was.
func TestFence_LowerAndUnpin(t *testing.T) {
	at12 := domain.Fence{Generation: 12}
	ok := domain.FenceChange{Expected: 12, To: 11, ActorID: " key:k1 ", Reason: " roll back the range rule "}

	got, change, err := at12.Lower(ok)
	if err != nil || got != (domain.Fence{Generation: 11, Pinned: true}) || change.ActorID != "key:k1" || change.Reason != "roll back the range rule" {
		t.Fatalf("lower = %+v, %+v, %v", got, change, err)
	}
	// Pinning the estate where it is.
	same := ok
	same.To = 12
	if got, _, err := at12.Lower(same); err != nil || got != (domain.Fence{Generation: 12, Pinned: true}) {
		t.Errorf("pin in place = %+v, %v", got, err)
	}

	refused := map[string]struct {
		change domain.FenceChange
		want   error
	}{
		"a stale expectation": {domain.FenceChange{Expected: 11, To: 10, ActorID: "key:k1", Reason: "r"}, domain.ErrFenceExpectation},
		"a raise":             {domain.FenceChange{Expected: 12, To: 13, ActorID: "key:k1", Reason: "r"}, domain.ErrFenceRaise},
		"no reason":           {domain.FenceChange{Expected: 12, To: 11, ActorID: "key:k1", Reason: "  "}, domain.ErrFenceInvalid},
		"no actor":            {domain.FenceChange{Expected: 12, To: 11, Reason: "r"}, domain.ErrFenceInvalid},
		"no target":           {domain.FenceChange{Expected: 12, ActorID: "key:k1", Reason: "r"}, domain.ErrFenceInvalid},
		"no expectation":      {domain.FenceChange{To: 11, ActorID: "key:k1", Reason: "r"}, domain.ErrFenceInvalid},
	}
	for name, tc := range refused {
		if got, _, err := at12.Lower(tc.change); !errors.Is(err, tc.want) || got != at12 {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}

	pinned := domain.Fence{Generation: 11, Pinned: true}
	clear := domain.FenceChange{Expected: 11, ActorID: "key:k1", Reason: "roll forward again"}
	if got, _, err := pinned.Unpin(clear); err != nil || got != (domain.Fence{Generation: 11}) {
		t.Errorf("unpin = %+v, %v", got, err)
	}
	if got, _, err := (domain.Fence{Generation: 11}).Unpin(clear); !errors.Is(err, domain.ErrFenceNotPinned) || got.Pinned {
		t.Errorf("unpin of a free fence = %+v, %v", got, err)
	}
	stale := clear
	stale.Expected = 12
	if _, _, err := pinned.Unpin(stale); !errors.Is(err, domain.ErrFenceExpectation) {
		t.Errorf("unpin with a stale expectation = %v", err)
	}
	clear.Reason = ""
	if _, _, err := pinned.Unpin(clear); !errors.Is(err, domain.ErrFenceInvalid) {
		t.Errorf("unpin without a reason = %v", err)
	}
}
