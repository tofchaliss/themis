package domain_test

import (
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/evidence/domain"
)

func TestParseBuildTarget(t *testing.T) {
	got, ok, err := domain.ParseBuildTarget("proj-a:image-b:1.2.3")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if got.ProjectName() != "proj-a/image-b" || got.Tag != "1.2.3" {
		t.Errorf("got %+v", got)
	}

	if _, ok, err := domain.ParseBuildTarget("jenkins-42"); ok || err != nil {
		t.Errorf("a build_id without ':' is inert: ok=%v err=%v", ok, err)
	}
	if _, ok, err := domain.ParseBuildTarget(""); ok || err != nil {
		t.Errorf("empty is inert: ok=%v err=%v", ok, err)
	}

	for _, bad := range []string{"a:b", "a:b:c:d", ":b:c", "a::c", "a:b:", " a:b:c", "a:b :c", "a/x:b:c", "a:b/x:c", "a:b:\xff"} {
		_, ok, err := domain.ParseBuildTarget(bad)
		re, isReject := domain.AsReject(err)
		if ok || !isReject || re.Reason != domain.ReasonBuildIDInvalid {
			t.Errorf("%q: ok=%v err=%v, want build_id_invalid", bad, ok, err)
		}
	}
}

func TestParseUploadMetadata(t *testing.T) {
	md, err := domain.ParseUploadMetadata(`{"job":"image-build","git_ref":"abc"}`)
	if err != nil || md["job"] != "image-build" || len(md) != 2 {
		t.Fatalf("md=%v err=%v", md, err)
	}
	if md, err := domain.ParseUploadMetadata("  "); md != nil || err != nil {
		t.Errorf("blank is no metadata: %v %v", md, err)
	}

	manyKeys := make([]string, domain.MetadataMaxKeys+1)
	for i := range manyKeys {
		manyKeys[i] = `"k` + strings.Repeat("x", i) + `":"v"`
	}
	bad := []string{
		`["x"]`,
		`{"a":1}`,
		`null`,
		`{"a":"b"} {"c":"d"}`,
		`{"a":"b"`,
		"{\"a\":\"\xff\"}",
		`{" ":"b"}`,
		`{"` + strings.Repeat("k", domain.MetadataMaxKeyChars+1) + `":"v"}`,
		`{"k":"` + strings.Repeat("v", domain.MetadataMaxValueChars+1) + `"}`,
		`{` + strings.Join(manyKeys, ",") + `}`,
		`{"k":"` + strings.Repeat("v", domain.MetadataMaxBytes) + `"}`,
	}
	for _, b := range bad {
		_, err := domain.ParseUploadMetadata(b)
		re, ok := domain.AsReject(err)
		if !ok || re.Reason != domain.ReasonMetadataInvalid {
			t.Errorf("%.40q: err=%v, want metadata_invalid", b, err)
		}
	}
}
