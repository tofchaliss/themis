package main

import (
	"runtime/debug"
	"testing"
)

func TestReadBuild_StatesVersionCommitAndTime(t *testing.T) {
	got := readBuild(func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main: debug.Module{Version: "v0.5.1-0.20261207000000-a577127abcdef"},
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "a577127abcdef0123456789"},
				{Key: "vcs.time", Value: "2026-12-07T10:00:00Z"},
				{Key: "vcs.modified", Value: "true"},
			},
		}, true
	})
	want := buildInfo{Version: "v0.5.1-0.20261207000000-a577127abcdef", Commit: "a577127abcde", Time: "2026-12-07T10:00:00Z", Dirty: true}
	if got != want {
		t.Fatalf("readBuild = %+v, want %+v", got, want)
	}
}

func TestReadBuild_SaysWhatItDoesNotKnow(t *testing.T) {
	if got := readBuild(func() (*debug.BuildInfo, bool) { return nil, false }); got.Version != "unknown" {
		t.Fatalf("no build info: version = %q, want unknown", got.Version)
	}
	got := readBuild(func() (*debug.BuildInfo, bool) { return &debug.BuildInfo{}, true })
	if got.Version != "(devel)" || got.Commit != "" {
		t.Fatalf("empty build info = %+v", got)
	}
}
