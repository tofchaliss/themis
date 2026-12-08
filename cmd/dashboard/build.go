package main

import "runtime/debug"

// buildInfo is what this dashboard binary says about its own build, for the Settings page
// (GUI clean-up 2026-12-08). It is read once from the Go build stamp: no flag, no file, no
// network. A binary built outside a git checkout states only what Go knows ("(devel)").
type buildInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
	Time    string `json:"time,omitempty"`
	Dirty   bool   `json:"dirty,omitempty"`
}

func readBuild(read func() (*debug.BuildInfo, bool)) buildInfo {
	bi, ok := read()
	if !ok || bi == nil {
		return buildInfo{Version: "unknown"}
	}
	out := buildInfo{Version: bi.Main.Version}
	if out.Version == "" {
		out.Version = "(devel)"
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			out.Commit = s.Value
			if len(out.Commit) > 12 {
				out.Commit = out.Commit[:12]
			}
		case "vcs.time":
			out.Time = s.Value
		case "vcs.modified":
			out.Dirty = s.Value == "true"
		}
	}
	return out
}

// thisBuild is the running binary's build, read once at start.
var thisBuild = readBuild(debug.ReadBuildInfo)
