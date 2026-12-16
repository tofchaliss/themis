package domain

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// BuildTarget is what a routing `build_id` names (EDR-INTAKE-01 B8, owner 2026-12-16): the
// project, the image inside it and the image's tag, written `project:image:tag`. Themis
// files the upload under the Project `project/image` (the same shape the estate's
// projects already have) and the Release `tag`.
type BuildTarget struct {
	Project string
	Image   string
	Tag     string
}

// buildTargetSeparator is the one character that splits a routing `build_id`. A name
// part never contains it (owner, 2026-12-16), so a split never has to guess.
const buildTargetSeparator = ":"

// ProjectName is the Registry Project the upload is filed under: `project/image`.
func (t BuildTarget) ProjectName() string { return t.Project + "/" + t.Image }

// ParseBuildTarget reads a `build_id`. One WITHOUT the separator is not a routing id:
// it stays inert provenance, as before B8, and ok is false. One WITH it must be exactly
// three non-empty parts, each without surrounding blanks and without a `/` in the
// project or image part (a `/` there would make `project/image` split two ways); any
// other shape is refused by name rather than half-used, because a build_id that routes
// some uploads and silently not others is worse than one that never routes.
func ParseBuildTarget(buildID string) (target BuildTarget, ok bool, err error) {
	if !strings.Contains(buildID, buildTargetSeparator) {
		return BuildTarget{}, false, nil
	}
	parts := strings.Split(buildID, buildTargetSeparator)
	if len(parts) != 3 {
		return BuildTarget{}, false, Reject(ReasonBuildIDInvalid, fmt.Sprintf(
			"build_id %q has %d parts; a build_id with %q names where to file the upload and must be exactly project%simage%stag",
			buildID, len(parts), buildTargetSeparator, buildTargetSeparator, buildTargetSeparator))
	}
	names := [3]string{"project", "image", "tag"}
	for i, p := range parts {
		if p == "" || strings.TrimSpace(p) != p || !utf8.ValidString(p) {
			return BuildTarget{}, false, Reject(ReasonBuildIDInvalid, fmt.Sprintf(
				"build_id %q: the %s part is empty or has leading or trailing blanks", buildID, names[i]))
		}
		if i < 2 && strings.Contains(p, "/") {
			return BuildTarget{}, false, Reject(ReasonBuildIDInvalid, fmt.Sprintf(
				"build_id %q: the %s part contains %q, which would make the project name %q ambiguous", buildID, names[i], "/", parts[0]+"/"+parts[1]))
		}
	}
	return BuildTarget{Project: parts[0], Image: parts[1], Tag: parts[2]}, true, nil
}
