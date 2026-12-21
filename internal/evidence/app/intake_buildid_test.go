package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/evidence/app"
	"github.com/themis-project/themis/internal/evidence/domain"
)

// EDR-INTAKE-01 B8/B9 (owner, 2026-12-16): a routing build_id `project:image:tag` names
// the Project `project/image` and the Release `tag`, both found or created; `metadata`
// is a JSON object of string labels kept beside the upload.

const routingBuildID = "proj-a:image-b:1.2.3"

func buildIDCmd() app.IntakeCommand {
	return app.IntakeCommand{Body: []byte(createSBOM), Product: "ALPHA", BuildID: routingBuildID}
}

// newProjectRig: an SBOM whose build_id names a project that is not registered yet.
func newProjectRig() *intakeRig {
	rig := newCreateRig()
	rig.resolver.projectToCreate = true
	rig.resolver.productID, rig.resolver.projectName, rig.resolver.version = "prod-1", "proj-a/image-b", "1.2.3"
	return rig
}

func TestRoutingBuildIDNamesTheProjectAndVersion(t *testing.T) {
	rig := newCreateRig()
	r := rig.intake(t, buildIDCmd())
	if r.Status() != domain.ReceiptFiled {
		t.Fatalf("status = %q (%s), want filed", r.Status(), r.Detail())
	}
	if rig.resolver.gotProject != "proj-a/image-b" || rig.resolver.gotVersion != "1.2.3" || rig.resolver.gotProduct != "ALPHA" {
		t.Errorf("resolved %q / %q / %q, want ALPHA / proj-a/image-b / 1.2.3", rig.resolver.gotProduct, rig.resolver.gotProject, rig.resolver.gotVersion)
	}
	if !rig.resolver.gotCreateRelease || !rig.resolver.gotCreateProject {
		t.Error("a routing build_id must ask for the project and the version to be found or created")
	}
	if rig.provision.projectCalls != 0 {
		t.Errorf("a project that exists was created again (%d call(s))", rig.provision.projectCalls)
	}
	if rig.registrar.got.Provenance.BuildID != routingBuildID {
		t.Errorf("build_id provenance = %q, want it kept as sent", rig.registrar.got.Provenance.BuildID)
	}
}

func TestRoutingBuildIDCreatesAMissingProjectThenTheVersion(t *testing.T) {
	rig := newProjectRig()
	r := rig.intake(t, buildIDCmd())
	if r.Status() != domain.ReceiptFiled {
		t.Fatalf("status = %q (%s), want filed", r.Status(), r.Detail())
	}
	if rig.provision.projectCalls != 1 || rig.provision.gotProductID != "prod-1" || rig.provision.gotProject != "proj-a/image-b" {
		t.Errorf("project create = %d call(s) for %q/%q, want one for prod-1/proj-a/image-b",
			rig.provision.projectCalls, rig.provision.gotProductID, rig.provision.gotProject)
	}
	if rig.provision.gotProjectID != "proj-new-proj-a/image-b" || rig.provision.gotVersion != "1.2.3" {
		t.Errorf("version created under %q as %q, want the new project and 1.2.3", rig.provision.gotProjectID, rig.provision.gotVersion)
	}
}

func TestNoProjectIsCreatedWhenTheDocumentIsRefused(t *testing.T) {
	rig := newProjectRig()
	rig.reports.kind, rig.reports.dialect = "vuln-report", "cortex-json"
	rig.reports.curated = []byte(`[{"cve":"CVE-2024-2961"}]`)
	r := rig.intake(t, buildIDCmd())
	rig.assertRefused(t, r, domain.ReasonSchemaInvalid)
	if rig.provision.projectCalls != 0 {
		t.Errorf("a refused upload created a project (%d call(s))", rig.provision.projectCalls)
	}
}

func TestProjectCouldNotBeCreated_Fails(t *testing.T) {
	rig := newProjectRig()
	rig.provision.projectErr = errors.New("registry: connection refused")
	r, err := rig.svc.Intake(context.Background(), buildIDCmd())
	if err == nil || r.Status() != domain.ReceiptFailed {
		t.Fatalf("status = %q, err = %v; want failed with the cause", r.Status(), err)
	}
	if !strings.Contains(r.Detail(), "proj-a/image-b") {
		t.Errorf("detail = %q; it must name the project", r.Detail())
	}
	if rig.registrar.calls != 0 || rig.provision.calls != 0 {
		t.Error("nothing may be filed or versioned under a project that was never created")
	}
}

func TestANodeWithNoWriteSeamRefusesToCreateAProject(t *testing.T) {
	rig := newProjectRig()
	svc := app.NewIntakeService(1<<20, rig.resolver, nil, rig.inventory, rig.reports, rig.registrar)
	r, err := svc.Intake(context.Background(), buildIDCmd())
	if err == nil || r.Status() != domain.ReceiptFailed || !strings.Contains(r.Detail(), "registry write seam") {
		t.Fatalf("status = %q, detail = %q; want failed naming the missing seam", r.Status(), r.Detail())
	}
}

func TestRoutingBuildIDRefusals(t *testing.T) {
	cases := []struct {
		name string
		cmd  app.IntakeCommand
		want domain.RejectReason
	}{
		{"no product", app.IntakeCommand{BuildID: routingBuildID}, domain.ReasonIncompleteReleaseTriple},
		{"two parts", app.IntakeCommand{BuildID: "a:b", Product: "ALPHA"}, domain.ReasonBuildIDInvalid},
		{"bad metadata", app.IntakeCommand{MetadataJSON: `["x"]`, ReleaseID: "rel-1"}, domain.ReasonMetadataInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rig := newRig(1 << 20)
			c.cmd.Body = []byte(createSBOM)
			r := rig.intake(t, c.cmd)
			rig.assertRefused(t, r, c.want)
			if rig.resolver.calls != 0 {
				t.Error("a parameter refusal resolved a release")
			}
		})
	}
}

// Owner, 2026-12-21: when the caller names the place, the caller wins and the build_id
// is only a label. It is never compared, so a Jenkins project name that differs from
// the build_id is not refused.
func TestTheCallersPlaceWinsAndTheBuildIDIsOnlyALabel(t *testing.T) {
	cases := []struct {
		name string
		cmd  app.IntakeCommand
	}{
		{"release_id", app.IntakeCommand{BuildID: routingBuildID, Product: "ALPHA", ReleaseID: "rel-1"}},
		{"other project", app.IntakeCommand{BuildID: routingBuildID, Product: "ALPHA", Project: "other", Version: "1.2.3"}},
		{"other version", app.IntakeCommand{BuildID: routingBuildID, Product: "ALPHA", Project: "proj-a/image-b", Version: "9"}},
		{"label not in routing shape", app.IntakeCommand{BuildID: "a:b", ReleaseID: "rel-1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := c.cmd
			if refusal := c.cmd.ParameterRefusal(); refusal != nil {
				t.Fatalf("refused: %v", refusal)
			}
			if c.cmd.Project != before.Project || c.cmd.Version != before.Version || c.cmd.ReleaseID != before.ReleaseID {
				t.Errorf("place changed to %q/%q/%q; the caller's place must win", c.cmd.Project, c.cmd.Version, c.cmd.ReleaseID)
			}
			if c.cmd.CreateProject || c.cmd.CreateRelease {
				t.Error("a build_id beside the caller's own place must not create anything")
			}
		})
	}
}

func TestApplyingARoutingBuildIDTwiceChangesNothing(t *testing.T) {
	cmd := app.IntakeCommand{BuildID: routingBuildID, Product: "ALPHA"}
	for pass := 1; pass <= 2; pass++ {
		if refusal := cmd.ParameterRefusal(); refusal != nil {
			t.Fatalf("pass %d refused: %v", pass, refusal)
		}
	}
	if cmd.Project != "proj-a/image-b" || cmd.Version != "1.2.3" || !cmd.CreateProject || !cmd.CreateRelease {
		t.Errorf("after two passes: %q/%q create=%v/%v", cmd.Project, cmd.Version, cmd.CreateProject, cmd.CreateRelease)
	}
}

func TestAnInertBuildIDRoutesNothing(t *testing.T) {
	cmd := app.IntakeCommand{BuildID: "jenkins-job-42", ReleaseID: "rel-1"}
	if refusal := cmd.ParameterRefusal(); refusal != nil {
		t.Fatalf("refused: %v", refusal)
	}
	if cmd.CreateProject || cmd.CreateRelease || cmd.Project != "" {
		t.Error("a build_id without ':' must stay inert provenance")
	}
}

func TestMetadataIsParsedOntoTheCommand(t *testing.T) {
	cmd := app.IntakeCommand{MetadataJSON: `{"job":"image-build","git_ref":"abc"}`, ReleaseID: "rel-1"}
	if refusal := cmd.ParameterRefusal(); refusal != nil {
		t.Fatalf("refused: %v", refusal)
	}
	if cmd.Metadata["job"] != "image-build" || cmd.Metadata["git_ref"] != "abc" {
		t.Errorf("metadata = %v", cmd.Metadata)
	}
}
