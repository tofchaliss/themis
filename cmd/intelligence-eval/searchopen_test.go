//go:build llm

package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/intelligence/adapters/store"
	"github.com/themis-project/themis/internal/intelligence/domain"
)

// estate is one release with a decided perl CVE and three undecided ones.
type estate struct{ replayProjection }

func posture(cve, stance, pkg string, priority int) domain.PostureEntry {
	return domain.PostureEntry{
		FindingID: "F-" + cve, FaultlineID: "FL-" + cve, CVE: cve, Stance: stance, EffectivePriority: priority,
		Components: []domain.PostureComponent{{PURL: "pkg:rpm/" + pkg + "@1", Name: pkg}},
	}
}

func (estate) GetReleasePosture(_ context.Context, id string) (domain.ReleasePosture, error) {
	switch id {
	case "R1":
		return domain.ReleasePosture{ReleaseID: id, Entries: []domain.PostureEntry{posture("CVE-1", "affected", "perl", 9)}}, nil
	case "R2":
		cleared := posture("CVE-9", "", "perl", 99)
		cleared.Components[0].VerdictState = "cleared_vendor_fix"
		return domain.ReleasePosture{ReleaseID: id, Entries: []domain.PostureEntry{
			posture("CVE-1", "", "perl", 9), posture("CVE-2", "", "perl", 5), posture("CVE-3", "", "zlib", 1), cleared,
		}}, nil
	}
	return domain.ReleasePosture{}, errors.New("release gone")
}

func (estate) GetAssessment(_ context.Context, id string) (domain.FindingAssessment, error) {
	cve := strings.TrimPrefix(id, "F-")
	return domain.FindingAssessment{Finding: domain.FindingView{
		ID: id, ReleaseID: "R2", FaultlineID: "FL-" + cve, CVE: cve, Components: []string{cve},
	}}, nil
}

type tableEmbedder map[string][]float32

func (t tableEmbedder) Embed(_ context.Context, text string) ([]float32, error) {
	if v, ok := t[text]; ok {
		return v, nil
	}
	return nil, errors.New("model down")
}
func (tableEmbedder) Model() string { return "table" }

func TestMeasureOpen(t *testing.T) {
	records := []store.EmbeddingRecord{
		{FindingID: "F1", FaultlineID: "FL-CVE-1", ReleaseID: "R1", CVE: "CVE-1", Vector: []float32{1, 0}},
		{FindingID: "F2", FaultlineID: "FL-CVE-8", ReleaseID: "R2", CVE: "CVE-8", Vector: []float32{1, 0}},
		{FindingID: "F3", FaultlineID: "FL-CVE-7", ReleaseID: "gone", CVE: "CVE-7", Vector: []float32{0, 0}},
	}
	emb := tableEmbedder{"CVE-1": {1, 0}, "CVE-2": {1, 0.1}, "CVE-3": {1, 1}}
	run, err := measureOpen(context.Background(), records, estate{}, emb, 10, 5, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := run.report
	if run.openCVEs != 3 || run.releases != 2 || run.unread != 1 ||
		r.Findings != 3 || r.SameCVE != 1 || r.SharesPackage != 1 || r.Unrelated != 1 || r.OnlyUnrelated != 1 {
		t.Errorf("got %+v", run)
	}
	var b strings.Builder
	printOpen(&b, run, 5)
	for _, want := range []string{"asked about 3 of 3 open CVEs", "1 releases or findings could not be read", "0.80     2/2              0/1              1/3"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, b.String())
		}
	}

	run, err = measureOpen(context.Background(), records, estate{}, emb, 10, 5, 0.8)
	if err != nil || run.report.Unrelated != 0 || run.report.SameCVE != 1 || run.report.SharesPackage != 1 {
		t.Errorf("with a minimum: %+v, %v", run, err)
	}

	if _, err := measureOpen(context.Background(), records, estate{}, tableEmbedder{}, 10, 5, 0); err == nil {
		t.Error("a dead embedding model was measured as a search result")
	}
}

func TestSpreadCoversTheWholeRange(t *testing.T) {
	open := map[string]domain.PostureEntry{}
	for i, cve := range []string{"a", "b", "c", "d", "e", "f"} {
		open[cve] = domain.PostureEntry{CVE: cve, EffectivePriority: 10 - i}
	}
	got := spread(open, 3)
	if len(got) != 3 || got[0].CVE != "a" || got[1].CVE != "c" || got[2].CVE != "e" {
		t.Errorf("got %+v", got)
	}
}
