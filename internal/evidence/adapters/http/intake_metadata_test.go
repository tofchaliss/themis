package http_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	evhttp "github.com/themis-project/themis/internal/evidence/adapters/http"
	"github.com/themis-project/themis/internal/evidence/adapters/store"
	"github.com/themis-project/themis/internal/evidence/app"
	"github.com/themis-project/themis/internal/evidence/domain"
)

// metadataReceipts is a receipt store that also keeps B9's labels, as *store.Store does.
type metadataReceipts struct {
	*fakeReceipts
	mu      sync.Mutex
	labels  map[string]store.IntakeMetadata
	saveErr error
	readErr error
}

func (m *metadataReceipts) SaveIntakeMetadata(_ context.Context, md store.IntakeMetadata) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.saveErr != nil {
		return m.saveErr
	}
	m.labels[md.IntakeID] = md
	return nil
}

func (m *metadataReceipts) IntakeMetadataFor(_ context.Context, id string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return nil, m.readErr
	}
	return m.labels[id].Labels, nil
}

// LoadIntakeReceipt drops the in-memory labels, so a read proves they come from the
// metadata table and not from the receipt row.
func (m *metadataReceipts) LoadIntakeReceipt(ctx context.Context, id string) (store.IntakeReceipt, error) {
	r, err := m.fakeReceipts.LoadIntakeReceipt(ctx, id)
	r.Metadata = nil
	return r, err
}

func newMetadataFixture(t *testing.T) (http.Handler, *metadataReceipts) {
	t.Helper()
	receipts := &metadataReceipts{fakeReceipts: newReceipts(), labels: map[string]store.IntakeMetadata{}}
	runner := &fakeRunner{build: func(cmd app.IntakeCommand) *domain.Receipt {
		return filed(t, cmd, "sbom", "cyclonedx", "ev-7", true)
	}}
	intake := evhttp.NewIntake(runner, receipts, nil, evhttp.IntakeConfig{}, nil)
	t.Cleanup(intake.Close)
	return evhttp.NewHandler(nil).WithIntake(intake).Router(), receipts
}

func TestIntakeMetadataIsSavedApartAndEchoed(t *testing.T) {
	h, receipts := newMetadataFixture(t)
	md := url.QueryEscape(`{"job":"image-build","git_ref":"abc"}`)
	rec := post(t, h, "/intake?product=ALPHA&build_id=proj-a:image-b:1.2.3&metadata="+md, `{}`, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	out := decodeReceipt(t, rec)
	if out.Metadata == nil || (*out.Metadata)["job"] != "image-build" {
		t.Fatalf("receipt metadata = %v", out.Metadata)
	}
	saved, ok := receipts.labels[out.IntakeId]
	if !ok || saved.EvidenceID != "ev-7" || saved.ReleaseID != "rel-resolved" || saved.BuildID != "proj-a:image-b:1.2.3" || saved.Labels["git_ref"] != "abc" {
		t.Fatalf("saved = %+v (ok=%v)", saved, ok)
	}

	// GET reads the labels back from their own table.
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/intake/"+out.IntakeId, nil))
	back := decodeReceipt(t, get)
	if back.Metadata == nil || (*back.Metadata)["job"] != "image-build" {
		t.Fatalf("GET metadata = %v", back.Metadata)
	}

	// A failing read leaves the labels out and still answers the receipt.
	receipts.readErr = errors.New("db down")
	get = httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/intake/"+out.IntakeId, nil))
	if get.Code != http.StatusOK || decodeReceipt(t, get).Metadata != nil {
		t.Fatalf("GET with a failing label read = %d %s", get.Code, get.Body.String())
	}
}

func TestIntakeMetadataSaveFailureDoesNotUnfile(t *testing.T) {
	h, receipts := newMetadataFixture(t)
	receipts.saveErr = errors.New("db down")
	rec := post(t, h, "/intake?release_id=rel-1&metadata="+url.QueryEscape(`{"a":"b"}`), `{}`, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if len(receipts.labels) != 0 {
		t.Error("labels were saved despite the failure")
	}
}

func TestIntakeWithoutMetadataSavesNoLabels(t *testing.T) {
	h, receipts := newMetadataFixture(t)
	rec := post(t, h, "/intake?release_id=rel-1", `{}`, nil)
	if rec.Code != http.StatusCreated || len(receipts.labels) != 0 || decodeReceipt(t, rec).Metadata != nil {
		t.Fatalf("status = %d, labels = %v", rec.Code, receipts.labels)
	}
}

func TestIntakeBadMetadataIsRefusedBeforeTheBody(t *testing.T) {
	h, receipts := newMetadataFixture(t)
	rec := post(t, h, "/intake?release_id=rel-1&metadata="+url.QueryEscape(`{"a":1}`), `{}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if p := decodeProblem(t, rec); p.Reason == nil || *p.Reason != "metadata_invalid" {
		t.Fatalf("problem = %+v", p)
	}
	if len(receipts.labels) != 0 {
		t.Error("a refused upload saved labels")
	}
}
