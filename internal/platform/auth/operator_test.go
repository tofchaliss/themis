package auth_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/platform/auth"
)

func TestOperator_ContextAndHeader(t *testing.T) {
	if auth.OperatorFrom(context.Background()) != "" {
		t.Error("no operator on a bare context")
	}
	if got := auth.OperatorFrom(auth.WithOperator(context.Background(), "alice")); got != "alice" {
		t.Errorf("from context = %q", got)
	}
	r := httptest.NewRequest("GET", "/", nil)
	if auth.OperatorName(r) != "" {
		t.Error("no header is no operator")
	}
	r.Header.Set(auth.OperatorHeader, "  al\x07ice  ")
	if got := auth.OperatorName(r); got != "alice" {
		t.Errorf("cleaned = %q", got)
	}
	r.Header.Set(auth.OperatorHeader, strings.Repeat("é", 150))
	if got := auth.OperatorName(r); len([]rune(got)) != 100 {
		t.Errorf("bounded to %d runes", len([]rune(got)))
	}
}
