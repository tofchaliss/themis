package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/themis-project/themis/internal/intelligence/app"
)

// purlPrompt is a question of the kind that was cut on the estate: mostly package names, which
// tokenize far more densely than prose.
func purlPrompt() string {
	var b strings.Builder
	b.WriteString("Decide whether this release is affected by the vulnerability described below.\n")
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "- pkg:rpm/rocky/perl-Module-%d@5.26.3-%d.el8_10?arch=x86_64&distro=rocky-8.10 — OPEN\n", i, 400+i)
	}
	return b.String()
}

const prose = "The vendor states that the package shipped in this release is built without the affected module, " +
	"and the fixed build is already installed on every supported platform.\n"

// The estimate against real tokenizer counts (cl100k, measured 2026-12-28), and the margin on
// both sides of cutFraction: a whole prompt is never called cut, half of one always is.
func TestPromptWasCut(t *testing.T) {
	for name, c := range map[string]struct {
		prompt string
		tokens int
	}{
		"package names": {purlPrompt(), 4313},
		"prose":         {strings.Repeat(prose, 40), 1160},
	} {
		t.Run(name, func(t *testing.T) {
			ratio := float64(estimateTokens(c.prompt)) / float64(c.tokens)
			if ratio < 0.8 || ratio > 1.25 {
				t.Errorf("estimate is %.2f times the real count, want 0.8 to 1.25", ratio)
			}
			if promptWasCut(c.prompt, c.tokens) {
				t.Error("a prompt read whole was called cut")
			}
			if !promptWasCut(c.prompt, c.tokens/2) {
				t.Error("a prompt read by half was not noticed")
			}
		})
	}
	if promptWasCut(purlPrompt(), 0) {
		t.Error("a server that reports no count says nothing about a cut")
	}
	if promptWasCut("short question", 1) {
		t.Error("a short prompt must not be judged")
	}
}

func TestOllamaProviderReportsTheSplitAndACut(t *testing.T) {
	for _, read := range []int{2050, 5000} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],
				"usage":{"prompt_tokens":%d,"completion_tokens":60,"total_tokens":%d}}`, read, read+60)
		}))
		res, err := NewOllamaProvider(srv.URL, "m", srv.Client()).
			Complete(context.Background(), app.CompletionRequest{Prompt: purlPrompt()})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if res.PromptTokens != read || res.OutputTokens != 60 || res.PromptCut != (read == 2050) {
			t.Errorf("read %d: result = %+v", read, res)
		}
	}
}
