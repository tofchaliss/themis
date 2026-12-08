package auth

import (
	"context"
	"net/http"
	"strings"
	"unicode"
)

// OperatorHeader carries the name of the person signed in to the dashboard on a request the
// dashboard forwards to a node (PSIRT-BULLETIN-ACTOR-1; EDR-GUI-01 D4). The node still
// authenticates the dashboard's own key and records that key; the header adds who the key says
// it acted for, so a history entry names a person and not only the dashboard. The dashboard
// sets it from its session and drops any value a browser sent; a node reads it only beside an
// authenticated key, and records it as that key's statement, never as a key of its own.
const OperatorHeader = "X-Themis-Operator"

// operatorMaxRunes bounds the stored name.
const operatorMaxRunes = 100

type operatorKey struct{}

// WithOperator returns ctx carrying the dashboard session's operator name.
func WithOperator(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, operatorKey{}, name)
}

// OperatorFrom returns the operator name WithOperator put on ctx, or "".
func OperatorFrom(ctx context.Context) string {
	name, _ := ctx.Value(operatorKey{}).(string)
	return name
}

// OperatorName reads the operator a request names in OperatorHeader: trimmed, control
// characters dropped, at most 100 characters. "" when there is none.
func OperatorName(r *http.Request) string {
	name := strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return -1
		}
		return c
	}, r.Header.Get(OperatorHeader))
	name = strings.TrimSpace(name)
	if rs := []rune(name); len(rs) > operatorMaxRunes {
		name = string(rs[:operatorMaxRunes])
	}
	return name
}
