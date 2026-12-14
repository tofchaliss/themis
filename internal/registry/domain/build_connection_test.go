package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const goodConnection = `{"server_url":"https://ci.example/","jobs":{"team/build-image":{"parameters":{
	"BRANCH":{"rule":"branch","required":true},"MODE":{"rule":"enum","values":["full","quick"]},"NOTE":{"rule":"text","max_len":40}}},
	"solo":{}}}`

func TestNormalizeBuildConnection_Good(t *testing.T) {
	got, err := NormalizeBuildConnection([]byte(goodConnection))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"server_url":"https://ci.example","jobs":{"solo":{"parameters":{}},"team/build-image":{"parameters":{"BRANCH":{"rule":"branch","required":true},"MODE":{"rule":"enum","values":["full","quick"]},"NOTE":{"rule":"text","max_len":40}}}}}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// The stored form is stable: normalizing it again changes nothing.
	again, err := NormalizeBuildConnection(got)
	if err != nil || string(again) != want {
		t.Fatalf("second pass: %s %v", again, err)
	}
	for _, u := range []string{"http://localhost:8080", "http://127.0.0.1:8080/jenkins", "http://ci.example:8080", "https://ci.example/jenkins"} {
		if _, err := NormalizeBuildConnection([]byte(`{"server_url":"` + u + `","jobs":{"a":{}}}`)); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	// Only the seven names the connector sets are reserved; another THEMIS_ name is a parameter.
	if _, err := NormalizeBuildConnection([]byte(`{"server_url":"https://ci.example","jobs":{"a":{"parameters":{"THEMIS_URL":{"rule":"text"},"THEMIS_BUILD_ID_PREFIX":{"rule":"text"}}}}}`)); err != nil {
		t.Errorf("THEMIS_URL must be an ordinary parameter: %v", err)
	}
}

func TestNormalizeBuildConnection_Refusals(t *testing.T) {
	job := func(params string) string {
		return `{"server_url":"https://ci.example","jobs":{"build":{"parameters":{` + params + `}}}}`
	}
	many := func(n int, item func(i int) string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = item(i)
		}
		return strings.Join(parts, ",")
	}
	name := func(prefix string) func(int) string {
		return func(i int) string { return `"` + prefix + string(rune('a'+i/26)) + string(rune('a'+i%26)) + `":{}` }
	}
	cases := map[string]string{
		"not json":           `{"server_url":`,
		"a list":             `[]`,
		"unknown field":      `{"server_url":"https://ci.example","jobs":{"a":{}},"user":"x"}`,
		"too large":          `{"server_url":"https://ci.example","jobs":{"a":{}},"pad":"` + strings.Repeat("x", MaxBuildConnectionBytes) + `"}`,
		"no address":         `{"jobs":{"a":{}}}`,
		"address not a url":  `{"server_url":"ci","jobs":{"a":{}}}`,
		"address over ftp":   `{"server_url":"ftp://ci.example","jobs":{"a":{}}}`,
		"address with user":  `{"server_url":"https://u:p@ci.example","jobs":{"a":{}}}`,
		"address with query": `{"server_url":"https://ci.example/?x=1","jobs":{"a":{}}}`,
		"address bad escape": `{"server_url":"https://ci.example/%zz","jobs":{"a":{}}}`,
		"no jobs":            `{"server_url":"https://ci.example","jobs":{}}`,
		"too many jobs":      `{"server_url":"https://ci.example","jobs":{` + many(MaxBuildConnectionJobs+1, name("j")) + `}}`,
		"job with dots":      `{"server_url":"https://ci.example","jobs":{"a/../b":{}}}`,
		"job with a query":   `{"server_url":"https://ci.example","jobs":{"a?x":{}}}`,
		"job empty segment":  `{"server_url":"https://ci.example","jobs":{"a//b":{}}}`,
		"too many parameters": job(many(MaxBuildJobParameters+1, func(i int) string {
			return `"P` + string(rune('a'+i/26)) + string(rune('a'+i%26)) + `":{"rule":"text"}`
		})),
		"bad parameter name":  job(`"a b":{"rule":"text"}`),
		"reserved name":       job(`"THEMIS_INTENT_ID":{"rule":"text"}`),
		"secret-like name":    job(`"API_TOKEN":{"rule":"text"}`),
		"unknown rule":        job(`"A":{"rule":"shell"}`),
		"negative length":     job(`"A":{"rule":"text","max_len":-1}`),
		"length too large":    job(`"A":{"rule":"text","max_len":2000}`),
		"enum without values": job(`"A":{"rule":"enum"}`),
		"values without enum": job(`"A":{"rule":"text","values":["x"]}`),
		"too many values":     job(`"A":{"rule":"enum","values":[` + many(MaxBuildEnumValues+1, func(i int) string { return `"v"` }) + `]}`),
		"value with syntax":   job(`"A":{"rule":"enum","values":["$(id)"]}`),
	}
	for label, raw := range cases {
		if _, err := NormalizeBuildConnection([]byte(raw)); !errors.Is(err, ErrInvalidBuildConnection) {
			t.Errorf("%s: got %v", label, err)
		}
	}
}

func TestBuildConnectionRecords(t *testing.T) {
	at := time.Date(2026, 11, 30, 9, 0, 0, 0, time.FixedZone("x", 3600))
	rec, err := NewBuildConnectionRecord("p1", []byte(goodConnection), " alice ", " key-1 ", at)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ProductID != "p1" || rec.Actor != "alice" || rec.Via != "key-1" || rec.Removed || !rec.At.Equal(at) || rec.At.Location() != time.UTC {
		t.Fatalf("record: %+v", rec)
	}
	if len(rec.SHA256()) != 64 {
		t.Fatalf("digest: %q", rec.SHA256())
	}
	gone, err := NewBuildConnectionRemoval("p1", "alice", "", at)
	if err != nil || !gone.Removed || gone.Connection != nil || gone.SHA256() != "" {
		t.Fatalf("removal: %+v %v", gone, err)
	}
	for label, fn := range map[string]func() error{
		"no product": func() error { _, err := NewBuildConnectionRecord(" ", []byte(goodConnection), "a", "", at); return err },
		"no actor": func() error {
			_, err := NewBuildConnectionRecord("p1", []byte(goodConnection), " ", "", at)
			return err
		},
		"bad connection": func() error { _, err := NewBuildConnectionRecord("p1", []byte(`{}`), "a", "", at); return err },
		"removal no one": func() error { _, err := NewBuildConnectionRemoval("p1", "", "", at); return err },
	} {
		if err := fn(); !errors.Is(err, ErrInvalidBuildConnection) {
			t.Errorf("%s: got %v", label, err)
		}
	}
}
