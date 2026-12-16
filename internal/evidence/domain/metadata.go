package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Upload metadata bounds (EDR-INTAKE-01 B9). A border is protected by bounds, so each is
// a hard limit: a value over one is refused by name, never trimmed.
const (
	MetadataMaxBytes      = 8 << 10
	MetadataMaxKeys       = 64
	MetadataMaxKeyChars   = 128
	MetadataMaxValueChars = 1024
)

// ParseUploadMetadata reads the `metadata` parameter: one JSON object whose values are all
// strings, the key:value pairs a pipeline sends beside an upload (owner, 2026-12-16).
// Empty input is no metadata. It is labelling only: nothing in Themis decides anything
// from it, it is kept beside the upload it came with.
func ParseUploadMetadata(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if len(raw) > MetadataMaxBytes {
		return nil, Reject(ReasonMetadataInvalid, fmt.Sprintf("metadata is %d bytes, over the %d-byte bound", len(raw), MetadataMaxBytes))
	}
	if !utf8.ValidString(raw) {
		return nil, Reject(ReasonMetadataInvalid, "metadata is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	var out map[string]string
	if err := dec.Decode(&out); err != nil || out == nil || dec.More() {
		return nil, Reject(ReasonMetadataInvalid,
			`metadata must be one JSON object whose values are strings, for example {"job":"image-build","git_ref":"abc123"}`)
	}
	if len(out) > MetadataMaxKeys {
		return nil, Reject(ReasonMetadataInvalid, fmt.Sprintf("metadata has %d keys, over the %d-key bound", len(out), MetadataMaxKeys))
	}
	for k, v := range out {
		if strings.TrimSpace(k) == "" {
			return nil, Reject(ReasonMetadataInvalid, "metadata has an empty key")
		}
		if n := utf8.RuneCountInString(k); n > MetadataMaxKeyChars {
			return nil, Reject(ReasonMetadataInvalid, fmt.Sprintf("metadata key %q is %d characters, over the %d-character bound", string([]rune(k)[:32])+"...", n, MetadataMaxKeyChars))
		}
		if n := utf8.RuneCountInString(v); n > MetadataMaxValueChars {
			return nil, Reject(ReasonMetadataInvalid, fmt.Sprintf("metadata value of %q is %d characters, over the %d-character bound", k, n, MetadataMaxValueChars))
		}
	}
	return out, nil
}
