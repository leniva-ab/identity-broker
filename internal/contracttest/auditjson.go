package contracttest

import (
	"bytes"
	"encoding/json"
	"strconv"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// DecodeAuditRecord decodes an audit record written as JSON. JSON has one number type, so
// integral numbers inside Claims and Detail come back as int and others as float64, which
// is what callers put in; this lets RunAuditLog compare records exactly.
func DecodeAuditRecord(raw []byte) (core.AuditRecord, error) {
	var r core.AuditRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&r); err != nil {
		return core.AuditRecord{}, err
	}
	r.Claims = normalizeMap(r.Claims)
	r.Detail = normalizeMap(r.Detail)
	return r, nil
}

func normalizeMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	for k, v := range m {
		m[k] = normalize(v)
	}
	return m
}

func normalize(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := strconv.Atoi(x.String()); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case map[string]any:
		return normalizeMap(x)
	case []any:
		for i := range x {
			x[i] = normalize(x[i])
		}
	}
	return v
}
