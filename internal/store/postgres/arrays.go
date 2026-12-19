package postgres

import (
	"fmt"
	"strconv"
	"strings"
)

// pgTextArray implements sql.Scanner for PostgreSQL TEXT[] columns returned by
// pgx/v5/stdlib as string/[]byte in PostgreSQL array literal format ({a,b}).
type pgTextArray []string

func (a *pgTextArray) Scan(src any) error {
	if src == nil {
		*a = nil
		return nil
	}
	switch v := src.(type) {
	case []string:
		*a = append([]string(nil), v...)
		return nil
	case []byte:
		return a.parse(string(v))
	case string:
		return a.parse(v)
	default:
		return fmt.Errorf("pgTextArray: unsupported type %T", src)
	}
}

func (a *pgTextArray) parse(s string) error {
	s = strings.TrimSpace(s)
	if s == "" || s == "{}" {
		*a = nil
		return nil
	}
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return fmt.Errorf("pgTextArray: invalid array literal %q", s)
	}
	inner := s[1 : len(s)-1]
	var out []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	hasToken := false

	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			hasToken = true
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			hasToken = true
			continue
		}
		if ch == ',' && !inQuote {
			if hasToken || cur.Len() > 0 {
				out = append(out, cur.String())
			}
			cur.Reset()
			hasToken = false
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	if hasToken || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	*a = out
	return nil
}

// pgInt32Array implements sql.Scanner for PostgreSQL INTEGER[] columns.
type pgInt32Array []int32

func (a *pgInt32Array) Scan(src any) error {
	if src == nil {
		*a = nil
		return nil
	}
	switch v := src.(type) {
	case []int32:
		*a = append([]int32(nil), v...)
		return nil
	case []byte:
		return a.parse(string(v))
	case string:
		return a.parse(v)
	default:
		return fmt.Errorf("pgInt32Array: unsupported type %T", src)
	}
}

func (a *pgInt32Array) parse(s string) error {
	var ta pgTextArray
	if err := ta.parse(s); err != nil {
		return err
	}
	out := make([]int32, 0, len(ta))
	for _, elem := range ta {
		n, err := strconv.ParseInt(strings.TrimSpace(elem), 10, 32)
		if err != nil {
			return fmt.Errorf("pgInt32Array: parse %q: %w", elem, err)
		}
		out = append(out, int32(n))
	}
	*a = out
	return nil
}
