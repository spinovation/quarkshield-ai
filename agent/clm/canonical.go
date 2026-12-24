// Package clm holds the authority rules for QuarkShield certificate lifecycle
// management: the signed-object format, what a grant may say, how a job is checked
// against its grant, and the hash-chained audit log.
//
// The same rules are implemented in the server (server/src/lib/clm*.ts). Both sides
// are tested against the shared vectors in testdata/, so a signed object that one side
// accepts is accepted by the other, and nothing else is.
package clm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// MaxBodyBytes caps a signed body. Grants and enrollments are a few hundred bytes.
const MaxBodyBytes = 64 * 1024

const maxDepth = 12

// Numbers are non-negative decimals with at most nine integer digits and six
// fraction digits, no exponent and no trailing zeros. Every such value has exactly
// one spelling, and it is the spelling JavaScript prints.
var numberRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.[0-9]{0,5}[1-9])?$`)

// Canonical returns the one accepted byte form of a JSON value: object keys sorted by
// byte order, no whitespace, strings escaped to ASCII, numbers as described above.
// The value must come from DecodeStrict or be built from the same Go types
// (map[string]interface{}, []interface{}, string, json.Number, bool, nil).
func Canonical(v interface{}) ([]byte, error) {
	var b bytes.Buffer
	if err := writeCanonical(&b, v, 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writeCanonical(b *bytes.Buffer, v interface{}, depth int) error {
	if depth > maxDepth {
		return errors.New("nested too deeply")
	}
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		if !numberRe.MatchString(string(t)) {
			return fmt.Errorf("number %q is not in the accepted form", string(t))
		}
		b.WriteString(string(t))
	case int:
		if t < 0 || t > 999999999 {
			return fmt.Errorf("number %d is out of range", t)
		}
		fmt.Fprintf(b, "%d", t)
	case string:
		return writeString(b, t)
	case []interface{}:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeCanonical(b, t[k], depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported value of type %T", v)
	}
	return nil
}

// utf16Less orders keys the way JavaScript's default sort does (by UTF-16 code unit).
func utf16Less(a, b string) bool {
	ua, ub := utf16Units(a), utf16Units(b)
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func utf16Units(s string) []uint16 {
	out := make([]uint16, 0, len(s))
	for _, r := range s {
		if r > 0xFFFF {
			r -= 0x10000
			out = append(out, uint16(0xD800+(r>>10)), uint16(0xDC00+(r&0x3FF)))
		} else {
			out = append(out, uint16(r))
		}
	}
	return out
}

func writeString(b *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("text is not valid UTF-8")
	}
	b.WriteByte('"')
	for _, u := range utf16Units(s) {
		switch {
		case u == '"' || u == '\\':
			b.WriteByte('\\')
			b.WriteByte(byte(u))
		case u >= 0x20 && u <= 0x7e:
			b.WriteByte(byte(u))
		default:
			fmt.Fprintf(b, `\u%04x`, u)
		}
	}
	b.WriteByte('"')
	return nil
}

// DecodeStrict parses one JSON value and nothing after it, keeping numbers as text.
func DecodeStrict(data []byte) (interface{}, error) {
	if len(data) > MaxBodyBytes {
		return nil, errors.New("too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("extra data after the JSON value")
	}
	return v, nil
}

// ParseCanonical parses a signed body and refuses it unless it is already in
// canonical form. This rules out duplicate keys, alternative spellings and anything
// two parsers could read differently.
func ParseCanonical(body []byte) (map[string]interface{}, error) {
	v, err := DecodeStrict(body)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.New("body is not a JSON object")
	}
	canon, err := Canonical(obj)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, body) {
		return nil, errors.New("body is not in canonical form")
	}
	return obj, nil
}

// --- field readers shared by the validators -------------------------------------

type fields struct {
	where string
	m     map[string]interface{}
}

func objectAt(where string, v interface{}, keys ...string) (fields, error) {
	m, ok := v.(map[string]interface{})
	if !ok {
		return fields{}, fmt.Errorf("%s must be an object", where)
	}
	allowed := map[string]bool{}
	for _, k := range keys {
		allowed[k] = true
		if _, ok := m[k]; !ok {
			return fields{}, fmt.Errorf("%s is missing %q", where, k)
		}
	}
	for k := range m {
		if !allowed[k] {
			return fields{}, fmt.Errorf("%s has an unknown field %q", where, k)
		}
	}
	return fields{where, m}, nil
}

func (f fields) path(k string) string {
	if f.where == "" {
		return k
	}
	return f.where + "." + k
}

func (f fields) str(k string, re *regexp.Regexp) (string, error) {
	s, ok := f.m[k].(string)
	if !ok {
		return "", fmt.Errorf("%s must be text", f.path(k))
	}
	if re != nil && !re.MatchString(s) {
		return "", fmt.Errorf("%s has a value that is not allowed", f.path(k))
	}
	return s, nil
}

func (f fields) oneOf(k string, allowed ...string) (string, error) {
	s, ok := f.m[k].(string)
	if ok {
		for _, a := range allowed {
			if s == a {
				return s, nil
			}
		}
	}
	return "", fmt.Errorf("%s must be one of: %s", f.path(k), strings.Join(allowed, ", "))
}

func (f fields) boolean(k string) (bool, error) {
	b, ok := f.m[k].(bool)
	if !ok {
		return false, fmt.Errorf("%s must be true or false", f.path(k))
	}
	return b, nil
}

func (f fields) integer(k string, min, max int) (int, error) {
	n, ok := f.m[k].(json.Number)
	if ok {
		if i, err := n.Int64(); err == nil && !strings.Contains(string(n), ".") && int(i) >= min && int(i) <= max {
			return int(i), nil
		}
	}
	return 0, fmt.Errorf("%s must be a whole number from %d to %d", f.path(k), min, max)
}

func (f fields) list(k string, min, max int) ([]interface{}, error) {
	a, ok := f.m[k].([]interface{})
	if !ok || len(a) < min || len(a) > max {
		return nil, fmt.Errorf("%s must be a list of %d to %d items", f.path(k), min, max)
	}
	return a, nil
}
