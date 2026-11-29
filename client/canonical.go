package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// KeyFingerprint returns a deterministic SHA-256 fingerprint for an Ed25519 public key.
func KeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:16])
}

// ParsePublicKeyHex decodes a canonical 64-char hex Ed25519 public key.
func ParsePublicKeyHex(raw string) (ed25519.PublicKey, error) {
	clean := strings.TrimSpace(raw)
	if len(clean) != ed25519.PublicKeySize*2 {
		return nil, fmt.Errorf("%w: public key must be 64 hex chars", ErrInvalidConfig)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: malformed hex public key", ErrInvalidConfig)
	}
	return ed25519.PublicKey(b), nil
}

// LoadPublicKey loads an Ed25519 public key from a 64-char hex literal or a file
// containing either 32 raw bytes or 64 hex characters.
func LoadPublicKey(spec string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: public key spec is required", ErrInvalidConfig)
	}
	if pub, err := ParsePublicKeyHex(trimmed); err == nil {
		return pub, nil
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, fmt.Errorf("read public key %q: %w", trimmed, err)
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(bytes.Clone(raw)), nil
	}
	return ParsePublicKeyHex(string(raw))
}

// CanonicalizeJSON transforms valid JSON into RFC 8785 (JCS) deterministic
// canonical JSON bytes identical to vraxter-core/internal/crypto/canonical.go.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid JSON input: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON data")
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalMarshal marshals v to JSON and canonicalizes it per RFC 8785 (JCS).
func CanonicalMarshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("json marshal failed: %w", err)
	}
	return CanonicalizeJSON(raw)
}

// CanonicalManifestSigningBytes serializes SkillManifest with Signature cleared
// using RFC 8785 (JCS), matching vraxter-core/internal/sandbox.CanonicalManifestSigningBytes.
func CanonicalManifestSigningBytes(m SkillManifest) ([]byte, error) {
	m.Normalize()
	m.Signature = ""
	return CanonicalMarshal(m)
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		writeJCSString(buf, val)
		return nil
	case json.Number:
		return writeJCSNumber(buf, val)
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
		return nil
	case uint64:
		buf.WriteString(strconv.FormatUint(val, 10))
		return nil
	case float64:
		return writeJCSFloat(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return lessUTF16(keys[i], keys[j])
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("unsupported JSON value type %T", v)
	}
}

func writeJCSNumber(buf *bytes.Buffer, n json.Number) error {
	raw := string(n)
	if !strings.ContainsAny(raw, ".eE") && raw != "-0" {
		if i64, err := strconv.ParseInt(raw, 10, 64); err == nil {
			buf.WriteString(strconv.FormatInt(i64, 10))
			return nil
		}
		if u64, err := strconv.ParseUint(raw, 10, 64); err == nil {
			buf.WriteString(strconv.FormatUint(u64, 10))
			return nil
		}
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return errors.New("invalid JSON number")
	}
	return writeJCSFloat(buf, f)
}

func writeJCSFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("NaN and Infinity are forbidden in JCS")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		buf.WriteString(strconv.FormatFloat(f, 'f', -1, 64))
		return nil
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	idx := bytes.IndexByte([]byte(s), 'e')
	if idx > 0 && idx+2 < len(s) {
		mantissa := s[:idx]
		sign := s[idx+1]
		expDigits := s[idx+2:]
		for len(expDigits) > 1 && expDigits[0] == '0' {
			expDigits = expDigits[1:]
		}
		buf.WriteString(mantissa)
		buf.WriteByte('e')
		buf.WriteByte(sign)
		buf.WriteString(expDigits)
		return nil
	}
	buf.WriteString(s)
	return nil
}

func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
