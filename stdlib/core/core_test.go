package core

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func TestStringAndBytesHelpers(t *testing.T) {
	if _, err := ValidateUTF8([]byte{0xff, 0xfe}); err == nil {
		t.Fatalf("expected invalid UTF-8 rejection")
	}
	s, err := ValidateUTF8([]byte("café"))
	if err != nil || s != "café" {
		t.Fatalf("ValidateUTF8 unexpected: %q err=%v", s, err)
	}
	if RuneCount("café") != 4 {
		t.Fatalf("expected RuneCount 4, got %d", RuneCount("café"))
	}
	sub, err := Substring("café!", 1, 4)
	if err != nil || sub != "afé" {
		t.Fatalf("Substring unexpected: %q err=%v", sub, err)
	}
	if _, err := Substring("abc", 2, 10); err == nil {
		t.Fatalf("expected out-of-bounds substring error")
	}
	if got := Format("hello {} #{}", "world", "1"); got != "hello world #1" {
		t.Fatalf("Format unexpected: %q", got)
	}

	buf, err := NewBoundedBuffer(4)
	if err != nil {
		t.Fatalf("NewBoundedBuffer: %v", err)
	}
	if _, err := buf.Write([]byte("ab")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := buf.Write([]byte("cde")); err == nil {
		t.Fatalf("expected buffer overflow error")
	}
	if got := buf.ReadAtMost(1); !bytes.Equal(got, []byte("a")) || buf.Len() != 1 {
		t.Fatalf("ReadAtMost unexpected: %v len=%d", got, buf.Len())
	}
}

func TestUUIDMathAndRedactingLogger(t *testing.T) {
	u, err := NewUUIDv4()
	if err != nil {
		t.Fatalf("NewUUIDv4: %v", err)
	}
	parsed, err := ParseUUID(u.String())
	if err != nil || parsed != u {
		t.Fatalf("ParseUUID roundtrip failed: %v", err)
	}
	if _, err := ParseUUID("not-a-uuid"); err == nil {
		t.Fatalf("expected invalid UUID rejection")
	}

	if _, ok := Abs(math.MinInt64); ok {
		t.Fatalf("expected Abs(MinInt64) overflow false")
	}
	if Clamp(15, 0, 10) != 10 || Clamp(-5, 0, 10) != 0 {
		t.Fatalf("Clamp failed")
	}

	var out bytes.Buffer
	logger := NewStructuredLogger(&out)
	logger.Log("info", "auth Bearer secret_tok_123 password=hunter2", map[string]string{
		"user_id":       "u1",
		"authorization": "Bearer abc",
		"cookie":        "sid=xyz",
	})
	logged := out.String()
	for _, leaked := range []string{"secret_tok_123", "hunter2", "abc", "sid=xyz"} {
		if strings.Contains(logged, leaked) {
			t.Fatalf("secret %q leaked into log output: %s", leaked, logged)
		}
	}
	if !strings.Contains(logged, RedactedPlaceholder) {
		t.Fatalf("expected redaction placeholder in %s", logged)
	}
}
