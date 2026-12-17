package encoding

import (
	"bytes"
	"strings"
	"testing"
)

func TestStrictJSONAndCodecs(t *testing.T) {
	v, err := DecodeJSONStrict([]byte(`{"name":"elenktis","count":3,"ok":true}`), DefaultStrictJSONLimits())
	if err != nil {
		t.Fatalf("DecodeJSONStrict valid failed: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok || m["name"] != "elenktis" || m["count"] != int64(3) || m["ok"] != true {
		t.Fatalf("unexpected decoded JSON map: %#v", v)
	}

	// Reject duplicate keys.
	if _, err := DecodeJSONStrict([]byte(`{"a":1,"a":2}`), DefaultStrictJSONLimits()); err == nil {
		t.Fatalf("expected duplicate key rejection")
	}
	// Reject nested duplicate keys.
	if _, err := DecodeJSONStrict([]byte(`{"x":{"k":1,"k":2}}`), DefaultStrictJSONLimits()); err == nil {
		t.Fatalf("expected nested duplicate key rejection")
	}
	// Reject trailing garbage.
	if _, err := DecodeJSONStrict([]byte(`{"a":1}{"b":2}`), DefaultStrictJSONLimits()); err == nil {
		t.Fatalf("expected trailing token rejection")
	}
	// Reject invalid UTF-8.
	if _, err := DecodeJSONStrict([]byte{'{', '"', 'a', '"', ':', '"', 0xff, '"', '}'}, DefaultStrictJSONLimits()); err == nil {
		t.Fatalf("expected invalid UTF-8 rejection")
	}
	// Enforce depth limits.
	deep := strings.Repeat("[", 10) + "1" + strings.Repeat("]", 10)
	lim := DefaultStrictJSONLimits()
	lim.MaxDepth = 5
	if _, err := DecodeJSONStrict([]byte(deep), lim); err == nil {
		t.Fatalf("expected max depth rejection")
	}

	b64 := Base64Encode([]byte("hello"))
	decB64, err := Base64Decode(b64)
	if err != nil || !bytes.Equal(decB64, []byte("hello")) {
		t.Fatalf("Base64 roundtrip failed: %v", err)
	}
	if _, err := Base64Decode("bad!"); err == nil {
		t.Fatalf("expected strict base64 rejection")
	}
	hx := HexEncode([]byte{0xde, 0xad, 0xbe, 0xef})
	decHx, err := HexDecode(hx)
	if err != nil || !bytes.Equal(decHx, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("Hex roundtrip failed: %v", err)
	}
}
