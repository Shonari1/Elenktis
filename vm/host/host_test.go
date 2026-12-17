package host

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"elenktis/vm/capabilities"
	"elenktis/vm/memory"
)

func TestRegisterStandardHostCapabilities(t *testing.T) {
	var buf bytes.Buffer
	sink := &LogSink{Writer: &buf}
	reg := capabilities.NewRegistry()
	RegisterStandard(reg, sink)
	pol := capabilities.StandardPolicy()
	ctx := context.Background()

	if _, err := reg.Invoke(ctx, pol, "core.logging.info", []memory.Value{memory.StringVal("hello token=secret123")}); err != nil {
		t.Fatalf("logging.info failed: %v", err)
	}
	if snap := sink.Snapshot(); len(snap) != 1 || snap[0].Level != "INFO" || strings.Contains(snap[0].Message, "secret123") {
		t.Fatalf("expected redacted log snapshot, got %+v", snap)
	}

	absV, err := reg.Invoke(ctx, pol, "core.math.abs", []memory.Value{memory.IntVal(-42)})
	if err != nil || absV.Int != 42 {
		t.Fatalf("core.math.abs(-42) = %+v, err=%v", absV, err)
	}
	trimV, err := reg.Invoke(ctx, pol, "core.string.trim", []memory.Value{memory.StringVal("  ok  ")})
	if err != nil || trimV.Str != "ok" {
		t.Fatalf("core.string.trim = %+v, err=%v", trimV, err)
	}
	fmtV, err := reg.Invoke(ctx, pol, "core.string.format", []memory.Value{memory.StringVal("hi {} #{}"), memory.StringVal("el"), memory.IntVal(8)})
	if err != nil || fmtV.Str != "hi el #8" {
		t.Fatalf("core.string.format = %+v, err=%v", fmtV, err)
	}
	hexV, err := reg.Invoke(ctx, pol, "core.encoding.hex_encode", []memory.Value{memory.BytesVal([]byte{0xab, 0xcd})})
	if err != nil || hexV.Str != "abcd" {
		t.Fatalf("core.encoding.hex_encode = %+v, err=%v", hexV, err)
	}
	b64V, err := reg.Invoke(ctx, pol, "core.encoding.base64_encode", []memory.Value{memory.BytesVal([]byte("hi"))})
	if err != nil || b64V.Str != "aGk=" {
		t.Fatalf("core.encoding.base64_encode = %+v, err=%v", b64V, err)
	}
	decB64, err := reg.Invoke(ctx, pol, "core.encoding.base64_decode", []memory.Value{memory.StringVal("aGk=")})
	if err != nil || !decB64.IsOk || string(decB64.Inner.Bytes) != "hi" {
		t.Fatalf("core.encoding.base64_decode = %+v, err=%v", decB64, err)
	}
	dupJSON, err := reg.Invoke(ctx, pol, "core.encoding.json_decode", []memory.Value{memory.BytesVal([]byte(`{"a":1,"a":2}`))})
	if err != nil || dupJSON.Kind != memory.ValResult || dupJSON.IsOk {
		t.Fatalf("expected duplicate JSON key rejection, got %+v, err=%v", dupJSON, err)
	}
	uuidV, err := reg.Invoke(ctx, pol, "core.uuid.new_v4", nil)
	if err != nil || uuidV.Kind != memory.ValUUID {
		t.Fatalf("core.uuid.new_v4 = %+v, err=%v", uuidV, err)
	}
	shaV, err := reg.Invoke(ctx, pol, "security.hash.sha512", []memory.Value{memory.BytesVal([]byte("abc"))})
	if err != nil || len(shaV.Bytes) != 64 {
		t.Fatalf("security.hash.sha512 failed: %v", err)
	}
	sha3V, err := reg.Invoke(ctx, pol, "security.hash.sha3_512", []memory.Value{memory.BytesVal([]byte("abc"))})
	if err != nil || len(sha3V.Bytes) != 64 {
		t.Fatalf("security.hash.sha3_512 failed: %v", err)
	}
	hmacV, err := reg.Invoke(ctx, pol, "security.hash.hmac_sha512", []memory.Value{memory.BytesVal([]byte("k")), memory.BytesVal([]byte("m"))})
	if err != nil || len(hmacV.Bytes) != 64 {
		t.Fatalf("security.hash.hmac_sha512 failed: %v", err)
	}
	if _, err := reg.Invoke(ctx, pol, "core.testing.assert_eq", []memory.Value{memory.IntVal(3), memory.IntVal(3)}); err != nil {
		t.Fatalf("core.testing.assert_eq expected pass, got %v", err)
	}
	if _, err := reg.Invoke(ctx, pol, "core.testing.assert_eq", []memory.Value{memory.IntVal(3), memory.IntVal(4)}); err == nil {
		t.Fatalf("core.testing.assert_eq expected trap on inequality")
	}
	if _, err := reg.Invoke(ctx, pol, "core.math.abs", []memory.Value{memory.StringVal("bad")}); err == nil {
		t.Fatalf("expected invalid argument trap from core.math.abs")
	}
}
