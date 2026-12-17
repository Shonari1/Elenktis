package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestPostQuantumCryptoPrimitives(t *testing.T) {
	sum512 := SHA512([]byte("abc"))
	want512 := "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
		"2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
	if hex.EncodeToString(sum512) != want512 {
		t.Fatalf("unexpected SHA512 digest: %x", sum512)
	}

	sum3 := SHA3_256([]byte("abc"))
	if hex.EncodeToString(sum3) != "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" {
		t.Fatalf("unexpected SHA3-256 digest: %x", sum3)
	}

	sum3_512 := SHA3_512([]byte("abc"))
	want3_512 := "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e" +
		"10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
	if hex.EncodeToString(sum3_512) != want3_512 {
		t.Fatalf("unexpected SHA3-512 digest: %x", sum3_512)
	}

	if mac := HMACSHA512([]byte("key"), []byte("msg")); len(mac) != 64 {
		t.Fatalf("expected 64-byte HMACSHA512, got %d", len(mac))
	}

	if !ConstantTimeEqual([]byte("secret"), []byte("secret")) {
		t.Fatalf("expected equal byte slices to match")
	}
	if ConstantTimeEqual([]byte("secret"), []byte("secreT")) || ConstantTimeEqual([]byte("a"), []byte("ab")) {
		t.Fatalf("expected unequal slices to fail")
	}

	rnd, err := RandomBytes(32)
	if err != nil || len(rnd) != 32 {
		t.Fatalf("RandomBytes(32) failed: len=%d err=%v", len(rnd), err)
	}
	if _, err := RandomBytes(-1); err == nil {
		t.Fatalf("expected negative random bytes error")
	}
}

func TestMLDSAAndMLKEMRoundTrip(t *testing.T) {
	ek, dk, err := MLKEM768GenerateKey()
	if err != nil {
		t.Fatalf("MLKEM768GenerateKey: %v", err)
	}
	ss1, ct, err := MLKEM768Encapsulate(ek)
	if err != nil {
		t.Fatalf("MLKEM768Encapsulate: %v", err)
	}
	ss2, err := MLKEM768Decapsulate(dk, ct)
	if err != nil || !bytes.Equal(ss1, ss2) {
		t.Fatalf("ML-KEM-768 shared secret mismatch: err=%v", err)
	}

	pub65, priv65, err := MLDSA65GenerateKey()
	if err != nil {
		t.Fatalf("MLDSA65GenerateKey: %v", err)
	}
	msg := []byte("post-quantum signed payload")
	sig65, err := MLDSA65Sign(priv65, msg)
	if err != nil {
		t.Fatalf("MLDSA65Sign: %v", err)
	}
	if !MLDSA65Verify(pub65, msg, sig65) {
		t.Fatalf("expected valid ML-DSA-65 signature to verify")
	}
	if MLDSA65Verify(pub65, []byte("tampered"), sig65) {
		t.Fatalf("tampered message verified unexpectedly")
	}

	spki, err := MarshalMLDSAPublicKeySPKI(pub65)
	if err != nil {
		t.Fatalf("MarshalMLDSAPublicKeySPKI: %v", err)
	}
	alg, parsedPub, err := ParseMLDSAPublicKeySPKI(spki)
	if err != nil || alg != "ml-dsa-65" || !bytes.Equal(parsedPub, pub65) {
		t.Fatalf("ParseMLDSAPublicKeySPKI failed: alg=%q err=%v", alg, err)
	}

	pub87, priv87, err := MLDSA87GenerateKey()
	if err != nil {
		t.Fatalf("MLDSA87GenerateKey: %v", err)
	}
	sig87, err := MLDSA87Sign(priv87, msg)
	if err != nil {
		t.Fatalf("MLDSA87Sign: %v", err)
	}
	if !MLDSA87Verify(pub87, msg, sig87) {
		t.Fatalf("expected valid ML-DSA-87 signature to verify")
	}
}
