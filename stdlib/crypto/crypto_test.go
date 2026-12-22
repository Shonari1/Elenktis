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

	// FIPS 202 empty-string KAT vectors for SHA3-256, SHA3-512, SHAKE128, SHAKE256.
	if got := hex.EncodeToString(SHA3_256(nil)); got != "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" {
		t.Fatalf("unexpected empty SHA3-256: %s", got)
	}
	wantEmpty512 := "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6" +
		"15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
	if got := hex.EncodeToString(SHA3_512(nil)); got != wantEmpty512 {
		t.Fatalf("unexpected empty SHA3-512: %s", got)
	}
	var sh128 [32]byte
	s128 := newSHAKE128()
	s128.Read(sh128[:])
	s128.wipe()
	if got := hex.EncodeToString(sh128[:]); got != "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26" {
		t.Fatalf("unexpected empty SHAKE128: %s", got)
	}
	var sh256 [64]byte
	shake256Multi(sh256[:])
	wantSh256 := "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f" +
		"d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
	if got := hex.EncodeToString(sh256[:]); got != wantSh256 {
		t.Fatalf("unexpected empty SHAKE256: %s", got)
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
