package crypto

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// FIPS 204 SubjectPublicKeyInfo (SPKI) DER ASN.1 prefixes:
// Sequence -> AlgorithmIdentifier(OID) -> BIT STRING(0 unused bits || rawPK)
var (
	mldsa65SPKIPrefix = []byte{
		0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09,
		0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
		0x03, 0x82, 0x07, 0xa1, 0x00,
	}
	mldsa87SPKIPrefix = []byte{
		0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09,
		0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
		0x03, 0x82, 0x0a, 0x21, 0x00,
	}
)

func packT1(out []byte, p []int32) {
	for i := 0; i < 64; i++ {
		j, o := i<<2, i*5
		t0, t1, t2, t3 := p[j], p[j+1], p[j+2], p[j+3]
		out[o] = byte(t0)
		out[o+1] = byte((t0 >> 8) | (t1 << 2))
		out[o+2] = byte((t1 >> 6) | (t2 << 4))
		out[o+3] = byte((t2 >> 4) | (t3 << 6))
		out[o+4] = byte(t3 >> 2)
	}
}

func unpackT1(out []int32, src []byte) {
	for i := 0; i < 64; i++ {
		j, o := i<<2, i*5
		b0, b1, b2, b3, b4 := int32(src[o]), int32(src[o+1]), int32(src[o+2]), int32(src[o+3]), int32(src[o+4])
		out[j] = b0 | ((b1 & 0x3) << 8)
		out[j+1] = (b1 >> 2) | ((b2 & 0xf) << 6)
		out[j+2] = (b2 >> 4) | ((b3 & 0x3f) << 4)
		out[j+3] = (b3 >> 6) | (b4 << 2)
	}
}

func packT0(out []byte, p []int32) {
	for i := 0; i < 32; i++ {
		j, o := i<<3, i*13
		t0, t1 := mldsaT0Bias-p[j], mldsaT0Bias-p[j+1]
		t2, t3 := mldsaT0Bias-p[j+2], mldsaT0Bias-p[j+3]
		t4, t5 := mldsaT0Bias-p[j+4], mldsaT0Bias-p[j+5]
		t6, t7 := mldsaT0Bias-p[j+6], mldsaT0Bias-p[j+7]
		out[o] = byte(t0)
		out[o+1] = byte((t0 >> 8) | (t1 << 5))
		out[o+2] = byte(t1 >> 3)
		out[o+3] = byte((t1 >> 11) | (t2 << 2))
		out[o+4] = byte((t2 >> 6) | (t3 << 7))
		out[o+5] = byte(t3 >> 1)
		out[o+6] = byte((t3 >> 9) | (t4 << 4))
		out[o+7] = byte(t4 >> 4)
		out[o+8] = byte((t4 >> 12) | (t5 << 1))
		out[o+9] = byte((t5 >> 7) | (t6 << 6))
		out[o+10] = byte(t6 >> 2)
		out[o+11] = byte((t6 >> 10) | (t7 << 3))
		out[o+12] = byte(t7 >> 5)
	}
}

func unpackT0(out []int32, src []byte) {
	for i := 0; i < 32; i++ {
		j, o := i<<3, i*13
		b0, b1, b2, b3 := int32(src[o]), int32(src[o+1]), int32(src[o+2]), int32(src[o+3])
		b4, b5, b6, b7 := int32(src[o+4]), int32(src[o+5]), int32(src[o+6]), int32(src[o+7])
		b8, b9, b10, b11, b12 := int32(src[o+8]), int32(src[o+9]), int32(src[o+10]), int32(src[o+11]), int32(src[o+12])
		out[j] = mldsaT0Bias - (b0 | ((b1 & 0x1f) << 8))
		out[j+1] = mldsaT0Bias - ((b1 >> 5) | (b2 << 3) | ((b3 & 0x3) << 11))
		out[j+2] = mldsaT0Bias - ((b3 >> 2) | ((b4 & 0x7f) << 6))
		out[j+3] = mldsaT0Bias - ((b4 >> 7) | (b5 << 1) | ((b6 & 0xf) << 9))
		out[j+4] = mldsaT0Bias - ((b6 >> 4) | (b7 << 4) | ((b8 & 0x1) << 12))
		out[j+5] = mldsaT0Bias - ((b8 >> 1) | ((b9 & 0x3f) << 7))
		out[j+6] = mldsaT0Bias - ((b9 >> 6) | (b10 << 2) | ((b11 & 0x7) << 10))
		out[j+7] = mldsaT0Bias - ((b11 >> 3) | (b12 << 5))
	}
}

func packEta(out []byte, p []int32, eta int32) {
	if eta == 2 {
		for i := 0; i < 32; i++ {
			j, o := i<<3, i*3
			t0, t1, t2, t3 := 2-p[j], 2-p[j+1], 2-p[j+2], 2-p[j+3]
			t4, t5, t6, t7 := 2-p[j+4], 2-p[j+5], 2-p[j+6], 2-p[j+7]
			out[o] = byte(t0 | (t1 << 3) | (t2 << 6))
			out[o+1] = byte((t2 >> 2) | (t3 << 1) | (t4 << 4) | (t5 << 7))
			out[o+2] = byte((t5 >> 1) | (t6 << 2) | (t7 << 5))
		}
		return
	}
	for i := 0; i < 128; i++ {
		j := i << 1
		out[i] = byte((4 - p[j]) | ((4 - p[j+1]) << 4))
	}
}

func unpackEta(out []int32, src []byte, eta int32) error {
	if eta == 2 {
		for i := 0; i < 32; i++ {
			j, o := i<<3, i*3
			b0, b1, b2 := int32(src[o]), int32(src[o+1]), int32(src[o+2])
			t := [8]int32{
				b0 & 0x7, (b0 >> 3) & 0x7, (b0 >> 6) | ((b1 & 0x1) << 2),
				(b1 >> 1) & 0x7, (b1 >> 4) & 0x7, (b1 >> 7) | ((b2 & 0x3) << 1),
				(b2 >> 2) & 0x7, b2 >> 5,
			}
			for k := 0; k < 8; k++ {
				if t[k] > 4 {
					return fmt.Errorf("malformed ML-DSA secret polynomial outside [-2, 2]")
				}
				out[j+k] = 2 - t[k]
			}
		}
		return nil
	}
	for i := 0; i < 128; i++ {
		j := i << 1
		b := src[i]
		t0, t1 := int32(b&0xf), int32(b>>4)
		if t0 > 8 || t1 > 8 {
			return fmt.Errorf("malformed ML-DSA secret polynomial outside [-4, 4]")
		}
		out[j] = 4 - t0
		out[j+1] = 4 - t1
	}
	return nil
}

func packZ20(out []byte, p []int32) {
	for i := 0; i < 128; i++ {
		j, o := i<<1, i*5
		t0, t1 := mldsaGamma1-p[j], mldsaGamma1-p[j+1]
		out[o] = byte(t0)
		out[o+1] = byte(t0 >> 8)
		out[o+2] = byte((t0 >> 16) | (t1 << 4))
		out[o+3] = byte(t1 >> 4)
		out[o+4] = byte(t1 >> 12)
	}
}

func unpackZ20(out []int32, src []byte) {
	for i := 0; i < 128; i++ {
		j, o := i<<1, i*5
		b0, b1, b2, b3, b4 := int32(src[o]), int32(src[o+1]), int32(src[o+2]), int32(src[o+3]), int32(src[o+4])
		out[j] = mldsaGamma1 - (b0 | (b1 << 8) | ((b2 & 0xf) << 16))
		out[j+1] = mldsaGamma1 - ((b2 >> 4) | (b3 << 4) | (b4 << 12))
	}
}

// MarshalMLDSAPublicKeySPKI encodes a raw ML-DSA-65 or ML-DSA-87 public key as X.509 SPKI DER.
func MarshalMLDSAPublicKeySPKI(raw []byte) ([]byte, error) {
	switch len(raw) {
	case paramsMLDSA65.pkLen:
		out := make([]byte, len(mldsa65SPKIPrefix)+len(raw))
		copy(out, mldsa65SPKIPrefix)
		copy(out[len(mldsa65SPKIPrefix):], raw)
		return out, nil
	case paramsMLDSA87.pkLen:
		out := make([]byte, len(mldsa87SPKIPrefix)+len(raw))
		copy(out, mldsa87SPKIPrefix)
		copy(out[len(mldsa87SPKIPrefix):], raw)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported ML-DSA public key byte length %d", len(raw))
	}
}

// ParseMLDSAPublicKeySPKI parses X.509 SPKI DER for ML-DSA-65 or ML-DSA-87 and returns (alg, rawPub, err).
func ParseMLDSAPublicKeySPKI(spki []byte) (string, []byte, error) {
	if len(spki) == len(mldsa65SPKIPrefix)+paramsMLDSA65.pkLen && bytes.HasPrefix(spki, mldsa65SPKIPrefix) {
		raw := make([]byte, paramsMLDSA65.pkLen)
		copy(raw, spki[len(mldsa65SPKIPrefix):])
		return "ml-dsa-65", raw, nil
	}
	if len(spki) == len(mldsa87SPKIPrefix)+paramsMLDSA87.pkLen && bytes.HasPrefix(spki, mldsa87SPKIPrefix) {
		raw := make([]byte, paramsMLDSA87.pkLen)
		copy(raw, spki[len(mldsa87SPKIPrefix):])
		return "ml-dsa-87", raw, nil
	}
	// Accept canonical SHA-512 fingerprint tags only via explicit parse failure for non-PQ OIDs.
	if len(spki) >= 4 {
		_ = binary.BigEndian.Uint16(spki[:2])
	}
	return "", nil, fmt.Errorf("unsupported or non-post-quantum SPKI key (expected ML-DSA-65 or ML-DSA-87 SPKI DER)")
}
