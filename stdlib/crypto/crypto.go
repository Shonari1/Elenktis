package crypto

import (
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"fmt"
)

// MaxRandomBytes bounds single-call CSPRNG allocations.
const MaxRandomBytes = 1 << 20

// SHA512 computes the SHA-512 digest of data (256-bit post-quantum collision bound).
func SHA512(data []byte) []byte {
	sum := sha512.Sum512(data)
	return sum[:]
}

// SHA3_256 computes the FIPS 202 SHA3-256 digest of data.
func SHA3_256(data []byte) []byte {
	sp := newSHA3_256()
	sp.Write(data)
	out := make([]byte, 32)
	sp.Read(out)
	sp.wipe()
	return out
}

// SHA3_512 computes the FIPS 202 SHA3-512 digest of data.
func SHA3_512(data []byte) []byte {
	sp := newSHA3_512()
	sp.Write(data)
	out := make([]byte, 64)
	sp.Read(out)
	sp.wipe()
	return out
}

// HMACSHA512 computes an RFC 2104 HMAC-SHA512 tag (256-bit post-quantum key strength).
func HMACSHA512(key, data []byte) []byte {
	mac := hmac.New(sha512.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// MLKEM768GenerateKey generates a FIPS 203 ML-KEM-768 encapsulation key and 64-byte seed.
func MLKEM768GenerateKey() (encapKey []byte, decapSeed []byte, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("ML-KEM-768 keygen failed: %w", err)
	}
	return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
}

// MLKEM768Encapsulate creates a ciphertext and 32-byte shared secret from a public encapsulation key.
func MLKEM768Encapsulate(encapKey []byte) (sharedKey []byte, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(encapKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid ML-KEM-768 encapsulation key: %w", err)
	}
	sharedKey, ciphertext = ek.Encapsulate()
	return sharedKey, ciphertext, nil
}

// MLKEM768Decapsulate recovers the 32-byte shared secret from ciphertext using the 64-byte seed.
func MLKEM768Decapsulate(decapSeed, ciphertext []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey768(decapSeed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-768 decapsulation key: %w", err)
	}
	sharedKey, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 decapsulation failed: %w", err)
	}
	return sharedKey, nil
}

// ConstantTimeEqual compares two byte slices in constant time without early exit.
func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// RandomBytes reads n cryptographically secure random bytes.
func RandomBytes(n int) ([]byte, error) {
	if n < 0 || n > MaxRandomBytes {
		return nil, fmt.Errorf("random byte length %d out of range [0, %d]", n, MaxRandomBytes)
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("CSPRNG read failed: %w", err)
	}
	return buf, nil
}
