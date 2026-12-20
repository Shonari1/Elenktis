// Package security implements per-field ML-KEM envelope encryption, blind
// tokenization, adaptive threat scoring with tarpitting, and identity-aware access gates.
package security

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"elenktis/proxy/blueprint"
	elcrypto "elenktis/stdlib/crypto"
)

const (
	encPrefix   = "enc:mlkem768:"
	tokenPrefix = "tok:"
)

// FieldCrypto encrypts JSON fields with ML-KEM-768 + AES-256-GCM and issues
// deterministic HMAC-SHA512 blind tokens with an optional in-memory detokenization vault.
type FieldCrypto struct {
	encapKey  []byte
	decapSeed []byte
	hmacKey   []byte
	vaultKey  [32]byte

	mu    sync.RWMutex
	vault map[string][]byte
}

// NewFieldCrypto initializes a FieldCrypto engine with fresh or supplied keys.
func NewFieldCrypto(encapKey, decapSeed, hmacKey []byte) (*FieldCrypto, error) {
	if len(encapKey) == 0 {
		var err error
		encapKey, decapSeed, err = elcrypto.MLKEM768GenerateKey()
		if err != nil {
			return nil, err
		}
	}
	if len(hmacKey) == 0 {
		var err error
		hmacKey, err = elcrypto.RandomBytes(32)
		if err != nil {
			return nil, err
		}
	}
	var vk [32]byte
	if _, err := rand.Read(vk[:]); err != nil {
		return nil, err
	}
	return &FieldCrypto{
		encapKey:  append([]byte(nil), encapKey...),
		decapSeed: append([]byte(nil), decapSeed...),
		hmacKey:   append([]byte(nil), hmacKey...),
		vaultKey:  vk,
		vault:     make(map[string][]byte),
	}, nil
}

// EncapsulationKey returns the ML-KEM-768 public encapsulation key.
func (fc *FieldCrypto) EncapsulationKey() []byte {
	if fc == nil {
		return nil
	}
	return append([]byte(nil), fc.encapKey...)
}

// EncryptValue wraps plaintext using ML-KEM-768 key encapsulation and AES-256-GCM.
func (fc *FieldCrypto) EncryptValue(plaintext []byte) (string, error) {
	if fc == nil || len(fc.encapKey) == 0 {
		return "", fmt.Errorf("field crypto encryption key unconfigured")
	}
	shared, ct, err := elcrypto.MLKEM768Encapsulate(fc.encapKey)
	if err != nil {
		return "", err
	}
	key := elcrypto.SHA512(shared)[:32]
	sealed, err := sealAESGCM(key, plaintext)
	if err != nil {
		return "", err
	}
	return encPrefix + base64.RawURLEncoding.EncodeToString(ct) + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// DecryptValue unwraps an enc:mlkem768:... envelope when the decapsulation seed is loaded.
func (fc *FieldCrypto) DecryptValue(envelope string) ([]byte, error) {
	if fc == nil || len(fc.decapSeed) == 0 {
		return nil, fmt.Errorf("field crypto decapsulation seed unconfigured")
	}
	if !strings.HasPrefix(envelope, encPrefix) {
		return nil, fmt.Errorf("not an mlkem768 envelope")
	}
	parts := strings.SplitN(strings.TrimPrefix(envelope, encPrefix), ".", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("malformed envelope")
	}
	ct, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	sealed, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	shared, err := elcrypto.MLKEM768Decapsulate(fc.decapSeed, ct)
	if err != nil {
		return nil, err
	}
	key := elcrypto.SHA512(shared)[:32]
	return openAESGCM(key, sealed)
}

// Tokenize returns a deterministic blind HMAC-SHA512 token and stores its encrypted original.
func (fc *FieldCrypto) Tokenize(value string) (string, error) {
	mac := elcrypto.HMACSHA512(fc.hmacKey, []byte(value))
	tok := tokenPrefix + hex.EncodeToString(mac[:16])
	sealed, err := sealAESGCM(fc.vaultKey[:], []byte(value))
	if err != nil {
		return "", err
	}
	fc.mu.Lock()
	if len(fc.vault) < 65536 {
		fc.vault[tok] = sealed
	}
	fc.mu.Unlock()
	return tok, nil
}

// Detokenize restores the original value for a token held in the vault.
func (fc *FieldCrypto) Detokenize(tok string) (string, bool) {
	fc.mu.RLock()
	sealed, ok := fc.vault[tok]
	fc.mu.RUnlock()
	if !ok {
		return "", false
	}
	plain, err := openAESGCM(fc.vaultKey[:], sealed)
	if err != nil {
		return "", false
	}
	return string(plain), true
}

// TransformRequestJSON encrypts and/or tokenizes declared top-level JSON fields before forwarding.
func (fc *FieldCrypto) TransformRequestJSON(body []byte, spec *blueprint.FieldCryptoSpec) ([]byte, error) {
	if fc == nil || spec == nil || len(body) == 0 || (len(spec.EncryptFields) == 0 && len(spec.TokenizeFields) == 0) {
		return body, nil
	}
	return fc.transformJSON(body, spec.EncryptFields, spec.TokenizeFields, nil)
}

// DetokenizeResponseJSON reverses declared blind tokens on authorized outbound JSON responses.
func (fc *FieldCrypto) DetokenizeResponseJSON(body []byte, spec *blueprint.FieldCryptoSpec) ([]byte, error) {
	if fc == nil || spec == nil || len(body) == 0 || len(spec.DetokenizeResponseFields) == 0 {
		return body, nil
	}
	return fc.transformJSON(body, nil, nil, spec.DetokenizeResponseFields)
}

func (fc *FieldCrypto) transformJSON(body []byte, encFields, tokFields, detokFields []string) ([]byte, error) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(body)))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return body, nil
	}
	changed := false
	for _, f := range encFields {
		if v, ok := obj[f]; ok && v != nil {
			raw, _ := json.Marshal(v)
			enc, err := fc.EncryptValue(raw)
			if err != nil {
				return nil, err
			}
			obj[f] = enc
			changed = true
		}
	}
	for _, f := range tokFields {
		if s, ok := obj[f].(string); ok && s != "" {
			tok, err := fc.Tokenize(s)
			if err != nil {
				return nil, err
			}
			obj[f] = tok
			changed = true
		}
	}
	for _, f := range detokFields {
		if s, ok := obj[f].(string); ok && strings.HasPrefix(s, tokenPrefix) {
			if orig, found := fc.Detokenize(s); found {
				obj[f] = orig
				changed = true
			}
		}
	}
	if !changed {
		return body, nil
	}
	return json.Marshal(obj)
}

func sealAESGCM(key, plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func openAESGCM(key, sealed []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return gcm.Open(nil, sealed[:ns], sealed[ns:], nil)
}
