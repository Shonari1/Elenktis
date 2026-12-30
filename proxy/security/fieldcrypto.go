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
	if _, exists := fc.vault[tok]; !exists && len(fc.vault) >= 65536 {
		fc.mu.Unlock()
		return "", fmt.Errorf("field crypto token vault saturated")
	}
	fc.vault[tok] = sealed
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

func decodeStrictJSONValue(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(data)))
	dec.UseNumber()
	val, err := parseStrictJSONToken(dec)
	if err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return nil, fmt.Errorf("unexpected trailing JSON content")
	}
	return val, nil
}

func parseStrictJSONToken(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, ok := kTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected string JSON object key")
			}
			if _, dup := obj[k]; dup {
				return nil, fmt.Errorf("duplicate JSON object key %q rejected", k)
			}
			v, err := parseStrictJSONToken(dec)
			if err != nil {
				return nil, err
			}
			obj[k] = v
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			v, err := parseStrictJSONToken(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func (fc *FieldCrypto) transformJSON(body []byte, encFields, tokFields, detokFields []string) ([]byte, error) {
	root, err := decodeStrictJSONValue(body)
	if err != nil {
		return nil, fmt.Errorf("field crypto rejected invalid JSON payload: %w", err)
	}
	changed := false
	switch node := root.(type) {
	case map[string]any:
		c, err := fc.transformObject(node, encFields, tokFields, detokFields)
		if err != nil {
			return nil, err
		}
		changed = c
	case []any:
		for _, elem := range node {
			if obj, ok := elem.(map[string]any); ok {
				c, err := fc.transformObject(obj, encFields, tokFields, detokFields)
				if err != nil {
					return nil, err
				}
				if c {
					changed = true
				}
			}
		}
	default:
		return nil, fmt.Errorf("field crypto requires JSON object or array payload")
	}
	if !changed {
		return body, nil
	}
	return json.Marshal(root)
}

func (fc *FieldCrypto) transformObject(obj map[string]any, encFields, tokFields, detokFields []string) (bool, error) {
	changed := false
	for _, f := range encFields {
		c, err := applyNestedField(obj, strings.Split(f, "."), func(v any) (any, bool, error) {
			if v == nil {
				return v, false, nil
			}
			raw, err := json.Marshal(v)
			if err != nil {
				return nil, false, err
			}
			enc, err := fc.EncryptValue(raw)
			if err != nil {
				return nil, false, err
			}
			return enc, true, nil
		})
		if err != nil {
			return false, err
		}
		if c {
			changed = true
		}
	}
	for _, f := range tokFields {
		c, err := applyNestedField(obj, strings.Split(f, "."), func(v any) (any, bool, error) {
			s, ok := v.(string)
			if !ok || s == "" {
				return v, false, nil
			}
			tok, err := fc.Tokenize(s)
			if err != nil {
				return nil, false, err
			}
			return tok, true, nil
		})
		if err != nil {
			return false, err
		}
		if c {
			changed = true
		}
	}
	for _, f := range detokFields {
		c, err := applyNestedField(obj, strings.Split(f, "."), func(v any) (any, bool, error) {
			s, ok := v.(string)
			if !ok || !strings.HasPrefix(s, tokenPrefix) {
				return v, false, nil
			}
			if orig, found := fc.Detokenize(s); found {
				return orig, true, nil
			}
			return v, false, nil
		})
		if err != nil {
			return false, err
		}
		if c {
			changed = true
		}
	}
	return changed, nil
}

func applyNestedField(node any, path []string, fn func(any) (any, bool, error)) (bool, error) {
	if len(path) == 0 || node == nil {
		return false, nil
	}
	switch cur := node.(type) {
	case map[string]any:
		val, exists := cur[path[0]]
		if !exists {
			return false, nil
		}
		if len(path) == 1 {
			next, ok, err := fn(val)
			if err != nil {
				return false, err
			}
			if ok {
				cur[path[0]] = next
				return true, nil
			}
			return false, nil
		}
		return applyNestedField(val, path[1:], fn)
	case []any:
		changed := false
		for _, elem := range cur {
			c, err := applyNestedField(elem, path, fn)
			if err != nil {
				return false, err
			}
			if c {
				changed = true
			}
		}
		return changed, nil
	default:
		return false, nil
	}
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
