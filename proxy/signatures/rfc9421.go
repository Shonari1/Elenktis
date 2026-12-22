package signatures

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"elenktis/internal/version"
	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/runtime/errors"
	elcrypto "elenktis/stdlib/crypto"
)

// KeyResolver resolves verification keys for RFC 9421 signature checks.
type KeyResolver func(keyID string, id *authentication.Identity) (*authentication.KeyMaterial, error)

// Verifier enforces the Elenktis RFC 9421 signature profile.
type Verifier struct {
	ResolveKey KeyResolver
	NowFunc    func() time.Time
}

// VerifyInput carries normalized request metadata for RFC 9421 verification.
type VerifyInput struct {
	Method      string
	Authority   string
	TargetURI   string
	Headers     http.Header
	Body        []byte
	ContentType string
	RouteID     string
	Replay      *blueprint.ReplaySpec
	Identity    *authentication.Identity
}

// VerifiedResult returns verified signature metadata including nonce and bounded TTL.
type VerifiedResult struct {
	KeyID     string
	Nonce     string
	Created   time.Time
	ExpiresAt time.Time
	TTL       time.Duration
}

// NewVerifier creates an RFC 9421 verifier defaulting to Identity.SigningKey resolution.
func NewVerifier(resolve KeyResolver, nowFn func() time.Time) *Verifier {
	if nowFn == nil {
		nowFn = time.Now
	}
	if resolve == nil {
		resolve = defaultKeyResolver
	}
	return &Verifier{ResolveKey: resolve, NowFunc: nowFn}
}

func defaultKeyResolver(keyID string, id *authentication.Identity) (*authentication.KeyMaterial, error) {
	if id == nil {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "missing identity for signature verification")
	}
	km := id.SigningKey
	if len(km.MLDSA65Pub) == 0 && len(km.MLDSA87Pub) == 0 && len(km.HMACSecret) == 0 {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "no post-quantum session signing key bound to identity")
	}
	if km.KeyID != "" && km.KeyID != keyID {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "signature keyid mismatch")
	}
	return &km, nil
}

// Verify validates headers, timestamps, covered components, content-digest, and cryptographic signature.
func (v *Verifier) Verify(in VerifyInput) (*VerifiedResult, error) {
	if v == nil || v.NowFunc == nil {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "signature verifier uninitialized")
	}
	for _, hdrName := range []string{"Signature-Input", "Signature", "X-Elenktis-Request-Id", "X-Elenktis-Nonce", "Content-Digest", "Content-Type"} {
		if len(in.Headers.Values(hdrName)) > 1 {
			return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, fmt.Sprintf("duplicate %s header rejected", hdrName))
		}
	}
	sigInputHdr := strings.TrimSpace(in.Headers.Get("Signature-Input"))
	sigHdr := strings.TrimSpace(in.Headers.Get("Signature"))
	if sigInputHdr == "" || sigHdr == "" {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "missing RFC 9421 Signature or Signature-Input header")
	}
	psi, err := parseSignatureInput(sigInputHdr)
	if err != nil {
		return nil, err
	}
	sigBytes, err := parseSignatureValue(sigHdr, psi.label)
	if err != nil {
		return nil, err
	}
	if psi.tag != version.SignatureProfileVersion {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid RFC 9421 profile tag")
	}

	now := v.NowFunc()
	maxAge := 60 * time.Second
	skew := 5 * time.Second
	nonceRequired := true
	if in.Replay != nil {
		if in.Replay.MaxAgeNs > 0 {
			maxAge = time.Duration(in.Replay.MaxAgeNs)
		}
		if (in.Replay.HasClockSkew && in.Replay.ClockSkewNs >= 0) || in.Replay.ClockSkewNs > 0 {
			skew = time.Duration(in.Replay.ClockSkewNs)
		}
		nonceRequired = in.Replay.NonceRequired || in.Replay.Enabled
	}

	created := time.Unix(psi.created, 0)
	expires := time.Unix(psi.expires, 0)
	if !expires.After(created) {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "signature expires must follow created")
	}
	if created.After(now.Add(skew)) {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "signature created timestamp is in the future")
	}
	if now.After(expires.Add(skew)) || now.Sub(created) > maxAge+skew || expires.Sub(created) > maxAge+skew {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "signature expired or lifetime exceeds replay max_age")
	}

	if gotReqID := strings.TrimSpace(in.Headers.Get("X-Elenktis-Request-Id")); gotReqID != in.RouteID {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "signature request_id mismatch")
	}
	nonce := strings.TrimSpace(in.Headers.Get("X-Elenktis-Nonce"))
	if nonceRequired && nonce == "" {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "missing X-Elenktis-Nonce header")
	}

	if gotDigest := strings.TrimSpace(in.Headers.Get("Content-Digest")); len(in.Body) > 0 || gotDigest != "" {
		expectedDigest := ComputeContentDigest(in.Body)
		if !hmac.Equal([]byte(gotDigest), []byte(expectedDigest)) {
			return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "Content-Digest mismatch")
		}
	}

	if err := checkRequiredComponents(psi.components, len(in.Body) > 0, nonceRequired); err != nil {
		return nil, err
	}

	sigBase, err := buildSignatureBase(psi, in)
	if err != nil {
		return nil, err
	}
	km, err := v.ResolveKey(psi.keyID, in.Identity)
	if err != nil {
		return nil, err
	}
	if err := verifyCryptographicSig(psi.alg, km, []byte(sigBase), sigBytes); err != nil {
		return nil, err
	}

	return &VerifiedResult{
		KeyID:     psi.keyID,
		Nonce:     nonce,
		Created:   created,
		ExpiresAt: expires,
		TTL:       maxAge + skew,
	}, nil
}

// ComputeContentDigest computes the RFC 9530 sha-512 structured byte sequence.
func ComputeContentDigest(body []byte) string {
	sum := sha512.Sum512(body)
	return "sha-512=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// SignHTTPRequest signs an outbound *http.Request using the post-quantum Elenktis RFC 9421 profile.
func SignHTTPRequest(req *http.Request, body []byte, routeID, nonce, keyID, alg string, privKey, hmacSec []byte, now time.Time, ttl time.Duration) error {
	req.Header.Set("X-Elenktis-Request-Id", routeID)
	if nonce != "" {
		req.Header.Set("X-Elenktis-Nonce", nonce)
	}
	comps := []string{"@method", "@authority", "@target-uri", "x-elenktis-request-id"}
	if nonce != "" {
		comps = append(comps, "x-elenktis-nonce")
	}
	if len(body) > 0 {
		req.Header.Set("Content-Digest", ComputeContentDigest(body))
		if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}
		comps = append(comps, "content-type", "content-digest")
	}

	quoted := make([]string, len(comps))
	for i, c := range comps {
		quoted[i] = `"` + c + `"`
	}
	created := now.Unix()
	expires := now.Add(ttl).Unix()
	escKeyID := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(keyID)
	rawParams := fmt.Sprintf(`(%s);created=%d;expires=%d;keyid="%s";alg="%s";tag="%s"`,
		strings.Join(quoted, " "), created, expires, escKeyID, alg, version.SignatureProfileVersion)

	psi := &parsedSigInput{
		label:      "sig1",
		rawParams:  rawParams,
		components: comps,
		created:    created,
		expires:    expires,
		keyID:      keyID,
		alg:        alg,
		tag:        version.SignatureProfileVersion,
	}
	targetURI := req.URL.Path
	if req.URL.RawQuery != "" {
		targetURI += "?" + req.URL.RawQuery
	}
	base, err := buildSignatureBase(psi, VerifyInput{
		Method:      req.Method,
		Authority:   req.Host,
		TargetURI:   targetURI,
		Headers:     req.Header,
		Body:        body,
		ContentType: req.Header.Get("Content-Type"),
	})
	if err != nil {
		return err
	}

	var sig []byte
	switch strings.ToLower(alg) {
	case "ml-dsa-65":
		sig, err = elcrypto.MLDSA65Sign(privKey, []byte(base))
		if err != nil {
			return err
		}
	case "ml-dsa-87":
		sig, err = elcrypto.MLDSA87Sign(privKey, []byte(base))
		if err != nil {
			return err
		}
	case "hmac-sha512":
		mac := hmac.New(sha512.New, hmacSec)
		_, _ = mac.Write([]byte(base))
		sig = mac.Sum(nil)
	default:
		return fmt.Errorf("unsupported or non-post-quantum signing alg %q", alg)
	}
	req.Header.Set("Signature-Input", "sig1="+rawParams)
	req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return nil
}

// RandomNonce returns a URL-safe random 16-byte nonce string.
func RandomNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
