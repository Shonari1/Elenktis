package signatures

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"elenktis/proxy/authentication"
	"elenktis/runtime/errors"
	elcrypto "elenktis/stdlib/crypto"
)

type parsedSigInput struct {
	label      string
	rawParams  string
	components []string
	created    int64
	expires    int64
	keyID      string
	alg        string
	tag        string
}

func checkRequiredComponents(comps []string, hasBody, needNonce bool) error {
	seen := make(map[string]bool, len(comps))
	for _, c := range comps {
		if seen[c] {
			return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "duplicate covered signature component")
		}
		seen[c] = true
	}
	req := []string{"@method", "@authority", "@target-uri", "x-elenktis-request-id"}
	if needNonce {
		req = append(req, "x-elenktis-nonce")
	}
	if hasBody {
		req = append(req, "content-type", "content-digest")
	}
	for _, r := range req {
		if !seen[r] {
			return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, fmt.Sprintf("missing required covered component %q", r))
		}
	}
	return nil
}

func parseSignatureInput(hdr string) (*parsedSigInput, error) {
	eq := strings.IndexByte(hdr, '=')
	if eq <= 0 {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "malformed Signature-Input header")
	}
	label := strings.TrimSpace(hdr[:eq])
	if !isValidSigLabel(label) {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid RFC 8941 signature label")
	}
	rest := strings.TrimSpace(hdr[eq+1:])
	if !strings.HasPrefix(rest, "(") {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "malformed Signature-Input component list")
	}
	closeIdx := strings.IndexByte(rest, ')')
	if closeIdx < 0 {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "unterminated Signature-Input component list")
	}
	compList := strings.Fields(rest[1:closeIdx])
	comps := make([]string, 0, len(compList))
	for _, item := range compList {
		if len(item) < 3 || item[0] != '"' || item[len(item)-1] != '"' {
			return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid covered component token")
		}
		comp := item[1 : len(item)-1]
		if !isValidCoveredComponent(comp) {
			return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid covered component identifier")
		}
		comps = append(comps, comp)
	}

	trailing := strings.TrimSpace(rest[closeIdx+1:])
	if trailing != "" && !strings.HasPrefix(trailing, ";") {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "expected ';' before Signature-Input parameters")
	}
	parts, err := splitSigParams(trailing)
	if err != nil {
		return nil, err
	}
	out := &parsedSigInput{label: label, rawParams: rest, components: comps}
	seenParams := make(map[string]bool, 5)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid Signature-Input parameter")
		}
		k := strings.TrimSpace(kv[0])
		if seenParams[k] {
			return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, fmt.Sprintf("duplicate Signature-Input parameter %q", k))
		}
		seenParams[k] = true
		v, err := unquoteSigParam(strings.TrimSpace(kv[1]))
		if err != nil {
			return nil, err
		}
		switch k {
		case "created":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid created timestamp")
			}
			out.created = n
		case "expires":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid expires timestamp")
			}
			out.expires = n
		case "keyid":
			out.keyID = v
		case "alg":
			out.alg = v
		case "tag":
			out.tag = v
		default:
			return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, fmt.Sprintf("unsupported Signature-Input parameter %q", k))
		}
	}
	if out.created == 0 || out.expires == 0 || out.keyID == "" || out.alg == "" {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "missing required RFC 9421 signature metadata")
	}
	return out, nil
}

func isValidCoveredComponent(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '@' {
		switch s {
		case "@method", "@authority", "@target-uri", "@scheme", "@path", "@query", "@request-target":
			return true
		default:
			return false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '*' ||
			c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '+' || c == '^' || c == '`' || c == '|' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}

func isValidSigLabel(s string) bool {
	if s == "" {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || c0 == '*') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '*' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func splitSigParams(s string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if inQuote && ch == '\\' {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			cur.WriteByte(ch)
			continue
		}
		if ch == ';' && !inQuote {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if inQuote || escaped {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "unterminated quote in Signature-Input parameter")
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts, nil
}

func unquoteSigParam(s string) (string, error) {
	if len(s) == 0 || s[0] != '"' {
		return s, nil
	}
	if len(s) < 2 || s[len(s)-1] != '"' {
		return "", errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "unterminated quoted Signature-Input parameter")
	}
	var b strings.Builder
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '\\' {
			if i+1 >= len(s)-1 {
				return "", errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid escape in Signature-Input parameter")
			}
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}

func parseSignatureValue(hdr, expectedLabel string) ([]byte, error) {
	eq := strings.IndexByte(hdr, '=')
	if eq <= 0 {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "malformed Signature header")
	}
	label := strings.TrimSpace(hdr[:eq])
	if label != expectedLabel {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "Signature label mismatch")
	}
	val := strings.TrimSpace(hdr[eq+1:])
	if len(val) < 3 || val[0] != ':' || val[len(val)-1] != ':' {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "Signature must be byte sequence delimited by ':'")
	}
	b, err := base64.StdEncoding.DecodeString(val[1 : len(val)-1])
	if err != nil {
		return nil, errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid base64 Signature payload")
	}
	return b, nil
}

func buildSignatureBase(psi *parsedSigInput, in VerifyInput) (string, error) {
	var b strings.Builder
	for _, c := range psi.components {
		var val string
		switch c {
		case "@method":
			val = in.Method
		case "@authority":
			val = strings.ToLower(in.Authority)
		case "@target-uri":
			val = in.TargetURI
		case "content-type":
			if len(in.Headers.Values("Content-Type")) > 1 {
				return "", errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "duplicate content-type header rejected")
			}
			val = in.Headers.Get("Content-Type")
			if val == "" {
				val = in.ContentType
			}
		default:
			vals := in.Headers.Values(c)
			if len(vals) > 1 {
				return "", errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, fmt.Sprintf("duplicate covered header %q rejected", c))
			}
			if len(vals) == 1 {
				val = vals[0]
			}
		}
		if val == "" {
			return "", errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, fmt.Sprintf("missing covered component value for %q", c))
		}
		b.WriteString(`"`)
		b.WriteString(c)
		b.WriteString(`": `)
		b.WriteString(val)
		b.WriteByte('\n')
	}
	b.WriteString(`"@signature-params": `)
	b.WriteString(psi.rawParams)
	return b.String(), nil
}

func verifyCryptographicSig(alg string, km *authentication.KeyMaterial, base, sig []byte) error {
	switch strings.ToLower(alg) {
	case "ml-dsa-65":
		if !elcrypto.MLDSA65Verify(km.MLDSA65Pub, base, sig) {
			return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid ML-DSA-65 HTTP message signature")
		}
		return nil
	case "ml-dsa-87":
		if !elcrypto.MLDSA87Verify(km.MLDSA87Pub, base, sig) {
			return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid ML-DSA-87 HTTP message signature")
		}
		return nil
	case "hmac-sha512":
		if len(km.HMACSecret) == 0 {
			return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "missing HMAC-SHA512 verification key")
		}
		mac := hmac.New(sha512.New, km.HMACSecret)
		_, _ = mac.Write(base)
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "invalid HMAC-SHA512 HTTP message signature")
		}
		return nil
	default:
		return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "unsupported or non-post-quantum RFC 9421 signature algorithm")
	}
}
