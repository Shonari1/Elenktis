package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
)

const (
	MLDSA65PublicKeySize  = 1952
	MLDSA65PrivateKeySize = 4032
	MLDSA65SignatureSize  = 3309

	MLDSA87PublicKeySize  = 2592
	MLDSA87PrivateKeySize = 4896
	MLDSA87SignatureSize  = 4627
)

func mldsaKeygenFromSeed(p mldsaParams, seed []byte) ([]byte, []byte, error) {
	if len(seed) != mldsaSeedLen {
		return nil, nil, fmt.Errorf("%s seed must be %d bytes, got %d", p.name, mldsaSeedLen, len(seed))
	}
	var seedExt [34]byte
	copy(seedExt[:32], seed)
	seedExt[32] = byte(p.k)
	seedExt[33] = byte(p.l)
	defer func() { seedExt = [34]byte{} }()

	var expanded [128]byte
	shake256Multi(expanded[:], seedExt[:])
	defer func() { expanded = [128]byte{} }()

	rho := expanded[:32]
	rhoPrime := expanded[32:96]
	keyK := expanded[96:128]

	s1 := make([]int32, p.l*mldsaN)
	s2 := make([]int32, p.k*mldsaN)
	s1Hat := make([]int32, p.l*mldsaN)
	for i := 0; i < p.l; i++ {
		expandEta(rhoPrime, i, p.eta, s1[i*mldsaN:(i+1)*mldsaN])
	}
	for i := 0; i < p.k; i++ {
		expandEta(rhoPrime, p.l+i, p.eta, s2[i*mldsaN:(i+1)*mldsaN])
	}
	copy(s1Hat, s1)
	for i := 0; i < p.l; i++ {
		nttForward(s1Hat[i*mldsaN : (i+1)*mldsaN])
	}

	pk := make([]byte, p.pkLen)
	sk := make([]byte, p.skLen)
	copy(pk[:32], rho)
	copy(sk[:32], rho)
	copy(sk[32:64], keyK)

	skOff := 64 + mldsaTRBytes
	for i := 0; i < p.l; i++ {
		packEta(sk[skOff:skOff+p.etaPolyLen], s1[i*mldsaN:(i+1)*mldsaN], p.eta)
		skOff += p.etaPolyLen
	}
	for i := 0; i < p.k; i++ {
		packEta(sk[skOff:skOff+p.etaPolyLen], s2[i*mldsaN:(i+1)*mldsaN], p.eta)
		skOff += p.etaPolyLen
	}

	aPoly := make([]int32, mldsaN)
	tPoly := make([]int32, mldsaN)
	t1 := make([]int32, mldsaN)
	t0 := make([]int32, mldsaN)
	var acc [mldsaN]int64

	pkOff := 32
	for i := 0; i < p.k; i++ {
		acc = [mldsaN]int64{}
		for j := 0; j < p.l; j++ {
			expandPolyA(rho, j, i, aPoly)
			sOff := j * mldsaN
			for c := 0; c < mldsaN; c++ {
				acc[c] += int64(aPoly[c]) * int64(s1Hat[sOff+c])
			}
		}
		for c := 0; c < mldsaN; c++ {
			tPoly[c] = modQ64(acc[c])
		}
		nttInverse(tPoly)
		s2Off := i * mldsaN
		for c := 0; c < mldsaN; c++ {
			t1[c], t0[c] = power2RoundCoeff(tPoly[c] + s2[s2Off+c])
		}
		packT1(pk[pkOff:pkOff+320], t1)
		packT0(sk[skOff:skOff+416], t0)
		pkOff += 320
		skOff += 416
	}
	shake256Multi(sk[64:64+mldsaTRBytes], pk)
	return pk, sk, nil
}

func mldsaSign(p mldsaParams, sk, msg, rnd []byte) ([]byte, error) {
	if len(sk) != p.skLen {
		return nil, fmt.Errorf("%s private key must be %d bytes, got %d", p.name, p.skLen, len(sk))
	}
	if len(rnd) != mldsaSeedLen {
		return nil, fmt.Errorf("%s signing randomness must be %d bytes", p.name, mldsaSeedLen)
	}

	s1Hat := make([]int32, p.l*mldsaN)
	s2Hat := make([]int32, p.k*mldsaN)
	t0Hat := make([]int32, p.k*mldsaN)
	off := 64 + mldsaTRBytes
	for i := 0; i < p.l; i++ {
		if err := unpackEta(s1Hat[i*mldsaN:(i+1)*mldsaN], sk[off:off+p.etaPolyLen], p.eta); err != nil {
			return nil, err
		}
		nttForward(s1Hat[i*mldsaN : (i+1)*mldsaN])
		off += p.etaPolyLen
	}
	for i := 0; i < p.k; i++ {
		if err := unpackEta(s2Hat[i*mldsaN:(i+1)*mldsaN], sk[off:off+p.etaPolyLen], p.eta); err != nil {
			return nil, err
		}
		nttForward(s2Hat[i*mldsaN : (i+1)*mldsaN])
		off += p.etaPolyLen
	}
	for i := 0; i < p.k; i++ {
		unpackT0(t0Hat[i*mldsaN:(i+1)*mldsaN], sk[off:off+416])
		nttForward(t0Hat[i*mldsaN : (i+1)*mldsaN])
		off += 416
	}

	rho := sk[:32]
	keyK := sk[32:64]
	tr := sk[64 : 64+mldsaTRBytes]

	matA := make([]int32, p.k*p.l*mldsaN)
	for i := 0; i < p.k; i++ {
		for j := 0; j < p.l; j++ {
			base := (i*p.l + j) * mldsaN
			expandPolyA(rho, j, i, matA[base:base+mldsaN])
		}
	}

	var mu [mldsaCRH]byte
	var rhoPrime [mldsaCRH]byte
	shake256Multi(mu[:], tr, []byte{0x00, 0x00}, msg)
	shake256Multi(rhoPrime[:], keyK, rnd, mu[:])

	y := make([]int32, p.l*mldsaN)
	zNTT := make([]int32, p.l*mldsaN)
	w := make([]int32, p.k*mldsaN)
	w1 := make([]byte, p.k*mldsaN)
	cTildeIn := make([]byte, mldsaCRH+p.k*128)
	copy(cTildeIn[:mldsaCRH], mu[:])
	cTilde := make([]byte, p.cTildeBytes)
	var cHat [mldsaN]int32
	var tmp [mldsaN]int32
	zOut := make([]int32, p.l*mldsaN)
	r0All := make([]int32, p.k*mldsaN)
	hintBuf := make([]byte, p.omega+p.k)

mainLoop:
	for kappa := 0; ; {
		for i := 0; i < p.l; i++ {
			expandMaskPoly(rhoPrime[:], kappa, y[i*mldsaN:(i+1)*mldsaN])
			kappa++
		}
		copy(zNTT, y)
		for i := 0; i < p.l; i++ {
			nttForward(zNTT[i*mldsaN : (i+1)*mldsaN])
		}
		for i := 0; i < p.k; i++ {
			wOff := i * mldsaN
			matRowMul(w[wOff:wOff+mldsaN], matA[i*p.l*mldsaN:(i+1)*p.l*mldsaN], p.l, zNTT)
			nttInverse(w[wOff : wOff+mldsaN])
			w1PackOff := mldsaCRH + i*128
			for c := 0; c < mldsaN; c += 2 {
				h0, _ := decomposeCoeff(w[wOff+c])
				h1, _ := decomposeCoeff(w[wOff+c+1])
				w1[wOff+c] = byte(h0)
				w1[wOff+c+1] = byte(h1)
				cTildeIn[w1PackOff+c/2] = byte(h0 | (h1 << 4))
			}
		}

		shake256Multi(cTilde, cTildeIn)
		sampleInBall(cTilde, p.tau, &cHat)
		nttForward(cHat[:])

		for i := 0; i < p.l; i++ {
			zOff := i * mldsaN
			mulNTTInto(&tmp, s1Hat[zOff:zOff+mldsaN], cHat[:])
			nttInverse(tmp[:])
			polyCenter(&tmp)
			for c := 0; c < mldsaN; c++ {
				zOut[zOff+c] = tmp[c] + y[zOff+c]
			}
			if polyChknormCentered(zOut[zOff:zOff+mldsaN], mldsaGamma1-p.beta) {
				continue mainLoop
			}
		}

		for i := 0; i < p.k; i++ {
			rOff := i * mldsaN
			mulNTTInto(&tmp, s2Hat[rOff:rOff+mldsaN], cHat[:])
			nttInverse(tmp[:])
			polyCenter(&tmp)
			for c := 0; c < mldsaN; c++ {
				_, r0All[rOff+c] = decomposeCoeff(w[rOff+c] - tmp[c])
			}
			if polyChknormCentered(r0All[rOff:rOff+mldsaN], mldsaGamma2-p.beta) {
				continue mainLoop
			}
		}

		cnt := 0
		clear(hintBuf)
		for i := 0; i < p.k; i++ {
			hOff := i * mldsaN
			mulNTTInto(&tmp, t0Hat[hOff:hOff+mldsaN], cHat[:])
			nttInverse(tmp[:])
			polyCenter(&tmp)
			if polyChknormCentered(tmp[:], mldsaGamma2) {
				continue mainLoop
			}
			for c := 0; c < mldsaN; c++ {
				zSigned := r0All[hOff+c] + tmp[c]
				if zSigned > mldsaGamma2 || zSigned < -mldsaGamma2 || (zSigned == -mldsaGamma2 && w1[hOff+c] != 0) {
					if cnt >= p.omega {
						continue mainLoop
					}
					hintBuf[cnt] = byte(c)
					cnt++
				}
			}
			hintBuf[p.omega+i] = byte(cnt)
		}

		sig := make([]byte, p.sigLen)
		copy(sig[:p.cTildeBytes], cTilde)
		sigOff := p.cTildeBytes
		for i := 0; i < p.l; i++ {
			packZ20(sig[sigOff:sigOff+640], zOut[i*mldsaN:(i+1)*mldsaN])
			sigOff += 640
		}
		copy(sig[sigOff:], hintBuf)
		return sig, nil
	}
}

func mldsaVerify(p mldsaParams, pub, msg, sig []byte) bool {
	if len(pub) != p.pkLen || len(sig) != p.sigLen {
		return false
	}
	cTilde := sig[:p.cTildeBytes]
	hintOff := p.cTildeBytes + p.l*640

	prevK := 0
	for i := 0; i < p.k; i++ {
		ki := int(sig[hintOff+p.omega+i])
		if ki < prevK || ki > p.omega {
			return false
		}
		for j := prevK + 1; j < ki; j++ {
			if sig[hintOff+j] <= sig[hintOff+j-1] {
				return false
			}
		}
		prevK = ki
	}
	for j := prevK; j < p.omega; j++ {
		if sig[hintOff+j] != 0 {
			return false
		}
	}

	z := make([]int32, p.l*mldsaN)
	for i := 0; i < p.l; i++ {
		off := p.cTildeBytes + i*640
		unpackZ20(z[i*mldsaN:(i+1)*mldsaN], sig[off:off+640])
		if polyChknormCentered(z[i*mldsaN:(i+1)*mldsaN], mldsaGamma1-p.beta) {
			return false
		}
		nttForward(z[i*mldsaN : (i+1)*mldsaN])
	}

	var tr, mu [mldsaTRBytes]byte
	shake256Multi(tr[:], pub)
	shake256Multi(mu[:], tr[:], []byte{0x00, 0x00}, msg)

	var cHat [mldsaN]int32
	sampleInBall(cTilde, p.tau, &cHat)
	nttForward(cHat[:])

	c2In := make([]byte, mldsaCRH+p.k*128)
	copy(c2In[:mldsaCRH], mu[:])
	rho := pub[:32]
	aPoly := make([]int32, mldsaN)
	t1Poly := make([]int32, mldsaN)
	wApprox := make([]int32, mldsaN)
	var hRow [mldsaN]byte
	var acc [mldsaN]int64

	hStart := 0
	for i := 0; i < p.k; i++ {
		unpackT1(t1Poly, pub[32+i*320:32+(i+1)*320])
		for c := 0; c < mldsaN; c++ {
			t1Poly[c] <<= mldsaD
		}
		nttForward(t1Poly)

		acc = [mldsaN]int64{}
		for j := 0; j < p.l; j++ {
			expandPolyA(rho, j, i, aPoly)
			zOff := j * mldsaN
			for c := 0; c < mldsaN; c++ {
				acc[c] += int64(aPoly[c]) * int64(z[zOff+c])
			}
		}
		for c := 0; c < mldsaN; c++ {
			ct := int64(t1Poly[c]) * int64(cHat[c])
			wApprox[c] = modQ64(acc[c] - ct)
		}
		nttInverse(wApprox)

		hEnd := int(sig[hintOff+p.omega+i])
		for j := hStart; j < hEnd; j++ {
			hRow[sig[hintOff+j]] = 1
		}
		w1PackOff := mldsaCRH + i*128
		for c := 0; c < mldsaN; c += 2 {
			u0 := useHintCoeff(hRow[c], wApprox[c])
			u1 := useHintCoeff(hRow[c+1], wApprox[c+1])
			c2In[w1PackOff+c/2] = byte(u0 | (u1 << 4))
		}
		for j := hStart; j < hEnd; j++ {
			hRow[sig[hintOff+j]] = 0
		}
		hStart = hEnd
	}

	c2 := make([]byte, p.cTildeBytes)
	shake256Multi(c2, c2In)
	return subtle.ConstantTimeCompare(cTilde, c2) == 1
}

// MLDSA65GenerateKey generates a fresh FIPS 204 ML-DSA-65 public and private key pair.
func MLDSA65GenerateKey() ([]byte, []byte, error) {
	var seed [mldsaSeedLen]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, fmt.Errorf("ML-DSA-65 keygen entropy failed: %w", err)
	}
	defer func() { seed = [mldsaSeedLen]byte{} }()
	return mldsaKeygenFromSeed(paramsMLDSA65, seed[:])
}

// MLDSA87GenerateKey generates a fresh FIPS 204 ML-DSA-87 public and private key pair.
func MLDSA87GenerateKey() ([]byte, []byte, error) {
	var seed [mldsaSeedLen]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, fmt.Errorf("ML-DSA-87 keygen entropy failed: %w", err)
	}
	defer func() { seed = [mldsaSeedLen]byte{} }()
	return mldsaKeygenFromSeed(paramsMLDSA87, seed[:])
}

// MLDSA65GenerateKeyFromSeed derives a deterministic ML-DSA-65 key pair from a 32-byte seed.
func MLDSA65GenerateKeyFromSeed(seed []byte) ([]byte, []byte, error) {
	return mldsaKeygenFromSeed(paramsMLDSA65, seed)
}

// MLDSA65Sign signs msg with a FIPS 204 ML-DSA-65 private key using hedged randomness.
func MLDSA65Sign(priv, msg []byte) ([]byte, error) {
	var rnd [mldsaSeedLen]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("ML-DSA-65 sign entropy failed: %w", err)
	}
	defer func() { rnd = [mldsaSeedLen]byte{} }()
	return mldsaSign(paramsMLDSA65, priv, msg, rnd[:])
}

// MLDSA87Sign signs msg with a FIPS 204 ML-DSA-87 private key using hedged randomness.
func MLDSA87Sign(priv, msg []byte) ([]byte, error) {
	var rnd [mldsaSeedLen]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("ML-DSA-87 sign entropy failed: %w", err)
	}
	defer func() { rnd = [mldsaSeedLen]byte{} }()
	return mldsaSign(paramsMLDSA87, priv, msg, rnd[:])
}

// MLDSA65Verify verifies a FIPS 204 ML-DSA-65 signature in constant time.
func MLDSA65Verify(pub, msg, sig []byte) bool {
	return mldsaVerify(paramsMLDSA65, pub, msg, sig)
}

// MLDSA87Verify verifies a FIPS 204 ML-DSA-87 signature in constant time.
func MLDSA87Verify(pub, msg, sig []byte) bool {
	return mldsaVerify(paramsMLDSA87, pub, msg, sig)
}

// MLDSAVerify dispatches pure ML-DSA verification for supported FIPS 204 parameter sets.
func MLDSAVerify(alg string, pub, msg, sig []byte) bool {
	switch alg {
	case "ml-dsa-65", "MLDSA65":
		return MLDSA65Verify(pub, msg, sig)
	case "ml-dsa-87", "MLDSA87":
		return MLDSA87Verify(pub, msg, sig)
	default:
		return false
	}
}
