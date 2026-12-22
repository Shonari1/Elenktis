package crypto

const (
	mldsaN       = 256
	mldsaQ       = int32(8380417)
	mldsaQHalf   = int32(4190208) // (q - 1) / 2
	mldsaRoot    = 1753
	mldsaF       = int64(8347681) // 256^-1 mod q
	mldsaD       = 13
	mldsaT0Bias  = int32(1 << (mldsaD - 1)) // 4096
	mldsaGamma1  = int32(1 << 19)           // 524288 for ML-DSA-65 and ML-DSA-87
	mldsaGamma2  = int32((mldsaQ - 1) / 32) // 261888 for ML-DSA-65 and ML-DSA-87
	mldsaAlpha   = int32(2 * mldsaGamma2)   // 523776
	mldsaSeedLen = 32
	mldsaTRBytes = 64
	mldsaCRH     = 64
)

type mldsaParams struct {
	name        string
	k           int
	l           int
	eta         int32
	tau         int
	beta        int32
	omega       int
	cTildeBytes int
	etaPolyLen  int
	pkLen       int
	skLen       int
	sigLen      int
}

var (
	paramsMLDSA65 = mldsaParams{
		name:        "ml-dsa-65",
		k:           6,
		l:           5,
		eta:         4,
		tau:         49,
		beta:        49 * 4,
		omega:       55,
		cTildeBytes: 48,
		etaPolyLen:  128,
		pkLen:       32 + 6*320,                    // 1952
		skLen:       32 + 32 + 64 + 11*128 + 6*416, // 4032
		sigLen:      48 + 5*640 + 55 + 6,           // 3309
	}
	paramsMLDSA87 = mldsaParams{
		name:        "ml-dsa-87",
		k:           8,
		l:           7,
		eta:         2,
		tau:         60,
		beta:        60 * 2,
		omega:       75,
		cTildeBytes: 64,
		etaPolyLen:  96,
		pkLen:       32 + 8*320,                   // 2592
		skLen:       32 + 32 + 64 + 15*96 + 8*416, // 4896
		sigLen:      64 + 7*640 + 75 + 8,          // 4627
	}
)

var mldsaZetas [mldsaN]int32

func init() {
	var pows [mldsaN]int64
	pows[0] = 1
	for i := 1; i < mldsaN; i++ {
		pows[i] = (pows[i-1] * mldsaRoot) % int64(mldsaQ)
	}
	for i := 0; i < mldsaN; i++ {
		brv := 0
		x := i
		for b := 0; b < 8; b++ {
			brv = (brv << 1) | (x & 1)
			x >>= 1
		}
		mldsaZetas[i] = int32(pows[brv])
	}
}

func modQ64(v int64) int32 {
	r := v % int64(mldsaQ)
	if r < 0 {
		r += int64(mldsaQ)
	}
	return int32(r)
}

func centerQ(v int32) int32 {
	r := modQ64(int64(v))
	if r > mldsaQHalf {
		r -= mldsaQ
	}
	return r
}

func polyCenter(p *[mldsaN]int32) {
	for i := 0; i < mldsaN; i++ {
		p[i] = centerQ(p[i])
	}
}

func polyChknormCentered(p []int32, bound int32) bool {
	var bad int32
	for i := 0; i < mldsaN; i++ {
		v := p[i]
		mask := v >> 31
		absV := (v ^ mask) - mask
		bad |= (bound - 1 - absV) >> 31
	}
	return bad != 0
}

func power2RoundCoeff(v int32) (int32, int32) {
	r := modQ64(int64(v))
	r1 := (r + 4095) >> mldsaD
	r0 := r - (r1 << mldsaD)
	return r1, r0
}

func decomposeCoeff(v int32) (int32, int32) {
	r := modQ64(int64(v))
	r0 := r % mldsaAlpha
	if r0 > mldsaGamma2 {
		r0 -= mldsaAlpha
	}
	if r-r0 == mldsaQ-1 {
		return 0, r0 - 1
	}
	return (r - r0) / mldsaAlpha, r0
}

func useHintCoeff(h byte, v int32) int32 {
	r1, r0 := decomposeCoeff(v)
	if h == 0 {
		return r1
	}
	if r0 > 0 {
		return (r1 + 1) & 15
	}
	return (r1 - 1) & 15
}
