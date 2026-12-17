package crypto

func nttForward(w []int32) {
	k := 0
	for length := 128; length >= 1; length >>= 1 {
		for start := 0; start < mldsaN; start += 2 * length {
			k++
			zeta := int64(mldsaZetas[k])
			for j := start; j < start+length; j++ {
				t := modQ64(zeta * int64(w[j+length]))
				w[j+length] = modQ64(int64(w[j]) - int64(t))
				w[j] = modQ64(int64(w[j]) + int64(t))
			}
		}
	}
}

func nttInverse(w []int32) {
	k := 256
	for length := 1; length < mldsaN; length <<= 1 {
		for start := 0; start < mldsaN; start += 2 * length {
			k--
			zeta := -int64(mldsaZetas[k])
			for j := start; j < start+length; j++ {
				t := int64(w[j])
				uj := int64(w[j+length])
				w[j] = modQ64(t + uj)
				w[j+length] = modQ64(zeta * (t - uj))
			}
		}
	}
	for j := 0; j < mldsaN; j++ {
		w[j] = modQ64(mldsaF * int64(w[j]))
	}
}

func mulNTTInto(dst *[mldsaN]int32, a, b []int32) {
	for i := 0; i < mldsaN; i++ {
		dst[i] = modQ64(int64(a[i]) * int64(b[i]))
	}
}

func matRowMul(out []int32, aRow []int32, l int, vec []int32) {
	var acc [mldsaN]int64
	for j := 0; j < l; j++ {
		aOff := j * mldsaN
		vOff := j * mldsaN
		for c := 0; c < mldsaN; c++ {
			acc[c] += int64(aRow[aOff+c]) * int64(vec[vOff+c])
		}
	}
	for c := 0; c < mldsaN; c++ {
		out[c] = modQ64(acc[c])
	}
}

func expandPolyA(rho []byte, j, i int, out []int32) {
	sp := newSHAKE128()
	sp.Write(rho)
	sp.Write([]byte{byte(j), byte(i)})
	var block [168]byte
	cnt := 0
	for cnt < mldsaN {
		sp.Read(block[:])
		for p := 0; p < 168 && cnt < mldsaN; p += 3 {
			t := int32(block[p]) | (int32(block[p+1]) << 8) | (int32(block[p+2]) << 16)
			t &= 0x7fffff
			if t < mldsaQ {
				out[cnt] = t
				cnt++
			}
		}
	}
	sp.wipe()
}

func expandEta(rhoPrime []byte, nonce int, eta int32, out []int32) {
	sp := newSHAKE256()
	sp.Write(rhoPrime)
	sp.Write([]byte{byte(nonce & 0xff), byte((nonce >> 8) & 0xff)})
	var block [136]byte
	cnt := 0
	for cnt < mldsaN {
		sp.Read(block[:])
		for p := 0; p < 136 && cnt < mldsaN; p++ {
			b := block[p]
			t0 := int32(b & 0x0f)
			t1 := int32(b >> 4)
			if eta == 2 {
				if t0 < 15 {
					out[cnt] = 2 - (t0 % 5)
					cnt++
				}
				if t1 < 15 && cnt < mldsaN {
					out[cnt] = 2 - (t1 % 5)
					cnt++
				}
			} else {
				if t0 < 9 {
					out[cnt] = 4 - t0
					cnt++
				}
				if t1 < 9 && cnt < mldsaN {
					out[cnt] = 4 - t1
					cnt++
				}
			}
		}
	}
	sp.wipe()
}

func sampleInBall(cTilde []byte, tau int, out *[mldsaN]int32) {
	*out = [mldsaN]int32{}
	sp := newSHAKE256()
	sp.Write(cTilde)
	var block [136]byte
	sp.Read(block[:])
	signs := uint64(0)
	for i := 0; i < 8; i++ {
		signs |= uint64(block[i]) << uint(i*8)
	}
	pos := 8
	start := mldsaN - tau
	var b byte
	for i := start; i < mldsaN; i++ {
		for {
			if pos >= 136 {
				sp.Read(block[:])
				pos = 0
			}
			b = block[pos]
			pos++
			if int(b) <= i {
				break
			}
		}
		out[i] = out[b]
		bit := int32(signs & 1)
		signs >>= 1
		out[b] = 1 - (bit << 1)
	}
	sp.wipe()
}

func expandMaskPoly(rhoPrime []byte, kappa int, out []int32) {
	sp := newSHAKE256()
	sp.Write(rhoPrime)
	sp.Write([]byte{byte(kappa & 0xff), byte((kappa >> 8) & 0xff)})
	var buf [640]byte
	sp.Read(buf[:])
	sp.wipe()
	unpackZ20(out, buf[:])
}
