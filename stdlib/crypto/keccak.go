package crypto

import "math/bits"

var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x0000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var keccakRot = [25]int{
	0, 1, 62, 28, 27,
	36, 44, 6, 55, 20,
	3, 10, 43, 25, 39,
	41, 45, 15, 21, 8,
	18, 2, 61, 56, 14,
}

func keccakF1600(st *[25]uint64) {
	var b [25]uint64
	var c, d [5]uint64
	for r := 0; r < 24; r++ {
		for x := 0; x < 5; x++ {
			c[x] = st[x] ^ st[x+5] ^ st[x+10] ^ st[x+15] ^ st[x+20]
		}
		for x := 0; x < 5; x++ {
			d[x] = c[(x+4)%5] ^ bits.RotateLeft64(c[(x+1)%5], 1)
		}
		for y := 0; y < 5; y++ {
			for x := 0; x < 5; x++ {
				st[x+5*y] ^= d[x]
			}
		}
		for y := 0; y < 5; y++ {
			for x := 0; x < 5; x++ {
				idx := x + 5*y
				b[y+5*((2*x+3*y)%5)] = bits.RotateLeft64(st[idx], keccakRot[idx])
			}
		}
		for y := 0; y < 5; y++ {
			row := 5 * y
			for x := 0; x < 5; x++ {
				st[row+x] = b[row+x] ^ ((^b[row+(x+1)%5]) & b[row+(x+2)%5])
			}
		}
		st[0] ^= keccakRC[r]
	}
}

type keccakSponge struct {
	st        [25]uint64
	rate      int
	dsByte    byte
	pos       int
	squeezing bool
}

func newSHAKE128() *keccakSponge {
	return &keccakSponge{rate: 168, dsByte: 0x1f}
}

func newSHAKE256() *keccakSponge {
	return &keccakSponge{rate: 136, dsByte: 0x1f}
}

func newSHA3_256() *keccakSponge {
	return &keccakSponge{rate: 136, dsByte: 0x06}
}

func newSHA3_512() *keccakSponge {
	return &keccakSponge{rate: 72, dsByte: 0x06}
}

func (k *keccakSponge) reset(rate int, dsByte byte) {
	k.st = [25]uint64{}
	k.rate = rate
	k.dsByte = dsByte
	k.pos = 0
	k.squeezing = false
}

func (k *keccakSponge) xorByte(idx int, v byte) {
	k.st[idx>>3] ^= uint64(v) << uint((idx&7)*8)
}

func (k *keccakSponge) Write(p []byte) {
	if k.squeezing {
		return
	}
	for _, b := range p {
		k.xorByte(k.pos, b)
		k.pos++
		if k.pos == k.rate {
			keccakF1600(&k.st)
			k.pos = 0
		}
	}
}

func (k *keccakSponge) Read(out []byte) {
	if !k.squeezing {
		k.xorByte(k.pos, k.dsByte)
		k.xorByte(k.rate-1, 0x80)
		keccakF1600(&k.st)
		k.pos = 0
		k.squeezing = true
	}
	for i := range out {
		if k.pos == k.rate {
			keccakF1600(&k.st)
			k.pos = 0
		}
		out[i] = byte(k.st[k.pos>>3] >> uint((k.pos&7)*8))
		k.pos++
	}
}

func (k *keccakSponge) wipe() {
	k.st = [25]uint64{}
	k.pos = 0
	k.squeezing = false
}

func shake256Multi(out []byte, chunks ...[]byte) {
	sp := newSHAKE256()
	for _, c := range chunks {
		if len(c) > 0 {
			sp.Write(c)
		}
	}
	sp.Read(out)
	sp.wipe()
}
