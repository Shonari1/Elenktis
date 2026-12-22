package crypto

import "crypto/sha3"

type keccakSponge struct {
	shake *sha3.SHAKE
}

func newSHAKE128() *keccakSponge {
	return &keccakSponge{shake: sha3.NewSHAKE128()}
}

func newSHAKE256() *keccakSponge {
	return &keccakSponge{shake: sha3.NewSHAKE256()}
}

func (k *keccakSponge) Write(p []byte) {
	_, _ = k.shake.Write(p)
}

func (k *keccakSponge) Read(out []byte) {
	_, _ = k.shake.Read(out)
}

func (k *keccakSponge) wipe() {
	k.shake.Reset()
	k.shake = nil
}

func shake256Multi(out []byte, chunks ...[]byte) {
	sp := sha3.NewSHAKE256()
	for _, c := range chunks {
		if len(c) > 0 {
			_, _ = sp.Write(c)
		}
	}
	_, _ = sp.Read(out)
	sp.Reset()
}
