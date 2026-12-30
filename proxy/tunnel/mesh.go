package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"time"

	elcrypto "elenktis/stdlib/crypto"
)

// MeshSession encrypts userspace overlay frames using ML-KEM-768 derived
// directional AES-256-GCM keys with a 64-bit sliding anti-replay window and epoch rotation.
type MeshSession struct {
	mu          sync.Mutex
	peerID      string
	epoch       uint32
	isInitiator bool
	txAEAD      cipher.AEAD
	rxAEAD      cipher.AEAD
	txSeq       uint64
	rxMaxSeq    uint64
	rxWindow    uint64
	rotatedAt   time.Time
	rotateAfter time.Duration
}

// MeshPeer summarizes a connected overlay peer for inspection views.
type MeshPeer struct {
	PeerID    string    `json:"peer_id"`
	Epoch     uint32    `json:"epoch"`
	TXFrames  uint64    `json:"tx_frames"`
	RXHighSeq uint64    `json:"rx_high_seq"`
	RotatedAt time.Time `json:"rotated_at"`
}

func deriveDirectionalAEADs(sharedSecret []byte, isInitiator bool) (txAEAD, rxAEAD cipher.AEAD, err error) {
	i2rInput := make([]byte, 0, len("elenktis-mesh-v1:i2r:")+len(sharedSecret))
	i2rInput = append(i2rInput, "elenktis-mesh-v1:i2r:"...)
	i2rInput = append(i2rInput, sharedSecret...)
	i2rKey := elcrypto.SHA512(i2rInput)[:32]

	r2iInput := make([]byte, 0, len("elenktis-mesh-v1:r2i:")+len(sharedSecret))
	r2iInput = append(r2iInput, "elenktis-mesh-v1:r2i:"...)
	r2iInput = append(r2iInput, sharedSecret...)
	r2iKey := elcrypto.SHA512(r2iInput)[:32]

	i2rBlk, err := aes.NewCipher(i2rKey)
	if err != nil {
		return nil, nil, err
	}
	i2rAEAD, err := cipher.NewGCM(i2rBlk)
	if err != nil {
		return nil, nil, err
	}
	r2iBlk, err := aes.NewCipher(r2iKey)
	if err != nil {
		return nil, nil, err
	}
	r2iAEAD, err := cipher.NewGCM(r2iBlk)
	if err != nil {
		return nil, nil, err
	}
	if isInitiator {
		return i2rAEAD, r2iAEAD, nil
	}
	return r2iAEAD, i2rAEAD, nil
}

// NewDirectionalMeshSession derives separate initiator→responder and responder→initiator
// AES-256-GCM keys from an ML-KEM-768 shared secret so bidirectional traffic never reuses (key, nonce).
func NewDirectionalMeshSession(peerID string, epoch uint32, sharedSecret []byte, isInitiator bool, rotateAfter time.Duration) (*MeshSession, error) {
	if len(sharedSecret) < 32 {
		return nil, fmt.Errorf("shared secret must be at least 32 bytes")
	}
	if rotateAfter <= 0 {
		rotateAfter = 15 * time.Minute
	}
	txAEAD, rxAEAD, err := deriveDirectionalAEADs(sharedSecret, isInitiator)
	if err != nil {
		return nil, err
	}
	return &MeshSession{
		peerID:      peerID,
		epoch:       epoch,
		isInitiator: isInitiator,
		txAEAD:      txAEAD,
		rxAEAD:      rxAEAD,
		rotatedAt:   time.Now().UTC(),
		rotateAfter: rotateAfter,
	}, nil
}

// NewMeshSession derives an initiator-role AES-256-GCM session from an ML-KEM-768 shared secret.
// Callers establishing bidirectional peers must use HandshakeInitiator/HandshakeResponder or
// NewDirectionalMeshSession with opposite isInitiator roles so keys are never shared in both directions.
func NewMeshSession(peerID string, epoch uint32, sharedSecret []byte, rotateAfter time.Duration) (*MeshSession, error) {
	return NewDirectionalMeshSession(peerID, epoch, sharedSecret, true, rotateAfter)
}

// HandshakeInitiator creates an ML-KEM-768 ciphertext and initiator-role MeshSession for the peer's public key.
func HandshakeInitiator(peerID string, peerEncapKey []byte, epoch uint32) (ciphertext []byte, sess *MeshSession, err error) {
	shared, ct, err := elcrypto.MLKEM768Encapsulate(peerEncapKey)
	if err != nil {
		return nil, nil, err
	}
	sess, err = NewDirectionalMeshSession(peerID, epoch, shared, true, 15*time.Minute)
	return ct, sess, err
}

// HandshakeResponder decapsulates an ML-KEM-768 ciphertext into a matching responder-role MeshSession.
func HandshakeResponder(peerID string, decapSeed, ciphertext []byte, epoch uint32) (*MeshSession, error) {
	shared, err := elcrypto.MLKEM768Decapsulate(decapSeed, ciphertext)
	if err != nil {
		return nil, err
	}
	return NewDirectionalMeshSession(peerID, epoch, shared, false, 15*time.Minute)
}

// NeedsRotation reports whether the session key has reached its rotation interval.
func (s *MeshSession) NeedsRotation(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return now.Sub(s.rotatedAt) >= s.rotateAfter
}

// Rotate swaps in a new ML-KEM-768 derived directional session key pair and resets frame counters safely.
// The new epoch must be strictly greater than the current epoch to prevent AES-GCM nonce reuse.
func (s *MeshSession) Rotate(epoch uint32, sharedSecret []byte) error {
	s.mu.Lock()
	curEpoch := s.epoch
	isInit := s.isInitiator
	s.mu.Unlock()
	if epoch <= curEpoch {
		return fmt.Errorf("mesh rotation epoch %d must exceed current epoch %d", epoch, curEpoch)
	}
	next, err := NewDirectionalMeshSession(s.peerID, epoch, sharedSecret, isInit, s.rotateAfter)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch <= s.epoch {
		return fmt.Errorf("mesh rotation epoch %d must exceed current epoch %d", epoch, s.epoch)
	}
	s.epoch = next.epoch
	s.txAEAD = next.txAEAD
	s.rxAEAD = next.rxAEAD
	s.txSeq = 0
	s.rxMaxSeq = 0
	s.rxWindow = 0
	s.rotatedAt = next.rotatedAt
	return nil
}

// SealChecked encrypts a payload frame as [epoch:4][seq:8][ciphertext+tag], returning an error if txSeq is exhausted.
func (s *MeshSession) SealChecked(payload []byte) ([]byte, error) {
	s.mu.Lock()
	if s.txSeq == math.MaxUint64 {
		s.mu.Unlock()
		return nil, fmt.Errorf("mesh session tx sequence exhausted; key rotation required")
	}
	s.txSeq++
	seq := s.txSeq
	epoch := s.epoch
	aead := s.txAEAD
	s.mu.Unlock()

	var hdr [12]byte
	binary.BigEndian.PutUint32(hdr[:4], epoch)
	binary.BigEndian.PutUint64(hdr[4:], seq)
	return aead.Seal(hdr[:], hdr[:], payload, hdr[:]), nil
}

// Seal encrypts a payload frame as [epoch:4][seq:8][ciphertext+tag].
// Panics instead of wrapping txSeq if the 64-bit sequence counter is exhausted.
func (s *MeshSession) Seal(payload []byte) []byte {
	frame, err := s.SealChecked(payload)
	if err != nil {
		panic(err)
	}
	return frame
}

// Open authenticates, decrypts, and replay-checks a sealed overlay frame.
// Authentication runs strictly before updating the anti-replay window so spoofed
// frames cannot advance rxMaxSeq and poison the session.
func (s *MeshSession) Open(frame []byte) ([]byte, error) {
	if len(frame) < 12+16 {
		return nil, fmt.Errorf("mesh frame too short")
	}
	epoch := binary.BigEndian.Uint32(frame[:4])
	seq := binary.BigEndian.Uint64(frame[4:12])
	if seq == 0 {
		return nil, fmt.Errorf("invalid zero sequence number")
	}

	s.mu.Lock()
	if epoch != s.epoch {
		s.mu.Unlock()
		return nil, fmt.Errorf("mesh epoch mismatch: got %d want %d", epoch, s.epoch)
	}
	aead := s.rxAEAD
	s.mu.Unlock()

	plain, err := aead.Open(nil, frame[:12], frame[12:], frame[:12])
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if epoch != s.epoch {
		s.mu.Unlock()
		return nil, fmt.Errorf("mesh epoch rotated during frame verification")
	}
	if !s.acceptSeqLocked(seq) {
		s.mu.Unlock()
		return nil, fmt.Errorf("replayed or stale mesh frame seq=%d", seq)
	}
	s.mu.Unlock()

	return plain, nil
}

// acceptSeqLocked enforces a 64-frame sliding anti-replay window.
func (s *MeshSession) acceptSeqLocked(seq uint64) bool {
	if seq > s.rxMaxSeq {
		shift := seq - s.rxMaxSeq
		if shift >= 64 {
			s.rxWindow = 1
		} else {
			s.rxWindow = (s.rxWindow << shift) | 1
		}
		s.rxMaxSeq = seq
		return true
	}
	diff := s.rxMaxSeq - seq
	if diff >= 64 {
		return false
	}
	bit := uint64(1) << diff
	if s.rxWindow&bit != 0 {
		return false
	}
	s.rxWindow |= bit
	return true
}

// PeerTable tracks active post-quantum overlay mesh sessions.
type PeerTable struct {
	mu    sync.RWMutex
	peers map[string]*MeshSession
}

// NewPeerTable constructs an empty overlay peer table.
func NewPeerTable() *PeerTable {
	return &PeerTable{peers: make(map[string]*MeshSession)}
}

// Put registers or replaces a peer session.
func (pt *PeerTable) Put(peerID string, sess *MeshSession) {
	pt.mu.Lock()
	pt.peers[peerID] = sess
	pt.mu.Unlock()
}

// Get retrieves an active peer session.
func (pt *PeerTable) Get(peerID string) (*MeshSession, bool) {
	pt.mu.RLock()
	s, ok := pt.peers[peerID]
	pt.mu.RUnlock()
	return s, ok
}

// Snapshot returns inspection summaries of all active overlay peers.
func (pt *PeerTable) Snapshot() []MeshPeer {
	if pt == nil {
		return nil
	}
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	out := make([]MeshPeer, 0, len(pt.peers))
	for id, s := range pt.peers {
		s.mu.Lock()
		out = append(out, MeshPeer{
			PeerID:    id,
			Epoch:     s.epoch,
			TXFrames:  s.txSeq,
			RXHighSeq: s.rxMaxSeq,
			RotatedAt: s.rotatedAt,
		})
		s.mu.Unlock()
	}
	return out
}
