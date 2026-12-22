package tunnel

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"
	"time"

	elcrypto "elenktis/stdlib/crypto"
)

func TestEgressPolicy(t *testing.T) {
	pol, err := ParseEgressPolicy([]string{"10.0.0.0/24"}, []string{"*.internal.corp", "api.exact.local"}, []int{443, 8443})
	if err != nil {
		t.Fatalf("ParseEgressPolicy: %v", err)
	}
	if err := pol.Allow("10.0.0.42:443"); err != nil {
		t.Fatalf("expected CIDR allow: %v", err)
	}
	if err := pol.Allow("db.internal.corp:8443"); err != nil {
		t.Fatalf("expected wildcard domain allow: %v", err)
	}
	if err := pol.Allow("10.0.1.1:443"); err == nil {
		t.Fatalf("expected CIDR deny")
	}
	if err := pol.Allow("db.internal.corp:22"); err == nil {
		t.Fatalf("expected port deny")
	}
}

func TestMeshSessionRoundTripAndReplay(t *testing.T) {
	ek, dk, err := elcrypto.MLKEM768GenerateKey()
	if err != nil {
		t.Fatalf("MLKEM768GenerateKey: %v", err)
	}
	ct, tx, err := HandshakeInitiator("node-b", ek, 1)
	if err != nil {
		t.Fatalf("HandshakeInitiator: %v", err)
	}
	rx, err := HandshakeResponder("node-a", dk, ct, 1)
	if err != nil {
		t.Fatalf("HandshakeResponder: %v", err)
	}
	frame := tx.Seal([]byte("hello-pq-mesh"))
	plain, err := rx.Open(frame)
	if err != nil || !bytes.Equal(plain, []byte("hello-pq-mesh")) {
		t.Fatalf("Open failed: %v", err)
	}
	if _, err := rx.Open(frame); err == nil {
		t.Fatalf("expected anti-replay rejection")
	}
	shared2, _, _ := elcrypto.MLKEM768Encapsulate(ek)
	if err := tx.Rotate(2, shared2); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if tx.NeedsRotation(time.Now().Add(20*time.Minute)) != true {
		t.Fatalf("expected NeedsRotation=true after interval")
	}
}

func TestEdgeHubChallengeAuth(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatalf("MLDSA65GenerateKey: %v", err)
	}
	hub := NewEdgeHub(map[string][]byte{"conn-1": pub})
	defer hub.Close()
	// 1. Raw challenge signature (unbound to connector_id/backend) must be rejected.
	cBad1, cBad2 := net.Pipe()
	badDone := make(chan struct{})
	go func() {
		hub.handleConnector(cBad1)
		close(badDone)
	}()
	var badCh [32]byte
	if _, err := cBad2.Read(badCh[:]); err != nil {
		t.Fatalf("read bad challenge: %v", err)
	}
	rawSig, err := elcrypto.MLDSA65Sign(priv, badCh[:])
	if err != nil {
		t.Fatalf("sign raw: %v", err)
	}
	badReq, _ := json.Marshal(RegistrationHello{ConnectorID: "conn-1", Backend: "orders", Signature: rawSig})
	_ = cBad2.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = cBad2.Write(badReq)
	_ = cBad2.Close()
	<-badDone
	if snaps := hub.Snapshot(); len(snaps) != 0 {
		t.Fatalf("expected unbound raw challenge signature rejected, got %+v", snaps)
	}

	// 2. Signature bound to connector_id and backend via connectorAuthTranscript must register.
	c1, c2 := net.Pipe()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		hub.handleConnector(c1)
		close(done)
	}()
	var ch [32]byte
	if _, err := c2.Read(ch[:]); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	transcript := connectorAuthTranscript(ch, "conn-1", "orders")
	sig, err := elcrypto.MLDSA65Sign(priv, transcript)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	reqBytes, err := json.Marshal(RegistrationHello{
		ConnectorID: "conn-1",
		Backend:     "orders",
		Signature:   sig,
	})
	if err != nil {
		t.Fatalf("marshal hello: %v", err)
	}
	_ = c2.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Write(reqBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	<-done
	snaps := hub.Snapshot()
	if len(snaps) != 1 || snaps[0].ConnectorID != "conn-1" {
		t.Fatalf("expected connector conn-1 registered, got %+v", snaps)
	}
}
