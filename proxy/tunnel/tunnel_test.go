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
	// Bidirectional frame at the same seq=1 must succeed with distinct directional key.
	reply := rx.Seal([]byte("reply-pq-mesh"))
	if bytes.Equal(reply[:12], frame[:12]) {
		// Same epoch/seq header is expected, but decrypting with wrong direction key must fail.
		if _, err := rx.Open(reply); err == nil {
			t.Fatalf("expected self-reflection with wrong directional key to fail")
		}
	}
	replyPlain, err := tx.Open(reply)
	if err != nil || !bytes.Equal(replyPlain, []byte("reply-pq-mesh")) {
		t.Fatalf("bidirectional Open failed: %v", err)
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
	srvPub, srvPriv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatalf("MLDSA65GenerateKey server: %v", err)
	}
	hub := NewEdgeHub(map[string][]byte{"conn-1": pub})
	hub.SetAllowedBackends(map[string][]string{"conn-1": {"orders"}})
	hub.SetServerSigningKey(srvPriv)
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

	// 2. Valid signature for unauthorized backend must be rejected.
	cUn1, cUn2 := net.Pipe()
	unDone := make(chan struct{})
	go func() {
		hub.handleConnector(cUn1)
		close(unDone)
	}()
	var unCh [32]byte
	if _, err := cUn2.Read(unCh[:]); err != nil {
		t.Fatalf("read unauth challenge: %v", err)
	}
	unSig, err := elcrypto.MLDSA65Sign(priv, connectorAuthTranscript(unCh, "conn-1", "admin-db"))
	if err != nil {
		t.Fatalf("sign unauth: %v", err)
	}
	unReq, _ := json.Marshal(RegistrationHello{ConnectorID: "conn-1", Backend: "admin-db", Signature: unSig})
	_ = cUn2.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = cUn2.Write(unReq)
	_ = cUn2.Close()
	<-unDone
	if snaps := hub.Snapshot(); len(snaps) != 0 {
		t.Fatalf("expected unauthorized backend rejected, got %+v", snaps)
	}

	// 3. Signature bound to connector_id and authorized backend via connectorAuthTranscript must register.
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
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ack RegistrationAck
	if err := json.NewDecoder(c2).Decode(&ack); err != nil {
		t.Fatalf("read ack: %v", err)
	}
	if !ack.Accepted || ack.ConnectorID != "conn-1" || ack.Backend != "orders" {
		t.Fatalf("unexpected ack: %+v", ack)
	}
	if !elcrypto.MLDSA65Verify(srvPub, connectorAckTranscript(ch, "conn-1", "orders"), ack.Signature) {
		t.Fatalf("invalid server ack signature")
	}
	<-done
	snaps := hub.Snapshot()
	if len(snaps) != 1 || snaps[0].ConnectorID != "conn-1" {
		t.Fatalf("expected connector conn-1 registered, got %+v", snaps)
	}
}
