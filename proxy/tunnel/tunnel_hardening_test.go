package tunnel

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"
	"time"

	elcrypto "elenktis/stdlib/crypto"
)

func TestFrameRoundTripAndDisconnectCleanup(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	want := []byte("tunnel-frame-payload")
	errCh := make(chan error, 1)
	go func() {
		errCh <- WriteFrame(c1, want)
	}()
	got, err := ReadFrame(c2)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ReadFrame mismatch: got=%q err=%v", got, err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("WriteFrame error: %v", wErr)
	}

	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatalf("MLDSA65GenerateKey: %v", err)
	}
	hub := NewEdgeHub(map[string][]byte{"conn-disc": pub})
	defer hub.Close()

	h1, h2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		hub.handleConnector(h1)
		close(done)
	}()
	var ch [32]byte
	if _, err := h2.Read(ch[:]); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	sig, err := elcrypto.MLDSA65Sign(priv, connectorAuthTranscript(ch, "conn-disc", "billing"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	hello, _ := json.Marshal(RegistrationHello{ConnectorID: "conn-disc", Backend: "billing", Signature: sig})
	_ = h2.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := h2.Write(hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	_ = h2.SetReadDeadline(time.Now().Add(2 * time.Second))
	ackBuf := make([]byte, 4096)
	ackN, err := h2.Read(ackBuf)
	var ack RegistrationAck
	if err != nil {
		t.Fatalf("read ack failed: err=%v", err)
	}
	if err := json.Unmarshal(ackBuf[:ackN], &ack); err != nil || !ack.Accepted {
		t.Fatalf("decode ack failed: ack=%+v err=%v", ack, err)
	}
	<-done
	if snaps := hub.Snapshot(); len(snaps) != 1 {
		t.Fatalf("expected connector registered, got %+v", snaps)
	}
	// Closing peer connection must trigger monitorSession cleanup.
	_ = h2.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(hub.Snapshot()) == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("expected disconnected connector removed from hub snapshot, still have %+v", hub.Snapshot())
}
