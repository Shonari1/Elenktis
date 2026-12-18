package redisclient

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func startFakeRedis(t *testing.T, password string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	kv := make(map[string]string)
	done := make(chan struct{})

	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					return
				}
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				authed := password == ""
				for {
					cmd, err := readFakeCMD(r)
					if err != nil || len(cmd) == 0 {
						return
					}
					op := strings.ToUpper(cmd[0])
					if op == "AUTH" {
						pass := cmd[len(cmd)-1]
						if pass == password {
							authed = true
							_, _ = w.WriteString("+OK\r\n")
						} else {
							_, _ = w.WriteString("-ERR invalid password\r\n")
						}
						_ = w.Flush()
						continue
					}
					if !authed {
						_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
						_ = w.Flush()
						continue
					}
					switch op {
					case "PING":
						_, _ = w.WriteString("+PONG\r\n")
					case "SET":
						key, val := cmd[1], cmd[2]
						nx := false
						for _, tok := range cmd[3:] {
							if strings.EqualFold(tok, "NX") {
								nx = true
							}
						}
						mu.Lock()
						_, exists := kv[key]
						if nx && exists {
							mu.Unlock()
							_, _ = w.WriteString("$-1\r\n")
						} else {
							kv[key] = val
							mu.Unlock()
							_, _ = w.WriteString("+OK\r\n")
						}
					case "GET":
						mu.Lock()
						v, ok := kv[cmd[1]]
						mu.Unlock()
						if !ok {
							_, _ = w.WriteString("$-1\r\n")
						} else {
							_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(v), v)
						}
					case "DEL":
						mu.Lock()
						delete(kv, cmd[1])
						mu.Unlock()
						_, _ = w.WriteString(":1\r\n")
					case "EVAL":
						_, _ = w.WriteString(":1\r\n")
					default:
						_, _ = w.WriteString("-ERR unknown command\r\n")
					}
					_ = w.Flush()
				}
			}(nc)
		}
	}()

	return "redis://user:secret@" + ln.Addr().String() + "/0", func() {
		close(done)
		_ = ln.Close()
	}
}

func readFakeCMD(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("bad array")
	}
	n, _ := strconv.Atoi(line[1:])
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sz, _ := strconv.Atoi(strings.TrimSpace(hdr[1:]))
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf[:sz]))
	}
	return out, nil
}

func TestRedisClientAuthSetNXGetDelAndEval(t *testing.T) {
	rawURL, stop := startFakeRedis(t, "secret")
	defer stop()

	cli, err := New(Config{URL: rawURL, AllowPrivateIPs: true, CommandTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if err := cli.Ping(context.Background()); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	ok, err := cli.SetNXMillis(context.Background(), "k1", "v1", 5*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected SetNX true, got ok=%v err=%v", ok, err)
	}
	ok2, err := cli.SetNXMillis(context.Background(), "k1", "v2", 5*time.Second)
	if err != nil || ok2 {
		t.Fatalf("expected second SetNX false, got ok=%v err=%v", ok2, err)
	}
	got, err := cli.Get(context.Background(), "k1")
	if err != nil || got != "v1" {
		t.Fatalf("expected Get v1, got %q err=%v", got, err)
	}
	if err := cli.Del(context.Background(), "k1"); err != nil {
		t.Fatalf("Del failed: %v", err)
	}
	if _, err := cli.Get(context.Background(), "k1"); !errors.Is(err, ErrNil) {
		t.Fatalf("expected ErrNil after Del, got %v", err)
	}
	res, err := cli.Eval(context.Background(), "return 1", []string{"rl:k"}, "10")
	if err != nil || res != int64(1) {
		t.Fatalf("expected Eval 1, got %v (%T) err=%v", res, res, err)
	}
}
