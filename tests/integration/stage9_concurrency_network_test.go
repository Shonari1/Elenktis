package integration

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
	"elenktis/stdlib/network"
	"elenktis/vm/engine"
	"elenktis/vm/memory"
)

func compileStage9Source(t *testing.T, name, src string) []byte {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{{Path: name, Content: []byte(src)}}, token.DefaultSourceLimits(), bag)
	if err != nil || bag.HasErrors() {
		t.Fatalf("LoadInputs(%s): err=%v diags=%+v", name, err, bag.Diagnostics())
	}
	b, _ := compileUnitsToArtifact(t, name, units)
	return b
}

func TestStage9ConcurrencyFixturesAndExample(t *testing.T) {
	root := repoRoot(t)

	validMatches, err := filepath.Glob(filepath.Join(root, "tests", "concurrency", "valid", "*.elen"))
	if err != nil || len(validMatches) == 0 {
		t.Fatalf("expected valid concurrency fixtures, err=%v count=%d", err, len(validMatches))
	}
	sort.Strings(validMatches)
	for _, p := range validMatches {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		artBytes := compileStage9Source(t, filepath.Base(p), string(raw))
		prog, err := engine.LoadArtifact(artBytes, engine.DefaultConfig())
		if err != nil {
			t.Fatalf("LoadArtifact(%s): %v", p, err)
		}
		vm, err := engine.New(prog, engine.DefaultConfig())
		if err != nil {
			t.Fatalf("New VM(%s): %v", p, err)
		}
		res, callErr := vm.Call(context.Background(), "run_valid")
		_ = vm.Close()
		if callErr != nil || res.Kind != memory.ValInt || res.Int != 42 {
			t.Fatalf("fixture %s expected 42, got res=%+v err=%v", p, res, callErr)
		}
	}

	invalidMatches, err := filepath.Glob(filepath.Join(root, "tests", "concurrency", "invalid", "*.elen"))
	if err != nil || len(invalidMatches) == 0 {
		t.Fatalf("expected invalid concurrency fixtures, err=%v count=%d", err, len(invalidMatches))
	}
	sort.Strings(invalidMatches)
	for _, p := range invalidMatches {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		wantCode := strings.TrimSpace(strings.TrimPrefix(strings.SplitN(string(raw), "\n", 2)[0], "// expect-error:"))
		bag := source.NewDiagnosticBag(64)
		units, err := resolver.LoadInputs([]resolver.SourceInput{{Path: filepath.Base(p), Content: raw}}, token.DefaultSourceLimits(), bag)
		if err != nil {
			t.Fatalf("load %s: %v", p, err)
		}
		resolved := resolver.Resolve(units, bag)
		semantic.Validate(resolved, bag)
		typed := types.Check(resolved, types.DefaultConfig(), bag)
		_ = ownership.Check(typed, bag)
		found := false
		for _, d := range bag.Diagnostics() {
			if d.Code == wantCode {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("fixture %s expected diagnostic %s, got %+v", p, wantCode, bag.Diagnostics())
		}
	}

	// Verify examples/async/main.elen via CLI run and test.
	_, bin := buildStage8CLI(t)
	asyncFile := filepath.Join(root, "examples", "async", "main.elen")
	if out, code := runCLI(t, bin, root, "run", asyncFile); code != 0 {
		t.Fatalf("elen run examples/async failed (%d):\n%s", code, out)
	}
	if out, code := runCLI(t, bin, root, "test", asyncFile); code != 0 {
		t.Fatalf("elen test examples/async failed (%d):\n%s", code, out)
	}
}

func TestStage9ConcurrencyRuntimeBehavior(t *testing.T) {
	src := `module conc_runtime_test

import core.concurrency
import core.time

pub async fn test_group_cancel() -> Int {
    let tg: TaskGroup = concurrency.task_group()
    let steps: Mutex<Int> = concurrency.mutex(0)
    let m_sib: Mutex<Int> = steps.clone()
    let tg_fail: TaskGroup = tg.clone()

    let _t_fail: Task<()> = tg.spawn(|| -> () {
        await concurrency.sleep(time.duration_millis(15))
        tg_fail.cancel()
    })
    let _t_sib: Task<()> = tg.spawn(|| -> () {
        var step: Int = 0
        while step < 50 {
            if true {
                let c: Int = m_sib.lock()
                m_sib.set(c + 1)
            }
            await concurrency.sleep(time.duration_millis(10))
            step = step + 1
        }
    })
    let waited: Result<(), Error> = tg.wait()
    let completed_steps: Int = steps.lock()
    if waited.is_err() && completed_steps < 10 {
        return 1
    }
    return 0
}

pub async fn test_mutex_contention_and_scope_unlock() -> Int {
    let counter: Mutex<Int> = concurrency.mutex(0)
    // Sequential block auto-unlock must not deadlock on subsequent lock().
    if true {
        let g: Int = counter.lock()
        counter.set(g + 1)
    }
    if true {
        let g: Int = counter.lock()
        counter.set(g + 1)
    }

    let tg: TaskGroup = concurrency.task_group()
    var w: Int = 0
    while w < 4 {
        let mw: Mutex<Int> = counter.clone()
        let tw: Task<()> = tg.spawn(|| -> () {
            var i: Int = 0
            while i < 25 {
                if true {
                    let cur: Int = mw.lock()
                    mw.set(cur + 1)
                }
                i = i + 1
            }
        })
        await tw
        w = w + 1
    }
    let _: Result<(), Error> = tg.wait()
    return counter.lock()
}

pub async fn test_channels_and_select() -> Int {
    let ch1: Channel<Int> = concurrency.channel_buffered(2)
    let ch2: Channel<Int> = concurrency.channel_buffered(2)
    let s1: Result<(), Error> = await ch1.send(15)
    let s2: Result<(), Error> = await ch2.send(27)
    let picked: Option<Int> = await concurrency.select_recv(ch1.clone(), ch2.clone(), time.duration_millis(50))
    ch1.close()
    let after_close: Result<(), Error> = await ch1.send(99)
    var err_ok: Int = 0
    if after_close.is_err() {
        err_ok = 1
    }
    let timed_none: Option<Int> = await concurrency.select_timeout(ch1.clone(), time.duration_millis(5))
    var timed_ok: Int = 0
    if timed_none.is_none() {
        timed_ok = 1
    }
    if s1.is_ok() && s2.is_ok() {
        return picked.unwrap_or(0) + err_ok + timed_ok
    }
    return 0
}
`
	artBytes := compileStage9Source(t, "conc_runtime_test.elen", src)
	prog, err := engine.LoadArtifact(artBytes, engine.DefaultConfig())
	if err != nil {
		t.Fatalf("LoadArtifact: %v", err)
	}
	vm, err := engine.New(prog, engine.DefaultConfig())
	if err != nil {
		t.Fatalf("New VM: %v", err)
	}
	defer func() { _ = vm.Close() }()

	if res, err := vm.Call(context.Background(), "test_group_cancel"); err != nil || res.Int != 1 {
		t.Fatalf("expected sibling cancel count 1, got res=%+v err=%v", res, err)
	}
	if res, err := vm.Call(context.Background(), "test_mutex_contention_and_scope_unlock"); err != nil || res.Int != 102 {
		t.Fatalf("expected mutex total 102, got res=%+v err=%v", res, err)
	}
	resSel, err := vm.Call(context.Background(), "test_channels_and_select")
	if err != nil || (resSel.Int != 17 && resSel.Int != 29) {
		t.Fatalf("expected select result 17 or 29, got res=%+v err=%v", resSel, err)
	}
}

func TestStage9NetworkVMAndSSRFPolicies(t *testing.T) {
	// 1. Real loopback TLS HTTP server.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte("tls:" + string(body)))
	}))
	defer tlsSrv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})

	// 2. Real loopback TCP echo server.
	tcpLn, err := network.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()
	go func() {
		conn, aErr := tcpLn.Accept(context.Background())
		if aErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		msg, rErr := conn.Read(context.Background(), 64)
		if rErr == nil {
			_, _ = conn.Write(context.Background(), append([]byte("tcp:"), msg...))
		}
	}()

	// 3. Real loopback WebSocket echo server.
	allowNetCfg := network.DefaultConfig()
	allowNetCfg.AllowPrivateIPs = true
	allowNetCfg.RequestTimeout = 3 * time.Second
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := network.AcceptWS(w, r, allowNetCfg)
		if err != nil {
			return
		}
		defer func() { _ = ws.Close() }()
		msg, err := ws.Recv(r.Context())
		if err == nil {
			_ = ws.SendText(r.Context(), "ws:"+string(msg.Data))
		}
	}))
	defer wsSrv.Close()
	wsURL := "ws://" + strings.TrimPrefix(wsSrv.URL, "http://") + "/echo"

	netSrc := `module net_vm_test

import core.string
import network.dns
import network.http
import network.tcp
import network.tls
import network.url
import network.websocket

pub async fn run_net_roundtrip(tls_url: String, ca_pem: Bytes, tcp_addr: String, ws_url: String) -> Result<String, Error> {
    let parsed: URL = url.parse(tls_url)?
    let priv: Bool = dns.is_private("127.0.0.1")
    let addrs: List<String> = (await dns.lookup("127.0.0.1"))?
    if !priv || addrs.len() == 0 {
        return Err(Error("DNS_CHECK", "expected private loopback IP"))
    }

    let tcfg: tls.Config = tls.config()
    tcfg.add_root_ca(ca_pem)?
    let cli: http.Client = http.client_with_tls(tcfg)
    let target_url: String = parsed.to_string()
    let resp: http.Response = (await cli.post(target_url, b"ping"))?
    let http_body: String = resp.text()
    resp.close()
    cli.close()

    let conn: tcp.Conn = (await tcp.connect(tcp_addr))?
    let _: Int = (await conn.write(b"hi"))?
    let tcp_raw: Bytes = (await conn.read(64))?
    let tcp_txt: String = tcp_raw.to_string()?
    conn.close()

    let ws: websocket.Conn = (await websocket.connect(ws_url))?
    (await ws.send_text("elen"))?
    let ws_raw: Bytes = (await ws.recv())?
    let ws_txt: String = ws_raw.to_string()?
    ws.close()

    return Ok(string.format("{}|{}|{}|{}", parsed.scheme(), http_body, tcp_txt, ws_txt))
}

pub async fn check_ssrf_blocked() -> Int {
    let r1: Result<http.Response, Error> = await http.get("http://127.0.0.1:8080/secret")
    let r2: Result<http.Response, Error> = await http.get("http://169.254.169.254/latest/meta-data/")
    if r1.is_err() && r2.is_err() {
        return 1
    }
    return 0
}
`
	artBytes := compileStage9Source(t, "net_vm_test.elen", netSrc)

	// Hook sandbox must reject any artifact declaring network.* capabilities.
	if _, err := engine.LoadArtifact(artBytes, engine.HookSandboxConfig()); err == nil {
		t.Fatalf("expected HookSandboxConfig to reject module using network.* capabilities")
	}

	// Default config enforces SSRF block on private/loopback/metadata IPs.
	defCfg := engine.DefaultConfig()
	defProg, err := engine.LoadArtifact(artBytes, defCfg)
	if err != nil {
		t.Fatalf("LoadArtifact(default): %v", err)
	}
	vmSSRF, err := engine.New(defProg, defCfg)
	if err != nil {
		t.Fatalf("New VM(default): %v", err)
	}
	ssrfRes, err := vmSSRF.Call(context.Background(), "check_ssrf_blocked")
	_ = vmSSRF.Close()
	if err != nil || ssrfRes.Int != 1 {
		t.Fatalf("expected SSRF private/metadata URLs blocked in VM, got res=%+v err=%v", ssrfRes, err)
	}

	// Explicit AllowPrivateIPs policy allows loopback TLS HTTP, TCP, and WebSocket end-to-end.
	netVMConfig := engine.DefaultConfig().WithNetwork(allowNetCfg)
	netProg, err := engine.LoadArtifact(artBytes, netVMConfig)
	if err != nil {
		t.Fatalf("LoadArtifact(netCfg): %v", err)
	}
	vmNet, err := engine.New(netProg, netVMConfig)
	if err != nil {
		t.Fatalf("New VM(netCfg): %v", err)
	}
	defer func() { _ = vmNet.Close() }()

	res, err := vmNet.Call(
		context.Background(),
		"run_net_roundtrip",
		memory.StringVal(tlsSrv.URL+"/echo"),
		memory.BytesVal(caPEM),
		memory.StringVal(tcpLn.Addr()),
		memory.StringVal(wsURL),
	)
	if err != nil || !res.IsOk || res.Inner == nil {
		t.Fatalf("run_net_roundtrip failed: res=%+v err=%v", res, err)
	}
	want := "https|tls:ping|tcp:hi|ws:elen"
	if res.Inner.Str != want {
		t.Fatalf("expected %q, got %q", want, res.Inner.Str)
	}
}
