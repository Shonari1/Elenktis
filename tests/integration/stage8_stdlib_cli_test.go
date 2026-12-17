package integration

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildStage8CLI(t *testing.T) (string, string) {
	t.Helper()
	root := repoRoot(t)
	binPath := filepath.Join(t.TempDir(), "elen")
	cmd := exec.Command("go", "build", "-o", binPath, "./cmd/elen")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/elen failed: %v\n%s", err, string(out))
	}
	return root, binPath
}

func runCLI(t *testing.T, bin, cwd string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = cwd
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return string(out), exitErr.ExitCode()
	}
	t.Fatalf("failed running %s %v: %v", bin, args, err)
	return "", -1
}

func TestStage8EndToEndCLIAndStdlibWorkflow(t *testing.T) {
	root, bin := buildStage8CLI(t)
	work := t.TempDir()
	projDir := filepath.Join(work, "stage8_app")

	// 1. elen init <project>
	if out, code := runCLI(t, bin, work, "init", projDir); code != 0 {
		t.Fatalf("elen init failed (%d):\n%s", code, out)
	}

	// Write multi-module project using Stage 8 stdlib + doc comments.
	helperSrc := `/// Helper utilities using collections, encoding, and crypto.
module helper

import core.collections
import core.encoding
import core.string
import security.hash

/// Computes deterministic HMAC digest hex and unique tag count.
pub fn digest_tag_score(raw: String, secret: String) -> Result<Int, Error> {
    let clean: String = string.trim(raw)
    let tags: OrderedSet<String> = collections.ordered_set_new()
    for part in clean.split(",") {
        tags.insert(part.trim())
    }
    let sig: Bytes = hash.hmac_sha512(secret.bytes(), clean.bytes())
    let hex_sig: String = encoding.hex_encode(sig)
    let sig_len: Int = hex_sig.len()
    if sig_len == 128 {
        return Ok(tags.len() + sig_len)
    }
    return Ok(tags.len())
}
`
	mainSrc := `/// Entry point module.
module main

import core.logging
import core.math
import core.time
import core.uuid
import helper

/// Runs Stage 8 smoke calculation cleanly.
pub fn main() -> Int {
    let score: Result<Int, Error> = helper.digest_tag_score("net, proxy ,net", "stage8-key")
    let now: Timestamp = time.now()
    let id: UUID = uuid.new_v4()
    if score.is_ok() && now.unix_millis() > 0 && id.to_string().len() == 36 {
        let clamped: Int = math.clamp(score.unwrap_or(0), 0, 200)
        if clamped > 0 {
            logging.info("stage8 ok")
            return 0
        }
    }
    return 1
}
`
	testSrc := `module main_test

import core.collections
import core.encoding
import core.testing
import helper

pub fn test_helper_score() -> () {
    let score: Result<Int, Error> = helper.digest_tag_score("a, b, a", "k")
    testing.assert_eq(score.unwrap_or(0), 130)
}

pub fn test_ordered_map_and_base64() -> () {
    let m: OrderedMap<String, Int> = collections.ordered_map_new()
    m.insert("first", 10)
    m.insert("second", 20)
    testing.assert_eq(m.keys().len(), 2)
    let raw: Bytes = "elenktis".bytes()
    let b64: String = encoding.base64_encode(raw)
    let back: Result<Bytes, Error> = encoding.base64_decode(b64)
    testing.assert(back.is_ok(), "base64 roundtrip succeeds")
}
`
	if err := os.WriteFile(filepath.Join(projDir, "src", "helper.elen"), []byte(helperSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "src", "main.elen"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "tests", "basic.elen"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. fmt --check, lint --strict, doc, check, build, run, test, package build, package verify
	for _, cmd := range [][]string{
		{"fmt", "--check", projDir},
		{"lint", "--strict", projDir},
		{"doc", projDir},
		{"check", projDir},
		{"build", projDir},
		{"run", projDir},
		{"test", projDir, "--json"},
		{"package", "build", projDir},
	} {
		out, code := runCLI(t, bin, root, cmd...)
		if code != 0 {
			t.Fatalf("command %v failed (%d):\n%s", cmd, code, out)
		}
		if cmd[0] == "test" {
			var rep map[string]any
			if err := json.Unmarshal([]byte(out), &rep); err != nil {
				t.Fatalf("invalid json from elen test: %v\n%s", err, out)
			}
			if rep["passed"] != float64(2) || rep["failed"] != float64(0) {
				t.Fatalf("unexpected test report: %v", rep)
			}
		}
	}

	// Verify generated docs contain helper.md and INDEX.md.
	if docBytes, err := os.ReadFile(filepath.Join(projDir, "build", "docs", "helper.md")); err != nil || !strings.Contains(string(docBytes), "digest_tag_score") {
		t.Fatalf("expected helper.md with digest_tag_score docs, err=%v", err)
	}

	// Verify built .elpkg with exact SHA-512 checksum.
	pkgPath := filepath.Join(projDir, "build", "stage8_app-0.1.0.elpkg")
	pkgRaw, err := os.ReadFile(pkgPath)
	if err != nil {
		t.Fatalf("read built package: %v", err)
	}
	sum := sha512.Sum512(pkgRaw)
	hexSum := hex.EncodeToString(sum[:])
	if out, code := runCLI(t, bin, root, "package", "verify", pkgPath, "--sha512", hexSum); code != 0 {
		t.Fatalf("package verify failed (%d):\n%s", code, out)
	}

	// 3. Verify examples/collections/main.elen via CLI run and test.
	if out, code := runCLI(t, bin, root, "run", filepath.Join(root, "examples", "collections", "main.elen")); code != 0 {
		t.Fatalf("examples/collections run failed (%d):\n%s", code, out)
	}
	if out, code := runCLI(t, bin, root, "test", filepath.Join(root, "examples", "collections", "main.elen")); code != 0 {
		t.Fatalf("examples/collections test failed (%d):\n%s", code, out)
	}
}

func TestStage8CLINegativeCases(t *testing.T) {
	root, bin := buildStage8CLI(t)
	tmp := t.TempDir()

	// 1. Unformatted file fails `fmt --check`, then succeeds after `fmt`.
	unfmt := filepath.Join(tmp, "unfmt.elen")
	_ = os.WriteFile(unfmt, []byte("module badfmt\npub fn x()->Int{return 1+2}\n"), 0o644)
	if out, code := runCLI(t, bin, root, "fmt", "--check", unfmt); code == 0 {
		t.Fatalf("expected fmt --check to fail on unformatted file:\n%s", out)
	}
	if out, code := runCLI(t, bin, root, "fmt", unfmt); code != 0 {
		t.Fatalf("expected fmt to succeed (%d):\n%s", code, out)
	}
	if out, code := runCLI(t, bin, root, "fmt", "--check", unfmt); code != 0 {
		t.Fatalf("expected fmt --check to pass after fmt (%d):\n%s", code, out)
	}

	// 2. Lint violation triggers non-zero under --strict.
	dirty := filepath.Join(tmp, "dirty.elen")
	_ = os.WriteFile(dirty, []byte("module dirty\nimport core.math\npub fn f() -> Int {\n    return 0\n}\n"), 0o644)
	if out, code := runCLI(t, bin, root, "lint", "--strict", dirty); code == 0 {
		t.Fatalf("expected lint --strict to fail on unused import:\n%s", out)
	}

	// 3. Failing test exits non-zero.
	failTest := filepath.Join(tmp, "fail_test.elen")
	_ = os.WriteFile(failTest, []byte("module fail_test\nimport core.testing\nfn test_bad() -> () {\n    testing.assert_eq(1, 2)\n}\n"), 0o644)
	if out, code := runCLI(t, bin, root, "test", failTest); code == 0 {
		t.Fatalf("expected failing test to exit non-zero:\n%s", out)
	}

	// 4. Tampered checksum fails `package verify`.
	pkgProj := filepath.Join(tmp, "pkg_neg")
	if out, code := runCLI(t, bin, tmp, "init", pkgProj); code != 0 {
		t.Fatalf("init failed: %s", out)
	}
	if out, code := runCLI(t, bin, root, "package", "build", pkgProj); code != 0 {
		t.Fatalf("package build failed: %s", out)
	}
	pkgFile := filepath.Join(pkgProj, "build", "pkg_neg-0.1.0.elpkg")
	if out, code := runCLI(t, bin, root, "package", "verify", pkgFile, "--sha512", strings.Repeat("0", 128)); code == 0 {
		t.Fatalf("expected package verify with wrong checksum to fail:\n%s", out)
	}

	// 5. Proxy run without TLS cert or --dev-http fails closed with ExitUsage (exit code 2).
	if out, code := runCLI(t, bin, root, "proxy", "run"); code != 2 {
		t.Fatalf("expected exit 2 for proxy run without TLS/--dev-http, got %d (%s)", code, out)
	}
}
