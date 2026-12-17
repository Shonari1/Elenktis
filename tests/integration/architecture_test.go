package integration

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd failed: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("expected go.mod at repo root %s: %v", root, err)
	}
	return root
}

func TestRepositoryStructureBaseline(t *testing.T) {
	root := repoRoot(t)
	requiredPaths := []string{
		"README.md",
		"SECURITY.md",
		"CONTRIBUTING.md",
		"go.mod",
		"go.sum",
		"Makefile",
		"elen.toml",
		"elen.lock",
		"cmd/elen/main.go",
		"compiler/source",
		"compiler/lexer",
		"compiler/token",
		"compiler/parser",
		"compiler/ast",
		"compiler/resolver",
		"compiler/types",
		"compiler/semantic",
		"compiler/ownership",
		"compiler/hir",
		"compiler/mir",
		"compiler/optimize",
		"compiler/bytecode",
		"compiler/verifier",
		"compiler/artifact",
		"vm/engine",
		"vm/frames",
		"vm/memory",
		"vm/scheduler",
		"vm/capabilities",
		"vm/host",
		"vm/limits",
		"vm/debug",
		"runtime/context",
		"runtime/errors",
		"runtime/resources",
		"runtime/concurrency",
		"runtime/telemetry",
		"stdlib/core",
		"stdlib/collections",
		"stdlib/time",
		"stdlib/encoding",
		"stdlib/crypto",
		"stdlib/filesystem",
		"stdlib/network",
		"proxy/listener",
		"proxy/normalize",
		"proxy/router",
		"proxy/admission",
		"proxy/blueprint",
		"proxy/validation",
		"proxy/authentication",
		"proxy/signatures",
		"proxy/replay",
		"proxy/authorization",
		"proxy/ratelimit",
		"proxy/hooks",
		"proxy/backend",
		"proxy/transport",
		"proxy/response",
		"proxy/artifacts",
		"proxy/lifecycle",
		"proxy/observability",
		"frontman/typescript",
		"frontman/generator",
		"frontman/examples",
		"tools/formatter",
		"tools/linter",
		"tools/test-runner",
		"tools/docgen",
		"docs/language",
		"docs/grammar",
		"docs/memory",
		"docs/concurrency",
		"docs/compiler",
		"docs/proxy",
		"docs/security",
		"docs/operations",
		"examples/hello",
		"examples/collections",
		"examples/async",
		"examples/account-proxy",
		"tests/lexer",
		"tests/parser",
		"tests/types",
		"tests/ownership",
		"tests/compiler",
		"tests/vm",
		"tests/concurrency",
		"tests/proxy",
		"tests/security",
		"tests/frontman",
		"tests/fuzz",
		"tests/integration",
	}

	for _, rel := range requiredPaths {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing required repository path %q: %v", rel, err)
		}
	}
}

func TestPackageDependencyBoundaries(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()

	checkTree := func(baseDir string, forbiddenPrefixes []string) {
		t.Helper()
		err := filepath.WalkDir(filepath.Join(root, baseDir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			f, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			for _, imp := range f.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				for _, forbidden := range forbiddenPrefixes {
					if impPath == forbidden || strings.HasPrefix(impPath, forbidden+"/") {
						t.Errorf("forbidden dependency in %s: imports %q (violates %q boundary)", path, impPath, forbidden)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk failed for %s: %v", baseDir, err)
		}
	}

	// Section 14: Compiler packages must not import proxy runtime packages.
	checkTree("compiler", []string{"elenktis/proxy"})

	// Section 14: Proxy runtime may import VM interfaces but not compiler internals.
	checkTree("proxy", []string{"elenktis/compiler"})

	// Version constants must remain a pure leaf package with no internal dependencies.
	checkTree("internal/version", []string{"elenktis/"})
}

func TestCLIBinaryBuildAndVersionSmoke(t *testing.T) {
	root := repoRoot(t)
	binPath := filepath.Join(t.TempDir(), "elen")

	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/elen")
	buildCmd.Dir = root
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/elen failed: %v\n%s", err, string(out))
	}

	runCmd := exec.Command(binPath, "version", "--json")
	out, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("elen version --json failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"spec_version": "1.0.0"`) {
		t.Fatalf("unexpected elen version --json output: %s", string(out))
	}
}
