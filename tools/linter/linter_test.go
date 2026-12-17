package linter_test

import (
	"strings"
	"testing"

	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/tools/linter"
)

func hasCode(diags []source.Diagnostic, code string) bool {
	for _, d := range diags {
		if d.Code == code {
			return true
		}
	}
	return false
}

func TestLinterCleanCodeProducesZeroDiagnostics(t *testing.T) {
	src := `module clean_app
import core.logging

pub fn main() -> Int {
    logging.info("clean")
    return 0
}
`
	diags, err := linter.LintInputs([]resolver.SourceInput{{Path: "clean.elen", Content: []byte(src)}})
	if err != nil {
		t.Fatalf("LintInputs failed: %v", err)
	}
	if len(diags) != 0 {
		t.Fatalf("expected 0 lint diagnostics on clean code, got %+v", diags)
	}
}

func TestLinterQualityRules(t *testing.T) {
	src := `module dirty
import core.math
import core.logging

fn unused_helper() -> Int {
    return 1
}

fn maybe_num() -> Int? {
    return null
}

pub fn run(flag: Bool) -> Int {
    let unused_val: Int = 7
    let _ignored: Int = 9
    maybe_num()
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        logging.info("deep")
                    }
                }
            }
        }
    }
    while true {
        logging.info("forever")
    }
    return 0
    return 1
}
`
	diags, err := linter.LintInputs([]resolver.SourceInput{{Path: "dirty.elen", Content: []byte(src)}})
	if err != nil {
		t.Fatalf("LintInputs failed: %v (%+v)", err, diags)
	}
	for _, code := range []string{
		"ELEN-LINT-0001", // unused import/helper/var
		"ELEN-LINT-0002", // unreachable return 1
		"ELEN-LINT-0003", // nesting depth > 4
		"ELEN-LINT-0004", // ignored Result from fallible()
		"ELEN-LINT-0006", // unbounded while true
	} {
		if !hasCode(diags, code) {
			t.Fatalf("expected lint code %s, got %+v", code, diags)
		}
	}
	for _, d := range diags {
		if d.Code == "ELEN-LINT-0001" && strings.Contains(d.Message, "_ignored") {
			t.Fatalf("unexpected unused variable warning for '_'-prefixed binding: %+v", d)
		}
	}
}

func TestLinterSecurityAndProxyRules(t *testing.T) {
	src := `module bad_proxy
import proxy

let dynamic_origin: String = "https://dynamic.example"

pub backend UnsafeBackend {
    origin = dynamic_origin
    tls = "none"
    allow_redirects = true
}

pub proxy OpenProxy {
    listen = "127.0.0.1:9001"
    use_backend = UnsafeBackend

    hook after_schema_validation = bad_hook
}

pub fn bad_hook(ctx: HookContext, body: ValidatedBody) -> Result<HookDecision, Error> {
    let r: Result<Int, Error> = Ok(1)
    let _v: Int = r.unwrap()
    return Ok(proxy.allow())
}
`
	diags, err := linter.LintInputs([]resolver.SourceInput{{Path: "bad_proxy.elen", Content: []byte(src)}})
	if err != nil {
		t.Fatalf("LintInputs failed: %v (%+v)", err, diags)
	}
	for _, code := range []string{
		"ELEN-LINT-0005", // unwrap in proxy hook
		"ELEN-LINT-0007", // tls=none / allow_redirects=true / missing timeout / missing limits
		"ELEN-LINT-0008", // dynamic non-literal origin
	} {
		if !hasCode(diags, code) {
			t.Fatalf("expected security lint code %s, got %+v", code, diags)
		}
	}
}
