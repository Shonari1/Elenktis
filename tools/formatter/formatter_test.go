package formatter_test

import (
	"bytes"
	"strings"
	"testing"

	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
	"elenktis/tools/formatter"
)

func TestFormatterIdempotencyImportsAndComments(t *testing.T) {
	raw := `// file banner
module   demo.app
import   core.time
import core.collections as col
import  core.logging

/// Computes a bounded clamped sum.
pub fn  compute(a:Int,b:Int,c:Int,d:Int)->Int{
  // local comment
  let total=a+b*c-d // inline note
  let items=[1,2,3,4,5,6]
  if total>0{
    logging.info("positive")
    return total+items.len()
  }else{
    return 0
  }
}
`
	first, diags, err := formatter.FormatBytes("app.elen", []byte(raw))
	if err != nil {
		t.Fatalf("FormatBytes failed: %v (diags=%+v)", err, diags)
	}
	second, _, err := formatter.FormatBytes("app.elen", first)
	if err != nil {
		t.Fatalf("second FormatBytes failed: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("formatter is not idempotent:\n--- first ---\n%s\n--- second ---\n%s", first, second)
	}

	got := string(first)
	// Check sorted imports.
	idxCol := strings.Index(got, "import core.collections as col")
	idxLog := strings.Index(got, "import core.logging")
	idxTime := strings.Index(got, "import core.time")
	if idxCol < 0 || idxLog < 0 || idxTime < 0 || !(idxCol < idxLog && idxLog < idxTime) {
		t.Fatalf("expected imports sorted alphabetically, got:\n%s", got)
	}
	// Check comments preserved.
	for _, want := range []string{
		"// file banner",
		"/// Computes a bounded clamped sum.",
		"// local comment",
		"// inline note",
		"    let total = a + b * c - d // inline note",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing expected formatted fragment %q in:\n%s", want, got)
		}
	}
	// Check multiline trailing comma on >5 element array & >3 params.
	if !strings.Contains(got, "    d: Int,\n)") {
		t.Fatalf("expected multiline trailing comma on 4-param function:\n%s", got)
	}
	if !strings.Contains(got, "        6,\n    ]") {
		t.Fatalf("expected multiline trailing comma on 6-element array:\n%s", got)
	}

	// Verify NeedsFormat detects clean vs unformatted.
	needs, _, _, err := formatter.NeedsFormat("app.elen", []byte(raw))
	if err != nil || !needs {
		t.Fatalf("expected NeedsFormat=true on raw input, got needs=%v err=%v", needs, err)
	}
	needsClean, _, _, err := formatter.NeedsFormat("app.elen", first)
	if err != nil || needsClean {
		t.Fatalf("expected NeedsFormat=false on formatted output, got needs=%v err=%v", needsClean, err)
	}
}

func TestFormatterPreservesSemanticsThroughTypeChecker(t *testing.T) {
	src := `module sample
import core.collections
import core.logging

pub type Item struct {
    pub name: String
    pub count: Int
}

pub fn run(n: Int) -> Int {
    let items: [Int] = [10, 20, 30]
    let m: Map<String, Int> = {"a": 1, "b": 2}
    var acc: Int = 0
    for x in items {
        acc += x
    }
    let item = Item { name: "ok", count: acc + m.len() }
    logging.info("count")
    return item.count + n
}
`
	typecheck := func(content []byte) {
		bag := source.NewDiagnosticBag(64)
		units, err := resolver.LoadInputs([]resolver.SourceInput{{Path: "sample.elen", Content: content}}, token.DefaultSourceLimits(), bag)
		if err != nil || bag.HasErrors() {
			t.Fatalf("load/parse error: err=%v diags=%+v\nsrc:\n%s", err, bag.Diagnostics(), content)
		}
		res := resolver.Resolve(units, bag)
		semantic.Validate(res, bag)
		types.Check(res, types.DefaultConfig(), bag)
		if bag.HasErrors() {
			t.Fatalf("semantic/type errors: %+v\nsrc:\n%s", bag.Diagnostics(), content)
		}
	}

	typecheck([]byte(src))
	formatted, _, err := formatter.FormatBytes("sample.elen", []byte(src))
	if err != nil {
		t.Fatalf("FormatBytes failed: %v", err)
	}
	typecheck(formatted)
}

func TestFormatterRejectsSyntaxErrorsCleanly(t *testing.T) {
	bad := "module broken\nfn bad( {\n"
	out, diags, err := formatter.FormatBytes("broken.elen", []byte(bad))
	if err == nil {
		t.Fatalf("expected error on invalid syntax, got out=%q", out)
	}
	if len(diags) == 0 {
		t.Fatalf("expected parse diagnostics on invalid syntax")
	}
}
