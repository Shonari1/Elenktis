package testrunner_test

import (
	"testing"
	"time"

	"elenktis/compiler/resolver"
	"elenktis/tools/test-runner"
)

func TestRunnerExecutesPassingFailingAndFilteredTests(t *testing.T) {
	libSrc := `module mathlib
pub fn add(a: Int, b: Int) -> Int {
    return a + b
}
`
	testSrc := `module mathlib_test
import core.testing
import mathlib

fn test_addition_passes() -> () {
    let sum: Int = mathlib.add(20, 22)
    testing.assert_eq(sum, 42)
}

fn test_bool_passes() -> () {
    testing.assert(10 > 3, "ten > three")
}

fn test_failure_reported() -> () {
    testing.assert_eq(1, 2)
}

fn test_timeout_trap() -> () {
    while true {
    }
}
`
	inputs := []resolver.SourceInput{
		{Path: "mathlib.elen", Content: []byte(libSrc)},
		{Path: "mathlib_test.elen", Content: []byte(testSrc)},
	}

	cfg := testrunner.DefaultConfig()
	cfg.Filter = "passes"
	passReport, err := testrunner.RunInputs(inputs, cfg)
	if err != nil {
		t.Fatalf("filtered RunInputs failed: %v (%+v)", err, passReport.Diagnostics)
	}
	if passReport.Total != 2 || passReport.Passed != 2 || passReport.Failed != 0 {
		t.Fatalf("expected 2/2 passing tests with filter='passes', got %+v", passReport)
	}

	allCfg := testrunner.DefaultConfig()
	allCfg.Timeout = 150 * time.Millisecond
	allCfg.Quotas.MaxFuel = 10000
	fullReport, err := testrunner.RunInputs(inputs, allCfg)
	if err != nil {
		t.Fatalf("full RunInputs failed: %v", err)
	}
	if fullReport.Total != 4 || fullReport.Passed != 2 || fullReport.Failed != 2 {
		t.Fatalf("expected total=4 passed=2 failed=2, got %+v", fullReport)
	}
}
