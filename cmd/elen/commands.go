package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"elenktis/compiler/artifact"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/types"
	"elenktis/internal/project"
	"elenktis/tools/test-runner"
	"elenktis/vm/engine"
	"elenktis/vm/memory"
)

func cmdInit(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	if len(args) == 0 {
		return emitUsageError(stderr, jsonMode, "init", "missing required <project> argument")
	}
	targetDir := args[0]
	projName := filepath.Base(filepath.Clean(targetDir))
	if projName == "." || projName == string(filepath.Separator) || projName == "" {
		return emitUsageError(stderr, jsonMode, "init", fmt.Sprintf("invalid project directory %q", targetDir))
	}

	manifestPath := filepath.Join(targetDir, "elen.toml")
	if _, err := os.Stat(manifestPath); err == nil {
		return emitCLIError(stderr, jsonMode, "init", "ELEN-CLI-0010", fmt.Sprintf("project already initialized at %q", manifestPath))
	}
	manifestSrc := project.ScaffoldManifest(projName)
	if _, err := project.ParseManifest(manifestSrc); err != nil {
		return emitUsageError(stderr, jsonMode, "init", fmt.Sprintf("invalid project name %q: %v", projName, err))
	}

	for _, sub := range []string{"src", "tests", "build"} {
		if err := os.MkdirAll(filepath.Join(targetDir, sub), 0o755); err != nil {
			return emitCLIError(stderr, jsonMode, "init", "ELEN-CLI-0011", err.Error())
		}
	}
	files := map[string]string{
		manifestPath:                                    manifestSrc,
		filepath.Join(targetDir, "elen.lock"):           (&project.Lockfile{Version: 1}).Format(),
		filepath.Join(targetDir, "src", "main.elen"):    project.ScaffoldMain(projName),
		filepath.Join(targetDir, "tests", "basic.elen"): project.ScaffoldTest(),
	}
	for p, body := range files {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return emitCLIError(stderr, jsonMode, "init", "ELEN-CLI-0011", err.Error())
		}
	}

	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command": "init",
			"project": projName,
			"path":    targetDir,
			"ok":      true,
		}, ExitOK)
	}
	fmt.Fprintf(stdout, "initialized Elenktis project %q at %s\n", projName, targetDir)
	return ExitOK
}

func cmdCheck(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := "."
	if len(args) > 0 {
		target = args[0]
	}
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, _, err := loadTargetUnits(target, false, bag)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "check", "ELEN-CLI-0020", err.Error())
	}
	if !bag.HasErrors() {
		resolved := resolver.Resolve(units, bag)
		semantic.Validate(resolved, bag)
		typed := types.Check(resolved, types.DefaultConfig(), bag)
		_ = ownership.Check(typed, bag)
	}
	diags := bag.Diagnostics()
	if bag.HasErrors() {
		return writeDiagnosticsResult(stderr, jsonMode, "check", ExitError, diags)
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":     "check",
			"modules":     len(units),
			"diagnostics": diags,
			"ok":          true,
		}, ExitOK)
	}
	fmt.Fprintf(stdout, "check passed (%d module(s), 0 errors)\n", len(units))
	return ExitOK
}

func cmdBuild(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target, outPath, err := parseTargetAndOutFlag(args, "")
	if err != nil {
		return emitUsageError(stderr, jsonMode, "build", err.Error())
	}
	if target == "" {
		target = "."
	}
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, man, err := loadTargetUnits(target, false, bag)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "build", "ELEN-CLI-0020", err.Error())
	}
	artBytes, art, ok := compileUnits(units, bag)
	if !ok {
		return writeDiagnosticsResult(stderr, jsonMode, "build", ExitError, bag.Diagnostics())
	}

	if outPath == "" {
		outName := "app"
		outDir := "build"
		if man != nil {
			outName = man.Project.Name
			if strings.HasSuffix(target, ".elen") {
				outDir = filepath.Join(filepath.Dir(target), man.Build.Output)
			} else {
				outDir = filepath.Join(target, man.Build.Output)
			}
		} else if info, stErr := os.Stat(target); stErr == nil && info.IsDir() {
			outDir = filepath.Join(target, "build")
		} else {
			outDir = filepath.Dir(target)
		}
		ext := ".elbc"
		if art.Header.Kind == artifact.KindELRP {
			ext = ".elrp"
		}
		outPath = filepath.Join(outDir, outName+ext)
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return emitCLIError(stderr, jsonMode, "build", "ELEN-CLI-0021", err.Error())
	}
	if err := os.WriteFile(outPath, artBytes, 0o644); err != nil {
		return emitCLIError(stderr, jsonMode, "build", "ELEN-CLI-0021", err.Error())
	}

	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command": "build",
			"output":  outPath,
			"kind":    art.Header.Kind.String(),
			"bytes":   len(artBytes),
			"ok":      true,
		}, ExitOK)
	}
	fmt.Fprintf(stdout, "built %s (%s, %d bytes)\n", outPath, art.Header.Kind.String(), len(artBytes))
	return ExitOK
}

func cmdRun(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := "."
	if len(args) > 0 {
		target = args[0]
	}

	var artBytes []byte
	var diags []source.Diagnostic
	if strings.HasSuffix(target, ".elbc") || strings.HasSuffix(target, ".elrp") {
		raw, err := os.ReadFile(target)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "run", "ELEN-CLI-0030", err.Error())
		}
		artBytes = raw
	} else {
		bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
		units, _, err := loadTargetUnits(target, false, bag)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "run", "ELEN-CLI-0030", err.Error())
		}
		raw, _, ok := compileUnits(units, bag)
		if !ok {
			return writeDiagnosticsResult(stderr, jsonMode, "run", ExitError, bag.Diagnostics())
		}
		artBytes = raw
		diags = bag.Diagnostics()
	}

	cfg := engine.DefaultConfig()
	if !jsonMode {
		cfg.LogWriter = stdout
	}
	prog, err := engine.LoadArtifact(artBytes, cfg)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "run", "ELEN-CLI-0031", err.Error())
	}
	vm, err := engine.New(prog, cfg)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "run", "ELEN-CLI-0031", err.Error())
	}
	defer func() { _ = vm.Close() }()
	res, err := vm.RunMain(context.Background())
	if err != nil {
		return emitCLIError(stderr, jsonMode, "run", "ELEN-CLI-0032", err.Error())
	}

	exitVal := 0
	if res.Kind == memory.ValInt && res.Int != 0 {
		exitVal = ExitError
	}
	if res.Kind == memory.ValResult && !res.IsOk {
		exitVal = ExitError
	}

	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":     "run",
			"result":      memory.Format(res),
			"fuel_used":   vm.Meter().FuelUsed(),
			"logs":        vm.LogSink.Snapshot(),
			"diagnostics": diags,
			"ok":          exitVal == ExitOK,
		}, exitVal)
	}
	return exitVal
}

func cmdTest(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := "."
	cfg := testrunner.DefaultConfig()
	for i := 0; i < len(args); i++ {
		if args[i] == "--filter" && i+1 < len(args) {
			cfg.Filter = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--filter=") {
			cfg.Filter = strings.TrimPrefix(args[i], "--filter=")
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			return emitUsageError(stderr, jsonMode, "test", fmt.Sprintf("unknown flag %q", args[i]))
		}
		target = args[i]
	}

	var report *testrunner.Report
	var err error
	if strings.HasSuffix(target, ".elen") {
		raw, rErr := os.ReadFile(target)
		if rErr != nil {
			return emitCLIError(stderr, jsonMode, "test", "ELEN-CLI-0040", rErr.Error())
		}
		report, err = testrunner.RunInputs([]resolver.SourceInput{{Path: target, Content: raw}}, cfg)
	} else {
		report, err = testrunner.RunDirectory(target, cfg)
	}
	if err != nil {
		if report != nil && len(report.Diagnostics) > 0 {
			return writeDiagnosticsResult(stderr, jsonMode, "test", ExitError, report.Diagnostics)
		}
		return emitCLIError(stderr, jsonMode, "test", "ELEN-CLI-0040", err.Error())
	}

	code := ExitOK
	if report.Failed > 0 {
		code = ExitError
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":     "test",
			"total":       report.Total,
			"passed":      report.Passed,
			"failed":      report.Failed,
			"duration_ms": report.DurationMs,
			"results":     report.Results,
		}, code)
	}
	for _, r := range report.Results {
		status := "PASS"
		if !r.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(stdout, "%s %s (%dms, %d fuel)\n", status, r.FullName, r.DurationMs, r.FuelUsed)
		if r.Error != "" {
			fmt.Fprintf(stdout, "  error: %s\n", r.Error)
		}
	}
	fmt.Fprintf(stdout, "summary: %d passed, %d failed, %d total\n", report.Passed, report.Failed, report.Total)
	return code
}
