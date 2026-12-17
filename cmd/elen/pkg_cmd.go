package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/internal/project"
	"elenktis/tools/docgen"
	"elenktis/tools/formatter"
	"elenktis/tools/linter"
)

func cmdFmt(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	checkOnly := false
	target := "."
	for _, a := range args {
		switch {
		case a == "--check":
			checkOnly = true
		case strings.HasPrefix(a, "-"):
			return emitUsageError(stderr, jsonMode, "fmt", fmt.Sprintf("unknown flag %q", a))
		default:
			target = a
		}
	}

	files, err := collectFormatFiles(target)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "fmt", "ELEN-CLI-0050", err.Error())
	}

	var changed []string
	for _, p := range files {
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return emitCLIError(stderr, jsonMode, "fmt", "ELEN-CLI-0050", rErr.Error())
		}
		needs, formatted, diags, fErr := formatter.NeedsFormat(p, raw)
		if fErr != nil {
			if len(diags) > 0 {
				return writeDiagnosticsResult(stderr, jsonMode, "fmt", ExitError, diags)
			}
			return emitCLIError(stderr, jsonMode, "fmt", "ELEN-CLI-0051", fErr.Error())
		}
		if !needs {
			continue
		}
		changed = append(changed, p)
		if !checkOnly {
			if wErr := os.WriteFile(p, formatted, 0o644); wErr != nil {
				return emitCLIError(stderr, jsonMode, "fmt", "ELEN-CLI-0052", wErr.Error())
			}
		}
	}

	if checkOnly && len(changed) > 0 {
		if jsonMode {
			return writeJSON(stderr, map[string]any{
				"command":     "fmt",
				"check":       true,
				"unformatted": changed,
				"ok":          false,
			}, ExitError)
		}
		for _, p := range changed {
			fmt.Fprintf(stderr, "needs formatting: %s\n", p)
		}
		return ExitError
	}

	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":   "fmt",
			"check":     checkOnly,
			"formatted": changed,
			"files":     len(files),
			"ok":        true,
		}, ExitOK)
	}
	for _, p := range changed {
		fmt.Fprintf(stdout, "formatted %s\n", p)
	}
	return ExitOK
}

func collectFormatFiles(target string) ([]string, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{target}, nil
	}
	inputs, err := collectElenInputs(target, true)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(inputs))
	for i, in := range inputs {
		out[i] = filepath.Join(target, filepath.FromSlash(in.Path))
	}
	return out, nil
}

func cmdLint(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	strict := false
	target := "."
	for _, a := range args {
		switch {
		case a == "--strict":
			strict = true
		case strings.HasPrefix(a, "-"):
			return emitUsageError(stderr, jsonMode, "lint", fmt.Sprintf("unknown flag %q", a))
		default:
			target = a
		}
	}

	var diags []source.Diagnostic
	var err error
	info, stErr := os.Stat(target)
	if stErr != nil {
		return emitCLIError(stderr, jsonMode, "lint", "ELEN-CLI-0060", stErr.Error())
	}
	if !info.IsDir() {
		raw, rErr := os.ReadFile(target)
		if rErr != nil {
			return emitCLIError(stderr, jsonMode, "lint", "ELEN-CLI-0060", rErr.Error())
		}
		diags, err = linter.LintInputs([]resolver.SourceInput{{Path: target, Content: raw}})
	} else {
		diags, err = linter.LintDirectory(target)
	}
	if err != nil {
		if len(diags) > 0 {
			return writeDiagnosticsResult(stderr, jsonMode, "lint", ExitError, diags)
		}
		return emitCLIError(stderr, jsonMode, "lint", "ELEN-CLI-0061", err.Error())
	}

	hasErr := false
	for _, d := range diags {
		if d.Severity == source.SeverityError || (strict && d.Severity == source.SeverityWarning) {
			hasErr = true
			break
		}
	}
	code := ExitOK
	if hasErr {
		code = ExitError
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":     "lint",
			"diagnostics": diags,
			"ok":          code == ExitOK,
		}, code)
	}
	for _, d := range diags {
		fmt.Fprintln(stderr, d.FormatText())
	}
	if code == ExitOK && len(diags) == 0 {
		fmt.Fprintln(stdout, "lint passed (0 issues)")
	}
	return code
}

func cmdDoc(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target, outDir, err := parseTargetAndOutFlag(args, "")
	if err != nil {
		return emitUsageError(stderr, jsonMode, "doc", err.Error())
	}
	if target == "" {
		target = "."
	}
	if outDir == "" {
		outDir = filepath.Join(target, "build", "docs")
	}
	written, err := docgen.WriteDirectory(target, outDir)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "doc", "ELEN-CLI-0070", err.Error())
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command": "doc",
			"output":  outDir,
			"files":   written,
			"ok":      true,
		}, ExitOK)
	}
	fmt.Fprintf(stdout, "generated %d documentation file(s) in %s\n", len(written), outDir)
	return ExitOK
}

func cmdPackage(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	if len(args) == 0 {
		return emitUsageError(stderr, jsonMode, "package", "missing subcommand for 'package' (expected 'build' or 'verify')")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "build":
		target, outPath, err := parseTargetAndOutFlag(rest, "")
		if err != nil {
			return emitUsageError(stderr, jsonMode, "package build", err.Error())
		}
		if target == "" {
			target = "."
		}
		if outPath == "" {
			man, mErr := project.LoadManifest(filepath.Join(target, "elen.toml"))
			if mErr != nil {
				return emitCLIError(stderr, jsonMode, "package build", "ELEN-CLI-0080", mErr.Error())
			}
			outPath = filepath.Join(target, man.Build.Output, fmt.Sprintf("%s-%s.elpkg", man.Project.Name, man.Project.Version))
		}
		summary, err := project.BuildPackage(target, outPath)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "package build", "ELEN-CLI-0081", err.Error())
		}
		if jsonMode {
			return writeJSON(stdout, map[string]any{
				"command": "package build",
				"output":  outPath,
				"package": summary,
				"ok":      true,
			}, ExitOK)
		}
		fmt.Fprintf(stdout, "built package %s (%s sha512:%s)\n", outPath, summary.Version, summary.SHA512)
		return ExitOK

	case "verify":
		pkgPath := ""
		expectedSHA := ""
		for i := 0; i < len(rest); i++ {
			if rest[i] == "--sha512" && i+1 < len(rest) {
				expectedSHA = rest[i+1]
				i++
				continue
			}
			if strings.HasPrefix(rest[i], "--sha512=") {
				expectedSHA = strings.TrimPrefix(rest[i], "--sha512=")
				continue
			}
			if strings.HasPrefix(rest[i], "-") {
				return emitUsageError(stderr, jsonMode, "package verify", fmt.Sprintf("unknown flag %q", rest[i]))
			}
			pkgPath = rest[i]
		}
		if pkgPath == "" {
			return emitUsageError(stderr, jsonMode, "package verify", "missing required <archive.elpkg> argument")
		}
		summary, err := project.VerifyPackage(pkgPath, expectedSHA)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "package verify", "ELEN-CLI-0082", err.Error())
		}
		if jsonMode {
			return writeJSON(stdout, map[string]any{
				"command": "package verify",
				"package": summary,
				"ok":      true,
			}, ExitOK)
		}
		fmt.Fprintf(stdout, "verified %s@%s (%d files, sha512:%s)\n", summary.Name, summary.Version, summary.FileCount, summary.SHA512)
		return ExitOK

	default:
		return emitUsageError(stderr, jsonMode, "package "+sub, fmt.Sprintf("unknown package subcommand %q", sub))
	}
}
