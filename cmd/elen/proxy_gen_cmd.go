package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"elenktis/compiler/artifact"
	"elenktis/compiler/source"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/openapi"
)

func cmdProxyDiff(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	if len(args) != 2 {
		return emitUsageError(stderr, jsonMode, "proxy diff", "usage: elen proxy diff <old.elrp> <new.elrp>")
	}
	oldB, err := artifacts.LoadFile(args[0], artifacts.DefaultLoadConfig())
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy diff", "ELEN-ART-0002", err.Error())
	}
	newB, err := artifacts.LoadFile(args[1], artifacts.DefaultLoadConfig())
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy diff", "ELEN-ART-0002", err.Error())
	}
	var added, removed, changed []string
	oldRoutes := oldB.Registry.RoutesByID
	newRoutes := newB.Registry.RoutesByID
	for id, nr := range newRoutes {
		or, ok := oldRoutes[id]
		if !ok {
			added = append(added, fmt.Sprintf("%s (%s %s)", id, nr.Request.Method, nr.Request.CanonicalPath))
			continue
		}
		var diffs []string
		if or.Request.Method != nr.Request.Method || or.Request.CanonicalPath != nr.Request.CanonicalPath {
			diffs = append(diffs, fmt.Sprintf("route %s %s -> %s %s", or.Request.Method, or.Request.CanonicalPath, nr.Request.Method, nr.Request.CanonicalPath))
		}
		if or.Request.Authentication != nr.Request.Authentication {
			diffs = append(diffs, fmt.Sprintf("auth %s -> %s", or.Request.Authentication, nr.Request.Authentication))
		}
		if or.Request.Signature != nr.Request.Signature {
			diffs = append(diffs, fmt.Sprintf("signature %s -> %s", or.Request.Signature, nr.Request.Signature))
		}
		if or.Backend.Origin != nr.Backend.Origin {
			diffs = append(diffs, fmt.Sprintf("origin %s -> %s", or.Backend.Origin, nr.Backend.Origin))
		}
		if len(diffs) > 0 {
			changed = append(changed, fmt.Sprintf("%s: %s", id, strings.Join(diffs, ", ")))
		}
	}
	for id, or := range oldRoutes {
		if _, ok := newRoutes[id]; !ok {
			removed = append(removed, fmt.Sprintf("%s (%s %s)", id, or.Request.Method, or.Request.CanonicalPath))
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":    "proxy diff",
			"old_digest": oldB.Header.DigestHex,
			"new_digest": newB.Header.DigestHex,
			"added":      added,
			"removed":    removed,
			"changed":    changed,
		}, ExitOK)
	}
	if len(added) == 0 && len(removed) == 0 && len(changed) == 0 {
		fmt.Fprintln(stdout, "no route or policy differences detected")
		return ExitOK
	}
	for _, a := range added {
		fmt.Fprintf(stdout, "+ %s\n", a)
	}
	for _, r := range removed {
		fmt.Fprintf(stdout, "- %s\n", r)
	}
	for _, c := range changed {
		fmt.Fprintf(stdout, "~ %s\n", c)
	}
	return ExitOK
}

func cmdProxyLint(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	if len(args) != 1 {
		return emitUsageError(stderr, jsonMode, "proxy lint", "usage: elen proxy lint <file.elen|artifact.elrp>")
	}
	m, err := loadManifestFromTarget(args[0])
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy lint", "ELEN-PRX-0014", err.Error())
	}
	findings := blueprint.LintManifest(m)
	if jsonMode {
		return writeJSON(stdout, map[string]any{"command": "proxy lint", "findings": findings, "count": len(findings)}, ExitOK)
	}
	if len(findings) == 0 {
		fmt.Fprintln(stdout, "lint passed with no findings")
		return ExitOK
	}
	for _, f := range findings {
		fmt.Fprintf(stdout, "[%s] %s (%s): %s\n", strings.ToUpper(string(f.Severity)), f.Rule, f.Scope, f.Message)
	}
	return ExitOK
}

func cmdProxyOpenAPI(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	if len(args) < 2 {
		return emitUsageError(stderr, jsonMode, "proxy openapi", "usage: elen proxy openapi <export|import> <file> [--out <path>]")
	}
	action, input := args[0], args[1]
	outPath := ""
	for i := 2; i < len(args); i++ {
		switch {
		case (args[i] == "-o" || args[i] == "--out") && i+1 < len(args):
			outPath = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--out="):
			outPath = strings.TrimPrefix(args[i], "--out=")
		}
	}
	switch action {
	case "export":
		m, err := loadManifestFromTarget(input)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "proxy openapi export", "ELEN-PRX-0014", err.Error())
		}
		data, err := openapi.ExportOpenAPI31(m)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "proxy openapi export", "ELEN-PRX-0014", err.Error())
		}
		return emitOrWriteFile(outPath, data, stdout, stderr, jsonMode, "proxy openapi export")
	case "import":
		raw, err := os.ReadFile(input)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "proxy openapi import", "ELEN-CLI-0020", err.Error())
		}
		elenSrc, err := openapi.ImportOpenAPIToElen(raw, "", "")
		if err != nil {
			return emitCLIError(stderr, jsonMode, "proxy openapi import", "ELEN-PRX-0014", err.Error())
		}
		return emitOrWriteFile(outPath, []byte(elenSrc), stdout, stderr, jsonMode, "proxy openapi import")
	default:
		return emitUsageError(stderr, jsonMode, "proxy openapi", fmt.Sprintf("unknown action %q (expected export or import)", action))
	}
}

func loadManifestFromTarget(target string) (*blueprint.Manifest, error) {
	if strings.HasSuffix(target, ".elrp") {
		b, err := artifacts.LoadFile(target, artifacts.DefaultLoadConfig())
		if err != nil {
			return nil, err
		}
		return b.Manifest, nil
	}
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, _, err := loadTargetUnits(target, false, bag)
	if err != nil {
		return nil, err
	}
	raw, dec, ok := compileUnits(units, bag)
	if !ok {
		return nil, fmt.Errorf("compilation failed with %d diagnostic(s)", len(bag.Diagnostics()))
	}
	if dec.Header.Kind != artifact.KindELRP {
		return nil, fmt.Errorf("target contains no proxy declarations")
	}
	b, err := artifacts.LoadBytes(raw, artifacts.DefaultLoadConfig())
	if err != nil {
		return nil, err
	}
	return b.Manifest, nil
}

func emitOrWriteFile(outPath string, data []byte, stdout, stderr io.Writer, jsonMode bool, cmd string) int {
	if outPath == "" {
		_, _ = stdout.Write(data)
		return ExitOK
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return emitCLIError(stderr, jsonMode, cmd, "ELEN-CLI-0021", err.Error())
	}
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		return emitCLIError(stderr, jsonMode, cmd, "ELEN-CLI-0021", err.Error())
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{"command": cmd, "output": outPath, "bytes": len(data), "ok": true}, ExitOK)
	}
	fmt.Fprintf(stdout, "wrote %s (%d bytes)\n", outPath, len(data))
	return ExitOK
}

func toCamelIdent(s string) string {
	if s == "" {
		return "request"
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '_' || r == '-' || r == '.' || r == ' ' })
	if len(parts) == 0 {
		return "request"
	}
	parts[0] = strings.ToLower(parts[0][:1]) + parts[0][1:]
	for i := 1; i < len(parts); i++ {
		if len(parts[i]) > 0 {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}
