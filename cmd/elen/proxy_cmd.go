package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"elenktis/compiler/artifact"
	"elenktis/compiler/source"
	"elenktis/proxy/artifacts"
)

func cmdProxy(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	if len(args) == 0 {
		return emitUsageError(stderr, jsonMode, "proxy", "missing subcommand for 'proxy' (expected validate, build, run, state-server, inspect, or test)")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "validate":
		return cmdProxyValidate(rest, stdout, stderr, jsonMode)
	case "build":
		return cmdProxyBuild(rest, stdout, stderr, jsonMode)
	case "inspect":
		return cmdProxyInspect(rest, stdout, stderr, jsonMode)
	case "run":
		return cmdProxyRun(rest, stdout, stderr, jsonMode)
	case "state-server", "replay-server":
		return cmdProxyStateServer(rest, stdout, stderr, jsonMode)
	case "test":
		return cmdProxyTest(rest, stdout, stderr, jsonMode)
	case "init":
		return cmdProxyInit(rest, stdout, stderr, jsonMode)
	case "diff":
		return cmdProxyDiff(rest, stdout, stderr, jsonMode)
	case "client-gen":
		return cmdProxyClientGen(rest, stdout, stderr, jsonMode)
	case "doctor":
		return cmdProxyDoctor(rest, stdout, stderr, jsonMode)
	case "lint":
		return cmdProxyLint(rest, stdout, stderr, jsonMode)
	case "openapi":
		return cmdProxyOpenAPI(rest, stdout, stderr, jsonMode)
	case "shadow":
		return cmdProxyAdminAction("shadow", rest, stdout, stderr, jsonMode)
	case "promote":
		return cmdProxyAdminAction("promote", rest, stdout, stderr, jsonMode)
	case "rollback":
		return cmdProxyAdminAction("rollback", rest, stdout, stderr, jsonMode)
	default:
		return emitUsageError(stderr, jsonMode, "proxy "+sub, fmt.Sprintf("unknown proxy subcommand %q", sub))
	}
}

func cmdProxyValidate(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := "."
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			return emitUsageError(stderr, jsonMode, "proxy validate", fmt.Sprintf("unknown flag %q", a))
		}
		target = a
	}
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, _, err := loadTargetUnits(target, false, bag)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy validate", "ELEN-CLI-0020", err.Error())
	}
	raw, dec, ok := compileUnits(units, bag)
	if !ok {
		return writeDiagnosticsResult(stderr, jsonMode, "proxy validate", ExitError, bag.Diagnostics())
	}
	if dec.Header.Kind != artifact.KindELRP {
		return emitCLIError(stderr, jsonMode, "proxy validate", "ELEN-PRX-0005", "target contains no proxy or backend declarations (.elrp required)")
	}
	bundle, err := artifacts.LoadBytes(raw, artifacts.DefaultLoadConfig())
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy validate", "ELEN-PRX-0014", err.Error())
	}

	routeCount := len(bundle.Registry.RoutesByID)
	hookCount := 0
	for _, p := range bundle.Manifest.Proxies {
		hookCount += len(p.Hooks)
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":       "proxy validate",
			"module":        bundle.ModuleName,
			"digest_sha512": bundle.Header.DigestHex,
			"backends":      len(bundle.Manifest.Backends),
			"proxies":       len(bundle.Manifest.Proxies),
			"routes":        routeCount,
			"hooks":         hookCount,
			"ok":            true,
		}, ExitOK)
	}
	fmt.Fprintf(stdout, "proxy validation passed (%d proxy(s), %d route(s), %d backend(s), %d hook(s))\n",
		len(bundle.Manifest.Proxies), routeCount, len(bundle.Manifest.Backends), hookCount)
	return ExitOK
}

func cmdProxyBuild(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := "."
	outPath := ""
	manifestPath := ""
	hasTarget := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-o" || a == "--out") && i+1 < len(args):
			outPath = args[i+1]
			i++
		case strings.HasPrefix(a, "-o="):
			outPath = strings.TrimPrefix(a, "-o=")
		case strings.HasPrefix(a, "--out="):
			outPath = strings.TrimPrefix(a, "--out=")
		case a == "--manifest" && i+1 < len(args):
			manifestPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--manifest="):
			manifestPath = strings.TrimPrefix(a, "--manifest=")
		case strings.HasPrefix(a, "-"):
			return emitUsageError(stderr, jsonMode, "proxy build", fmt.Sprintf("unknown flag %q", a))
		default:
			if hasTarget {
				return emitUsageError(stderr, jsonMode, "proxy build", fmt.Sprintf("unexpected extra argument %q", a))
			}
			target = a
			hasTarget = true
		}
	}

	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, man, err := loadTargetUnits(target, false, bag)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy build", "ELEN-CLI-0020", err.Error())
	}
	raw, dec, ok := compileUnits(units, bag)
	if !ok {
		return writeDiagnosticsResult(stderr, jsonMode, "proxy build", ExitError, bag.Diagnostics())
	}
	if dec.Header.Kind != artifact.KindELRP {
		return emitCLIError(stderr, jsonMode, "proxy build", "ELEN-PRX-0005", "target contains no proxy or backend declarations (.elrp required)")
	}
	bundle, err := artifacts.LoadBytes(raw, artifacts.DefaultLoadConfig())
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy build", "ELEN-PRX-0014", err.Error())
	}

	if outPath == "" {
		outName := "proxy"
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
			base := strings.TrimSuffix(filepath.Base(target), ".elen")
			if base != "" {
				outName = base
			}
		}
		outPath = filepath.Join(outDir, outName+".elrp")
	}
	if manifestPath == "" {
		if strings.HasSuffix(outPath, ".elrp") {
			manifestPath = strings.TrimSuffix(outPath, ".elrp") + ".manifest.json"
		} else {
			manifestPath = outPath + ".manifest.json"
		}
	}

	pubJSON, err := bundle.Manifest.MarshalPublicCanonical(bundle.Header.DigestHex)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy build", "ELEN-PRX-0014", err.Error())
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return emitCLIError(stderr, jsonMode, "proxy build", "ELEN-CLI-0021", err.Error())
	}
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o755); err != nil {
		return emitCLIError(stderr, jsonMode, "proxy build", "ELEN-CLI-0021", err.Error())
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		return emitCLIError(stderr, jsonMode, "proxy build", "ELEN-CLI-0021", err.Error())
	}
	if err := os.WriteFile(manifestPath, pubJSON, 0o644); err != nil {
		return emitCLIError(stderr, jsonMode, "proxy build", "ELEN-CLI-0021", err.Error())
	}

	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":       "proxy build",
			"output":        outPath,
			"manifest":      manifestPath,
			"digest_sha512": bundle.Header.DigestHex,
			"bytes":         len(raw),
			"routes":        len(bundle.Registry.RoutesByID),
			"ok":            true,
		}, ExitOK)
	}
	fmt.Fprintf(stdout, "built %s (%d bytes) and manifest %s (%d route(s))\n",
		outPath, len(raw), manifestPath, len(bundle.Registry.RoutesByID))
	return ExitOK
}

func cmdProxyInspect(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := ""
	publicOnly := false
	for _, a := range args {
		switch {
		case a == "--public-manifest":
			publicOnly = true
		case strings.HasPrefix(a, "-"):
			return emitUsageError(stderr, jsonMode, "proxy inspect", fmt.Sprintf("unknown flag %q", a))
		default:
			if target != "" {
				return emitUsageError(stderr, jsonMode, "proxy inspect", fmt.Sprintf("unexpected extra argument %q", a))
			}
			target = a
		}
	}
	if target == "" {
		return emitUsageError(stderr, jsonMode, "proxy inspect", "missing required <artifact.elrp> argument")
	}
	bundle, err := artifacts.LoadFile(target, artifacts.DefaultLoadConfig())
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy inspect", "ELEN-ART-0002", err.Error())
	}
	if publicOnly {
		pubJSON, err := bundle.Manifest.MarshalPublicCanonical(bundle.Header.DigestHex)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "proxy inspect", "ELEN-PRX-0014", err.Error())
		}
		_, _ = stdout.Write(pubJSON)
		return ExitOK
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":      "proxy inspect",
			"header":       bundle.Header,
			"module":       bundle.ModuleName,
			"entry_point":  bundle.EntryPoint,
			"capabilities": bundle.Capabilities,
			"functions":    bundle.Functions,
			"manifest":     bundle.Manifest,
		}, ExitOK)
	}

	fmt.Fprintf(stdout, "Artifact: %s (%s, format v%d, bytecode v%d, lang %s, vm %s)\n",
		target, bundle.Header.Kind, bundle.Header.FormatVersion, bundle.Header.BytecodeVersion,
		bundle.Header.LanguageVersion, bundle.Header.TargetVMVersion)
	fmt.Fprintf(stdout, "SHA-512:  %s (signed=%v)\n", bundle.Header.DigestHex, bundle.Header.Signed)
	fmt.Fprintf(stdout, "Module:   %s (functions=%d, capabilities=%d)\n",
		bundle.ModuleName, len(bundle.Functions), len(bundle.Capabilities))
	for _, b := range bundle.Manifest.Backends {
		fmt.Fprintf(stdout, "Backend:  %s -> %s (tls=%s, allow_redirects=%v)\n", b.Name, b.Origin, b.TLS, b.AllowRedirects)
	}
	for _, p := range bundle.Manifest.Proxies {
		fmt.Fprintf(stdout, "Proxy:    %s listen=%s (max_body=%dB, max_conc=%d, timeout=%dns)\n",
			p.Name, p.Listen, p.Limits.MaxBodyBytes, p.Limits.MaxConcurrentRequests, p.Limits.RequestTimeoutNs)
		for _, h := range p.Hooks {
			fmt.Fprintf(stdout, "  Hook:   %s -> %s.%s (func#%d)\n", h.Stage, h.Module, h.Function, h.FuncID)
		}
		for _, r := range p.Requests {
			fmt.Fprintf(stdout, "  Route:  [%s] %s %s (auth=%s, sig=%s)\n",
				r.ID, r.Method, r.CanonicalPath, r.Authentication, r.Signature)
		}
	}
	return ExitOK
}
