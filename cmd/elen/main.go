// Command elen is the Elenktis compiler, runtime, package, and Request Proxy CLI.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"elenktis/compiler/source"
	"elenktis/internal/version"
)

// Stable CLI exit codes.
const (
	ExitOK           = 0
	ExitError        = 1
	ExitUsage        = 2
	ExitStagePending = 3
)

type commandSpec struct {
	Name        string `json:"name"`
	Usage       string `json:"usage"`
	Summary     string `json:"summary"`
	TargetStage string `json:"target_stage"`
	Available   bool   `json:"available"`
}

var commandCatalog = []commandSpec{
	{Name: "init", Usage: "elen init <project>", Summary: "Initialize a new Elenktis project", TargetStage: "Stage 8", Available: true},
	{Name: "check", Usage: "elen check [path]", Summary: "Type-check and ownership-check an Elenktis project", TargetStage: "Stage 5", Available: true},
	{Name: "build", Usage: "elen build [path] [-o out]", Summary: "Compile Elenktis source into verified .elbc bytecode", TargetStage: "Stage 6", Available: true},
	{Name: "run", Usage: "elen run [path]", Summary: "Execute a compiled Elenktis program in the VM", TargetStage: "Stage 7", Available: true},
	{Name: "test", Usage: "elen test [path] [--filter]", Summary: "Run Elenktis unit and conformance tests", TargetStage: "Stage 8", Available: true},
	{Name: "fmt", Usage: "elen fmt [--check] [path]", Summary: "Format Elenktis source files deterministically", TargetStage: "Stage 8", Available: true},
	{Name: "lint", Usage: "elen lint [--strict] [path]", Summary: "Run static analysis and security lint checks", TargetStage: "Stage 8", Available: true},
	{Name: "doc", Usage: "elen doc [path] [-o dir]", Summary: "Generate module documentation", TargetStage: "Stage 8", Available: true},
	{Name: "package build", Usage: "elen package build [path]", Summary: "Build a content-addressed Elenktis package archive", TargetStage: "Stage 8", Available: true},
	{Name: "package verify", Usage: "elen package verify <pkg>", Summary: "Verify package archive checksums and lockfile", TargetStage: "Stage 8", Available: true},
	{Name: "proxy validate", Usage: "elen proxy validate [path]", Summary: "Validate Request Proxy declarations and security rules", TargetStage: "Stage 10", Available: true},
	{Name: "proxy build", Usage: "elen proxy build [path] [-o out]", Summary: "Compile proxy source to verified .elrp artifact and manifest", TargetStage: "Stage 10", Available: true},
	{Name: "proxy run", Usage: "elen proxy run [path] [--dev-http]", Summary: "Start the Elenktis Request Proxy runtime", TargetStage: "Stage 11", Available: true},
	{Name: "proxy state-server", Usage: "elen proxy state-server [--listen addr]", Summary: "Run shared replay, rate-limit, and session state server", TargetStage: "Stage 11", Available: true},
	{Name: "proxy inspect", Usage: "elen proxy inspect <artifact.elrp>", Summary: "Inspect .elrp artifact metadata and blueprints", TargetStage: "Stage 10", Available: true},
	{Name: "proxy test", Usage: "elen proxy test [path]", Summary: "Run proxy blueprint and security tests", TargetStage: "Stage 12", Available: true},
	{Name: "connector", Usage: "elen connector --edge addr --id id", Summary: "Run outbound-only PQ reverse tunnel connector", TargetStage: "Stage 13", Available: true},
	{Name: "ca", Usage: "elen ca <init|issue> [flags]", Summary: "Manage ephemeral mTLS CA and short-lived certs", TargetStage: "Stage 13", Available: true},
	{Name: "version", Usage: "elen version", Summary: "Print Elenktis language, spec, and runtime versions", TargetStage: "Stage 0", Available: true},
	{Name: "help", Usage: "elen help", Summary: "Display CLI usage and command reference", TargetStage: "Stage 0", Available: true},
}

type jsonDiagnosticOutput struct {
	Command     string              `json:"command"`
	ExitCode    int                 `json:"exit_code"`
	Diagnostics []source.Diagnostic `json:"diagnostics"`
}

func main() {
	os.Exit(Run(os.Args[1:], os.Stdout, os.Stderr))
}

// Run executes the elen CLI with explicit arguments and I/O streams.
func Run(args []string, stdout, stderr io.Writer) int {
	jsonMode, cleanArgs := extractJSONFlag(args)

	if len(cleanArgs) == 0 {
		return runHelp(stdout, jsonMode)
	}

	cmd := cleanArgs[0]
	rest := cleanArgs[1:]

	switch cmd {
	case "help", "-h", "--help":
		return runHelp(stdout, jsonMode)
	case "version", "-v", "--version":
		return runVersion(stdout, jsonMode)
	case "init":
		return cmdInit(rest, stdout, stderr, jsonMode)
	case "check":
		return cmdCheck(rest, stdout, stderr, jsonMode)
	case "build":
		return cmdBuild(rest, stdout, stderr, jsonMode)
	case "run":
		return cmdRun(rest, stdout, stderr, jsonMode)
	case "test":
		return cmdTest(rest, stdout, stderr, jsonMode)
	case "fmt":
		return cmdFmt(rest, stdout, stderr, jsonMode)
	case "lint":
		return cmdLint(rest, stdout, stderr, jsonMode)
	case "doc":
		return cmdDoc(rest, stdout, stderr, jsonMode)
	case "package":
		return cmdPackage(rest, stdout, stderr, jsonMode)
	case "proxy":
		return cmdProxy(rest, stdout, stderr, jsonMode)
	case "connector":
		return cmdConnector(rest, stdout, stderr, jsonMode)
	case "ca":
		return cmdCA(rest, stdout, stderr, jsonMode)
	default:
		return emitUsageError(stderr, jsonMode, cmd, fmt.Sprintf("unknown command %q", cmd))
	}
}

func extractJSONFlag(args []string) (bool, []string) {
	jsonMode := false
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--json" {
			jsonMode = true
			continue
		}
		out = append(out, a)
	}
	return jsonMode, out
}

func runVersion(w io.Writer, jsonMode bool) int {
	info := version.Current()
	if jsonMode {
		return writeJSON(w, info, ExitOK)
	}
	fmt.Fprintf(w, "elen %s (spec %s, language %s, bytecode v%d, artifact v%d, %s %s/%s)\n",
		info.CLIVersion,
		info.SpecVersion,
		info.LanguageVersion,
		info.BytecodeVersion,
		info.ArtifactFormatVersion,
		info.GoVersion,
		info.OS,
		info.Arch,
	)
	return ExitOK
}

func runHelp(w io.Writer, jsonMode bool) int {
	if jsonMode {
		return writeJSON(w, map[string]any{
			"version":  version.Current(),
			"commands": commandCatalog,
		}, ExitOK)
	}
	fmt.Fprintln(w, "Elenktis Language and Request Proxy CLI")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  elen <command> [arguments] [--json]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	for _, c := range commandCatalog {
		status := "ready"
		if !c.Available {
			status = "pending " + c.TargetStage
		}
		fmt.Fprintf(w, "  %-32s %s [%s]\n", c.Usage, c.Summary, status)
	}
	return ExitOK
}

func writeJSON(w io.Writer, payload any, code int) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
	return code
}

func emitUsageError(w io.Writer, jsonMode bool, cmd, msg string) int {
	d := source.NewDiagnostic("ELEN-CLI-0001", source.SeverityError, msg, source.Span{}).
		WithHelp("Run 'elen help' to inspect valid commands and usage.")
	return writeDiagnosticsResult(w, jsonMode, cmd, ExitUsage, []source.Diagnostic{d})
}

func emitStagePending(w io.Writer, jsonMode bool, cmd, stage string) int {
	msg := fmt.Sprintf("command %q is not yet implemented (scheduled for %s)", cmd, stage)
	d := source.NewDiagnostic("ELEN-CLI-0100", source.SeverityError, msg, source.Span{}).
		WithHelp(fmt.Sprintf("Complete %s in the Elenktis implementation sequence to enable %q.", stage, cmd))
	return writeDiagnosticsResult(w, jsonMode, cmd, ExitStagePending, []source.Diagnostic{d})
}

func emitCLIError(w io.Writer, jsonMode bool, cmd, codeStr, msg string) int {
	d := source.NewDiagnostic(codeStr, source.SeverityError, msg, source.Span{})
	return writeDiagnosticsResult(w, jsonMode, cmd, ExitError, []source.Diagnostic{d})
}

func writeDiagnosticsResult(w io.Writer, jsonMode bool, cmd string, code int, diags []source.Diagnostic) int {
	if diags == nil {
		diags = []source.Diagnostic{}
	}
	if jsonMode {
		return writeJSON(w, jsonDiagnosticOutput{
			Command:     strings.TrimSpace(cmd),
			ExitCode:    code,
			Diagnostics: diags,
		}, code)
	}
	for _, d := range diags {
		fmt.Fprintln(w, d.FormatText())
	}
	return code
}
