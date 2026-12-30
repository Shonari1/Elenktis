package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"elenktis/proxy/ca"
)

func cmdCA(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	if len(args) == 0 {
		return emitUsageError(stderr, jsonMode, "ca", "usage: elen ca <init|issue> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "init":
		fs := flag.NewFlagSet("elen ca init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cn := fs.String("cn", "elenktis-ephemeral-ca", "CA common name")
		ttl := fs.Duration("ttl", 24*time.Hour, "CA certificate validity duration")
		outFile := fs.String("out", "ca.pem", "Output path for CA trust anchor PEM")
		keyFile := fs.String("key-out", "ca.key", "Output path for CA private key PEM (0600)")
		if err := fs.Parse(rest); err != nil {
			return emitUsageError(stderr, jsonMode, "ca init", err.Error())
		}
		auth, err := ca.New(*cn, *ttl)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "ca init", "ELEN-CLI-0301", err.Error())
		}
		keyPEM, err := auth.RootKeyPEM()
		if err != nil {
			return emitCLIError(stderr, jsonMode, "ca init", "ELEN-CLI-0302", err.Error())
		}
		if err := os.WriteFile(*keyFile, keyPEM, 0o600); err != nil {
			return emitCLIError(stderr, jsonMode, "ca init", "ELEN-CLI-0302", err.Error())
		}
		if err := os.WriteFile(*outFile, auth.RootPEM(), 0o644); err != nil {
			return emitCLIError(stderr, jsonMode, "ca init", "ELEN-CLI-0302", err.Error())
		}
		if jsonMode {
			return writeJSON(stdout, map[string]string{"status": "initialized", "ca_cert": *outFile, "ca_key": *keyFile}, ExitOK)
		}
		fmt.Fprintf(stdout, "ephemeral CA root written to %s (key: %s)\n", *outFile, *keyFile)
		return ExitOK
	case "issue":
		fs := flag.NewFlagSet("elen ca issue", flag.ContinueOnError)
		fs.SetOutput(stderr)
		subject := fs.String("subject", "", "Leaf certificate CommonName")
		dns := fs.String("dns", "", "Comma-separated DNS SANs")
		ttl := fs.Duration("ttl", time.Hour, "Leaf validity (1m..24h)")
		caCert := fs.String("ca-cert", "ca.pem", "Path to persisted CA certificate PEM")
		caKey := fs.String("ca-key", "ca.key", "Path to persisted CA private key PEM")
		if err := fs.Parse(rest); err != nil {
			return emitUsageError(stderr, jsonMode, "ca issue", err.Error())
		}
		if *subject == "" {
			return emitUsageError(stderr, jsonMode, "ca issue", "--subject is required")
		}
		if *ttl <= 0 {
			return emitUsageError(stderr, jsonMode, "ca issue", "--ttl must be positive")
		}
		certPEM, err := readBoundedRegularFile(*caCert, 1<<20)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "ca issue", "ELEN-CLI-0303", fmt.Sprintf("read --ca-cert %q: %v", *caCert, err))
		}
		keyPEM, err := readBoundedRegularFile(*caKey, 1<<20)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "ca issue", "ELEN-CLI-0303", fmt.Sprintf("read --ca-key %q: %v", *caKey, err))
		}
		auth, err := ca.Load(certPEM, keyPEM)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "ca issue", "ELEN-CLI-0303", err.Error())
		}
		leaf, err := auth.IssueLeaf(*subject, splitCSV(*dns), *ttl)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "ca issue", "ELEN-CLI-0304", err.Error())
		}
		if jsonMode {
			return writeJSON(stdout, leaf, ExitOK)
		}
		fmt.Fprintf(stdout, "issued %s serial=%s expires=%s\n", leaf.Subject, leaf.SerialHex, leaf.NotAfter.Format(time.RFC3339))
		return ExitOK
	default:
		return emitUsageError(stderr, jsonMode, "ca", fmt.Sprintf("unknown ca subcommand %q (expected init or issue)", sub))
	}
}
