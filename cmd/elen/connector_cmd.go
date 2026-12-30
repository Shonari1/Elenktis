package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"

	"elenktis/proxy/tunnel"
)

func cmdConnector(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	fs := flag.NewFlagSet("elen connector", flag.ContinueOnError)
	fs.SetOutput(stderr)
	edgeAddr := fs.String("edge", "", "Elenktis EdgeHub TLS 1.3 address (host:port)")
	connID := fs.String("id", "", "Connector identity ID")
	backendName := fs.String("backend", "", "Logical backend name exposed over the tunnel")
	localTarget := fs.String("target", "", "Pinned local upstream host:port")
	keyFile := fs.String("key", "", "Path to hex-encoded ML-DSA-65 private key")
	allowCIDR := fs.String("allow-cidr", "", "Comma-separated egress CIDR allowlist")
	allowDomain := fs.String("allow-domain", "", "Comma-separated egress domain allowlist")
	if err := fs.Parse(args); err != nil {
		return emitUsageError(stderr, jsonMode, "connector", err.Error())
	}
	if *edgeAddr == "" || *connID == "" || *keyFile == "" {
		return emitUsageError(stderr, jsonMode, "connector", "--edge, --id, and --key are required")
	}
	rawHex, err := readBoundedRegularFile(*keyFile, 64<<10)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "connector", "ELEN-CLI-0201", fmt.Sprintf("read key file: %v", err))
	}
	privKey, err := hex.DecodeString(strings.TrimSpace(string(rawHex)))
	if err != nil {
		return emitCLIError(stderr, jsonMode, "connector", "ELEN-CLI-0202", "invalid hex ML-DSA-65 private key")
	}

	var egress *tunnel.EgressPolicy
	if *allowCIDR != "" || *allowDomain != "" {
		egress, err = tunnel.ParseEgressPolicy(splitCSV(*allowCIDR), splitCSV(*allowDomain), nil)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "connector", "ELEN-CLI-0203", err.Error())
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	conn, err := tunnel.ConnectOutbound(ctx, tunnel.ConnectorConfig{
		EdgeAddr:     *edgeAddr,
		ConnectorID:  *connID,
		BackendName:  *backendName,
		LocalTarget:  *localTarget,
		MLDSAPrivKey: privKey,
		Egress:       egress,
	})
	if err != nil {
		return emitCLIError(stderr, jsonMode, "connector", "ELEN-CLI-0204", fmt.Sprintf("tunnel connect failed: %v", err))
	}
	defer conn.Close()

	if jsonMode {
		return writeJSON(stdout, map[string]string{
			"status":       "connected",
			"connector_id": *connID,
			"edge":         *edgeAddr,
		}, ExitOK)
	}
	fmt.Fprintf(stdout, "connected %s to %s (press Ctrl+C to disconnect)\n", *connID, *edgeAddr)
	<-ctx.Done()
	return ExitOK
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
