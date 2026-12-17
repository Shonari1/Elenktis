package project

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManifestValidationAndRejection(t *testing.T) {
	valid := `
[project]
name = "sample_app"
version = "0.2.0"
language = "1.0"

[build]
entry = "src/main.elen"
output = "build/"

[dependencies]
http_helper = { version = "1.0.0", path = "vendor/helper", sha512 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }

[extensions.acme]
tier = "internal"
`
	m, err := ParseManifest(valid)
	if err != nil {
		t.Fatalf("ParseManifest valid failed: %v", err)
	}
	if m.Project.Name != "sample_app" || m.Extensions["acme"]["tier"] != "internal" {
		t.Fatalf("unexpected parsed manifest: %+v", m)
	}

	invalidCases := []struct {
		name string
		src  string
	}{
		{"unknown section", "[project]\nname = \"ok\"\n[evil]\nx = \"1\"\n"},
		{"unknown key", "[project]\nname = \"ok\"\nhack = \"1\"\n"},
		{"path traversal entry", "[project]\nname = \"ok\"\n[build]\nentry = \"../secret.elen\"\n"},
		{"absolute path", "[project]\nname = \"ok\"\n[build]\nentry = \"/etc/passwd\"\n"},
	}
	for _, tc := range invalidCases {
		if _, err := ParseManifest(tc.src); err == nil {
			t.Fatalf("%s: expected ParseManifest error", tc.name)
		}
	}
}

func TestLockfileVerification(t *testing.T) {
	m, err := ParseManifest("[project]\nname = \"app\"\n[dependencies]\nauth = { version = \"1.0.0\" }\n")
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	lf, err := ParseLockfile(`
version = 1
[[dependency]]
name = "auth"
version = "1.0.0"
sha512 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
`)
	if err != nil {
		t.Fatalf("ParseLockfile: %v", err)
	}
	if err := VerifyAgainstManifest(m, lf); err != nil {
		t.Fatalf("VerifyAgainstManifest failed: %v", err)
	}
	lf.Dependencies[0].Version = "2.0.0"
	if err := VerifyAgainstManifest(m, lf); err == nil {
		t.Fatalf("expected version mismatch rejection")
	}
}

func TestPackageBuildAndVerifySecurity(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "src"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "elen.toml"), []byte(ScaffoldManifest("demo")), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "src", "main.elen"), []byte(ScaffoldMain("demo")), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "elen.lock"), []byte("version = 1\ndependencies = []\n"), 0o644)

	pkgPath := filepath.Join(t.TempDir(), "demo.elpkg")
	sum, err := BuildPackage(dir, pkgPath)
	if err != nil {
		t.Fatalf("BuildPackage failed: %v", err)
	}
	verified, err := VerifyPackage(pkgPath, sum.SHA512)
	if err != nil || verified.SHA512 != sum.SHA512 {
		t.Fatalf("VerifyPackage failed: %+v err=%v", verified, err)
	}
	if _, err := VerifyPackage(pkgPath, strings.Repeat("0", 128)); err == nil {
		t.Fatalf("expected sha512 mismatch error")
	}

	// Craft malicious tar.gz with path traversal and symlink and confirm rejection.
	badPkg := filepath.Join(t.TempDir(), "bad.elpkg")
	writeRawTarGz(t, badPkg, []tarEntrySpec{
		{name: "../escape.elen", data: []byte("module bad\n"), typeflag: tar.TypeReg},
	})
	if _, err := VerifyPackage(badPkg, ""); err == nil {
		t.Fatalf("expected traversal rejection")
	}

	symPkg := filepath.Join(t.TempDir(), "sym.elpkg")
	writeRawTarGz(t, symPkg, []tarEntrySpec{
		{name: "link.elen", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	if _, err := VerifyPackage(symPkg, ""); err == nil {
		t.Fatalf("expected symlink rejection")
	}

	scriptPkg := filepath.Join(t.TempDir(), "script.elpkg")
	writeRawTarGz(t, scriptPkg, []tarEntrySpec{
		{name: "install.sh", data: []byte("#!/bin/sh\necho pwn\n"), typeflag: tar.TypeReg},
	})
	if _, err := VerifyPackage(scriptPkg, ""); err == nil {
		t.Fatalf("expected install script rejection")
	}
}

type tarEntrySpec struct {
	name     string
	linkname string
	data     []byte
	typeflag byte
}

func writeRawTarGz(t *testing.T, path string, items []tarEntrySpec) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, it := range items {
		hdr := &tar.Header{
			Name:     it.name,
			Mode:     0o644,
			Size:     int64(len(it.data)),
			Typeflag: it.typeflag,
			Linkname: it.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if len(it.data) > 0 {
			if _, err := tw.Write(it.data); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}
