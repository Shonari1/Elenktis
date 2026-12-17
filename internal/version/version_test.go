package version

import "testing"

func TestVersionConstants(t *testing.T) {
	info := Current()
	if info.SpecVersion != "1.0.0" {
		t.Fatalf("unexpected SpecVersion: %q", info.SpecVersion)
	}
	if info.LanguageVersion != "1.0" {
		t.Fatalf("unexpected LanguageVersion: %q", info.LanguageVersion)
	}
	if info.BytecodeVersion == 0 {
		t.Fatal("BytecodeVersion must be non-zero")
	}
	if info.ArtifactFormatVersion == 0 {
		t.Fatal("ArtifactFormatVersion must be non-zero")
	}
	if info.SignatureProfileVersion == "" {
		t.Fatal("SignatureProfileVersion must be non-empty")
	}
	if info.GoVersion == "" {
		t.Fatal("GoVersion must be non-empty")
	}
	if ArtifactMagic != [4]byte{'E', 'L', 'A', 'R'} {
		t.Fatalf("unexpected ArtifactMagic: %v", ArtifactMagic)
	}
}
