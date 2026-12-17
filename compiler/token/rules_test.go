package token

import "testing"

func TestIdentifierAndStyleRules(t *testing.T) {
	for _, valid := range []string{"a", "_x", "account_id_1", "AccountProxy"} {
		if !IsValidIdentifier(valid) {
			t.Fatalf("expected valid identifier %q", valid)
		}
	}
	for _, invalid := range []string{"", "1abc", "αβ", "foo-bar", "foo.bar"} {
		if IsValidIdentifier(invalid) {
			t.Fatalf("expected invalid identifier %q", invalid)
		}
	}
	if !IsSnakeCase("get_account") || IsSnakeCase("GetAccount") || IsSnakeCase("_priv") {
		t.Fatal("IsSnakeCase validation failed")
	}
	if !IsPascalCase("AccountProxy") || IsPascalCase("account_proxy") || IsPascalCase("Bad_Name") {
		t.Fatal("IsPascalCase validation failed")
	}
}

func TestNumericAndFloatLiterals(t *testing.T) {
	for _, okInt := range []string{"0", "42", "1_000_000", "0xDEAD_BEEF", "0b1010_0101"} {
		if !IsValidIntLiteral(okInt) {
			t.Fatalf("expected valid int literal %q", okInt)
		}
	}
	for _, badInt := range []string{"", "_1", "1_", "1__0", "0x", "0x_1", "0b102", "0X10", "0B10"} {
		if IsValidIntLiteral(badInt) {
			t.Fatalf("expected invalid int literal %q", badInt)
		}
	}

	for _, okFloat := range []string{"0.0", "3.14_15", "1e10", "6.022e+23", "1.5E-4"} {
		if !IsValidFloatLiteral(okFloat) {
			t.Fatalf("expected valid float literal %q", okFloat)
		}
	}
	for _, badFloat := range []string{"", "42", ".5", "1.", "1e", "1e+", "NaN", "Infinity", "1._2", "1e2.3"} {
		if IsValidFloatLiteral(badFloat) {
			t.Fatalf("expected invalid float literal %q", badFloat)
		}
	}
}

func TestDurationAndSizeLiterals(t *testing.T) {
	durCases := map[string]int64{
		"5ns":  5,
		"2us":  2_000,
		"10ms": 10_000_000,
		"60s":  60_000_000_000,
		"5m":   300_000_000_000,
		"1_0h": 36_000_000_000_000,
	}
	for lit, want := range durCases {
		got, err := ParseDurationLiteral(lit)
		if err != nil || got != want {
			t.Fatalf("ParseDurationLiteral(%q) = (%d, %v), want (%d, nil)", lit, got, err, want)
		}
	}
	for _, bad := range []string{"10yr", "s", "10_s", "99999999999999999h"} {
		if _, err := ParseDurationLiteral(bad); err == nil {
			t.Fatalf("expected error for invalid duration %q", bad)
		}
	}

	sizeCases := map[string]uint64{
		"64B":   64,
		"16KB":  16_000,
		"2MB":   2_000_000,
		"1GB":   1_000_000_000,
		"16KiB": 16 * 1024,
		"2MiB":  2 * 1024 * 1024,
		"1GiB":  1024 * 1024 * 1024,
	}
	for lit, want := range sizeCases {
		got, err := ParseSizeLiteral(lit)
		if err != nil || got != want {
			t.Fatalf("ParseSizeLiteral(%q) = (%d, %v), want (%d, nil)", lit, got, err, want)
		}
	}
	for _, bad := range []string{"5TB", "KB", "10_KB", "99999999999999999999GB"} {
		if _, err := ParseSizeLiteral(bad); err == nil {
			t.Fatalf("expected error for invalid size %q", bad)
		}
	}
}

func TestStringUnescapeRules(t *testing.T) {
	got, err := UnescapeString(`a\nb\tc\"d\\e\r\u{1F600}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "a\nb\tc\"d\\e\r😀"
	if got != want {
		t.Fatalf("UnescapeString = %q, want %q", got, want)
	}

	for _, bad := range []string{`bad\q`, `bad\u1234`, `bad\u{}`, `bad\u{D800}`, `bad\u{110000}`, "bad\\", string([]byte{0xff})} {
		if _, err := UnescapeString(bad); err == nil {
			t.Fatalf("expected error for invalid string escape %q", bad)
		}
	}
}
