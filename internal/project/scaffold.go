package project

import "fmt"

// ScaffoldManifest builds a clean initial elen.toml for `elen init`.
func ScaffoldManifest(name string) string {
	return fmt.Sprintf(`[project]
name = %q
version = "0.1.0"
language = "1.0"

[build]
entry = "src/main.elen"
output = "build/"
`, name)
}

// ScaffoldMain builds the starter src/main.elen for `elen init`.
func ScaffoldMain(name string) string {
	return fmt.Sprintf(`/// Starter application module for %s.
module main

import core.logging

/// Entry point returning 0 on clean execution.
pub fn main() -> Int {
    logging.info("hello from %s")
    return 0
}
`, name, name)
}

// ScaffoldTest builds starter unit tests for `elen init`.
func ScaffoldTest() string {
	return `module main_test

import core.testing

pub fn test_basic_arithmetic() {
    testing.assert_eq(2 + 2, 4)
}
`
}
