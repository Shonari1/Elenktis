// Package project implements strict Elenktis project manifests (elen.toml),
// deterministic lockfiles (elen.lock), and verified content-addressed .elpkg archives.
package project

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var validProjectName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)

// DependencySpec describes one declared dependency in [dependencies].
type DependencySpec struct {
	Version string
	Path    string
	SHA512  string
}

// Manifest represents a parsed and strictly validated elen.toml.
type Manifest struct {
	Project struct {
		Name     string
		Version  string
		Language string
	}
	Build struct {
		Entry  string
		Output string
	}
	Proxy struct {
		Source   string
		Artifact string
	}
	Compiler struct {
		WarnAsError    bool
		MaxDiagnostics int
	}
	Test struct {
		TimeoutMillis int
		Pattern       string
	}
	Dependencies map[string]DependencySpec
	Extensions   map[string]map[string]string
}

// LoadManifest reads and strictly validates elen.toml at path.
func LoadManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %q: %w", path, err)
	}
	return ParseManifest(string(raw))
}

// ParseManifest strictly parses and validates an elen.toml document.
func ParseManifest(src string) (*Manifest, error) {
	m := &Manifest{
		Dependencies: make(map[string]DependencySpec),
		Extensions:   make(map[string]map[string]string),
	}
	m.Project.Version = "0.1.0"
	m.Project.Language = "1.0"
	m.Build.Output = "build/"
	m.Compiler.MaxDiagnostics = 64
	m.Test.TimeoutMillis = 5000
	m.Test.Pattern = "*_test.elen"

	section := ""
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for idx, rawLine := range lines {
		lineNum := idx + 1
		line := stripTOMLComment(rawLine)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			if !isValidSection(sec) {
				return nil, fmt.Errorf("elen.toml:%d: unknown manifest section [%s]", lineNum, sec)
			}
			section = sec
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("elen.toml:%d: expected key = value", lineNum)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if err := assignManifestField(m, section, key, val, lineNum); err != nil {
			return nil, err
		}
	}

	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// Validate enforces schema, project metadata, and relative path safety invariants.
func (m *Manifest) Validate() error {
	if !validProjectName.MatchString(m.Project.Name) {
		return fmt.Errorf("invalid project.name %q", m.Project.Name)
	}
	if m.Project.Language != "1.0" {
		return fmt.Errorf("unsupported project.language %q (expected \"1.0\")", m.Project.Language)
	}
	for _, p := range []struct {
		label string
		val   string
	}{
		{"build.entry", m.Build.Entry},
		{"build.output", m.Build.Output},
		{"proxy.source", m.Proxy.Source},
		{"proxy.artifact", m.Proxy.Artifact},
	} {
		if p.val != "" {
			if err := ValidateRelativePath(p.val); err != nil {
				return fmt.Errorf("%s: %w", p.label, err)
			}
		}
	}
	for name, dep := range m.Dependencies {
		if dep.Path != "" {
			if err := ValidateRelativePath(dep.Path); err != nil {
				return fmt.Errorf("dependencies.%s.path: %w", name, err)
			}
		}
		if dep.Version == "" && dep.Path == "" {
			return fmt.Errorf("dependencies.%s must specify version or path", name)
		}
	}
	return nil
}

// ValidateRelativePath rejects absolute paths, NUL bytes, and parent directory escapes.
func ValidateRelativePath(p string) error {
	if p == "" {
		return fmt.Errorf("empty path")
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("path contains NUL byte")
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return fmt.Errorf("absolute path %q is not allowed", p)
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return fmt.Errorf("path traversal %q is not allowed", p)
	}
	return nil
}

// Format renders a deterministic elen.toml representation.
func (m *Manifest) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "[project]\nname = %q\nversion = %q\nlanguage = %q\n",
		m.Project.Name, nonEmpty(m.Project.Version, "0.1.0"), nonEmpty(m.Project.Language, "1.0"))
	if m.Build.Entry != "" || m.Build.Output != "" {
		fmt.Fprintf(&b, "\n[build]\n")
		if m.Build.Entry != "" {
			fmt.Fprintf(&b, "entry = %q\n", m.Build.Entry)
		}
		if m.Build.Output != "" {
			fmt.Fprintf(&b, "output = %q\n", m.Build.Output)
		}
	}
	if m.Proxy.Source != "" || m.Proxy.Artifact != "" {
		fmt.Fprintf(&b, "\n[proxy]\n")
		if m.Proxy.Source != "" {
			fmt.Fprintf(&b, "source = %q\n", m.Proxy.Source)
		}
		if m.Proxy.Artifact != "" {
			fmt.Fprintf(&b, "artifact = %q\n", m.Proxy.Artifact)
		}
	}
	if len(m.Dependencies) > 0 {
		fmt.Fprintf(&b, "\n[dependencies]\n")
		names := make([]string, 0, len(m.Dependencies))
		for k := range m.Dependencies {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			d := m.Dependencies[k]
			fmt.Fprintf(&b, "%s = { version = %q", k, d.Version)
			if d.Path != "" {
				fmt.Fprintf(&b, ", path = %q", d.Path)
			}
			if d.SHA512 != "" {
				fmt.Fprintf(&b, ", sha512 = %q", d.SHA512)
			}
			b.WriteString(" }\n")
		}
	}
	return b.String()
}

func isValidSection(sec string) bool {
	switch sec {
	case "project", "build", "proxy", "dependencies", "compiler", "test":
		return true
	}
	return strings.HasPrefix(sec, "extensions.") && len(sec) > len("extensions.")
}

func assignManifestField(m *Manifest, sec, key, rawVal string, lineNum int) error {
	if strings.HasPrefix(sec, "extensions.") {
		extName := strings.TrimPrefix(sec, "extensions.")
		if m.Extensions[extName] == nil {
			m.Extensions[extName] = make(map[string]string)
		}
		m.Extensions[extName][key] = unquoteTOML(rawVal)
		return nil
	}
	switch sec {
	case "project":
		s, ok := parseTOMLString(rawVal)
		if !ok {
			return fmt.Errorf("elen.toml:%d: project.%s must be a quoted string", lineNum, key)
		}
		switch key {
		case "name":
			m.Project.Name = s
		case "version":
			m.Project.Version = s
		case "language":
			m.Project.Language = s
		default:
			return fmt.Errorf("elen.toml:%d: unknown key %q in [project]", lineNum, key)
		}
	case "build":
		s, ok := parseTOMLString(rawVal)
		if !ok {
			return fmt.Errorf("elen.toml:%d: build.%s must be a quoted string", lineNum, key)
		}
		switch key {
		case "entry":
			m.Build.Entry = s
		case "output":
			m.Build.Output = s
		default:
			return fmt.Errorf("elen.toml:%d: unknown key %q in [build]", lineNum, key)
		}
	case "proxy":
		s, ok := parseTOMLString(rawVal)
		if !ok {
			return fmt.Errorf("elen.toml:%d: proxy.%s must be a quoted string", lineNum, key)
		}
		switch key {
		case "source":
			m.Proxy.Source = s
		case "artifact":
			m.Proxy.Artifact = s
		default:
			return fmt.Errorf("elen.toml:%d: unknown key %q in [proxy]", lineNum, key)
		}
	case "compiler":
		switch key {
		case "warn_as_error":
			b, err := strconv.ParseBool(rawVal)
			if err != nil {
				return fmt.Errorf("elen.toml:%d: compiler.warn_as_error expects bool", lineNum)
			}
			m.Compiler.WarnAsError = b
		case "max_diagnostics":
			n, err := strconv.Atoi(rawVal)
			if err != nil || n <= 0 {
				return fmt.Errorf("elen.toml:%d: compiler.max_diagnostics expects positive int", lineNum)
			}
			m.Compiler.MaxDiagnostics = n
		default:
			return fmt.Errorf("elen.toml:%d: unknown key %q in [compiler]", lineNum, key)
		}
	case "test":
		switch key {
		case "timeout_ms":
			n, err := strconv.Atoi(rawVal)
			if err != nil || n <= 0 {
				return fmt.Errorf("elen.toml:%d: test.timeout_ms expects positive int", lineNum)
			}
			m.Test.TimeoutMillis = n
		case "pattern":
			s, ok := parseTOMLString(rawVal)
			if !ok {
				return fmt.Errorf("elen.toml:%d: test.pattern expects string", lineNum)
			}
			m.Test.Pattern = s
		default:
			return fmt.Errorf("elen.toml:%d: unknown key %q in [test]", lineNum, key)
		}
	case "dependencies":
		spec, err := parseDepSpec(rawVal, lineNum)
		if err != nil {
			return err
		}
		m.Dependencies[key] = spec
	default:
		return fmt.Errorf("elen.toml:%d: key %q declared outside a section", lineNum, key)
	}
	return nil
}

func parseDepSpec(raw string, lineNum int) (DependencySpec, error) {
	if s, ok := parseTOMLString(raw); ok {
		return DependencySpec{Version: s}, nil
	}
	if strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}") {
		var spec DependencySpec
		inner := strings.TrimSpace(raw[1 : len(raw)-1])
		if inner == "" {
			return spec, fmt.Errorf("elen.toml:%d: empty dependency table", lineNum)
		}
		for _, part := range strings.Split(inner, ",") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				return spec, fmt.Errorf("elen.toml:%d: malformed dependency entry %q", lineNum, part)
			}
			k := strings.TrimSpace(kv[0])
			v, ok := parseTOMLString(strings.TrimSpace(kv[1]))
			if !ok {
				return spec, fmt.Errorf("elen.toml:%d: dependency %q must be a string", lineNum, k)
			}
			switch k {
			case "version":
				spec.Version = v
			case "path":
				spec.Path = v
			case "sha512":
				spec.SHA512 = v
			default:
				return spec, fmt.Errorf("elen.toml:%d: unknown dependency attribute %q", lineNum, k)
			}
		}
		return spec, nil
	}
	return DependencySpec{}, fmt.Errorf("elen.toml:%d: invalid dependency specification", lineNum)
}

func stripTOMLComment(line string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if ch == '#' && !inQuote {
			return line[:i]
		}
	}
	return line
}

func parseTOMLString(raw string) (string, bool) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		s, err := strconv.Unquote(raw)
		if err == nil {
			return s, true
		}
	}
	return "", false
}

func unquoteTOML(raw string) string {
	if s, ok := parseTOMLString(raw); ok {
		return s
	}
	return raw
}

func nonEmpty(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}
