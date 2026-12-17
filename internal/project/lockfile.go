package project

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var sha512HexRe = regexp.MustCompile(`^[0-9a-f]{128}$`)

// LockedDep captures exact immutable identity and digest for one dependency.
type LockedDep struct {
	Name       string
	Version    string
	Source     string
	SHA512     string
	Transitive []string
}

// Lockfile captures deterministic locked dependency state from elen.lock.
type Lockfile struct {
	Version      int
	Dependencies []LockedDep
}

// LoadLockfile reads and parses elen.lock from path.
func LoadLockfile(path string) (*Lockfile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read lockfile %q: %w", path, err)
	}
	return ParseLockfile(string(raw))
}

// ParseLockfile parses elen.lock content deterministically.
func ParseLockfile(src string) (*Lockfile, error) {
	lf := &Lockfile{Version: 1}
	var cur *LockedDep

	flush := func() error {
		if cur == nil {
			return nil
		}
		if cur.Name == "" || cur.Version == "" {
			return fmt.Errorf("lockfile entry missing name or version")
		}
		if cur.SHA512 != "" && !sha512HexRe.MatchString(cur.SHA512) {
			return fmt.Errorf("lockfile entry %q has invalid sha512 %q", cur.Name, cur.SHA512)
		}
		lf.Dependencies = append(lf.Dependencies, *cur)
		cur = nil
		return nil
	}

	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for idx, raw := range lines {
		lineNum := idx + 1
		line := strings.TrimSpace(stripTOMLComment(raw))
		if line == "" {
			continue
		}
		if line == "[[dependency]]" {
			if err := flush(); err != nil {
				return nil, err
			}
			cur = &LockedDep{}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("elen.lock:%d: expected key = value", lineNum)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if cur == nil {
			switch key {
			case "version":
				n, err := strconv.Atoi(val)
				if err != nil || n != 1 {
					return nil, fmt.Errorf("elen.lock:%d: unsupported lockfile version %q", lineNum, val)
				}
				lf.Version = n
			case "dependencies":
				if val != "[]" {
					return nil, fmt.Errorf("elen.lock:%d: dependencies header only supports [] (use [[dependency]] blocks)", lineNum)
				}
			default:
				return nil, fmt.Errorf("elen.lock:%d: unknown lockfile key %q", lineNum, key)
			}
			continue
		}

		switch key {
		case "name":
			s, ok := parseTOMLString(val)
			if !ok {
				return nil, fmt.Errorf("elen.lock:%d: name must be string", lineNum)
			}
			cur.Name = s
		case "version":
			s, ok := parseTOMLString(val)
			if !ok {
				return nil, fmt.Errorf("elen.lock:%d: version must be string", lineNum)
			}
			cur.Version = s
		case "source":
			s, ok := parseTOMLString(val)
			if !ok {
				return nil, fmt.Errorf("elen.lock:%d: source must be string", lineNum)
			}
			cur.Source = s
		case "sha512":
			s, ok := parseTOMLString(val)
			if !ok {
				return nil, fmt.Errorf("elen.lock:%d: sha512 must be string", lineNum)
			}
			cur.SHA512 = s
		case "transitive":
			cur.Transitive = parseStringList(val)
		default:
			return nil, fmt.Errorf("elen.lock:%d: unknown dependency key %q", lineNum, key)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return lf, nil
}

// Format renders a deterministic canonical elen.lock string.
func (l *Lockfile) Format() string {
	var b strings.Builder
	b.WriteString("# Elenktis Lockfile v1\n")
	b.WriteString("# Generated deterministically by elen package tooling.\n")
	b.WriteString("version = 1\n")
	if len(l.Dependencies) == 0 {
		b.WriteString("dependencies = []\n")
		return b.String()
	}
	sorted := make([]LockedDep, len(l.Dependencies))
	copy(sorted, l.Dependencies)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, d := range sorted {
		b.WriteString("\n[[dependency]]\n")
		fmt.Fprintf(&b, "name = %q\n", d.Name)
		fmt.Fprintf(&b, "version = %q\n", d.Version)
		if d.Source != "" {
			fmt.Fprintf(&b, "source = %q\n", d.Source)
		}
		if d.SHA512 != "" {
			fmt.Fprintf(&b, "sha512 = %q\n", d.SHA512)
		}
		if len(d.Transitive) > 0 {
			quoted := make([]string, len(d.Transitive))
			for i, t := range d.Transitive {
				quoted[i] = fmt.Sprintf("%q", t)
			}
			fmt.Fprintf(&b, "transitive = [%s]\n", strings.Join(quoted, ", "))
		}
	}
	return b.String()
}

// VerifyAgainstManifest ensures every manifest dependency is locked with matching version and checksum.
func VerifyAgainstManifest(m *Manifest, l *Lockfile) error {
	if m == nil {
		return fmt.Errorf("nil manifest")
	}
	if l == nil {
		if len(m.Dependencies) > 0 {
			return fmt.Errorf("manifest declares dependencies but no elen.lock is present")
		}
		return nil
	}
	locked := make(map[string]LockedDep, len(l.Dependencies))
	for _, d := range l.Dependencies {
		if _, dup := locked[d.Name]; dup {
			return fmt.Errorf("duplicate dependency %q in elen.lock", d.Name)
		}
		locked[d.Name] = d
	}
	for name, spec := range m.Dependencies {
		ld, ok := locked[name]
		if !ok {
			return fmt.Errorf("dependency %q missing from elen.lock", name)
		}
		if spec.Version != "" && ld.Version != spec.Version {
			return fmt.Errorf("dependency %q version mismatch: manifest=%s lock=%s", name, spec.Version, ld.Version)
		}
		if spec.SHA512 != "" && ld.SHA512 != spec.SHA512 {
			return fmt.Errorf("dependency %q sha512 mismatch against elen.lock", name)
		}
		if ld.SHA512 == "" {
			return fmt.Errorf("dependency %q in elen.lock missing sha512 digest", name)
		}
	}
	return nil
}

func parseStringList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
		return nil
	}
	inner := strings.TrimSpace(raw[1 : len(raw)-1])
	if inner == "" {
		return nil
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s, ok := parseTOMLString(strings.TrimSpace(p)); ok {
			out = append(out, s)
		}
	}
	return out
}
