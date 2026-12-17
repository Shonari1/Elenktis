package resolver

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/parser"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

// DefaultMaxProjectFiles bounds project source loading to avoid resource exhaustion.
const DefaultMaxProjectFiles = 1024

// SourceInput represents an in-memory or disk-loaded .elen file.
type SourceInput struct {
	Path    string
	Content []byte
}

// ModuleUnit groups all parsed source files belonging to the same module name.
type ModuleUnit struct {
	Name  string
	Files []*ParsedUnit
}

// ParsedUnit pairs a validated SourceFile with its parsed AST.
type ParsedUnit struct {
	Source *source.SourceFile
	AST    *ast.File
}

// LoadDirectory safely walks rootDir for .elen files, rejecting path escapes
// and symlinks outside rootDir, and parses each file.
func LoadDirectory(rootDir string, limits token.SourceLimits, maxFiles int, bag *source.DiagnosticBag) ([]*ModuleUnit, error) {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	if maxFiles <= 0 {
		maxFiles = DefaultMaxProjectFiles
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve project root %q: %w", rootDir, err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks for %q: %w", absRoot, err)
	}

	var paths []string
	err = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			resolved, symErr := filepath.EvalSymlinks(path)
			if symErr != nil {
				return fmt.Errorf("invalid symlink %q: %w", path, symErr)
			}
			rel, relErr := filepath.Rel(realRoot, resolved)
			if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("path traversal outside project root: %q", path)
			}
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".elen") {
			if len(paths) >= maxFiles {
				return fmt.Errorf("project exceeds maximum source file limit (%d)", maxFiles)
			}
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)

	inputs := make([]SourceInput, 0, len(paths))
	for _, p := range paths {
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return nil, fmt.Errorf("read %q: %w", p, readErr)
		}
		rel, relErr := filepath.Rel(realRoot, p)
		if relErr != nil {
			rel = p
		}
		inputs = append(inputs, SourceInput{Path: filepath.ToSlash(rel), Content: raw})
	}
	return LoadInputs(inputs, limits, bag)
}

// LoadInputs parses a set of SourceInputs and groups them deterministically by module name.
func LoadInputs(inputs []SourceInput, limits token.SourceLimits, bag *source.DiagnosticBag) ([]*ModuleUnit, error) {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	if limits.MaxFileBytes <= 0 {
		limits = token.DefaultSourceLimits()
	}

	byModule := make(map[string]*ModuleUnit)
	for _, in := range inputs {
		sf, err := source.NewSourceFile(in.Path, in.Content, limits.MaxFileBytes)
		if err != nil {
			bag.Add(source.NewDiagnostic("ELEN-RES-0010", source.SeverityError, err.Error(), source.Span{
				File:  in.Path,
				Start: source.Position{Line: 1, Column: 1},
				End:   source.Position{Line: 1, Column: 1},
			}))
			continue
		}
		fileAST := parser.Parse(sf, limits, bag)
		if fileAST == nil || fileAST.Module == nil || len(fileAST.Module.Name.Parts) == 0 {
			// Parser already emitted ELEN-PAR-0001; skip indexing unnamed module.
			continue
		}
		modName := strings.Join(fileAST.Module.Name.Parts, ".")
		unit, ok := byModule[modName]
		if !ok {
			unit = &ModuleUnit{Name: modName}
			byModule[modName] = unit
		}
		unit.Files = append(unit.Files, &ParsedUnit{
			Source: sf,
			AST:    fileAST,
		})
	}

	names := make([]string, 0, len(byModule))
	for name := range byModule {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]*ModuleUnit, 0, len(names))
	for _, name := range names {
		out = append(out, byModule[name])
	}
	return out, nil
}
