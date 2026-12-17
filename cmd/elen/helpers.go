package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"elenktis/compiler/artifact"
	"elenktis/compiler/bytecode"
	"elenktis/compiler/hir"
	"elenktis/compiler/mir"
	"elenktis/compiler/optimize"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
	"elenktis/compiler/verifier"
	"elenktis/internal/project"
)

func loadTargetUnits(target string, includeTests bool, bag *source.DiagnosticBag) ([]*resolver.ModuleUnit, *project.Manifest, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		raw, err := os.ReadFile(target)
		if err != nil {
			return nil, nil, err
		}
		units, err := resolver.LoadInputs([]resolver.SourceInput{{Path: target, Content: raw}}, token.DefaultSourceLimits(), bag)
		return units, nil, err
	}

	var man *project.Manifest
	manPath := filepath.Join(target, "elen.toml")
	if _, stErr := os.Stat(manPath); stErr == nil {
		loaded, mErr := project.LoadManifest(manPath)
		if mErr != nil {
			return nil, nil, mErr
		}
		man = loaded
	}

	inputs, err := collectElenInputs(target, includeTests)
	if err != nil {
		return nil, man, err
	}
	units, err := resolver.LoadInputs(inputs, token.DefaultSourceLimits(), bag)
	return units, man, err
}

func collectElenInputs(rootDir string, includeTests bool) ([]resolver.SourceInput, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	var paths []string
	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			if p != absRoot && (strings.HasPrefix(d.Name(), ".") || d.Name() == "build") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".elen") {
			return nil
		}
		if !includeTests && strings.HasSuffix(d.Name(), "_test.elen") {
			return nil
		}
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	inputs := make([]resolver.SourceInput, 0, len(paths))
	for _, p := range paths {
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return nil, rErr
		}
		rel, _ := filepath.Rel(absRoot, p)
		inputs = append(inputs, resolver.SourceInput{Path: filepath.ToSlash(rel), Content: raw})
	}
	return inputs, nil
}

func compileUnits(units []*resolver.ModuleUnit, bag *source.DiagnosticBag) ([]byte, *artifact.DecodedArtifact, bool) {
	if bag.HasErrors() {
		return nil, nil, false
	}
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	own := ownership.Check(typed, bag)
	hp := hir.Lower(own, bag)
	mp := mir.Lower(hp, bag)
	opt, _ := optimize.Optimize(mp, optimize.DefaultConfig(), bag)
	mod := bytecode.Generate(opt, bag)
	verified := verifier.VerifyModule(mod, verifier.DefaultConfig(), bag)
	if !verified || bag.HasErrors() {
		return nil, nil, false
	}
	raw, err := artifact.Encode(mod, artifact.DefaultEncodeConfig())
	if err != nil {
		bag.Add(source.NewDiagnostic("ELEN-ART-0001", source.SeverityError, err.Error(), source.Span{}))
		return nil, nil, false
	}
	dec, err := artifact.DecodeAndVerify(raw, artifact.DefaultDecodeConfig(), verifier.DefaultConfig(), bag)
	if err != nil {
		bag.Add(source.NewDiagnostic("ELEN-ART-0002", source.SeverityError, err.Error(), source.Span{}))
		return nil, nil, false
	}
	return raw, dec, true
}

func parseTargetAndOutFlag(args []string, defaultOut string) (string, string, error) {
	target := ""
	outPath := defaultOut
	for i := 0; i < len(args); i++ {
		if (args[i] == "-o" || args[i] == "--out") && i+1 < len(args) {
			outPath = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(args[i], "-o=") {
			outPath = strings.TrimPrefix(args[i], "-o=")
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			return "", "", fmt.Errorf("unknown flag %q", args[i])
		}
		target = args[i]
	}
	return target, outPath, nil
}
