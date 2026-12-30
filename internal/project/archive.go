package project

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

const (
	MaxPackageCompressedBytes   int64 = 32 << 20
	MaxPackageUncompressedBytes int64 = 64 << 20
	MaxPackageEntryBytes        int64 = 4 << 20
	MaxPackageEntries           int   = 2048
)

// PackageSummary summarizes a built or verified .elpkg archive.
type PackageSummary struct {
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	SHA512     string   `json:"sha512"`
	Modules    []string `json:"modules"`
	FileCount  int      `json:"file_count"`
	TotalBytes int64    `json:"total_bytes"`
}

// BuildPackage compiles/validates the project at projectDir and emits a deterministic .elpkg archive at outPath.
func BuildPackage(projectDir, outPath string) (*PackageSummary, error) {
	manPath := filepath.Join(projectDir, "elen.toml")
	man, err := LoadManifest(manPath)
	if err != nil {
		return nil, err
	}
	lockPath := filepath.Join(projectDir, "elen.lock")
	if _, statErr := os.Stat(lockPath); statErr == nil {
		lf, err := LoadLockfile(lockPath)
		if err != nil {
			return nil, err
		}
		if err := VerifyAgainstManifest(man, lf); err != nil {
			return nil, err
		}
	} else if len(man.Dependencies) > 0 {
		return nil, fmt.Errorf("manifest declares dependencies but elen.lock is missing")
	}

	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadDirectory(projectDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
	if err != nil {
		return nil, err
	}
	if bag.HasErrors() {
		return nil, fmt.Errorf("package source contains syntax/load errors: %s", bag.Diagnostics()[0].Message)
	}
	_ = resolver.Resolve(units, bag)
	if bag.HasErrors() {
		return nil, fmt.Errorf("package source resolution failed: %s", bag.Diagnostics()[0].Message)
	}

	entries, modules, err := collectPackageEntries(projectDir, units)
	if err != nil {
		return nil, err
	}

	var rawBuf bytes.Buffer
	gw := gzip.NewWriter(&rawBuf)
	gw.Header.ModTime = time.Unix(0, 0).UTC()
	tw := tar.NewWriter(gw)
	var totalBytes int64
	for _, en := range entries {
		hdr := &tar.Header{
			Name:     en.relPath,
			Mode:     0o644,
			Size:     int64(len(en.data)),
			ModTime:  time.Unix(0, 0).UTC(),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(en.data); err != nil {
			return nil, err
		}
		totalBytes += int64(len(en.data))
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, err
	}
	archiveBytes := rawBuf.Bytes()
	if err := os.WriteFile(outPath, archiveBytes, 0o644); err != nil {
		return nil, err
	}
	sum := sha512.Sum512(archiveBytes)
	return &PackageSummary{
		Name:       man.Project.Name,
		Version:    man.Project.Version,
		SHA512:     hex.EncodeToString(sum[:]),
		Modules:    modules,
		FileCount:  len(entries),
		TotalBytes: totalBytes,
	}, nil
}

// VerifyPackage validates archive integrity, anti-bomb limits, path safety, zero symlinks/install scripts, and module resolution.
func VerifyPackage(pkgPath, expectedSHA512 string) (*PackageSummary, error) {
	f, err := os.Open(pkgPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("package path is not a regular file")
	}
	if info.Size() > MaxPackageCompressedBytes {
		return nil, fmt.Errorf("package exceeds max compressed size (%d > %d)", info.Size(), MaxPackageCompressedBytes)
	}
	rawArchive, err := io.ReadAll(io.LimitReader(f, MaxPackageCompressedBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(rawArchive)) > MaxPackageCompressedBytes {
		return nil, fmt.Errorf("package exceeds max compressed size (%d)", MaxPackageCompressedBytes)
	}
	sum := sha512.Sum512(rawArchive)
	digest := hex.EncodeToString(sum[:])
	if expectedSHA512 != "" && !strings.EqualFold(digest, expectedSHA512) {
		return nil, fmt.Errorf("package sha512 mismatch: expected %s, got %s", expectedSHA512, digest)
	}

	gr, err := gzip.NewReader(bytes.NewReader(rawArchive))
	if err != nil {
		return nil, fmt.Errorf("invalid gzip stream: %w", err)
	}
	defer func() { _ = gr.Close() }()

	tr := tar.NewReader(io.LimitReader(gr, MaxPackageUncompressedBytes+1))
	seen := make(map[string]bool)
	var manifestRaw string
	var lockRaw string
	var hasManifest, hasLock bool
	var elenInputs []resolver.SourceInput
	var totalBytes int64
	entryCount := 0

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("corrupt tar entry: %w", err)
		}
		entryCount++
		if entryCount > MaxPackageEntries {
			return nil, fmt.Errorf("package exceeds max entry count (%d)", MaxPackageEntries)
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("package contains forbidden link entry %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("package contains unsupported entry type for %q", hdr.Name)
		}
		if err := ValidateRelativePath(hdr.Name); err != nil {
			return nil, fmt.Errorf("unsafe package path %q: %w", hdr.Name, err)
		}
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if seen[clean] {
			return nil, fmt.Errorf("duplicate package entry %q", clean)
		}
		seen[clean] = true
		if !isAllowedPackageFile(clean) {
			return nil, fmt.Errorf("forbidden or executable file %q in package (no install scripts allowed)", clean)
		}
		if hdr.Size < 0 || hdr.Size > MaxPackageEntryBytes {
			return nil, fmt.Errorf("entry %q size %d exceeds bound", clean, hdr.Size)
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxPackageEntryBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > MaxPackageEntryBytes {
			return nil, fmt.Errorf("entry %q uncompressed data exceeds bound", clean)
		}
		if int64(len(data)) != hdr.Size {
			return nil, fmt.Errorf("entry %q size mismatch (%d != %d)", clean, len(data), hdr.Size)
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxPackageUncompressedBytes {
			return nil, fmt.Errorf("package exceeds max uncompressed size (%d)", MaxPackageUncompressedBytes)
		}

		switch {
		case clean == "elen.toml":
			hasManifest = true
			manifestRaw = string(data)
		case clean == "elen.lock":
			hasLock = true
			lockRaw = string(data)
		case strings.HasSuffix(clean, ".elen"):
			elenInputs = append(elenInputs, resolver.SourceInput{Path: clean, Content: data})
		}
	}

	if !hasManifest {
		return nil, fmt.Errorf("package missing elen.toml")
	}
	man, err := ParseManifest(manifestRaw)
	if err != nil {
		return nil, err
	}
	if hasLock {
		lf, err := ParseLockfile(lockRaw)
		if err != nil {
			return nil, err
		}
		if err := VerifyAgainstManifest(man, lf); err != nil {
			return nil, err
		}
	} else if len(man.Dependencies) > 0 {
		return nil, fmt.Errorf("package missing elen.lock for declared dependencies")
	}

	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs(elenInputs, token.DefaultSourceLimits(), bag)
	if err != nil {
		return nil, err
	}
	_ = resolver.Resolve(units, bag)
	if bag.HasErrors() {
		return nil, fmt.Errorf("package module verification failed: %s", bag.Diagnostics()[0].Message)
	}
	modNames := make([]string, len(units))
	for i, u := range units {
		modNames[i] = u.Name
	}
	return &PackageSummary{
		Name:       man.Project.Name,
		Version:    man.Project.Version,
		SHA512:     digest,
		Modules:    modNames,
		FileCount:  len(seen),
		TotalBytes: totalBytes,
	}, nil
}

type pkgEntry struct {
	relPath string
	data    []byte
}

func collectPackageEntries(projectDir string, units []*resolver.ModuleUnit) ([]pkgEntry, []string, error) {
	realRoot, err := filepath.EvalSymlinks(projectDir)
	if err != nil {
		return nil, nil, err
	}
	var entries []pkgEntry
	err = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinks are forbidden in packages: %q", path)
		}
		rel, err := filepath.Rel(realRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "build" || rel == ".git" || strings.HasPrefix(rel, "build/") || strings.HasPrefix(rel, ".git/") {
				return filepath.SkipDir
			}
			return nil
		}
		if !isAllowedPackageFile(rel) {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return err
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return fmt.Errorf("non-regular file forbidden in package: %q", path)
		}
		if info.Size() > MaxPackageEntryBytes {
			_ = f.Close()
			return fmt.Errorf("package file %q exceeds max entry size (%d)", rel, MaxPackageEntryBytes)
		}
		raw, err := io.ReadAll(io.LimitReader(f, MaxPackageEntryBytes+1))
		_ = f.Close()
		if err != nil {
			return err
		}
		if int64(len(raw)) > MaxPackageEntryBytes {
			return fmt.Errorf("package file %q exceeds max entry size (%d)", rel, MaxPackageEntryBytes)
		}
		entries = append(entries, pkgEntry{relPath: rel, data: raw})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].relPath < entries[j].relPath })
	modNames := make([]string, len(units))
	for i, u := range units {
		modNames[i] = u.Name
	}
	return entries, modNames, nil
}

func isAllowedPackageFile(rel string) bool {
	if rel == "elen.toml" || rel == "elen.lock" || rel == "README.md" {
		return true
	}
	if strings.HasSuffix(rel, ".elen") {
		return true
	}
	if strings.HasPrefix(rel, "docs/") && strings.HasSuffix(rel, ".md") {
		return true
	}
	return false
}
