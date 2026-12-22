package artifacts

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"elenktis/proxy/blueprint"
)

type reader struct {
	data   []byte
	pos    int
	maxStr int
}

func (r *reader) rem() int { return len(r.data) - r.pos }

func (r *reader) u8() (uint8, error) {
	if r.rem() < 1 {
		return 0, artErr("ELEN-ART-0002", "unexpected end of artifact")
	}
	v := r.data[r.pos]
	r.pos++
	return v, nil
}

func (r *reader) boolVal() (bool, error) {
	v, err := r.u8()
	return v != 0, err
}

func (r *reader) u16() (uint16, error) {
	if r.rem() < 2 {
		return 0, artErr("ELEN-ART-0002", "unexpected end of artifact")
	}
	v := binary.BigEndian.Uint16(r.data[r.pos : r.pos+2])
	r.pos += 2
	return v, nil
}

func (r *reader) u32() (uint32, error) {
	if r.rem() < 4 {
		return 0, artErr("ELEN-ART-0002", "unexpected end of artifact")
	}
	v := binary.BigEndian.Uint32(r.data[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *reader) u64() (uint64, error) {
	if r.rem() < 8 {
		return 0, artErr("ELEN-ART-0002", "unexpected end of artifact")
	}
	v := binary.BigEndian.Uint64(r.data[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || n > r.rem() {
		return nil, artErr("ELEN-ART-0002", "truncated byte slice in artifact")
	}
	out := make([]byte, n)
	copy(out, r.data[r.pos:r.pos+n])
	r.pos += n
	return out, nil
}

func (r *reader) str() (string, error) {
	ln, err := r.u32()
	if err != nil {
		return "", err
	}
	if int(ln) > r.maxStr || int(ln) > r.rem() {
		return "", artErr("ELEN-ART-0002", "string length out of bounds")
	}
	s := string(r.data[r.pos : r.pos+int(ln)])
	r.pos += int(ln)
	return s, nil
}

func (r *reader) skipTags() (int, error) {
	n, err := r.u32()
	if err != nil {
		return 0, err
	}
	if int(n) > r.rem() {
		return 0, artErr("ELEN-ART-0002", "tag slice out of bounds")
	}
	r.pos += int(n)
	return int(n), nil
}

func parseMetadata(sec []byte, maxStr int) (string, int32, error) {
	r := &reader{data: sec, maxStr: maxStr}
	mod, err := r.str()
	if err != nil {
		return "", 0, err
	}
	ep, err := r.u32()
	if err != nil {
		return "", 0, err
	}
	if r.rem() != 0 {
		return "", 0, artErr("ELEN-ART-0002", "trailing bytes in metadata section")
	}
	return mod, int32(ep), nil
}

func parseCapabilities(sec []byte, maxStr int) ([]CapImport, error) {
	r := &reader{data: sec, maxStr: maxStr}
	n, err := r.u32()
	if err != nil || int(n) > r.rem() {
		return nil, artErr("ELEN-ART-0002", "invalid capabilities table")
	}
	out := make([]CapImport, int(n))
	for i := range out {
		id, err := r.u32()
		if err != nil {
			return nil, err
		}
		mod, err := r.str()
		if err != nil {
			return nil, err
		}
		mem, err := r.str()
		if err != nil {
			return nil, err
		}
		full, err := r.str()
		if err != nil {
			return nil, err
		}
		out[i] = CapImport{ID: id, Module: mod, Member: mem, Full: full}
	}
	return out, nil
}

func parseFunctions(sec []byte, codeLenTotal, maxStr int) ([]FuncInfo, error) {
	r := &reader{data: sec, maxStr: maxStr}
	n, err := r.u32()
	if err != nil || int(n) > r.rem() {
		return nil, artErr("ELEN-ART-0002", "invalid function table")
	}
	out := make([]FuncInfo, int(n))
	for i := range out {
		id, err := r.u32()
		if err != nil {
			return nil, err
		}
		mod, err := r.str()
		if err != nil {
			return nil, err
		}
		name, err := r.str()
		if err != nil {
			return nil, err
		}
		pub, err := r.boolVal()
		if err != nil {
			return nil, err
		}
		async, err := r.boolVal()
		if err != nil {
			return nil, err
		}
		if _, err := r.u16(); err != nil { // capture count
			return nil, err
		}
		paramCount, err := r.skipTags()
		if err != nil {
			return nil, err
		}
		if _, err := r.u8(); err != nil { // return type tag
			return nil, err
		}
		if _, err := r.skipTags(); err != nil { // local tags
			return nil, err
		}
		if _, err := r.u16(); err != nil { // max stack
			return nil, err
		}
		codeOff, err := r.u32()
		if err != nil {
			return nil, err
		}
		codeLen, err := r.u32()
		if err != nil {
			return nil, err
		}
		if uint64(codeOff)+uint64(codeLen) > uint64(codeLenTotal) {
			return nil, artErr("ELEN-ART-0007", "function code span out of bytecode section bounds")
		}
		if _, err := r.u32(); err != nil { // dbg offset
			return nil, err
		}
		if _, err := r.u32(); err != nil { // dbg count
			return nil, err
		}
		out[i] = FuncInfo{
			ID:         id,
			Module:     mod,
			Name:       name,
			Pub:        pub,
			Async:      async,
			ParamCount: paramCount,
		}
	}
	return out, nil
}

func scanConstantsForSecrets(sec []byte, maxStr int) error {
	r := &reader{data: sec, maxStr: maxStr}
	n, err := r.u32()
	if err != nil || int(n) > r.rem() {
		return artErr("ELEN-ART-0002", "invalid constant pool")
	}
	for i := 0; i < int(n); i++ {
		kind, err := r.u8()
		if err != nil {
			return err
		}
		if _, err := r.u8(); err != nil { // type tag
			return err
		}
		switch kind {
		case 0, 8: // unit, null
		case 1: // bool
			if _, err := r.u8(); err != nil {
				return err
			}
		case 2, 3, 4, 7: // int, uint, float, duration
			if _, err := r.u64(); err != nil {
				return err
			}
		case 5: // string
			s, err := r.str()
			if err != nil {
				return err
			}
			if err := scanStringForSecrets(s, "artifact constant pool"); err != nil {
				return err
			}
		case 6: // bytes
			ln, err := r.u32()
			if err != nil {
				return err
			}
			if _, err := r.bytes(int(ln)); err != nil {
				return err
			}
		case 9: // func
			if _, err := r.u32(); err != nil {
				return err
			}
		default:
			return artErr("ELEN-ART-0002", "unknown constant pool entry kind")
		}
	}
	return nil
}

var forbiddenSecretMarkers = []string{
	"-----BEGIN PRIVATE KEY-----",
	"-----BEGIN RSA PRIVATE KEY-----",
	"-----BEGIN EC PRIVATE KEY-----",
	"-----BEGIN OPENSSH PRIVATE KEY-----",
	"AKIA",
	"AIza",
	"sk_live_",
	"sk_test_",
	"glpat-",
	"ghp_",
	"xoxb-",
}

func checkNonOverlapping(secs []sectionEntry) error {
	sorted := append([]sectionEntry(nil), secs...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].offset != sorted[j].offset {
			return sorted[i].offset < sorted[j].offset
		}
		return sorted[i].length < sorted[j].length
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i].offset < sorted[i-1].offset+sorted[i-1].length {
			return artErr("ELEN-ART-0007", fmt.Sprintf("overlapping section ranges (%d and %d)", sorted[i-1].kind, sorted[i].kind))
		}
	}
	return nil
}

func verifyHookFuncBindings(man *blueprint.Manifest, funcs []FuncInfo) error {
	byID := make(map[uint32]FuncInfo, len(funcs))
	for _, f := range funcs {
		byID[f.ID] = f
	}
	for _, p := range man.Proxies {
		for _, h := range p.Hooks {
			fn, ok := byID[h.FuncID]
			if !ok {
				return artErr("ELEN-ART-0011", fmt.Sprintf("proxy %q hook %q references unknown function ID %d", p.Name, h.Stage, h.FuncID))
			}
			if fn.Async {
				return artErr("ELEN-ART-0011", fmt.Sprintf("proxy %q hook %q target %q cannot be async", p.Name, h.Stage, fn.Name))
			}
		}
	}
	return nil
}

func scanStringForSecrets(s, where string) error {
	for _, m := range forbiddenSecretMarkers {
		if strings.Contains(s, m) {
			return artErr("ELEN-ART-0010", fmt.Sprintf("%s contains forbidden plaintext secret marker", where))
		}
	}
	return nil
}
