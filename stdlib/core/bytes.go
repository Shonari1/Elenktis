package core

import (
	"fmt"
	"unicode/utf8"
)

// BoundedBuffer provides a capacity-bounded byte buffer for safe low-copy I/O.
type BoundedBuffer struct {
	maxBytes int
	data     []byte
}

// NewBoundedBuffer constructs a BoundedBuffer capped at maxBytes.
func NewBoundedBuffer(maxBytes int) (*BoundedBuffer, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("buffer capacity must be positive, got %d", maxBytes)
	}
	return &BoundedBuffer{maxBytes: maxBytes}, nil
}

// Write appends p if total size remains within maxBytes.
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	if len(b.data)+len(p) > b.maxBytes {
		return 0, fmt.Errorf("buffer capacity %d exceeded", b.maxBytes)
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

// ReadAtMost reads up to n bytes from the head of the buffer.
func (b *BoundedBuffer) ReadAtMost(n int) []byte {
	if n <= 0 || len(b.data) == 0 {
		return nil
	}
	if n > len(b.data) {
		n = len(b.data)
	}
	out := make([]byte, n)
	copy(out, b.data[:n])
	b.data = b.data[n:]
	return out
}

// Bytes returns a defensive copy of buffered bytes.
func (b *BoundedBuffer) Bytes() []byte {
	out := make([]byte, len(b.data))
	copy(out, b.data)
	return out
}

// Len returns the current buffered byte count.
func (b *BoundedBuffer) Len() int { return len(b.data) }

// Cap returns the configured maximum byte capacity.
func (b *BoundedBuffer) Cap() int { return b.maxBytes }

// BytesToString validates UTF-8 and returns a String, failing on malformed UTF-8.
func BytesToString(b []byte) (string, error) {
	if !utf8.Valid(b) {
		return "", fmt.Errorf("cannot convert invalid UTF-8 bytes to String")
	}
	return string(b), nil
}

// BytesSlice returns a bounds-checked copy of b[start:end].
func BytesSlice(b []byte, start, end int) ([]byte, error) {
	if start < 0 || end < start || end > len(b) {
		return nil, fmt.Errorf("bytes slice [%d:%d] out of bounds (len=%d)", start, end, len(b))
	}
	out := make([]byte, end-start)
	copy(out, b[start:end])
	return out, nil
}

// BytesConcat returns a newly allocated slice joining a and b.
func BytesConcat(a, b []byte) []byte {
	out := make([]byte, len(a)+len(b))
	copy(out, a)
	copy(out[len(a):], b)
	return out
}
