package redisclient

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

func writeRESPArray(w *bufio.Writer, args []string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return nil
}

const (
	maxRESPBulkBytes = 16 << 20
	maxRESPArrayLen  = 65536
	maxRESPLineBytes = 1 << 20
	maxRESPDepth     = 32
)

func readRESPReply(r *bufio.Reader) (any, error) {
	return readRESPReplyDepth(r, 0)
}

func readRESPReplyDepth(r *bufio.Reader, depth int) (any, error) {
	if depth > maxRESPDepth {
		return nil, fmt.Errorf("RESP nesting depth exceeds limit %d", maxRESPDepth)
	}
	line, err := readRESPLine(r)
	if err != nil {
		return nil, err
	}
	if len(line) == 0 {
		return nil, fmt.Errorf("empty RESP reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, &respError{msg: line[1:]}
	case ':':
		n, err := strconv.ParseInt(line[1:], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid RESP integer %q: %w", line[1:], err)
		}
		return n, nil
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, fmt.Errorf("invalid RESP bulk length %q: %w", line[1:], err)
		}
		if n == -1 {
			return nil, ErrNil
		}
		if n < 0 {
			return nil, fmt.Errorf("invalid negative RESP bulk length %d", n)
		}
		if n > maxRESPBulkBytes {
			return nil, fmt.Errorf("RESP bulk payload %d exceeds 16MB limit", n)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		if buf[n] != '\r' || buf[n+1] != '\n' {
			return nil, fmt.Errorf("malformed RESP bulk string terminator")
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, fmt.Errorf("invalid RESP array length %q: %w", line[1:], err)
		}
		if n == -1 {
			return nil, ErrNil
		}
		if n < 0 {
			return nil, fmt.Errorf("invalid negative RESP array length %d", n)
		}
		if n > maxRESPArrayLen {
			return nil, fmt.Errorf("RESP array length %d exceeds limit %d", n, maxRESPArrayLen)
		}
		out := make([]any, n)
		for i := 0; i < n; i++ {
			v, err := readRESPReplyDepth(r, depth+1)
			if err != nil && !errors.Is(err, ErrNil) {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case '_':
		return nil, ErrNil
	default:
		return nil, fmt.Errorf("unsupported RESP type prefix %q", line[0])
	}
}

func readRESPLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for len(buf) < maxRESPLineBytes {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > maxRESPLineBytes {
			return "", fmt.Errorf("RESP line exceeds %d byte limit", maxRESPLineBytes)
		}
		if err == nil {
			buf = append(buf, frag...)
			return strings.TrimSuffix(strings.TrimSuffix(string(buf), "\n"), "\r"), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
		buf = append(buf, frag...)
	}
	return "", fmt.Errorf("RESP line exceeds %d byte limit", maxRESPLineBytes)
}

type respError struct {
	msg string
}

func (e *respError) Error() string { return "redis error: " + e.msg }

func isTransientConnErr(err error) bool {
	var re *respError
	if errors.As(err, &re) {
		return false
	}
	return !errors.Is(err, ErrNil) && !errors.Is(err, context.Canceled)
}

// isIdempotentRedisCmd prevents retrying SET NX or EVAL on a dropped pooled connection
// where the server may already have executed the first attempt.
func isIdempotentRedisCmd(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch strings.ToUpper(args[0]) {
	case "GET", "PING", "EXISTS", "DEL", "SELECT", "AUTH":
		return true
	case "SET":
		for _, a := range args[3:] {
			if strings.EqualFold(a, "NX") || strings.EqualFold(a, "XX") {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isProtocolOrConnErr(err error) bool {
	var re *respError
	return !errors.As(err, &re)
}
