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

func readRESPReply(r *bufio.Reader) (any, error) {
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
		if n < 0 {
			return nil, ErrNil
		}
		if n > 16<<20 {
			return nil, fmt.Errorf("RESP bulk payload %d exceeds 16MB limit", n)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, fmt.Errorf("invalid RESP array length %q: %w", line[1:], err)
		}
		if n < 0 {
			return nil, ErrNil
		}
		out := make([]any, n)
		for i := 0; i < n; i++ {
			v, err := readRESPReply(r)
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
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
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

func isProtocolOrConnErr(err error) bool {
	var re *respError
	return !errors.As(err, &re)
}
