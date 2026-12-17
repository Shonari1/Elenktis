package concurrency

import (
	stdctx "context"
	"net/http"
	"time"

	"elenktis/runtime/errors"
)

// SelectKind identifies one branch of a cancellation-aware Select call.
type SelectKind uint8

const (
	SelectRecv SelectKind = iota
	SelectSend
	SelectAfter
	SelectDefault
)

// SelectCase describes a single branch in Select.
type SelectCase struct {
	Kind    SelectKind
	Chan    *Channel
	SendVal any
	After   time.Duration
}

// SelectResult reports which case won and any received value/state.
type SelectResult struct {
	Index int
	Value any
	Ok    bool
	Err   error
}

// Select waits cleanly (zero spinning) until one case succeeds, timeout fires, or ctx cancels.
func Select(ctx stdctx.Context, cases ...SelectCase) (SelectResult, error) {
	if ctx == nil {
		ctx = stdctx.Background()
	}
	if len(cases) == 0 {
		return SelectResult{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "select requires at least one case")
	}

	defaultIdx := -1
	var earliestAfter *time.Duration
	afterIdx := -1
	for i, c := range cases {
		switch c.Kind {
		case SelectDefault:
			if defaultIdx < 0 {
				defaultIdx = i
			}
		case SelectAfter:
			d := c.After
			if d < 0 {
				d = 0
			}
			if earliestAfter == nil || d < *earliestAfter {
				earliestAfter = &d
				afterIdx = i
			}
		}
	}

	wakeCh := make(chan struct{}, 1)
	type watchReg struct {
		ch *Channel
		id uint64
	}
	regs := make([]watchReg, 0, len(cases))
	seen := make(map[*Channel]bool)
	for _, c := range cases {
		if (c.Kind == SelectRecv || c.Kind == SelectSend) && c.Chan != nil && !seen[c.Chan] {
			seen[c.Chan] = true
			id := c.Chan.addWatch(wakeCh)
			regs = append(regs, watchReg{ch: c.Chan, id: id})
		}
	}
	defer func() {
		for _, r := range regs {
			r.ch.removeWatch(r.id)
		}
	}()

	var timer *time.Timer
	var timerC <-chan time.Time
	if earliestAfter != nil {
		timer = time.NewTimer(*earliestAfter)
		defer timer.Stop()
		timerC = timer.C
	}

	for {
		for i, c := range cases {
			switch c.Kind {
			case SelectRecv:
				if c.Chan == nil {
					continue
				}
				if val, ok, ready := c.Chan.TryRecv(); ready {
					return SelectResult{Index: i, Value: val, Ok: ok}, nil
				}
			case SelectSend:
				if c.Chan == nil {
					continue
				}
				sent, err := c.Chan.TrySend(c.SendVal)
				if err != nil {
					return SelectResult{Index: i, Ok: false, Err: err}, err
				}
				if sent {
					return SelectResult{Index: i, Ok: true}, nil
				}
			}
		}

		if defaultIdx >= 0 {
			return SelectResult{Index: defaultIdx, Ok: true}, nil
		}

		select {
		case <-ctx.Done():
			return SelectResult{}, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "select cancelled").WithCause(ctx.Err())
		case <-timerC:
			return SelectResult{Index: afterIdx, Ok: true}, nil
		case <-wakeCh:
		}
	}
}
