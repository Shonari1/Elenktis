package host

import (
	"context"
	"time"

	"elenktis/runtime/concurrency"
	"elenktis/vm/capabilities"
	"elenktis/vm/memory"
	"elenktis/vm/scheduler"
)

func requireScheduler(ctx context.Context) (*scheduler.Scheduler, error) {
	s, ok := scheduler.FromContext(ctx)
	if !ok {
		return nil, trapErr("concurrency capability requires active VM scheduler context")
	}
	return s, nil
}

func registerConcurrencyCapabilities(reg *capabilities.Registry) {
	_ = reg.Register("core.concurrency.channel", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		capSize := 0
		if len(args) == 1 && args[0].Kind == memory.ValInt {
			capSize = int(args[0].Int)
		}
		id, err := s.NewChannel(capSize)
		if err != nil {
			return memory.Value{}, err
		}
		return memory.ChannelVal(id), nil
	})

	_ = reg.Register("core.concurrency.channel_buffered", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		if len(args) != 1 || args[0].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.concurrency.channel_buffered expects Int capacity")
		}
		id, err := s.NewChannel(int(args[0].Int))
		if err != nil {
			return memory.Value{}, err
		}
		return memory.ChannelVal(id), nil
	})

	_ = reg.Register("core.concurrency.mutex", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		if len(args) != 1 {
			return memory.Value{}, trapErr("core.concurrency.mutex expects initial value")
		}
		return memory.LockVal(s.NewMutex(args[0])), nil
	})

	_ = reg.Register("core.concurrency.rwlock", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		if len(args) != 1 {
			return memory.Value{}, trapErr("core.concurrency.rwlock expects initial value")
		}
		return memory.RwLockVal(s.NewRwLock(args[0])), nil
	})

	_ = reg.Register("core.concurrency.task_group", func(ctx context.Context, _ []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		id, err := s.NewTaskGroup(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		return memory.TaskGroupVal(id), nil
	})

	_ = reg.Register("core.concurrency.shared", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		if len(args) != 1 {
			return memory.Value{}, trapErr("core.concurrency.shared expects value")
		}
		return memory.SharedVal(s.NewShared(args[0])), nil
	})

	_ = reg.RegisterAsync("core.concurrency.sleep", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValDuration {
			return memory.Value{}, trapErr("core.concurrency.sleep expects Duration")
		}
		d := time.Duration(args[0].Int)
		if d <= 0 {
			return memory.UnitVal(), nil
		}
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return memory.UnitVal(), ctx.Err()
		case <-t.C:
			return memory.UnitVal(), nil
		}
	})

	_ = reg.Register("core.concurrency.after", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		if len(args) != 1 || args[0].Kind != memory.ValDuration {
			return memory.Value{}, trapErr("core.concurrency.after expects Duration")
		}
		chID, err := s.NewChannel(1)
		if err != nil {
			return memory.Value{}, err
		}
		d := time.Duration(args[0].Int)
		if d < 0 {
			d = 0
		}
		_, wErr := s.DeadlineWheel().Schedule(time.Now().Add(d), func() {
			_ = s.ChanSend(ctx, chID, memory.UnitVal())
			_ = s.ChanClose(chID)
		})
		if wErr != nil {
			_ = s.ChanClose(chID)
			return memory.Value{}, wErr
		}
		return memory.ChannelVal(chID), nil
	})

	_ = reg.Register("core.concurrency.is_cancelled", func(ctx context.Context, _ []memory.Value) (memory.Value, error) {
		return memory.BoolVal(ctx != nil && ctx.Err() != nil), nil
	})

	_ = reg.RegisterAsync("core.concurrency.select_recv", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		if len(args) != 3 || args[0].Kind != memory.ValChannel || args[1].Kind != memory.ValChannel || args[2].Kind != memory.ValDuration {
			return memory.Value{}, trapErr("core.concurrency.select_recv expects (Channel, Channel, Duration)")
		}
		_, val, ok, selErr := s.Select(ctx,
			scheduler.SelectCase{Kind: concurrency.SelectRecv, ChanID: args[0].HandleID},
			scheduler.SelectCase{Kind: concurrency.SelectRecv, ChanID: args[1].HandleID},
			scheduler.SelectCase{Kind: concurrency.SelectAfter, After: time.Duration(args[2].Int)},
		)
		if selErr != nil {
			return memory.Value{}, selErr
		}
		if !ok {
			return memory.NoneVal(), nil
		}
		return memory.SomeVal(val), nil
	})

	_ = reg.RegisterAsync("core.concurrency.select_timeout", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		if len(args) != 2 || args[0].Kind != memory.ValChannel || args[1].Kind != memory.ValDuration {
			return memory.Value{}, trapErr("core.concurrency.select_timeout expects (Channel, Duration)")
		}
		idx, val, ok, selErr := s.Select(ctx,
			scheduler.SelectCase{Kind: concurrency.SelectRecv, ChanID: args[0].HandleID},
			scheduler.SelectCase{Kind: concurrency.SelectAfter, After: time.Duration(args[1].Int)},
		)
		if selErr != nil {
			return memory.Value{}, selErr
		}
		if idx != 0 || !ok {
			return memory.NoneVal(), nil
		}
		return memory.SomeVal(val), nil
	})

	_ = reg.RegisterAsync("core.concurrency.with_timeout", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		s, err := requireScheduler(ctx)
		if err != nil {
			return memory.Value{}, err
		}
		if len(args) != 2 || args[0].Kind != memory.ValTask || args[1].Kind != memory.ValDuration {
			return memory.Value{}, trapErr("core.concurrency.with_timeout expects (Task, Duration)")
		}
		tctx, cancel := context.WithTimeout(ctx, time.Duration(args[1].Int))
		defer cancel()
		v, awErr := s.Await(tctx, args[0].HandleID)
		if awErr != nil {
			return memory.ErrVal(memory.ErrorVal("TIMEOUT_OR_CANCEL", awErr.Error())), nil
		}
		return memory.OkVal(v), nil
	})
}
