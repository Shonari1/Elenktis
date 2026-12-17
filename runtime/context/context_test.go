package context

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestExecContextInheritanceAndDeadlineClamp(t *testing.T) {
	root := NewRoot(80 * time.Millisecond)
	defer root.Cancel(nil)

	// Child requesting longer deadline must be clamped to parent's deadline.
	child := WithTimeout(root, 5*time.Second)
	defer child.Cancel(nil)

	pDL, okP := root.Deadline()
	cDL, okC := child.Deadline()
	if !okP || !okC {
		t.Fatalf("expected deadlines on parent and child")
	}
	if cDL.After(pDL) {
		t.Fatalf("child deadline %v exceeded parent deadline %v", cDL, pDL)
	}

	grand := WithCancel(child)
	root.Cancel(nil)
	if !grand.IsCancelled() {
		t.Fatalf("expected parent cancellation to propagate to grandchild")
	}
}

func TestDeadlineWheelBoundedAndFires(t *testing.T) {
	w := NewDeadlineWheel(2*time.Millisecond, 2)
	defer w.Close()

	var fired atomic.Int32
	c1, err := w.Schedule(time.Now().Add(10*time.Millisecond), func() { fired.Add(1) })
	if err != nil {
		t.Fatalf("schedule 1 failed: %v", err)
	}
	c2, err := w.Schedule(time.Now().Add(100*time.Millisecond), func() { fired.Add(10) })
	if err != nil {
		t.Fatalf("schedule 2 failed: %v", err)
	}
	if _, err := w.Schedule(time.Now().Add(100*time.Millisecond), func() {}); err == nil {
		t.Fatalf("expected timer quota error on 3rd timer")
	}
	c2()
	time.Sleep(35 * time.Millisecond)
	c1()
	if fired.Load() != 1 {
		t.Fatalf("expected only first timer to fire (1), got %d", fired.Load())
	}
}
