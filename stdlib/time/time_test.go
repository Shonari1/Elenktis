package time

import "testing"

func TestDurationAndTimestamp(t *testing.T) {
	ts := FromSeconds(1700000000)
	formatted := ts.FormatRFC3339()
	parsed, err := ParseRFC3339(formatted)
	if err != nil || parsed != ts {
		t.Fatalf("RFC3339 roundtrip failed: got=%d want=%d err=%v", parsed, ts, err)
	}
	if _, err := ParseRFC3339("not-a-timestamp"); err == nil {
		t.Fatalf("expected error on invalid timestamp")
	}

	d := DurationFromMillis(1500)
	later := ts.AddDuration(d)
	if later.Diff(ts).Millis() != 1500 {
		t.Fatalf("expected diff 1500ms, got %d", later.Diff(ts).Millis())
	}
	if Now() <= 0 {
		t.Fatalf("expected positive current timestamp")
	}
}
