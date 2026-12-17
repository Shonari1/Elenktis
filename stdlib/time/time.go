package time

import (
	"fmt"
	gotime "time"
)

// Duration represents a signed nanosecond span matching Elenktis Duration.
type Duration int64

// Timestamp represents a UTC timestamp in nanoseconds since Unix epoch.
type Timestamp int64

// Now returns the current UTC Timestamp.
func Now() Timestamp {
	return Timestamp(gotime.Now().UTC().UnixNano())
}

// DurationFromMillis converts milliseconds to Duration.
func DurationFromMillis(ms int64) Duration {
	return Duration(ms * int64(gotime.Millisecond))
}

// DurationFromSeconds converts seconds to Duration.
func DurationFromSeconds(s int64) Duration {
	return Duration(s * int64(gotime.Second))
}

// Millis returns the duration truncated to milliseconds.
func (d Duration) Millis() int64 {
	return int64(d) / int64(gotime.Millisecond)
}

// String renders a canonical Go-compatible duration string.
func (d Duration) String() string {
	return gotime.Duration(d).String()
}

// FromMillis constructs a UTC Timestamp from Unix milliseconds.
func FromMillis(ms int64) Timestamp {
	return Timestamp(ms * int64(gotime.Millisecond))
}

// FromSeconds constructs a UTC Timestamp from Unix seconds.
func FromSeconds(sec int64) Timestamp {
	return Timestamp(sec * int64(gotime.Second))
}

// UnixMillis returns the timestamp in Unix milliseconds.
func (t Timestamp) UnixMillis() int64 {
	return int64(t) / int64(gotime.Millisecond)
}

// AddDuration returns a new Timestamp shifted by d.
func (t Timestamp) AddDuration(d Duration) Timestamp {
	return Timestamp(int64(t) + int64(d))
}

// Diff returns the Duration (t - other).
func (t Timestamp) Diff(other Timestamp) Duration {
	return Duration(int64(t) - int64(other))
}

// FormatRFC3339 formats t in UTC RFC3339Nano.
func (t Timestamp) FormatRFC3339() string {
	return gotime.Unix(0, int64(t)).UTC().Format(gotime.RFC3339Nano)
}

// ParseRFC3339 strictly parses an RFC3339 / RFC3339Nano timestamp.
func ParseRFC3339(raw string) (Timestamp, error) {
	parsed, err := gotime.Parse(gotime.RFC3339Nano, raw)
	if err != nil {
		return 0, fmt.Errorf("invalid RFC3339 timestamp %q: %w", raw, err)
	}
	return Timestamp(parsed.UTC().UnixNano()), nil
}
