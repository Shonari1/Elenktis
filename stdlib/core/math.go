package core

import "math"

// Min returns the lesser of a and b.
func Min(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// Max returns the greater of a and b.
func Max(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// Abs returns the absolute value of v, reporting false on math.MinInt64 overflow.
func Abs(v int64) (int64, bool) {
	if v == math.MinInt64 {
		return 0, false
	}
	if v < 0 {
		return -v, true
	}
	return v, true
}

// Clamp restricts v to the inclusive range [lo, hi].
func Clamp(v, lo, hi int64) int64 {
	if lo > hi {
		lo, hi = hi, lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
