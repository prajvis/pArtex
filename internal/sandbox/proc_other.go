//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd

package sandbox

func watchdogAvailable() bool { return false }

func readProcessTreeMemory(_, _, _ int) (int64, []int, bool) {
	return 0, nil, false
}
