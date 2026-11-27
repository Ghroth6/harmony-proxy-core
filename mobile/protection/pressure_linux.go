package protection

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// A duplicate takes the lowest available descriptor. Its number is a pressure
// signal, not a count. Reject this physical socket before asking for protection.
func checkDescriptorBudget(conn syscall.RawConn) error {
	if conn == nil {
		return Error{Invalid}
	}
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		limit.Cur = 1024
	}
	var probeErr error
	err := conn.Control(func(fd uintptr) {
		dup, err := unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			probeErr = err
			return
		}
		probeErr = unix.Close(dup)
		// Compute floor(3*limit/4) without overflowing at RLIM_INFINITY.
		if uint64(dup) > (limit.Cur/4)*3+(limit.Cur%4)*3/4 {
			probeErr = syscall.EMFILE
		}
	})
	if err != nil {
		return err
	}
	return probeErr
}
