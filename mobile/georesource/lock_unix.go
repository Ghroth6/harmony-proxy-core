//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd || solaris

package georesource

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(file *os.File, shared, try bool) error {
	flags := unix.LOCK_EX
	if shared {
		flags = unix.LOCK_SH
	}
	if try {
		flags |= unix.LOCK_NB
	}
	for {
		err := unix.Flock(int(file.Fd()), flags)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if try && errors.Is(err, unix.EWOULDBLOCK) {
			return ErrRunChanged
		}
		return ErrWrite
	}
}
