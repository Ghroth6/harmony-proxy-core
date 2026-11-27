//go:build !windows && !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !solaris

package georesource

import "os"

func lockFile(*os.File, bool, bool) error { return ErrWrite }
