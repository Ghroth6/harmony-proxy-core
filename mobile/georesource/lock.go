package georesource

import (
	"os"
	"path/filepath"
)

// Lock files have a stable inode shared by the UI and VPN processes. They
// carry no asset data; closing the descriptor (including process exit) releases the lease.
func (s *Store) lock(kind Kind, purpose string, shared, try bool) (*os.File, error) {
	if !kind.valid() {
		return nil, ErrFormat
	}
	file, err := os.OpenFile(filepath.Join(s.root, "."+string(kind)+"-"+purpose+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, ErrWrite
	}
	if err := lockFile(file, shared, try); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
