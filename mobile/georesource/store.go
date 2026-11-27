// Package georesource owns validated application Geo data. The current asset
// is selected by its kind and source, independently of file-picker names.
package georesource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
)

const MaxBytes = 1<<31 - 1

var (
	ErrRead         = errors.New("GEO_READ_FAILED")
	ErrMissing      = errors.New("GEO_MISSING")
	ErrWrite        = errors.New("GEO_SAVE_FAILED")
	ErrSource       = errors.New("GEO_SOURCE_INVALID")
	ErrRunChanged   = errors.New("GEO_RUN_CHANGED")
	ErrSavedChanged = errors.New("GEO_SAVED_VERSION_CHANGED")
)

type Asset struct {
	Kind       Kind   `json:"kind"`
	Origin     string `json:"origin"`
	Digest     string `json:"digest"`
	ByteLength int64  `json:"byteLength"`
}

type Store struct {
	root string
}

func NewStore(root string) (*Store, error) {
	if !filepath.IsAbs(root) {
		return nil, ErrWrite
	}
	root = filepath.Clean(root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, ErrWrite
	}
	if stat, err := os.Lstat(root); err != nil || !stat.IsDir() {
		return nil, ErrWrite
	}
	return &Store{root: root}, nil
}

func Digest(data []byte) string {
	value := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(value[:])
}

func ValidSource(source string) bool {
	parsed, err := url.Parse(source)
	return err == nil && parsed.Hostname() != "" && parsed.Opaque == "" &&
		(parsed.Scheme == "https" || parsed.Scheme == "http")
}

func (s *Store) Import(ctx context.Context, kind Kind, source io.Reader) (Asset, error) {
	return s.save(ctx, kind, "manual", "", "", source)
}

func (s *Store) Seed(ctx context.Context, kind Kind, source, digest string, reader io.Reader) (Asset, error) {
	if !kind.valid() || !ValidSource(source) || len(digest) != len(Digest(nil)) {
		return Asset{}, ErrSource
	}
	if current, _, err := s.Current(kind, source); err == nil && (current.Origin != "package" || current.Digest == digest) {
		return current, nil
	} else if err != nil && !errors.Is(err, ErrMissing) {
		return Asset{}, err
	}
	return s.save(ctx, kind, "package", source, digest, reader)
}

// SeedFallback prepares the default package while a manual import has priority.
// Network data continues to take precedence over package data for the same source.
func (s *Store) SeedFallback(ctx context.Context, kind Kind, source, digest string, reader io.Reader) (Asset, error) {
	if !kind.valid() || !ValidSource(source) || len(digest) != len(Digest(nil)) {
		return Asset{}, ErrSource
	}
	if asset, _, err := s.fallback(kind, source); err == nil && (asset.Origin == "network" || asset.Digest == digest) {
		return asset, nil
	} else if err != nil && !errors.Is(err, ErrMissing) {
		return Asset{}, err
	}
	return s.save(ctx, kind, "package", source, digest, reader)
}

func (s *Store) fallback(kind Kind, source string) (Asset, []byte, error) {
	if source == "" {
		return Asset{}, nil, ErrMissing
	}
	for _, origin := range []string{"network", "package"} {
		if asset, data, err := s.read(kind, origin, source); !errors.Is(err, ErrMissing) {
			return asset, data, err
		}
	}
	return Asset{}, nil, ErrMissing
}

// Current prefers a user import. Network and package records only satisfy
// the exact source that produced them. An unreadable higher-priority record
// is surfaced so the caller cannot silently switch sources.
func (s *Store) Current(kind Kind, source string) (Asset, []byte, error) {
	if !kind.valid() {
		return Asset{}, nil, ErrFormat
	}
	if asset, data, err := s.read(kind, "manual", ""); !errors.Is(err, ErrMissing) {
		return asset, data, err
	}
	return s.fallback(kind, source)
}

// Restore is the file-only operation. No process may be using this category
// while it is changed through this entry point.
func (s *Store) Restore(ctx context.Context, kind Kind, digest string) (Asset, error) {
	lease, err := s.lock(kind, "active", false, true)
	if err != nil {
		return Asset{}, err
	}
	defer lease.Close()
	return s.restore(ctx, kind, digest, nil)
}

func (s *Store) restore(ctx context.Context, kind Kind, digest string, apply func(commit func() error) error) (Asset, error) {
	write, err := s.lock(kind, "write", false, false)
	if err != nil {
		return Asset{}, err
	}
	defer write.Close()
	if err = ctx.Err(); err != nil {
		return Asset{}, err
	}
	asset, _, err := s.read(kind, "manual", "")
	if err != nil {
		return Asset{}, err
	}
	if asset.Digest != digest {
		return Asset{}, ErrSavedChanged
	}
	commit := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.Remove(s.file(kind, "manual", "")); err != nil {
			return ErrWrite
		}
		return nil
	}
	if apply != nil {
		err = apply(commit)
	} else {
		err = commit()
	}
	return asset, err
}

func (s *Store) Acquire(ctx context.Context, kind Kind, source string, fetch func(context.Context, string) ([]byte, error),
	check func([]byte) error) (Asset, []byte, error) {
	if err := ctx.Err(); err != nil {
		return Asset{}, nil, err
	}
	asset, data, err := s.Current(kind, source)
	if err == nil {
		if check != nil {
			err = check(data)
		}
		return asset, data, err
	}
	if !errors.Is(err, ErrMissing) {
		return Asset{}, nil, err
	}
	if !ValidSource(source) || fetch == nil {
		return Asset{}, nil, ErrSource
	}
	data, err = fetch(ctx, source)
	if err != nil {
		return Asset{}, nil, err
	}
	if len(data) > MaxBytes || Verify(kind, data) != nil {
		return Asset{}, nil, ErrFormat
	}
	if check != nil {
		if err := check(data); err != nil {
			return Asset{}, nil, err
		}
	}
	// A concurrently published manual asset has priority over first fetch.
	if existing, original, err := s.Current(kind, source); err == nil {
		if check != nil {
			err = check(original)
		}
		return existing, original, err
	} else if !errors.Is(err, ErrMissing) {
		return Asset{}, nil, err
	}
	asset, err = s.publish(ctx, kind, "network", source, data)
	return asset, data, err
}

func (s *Store) save(ctx context.Context, kind Kind, origin, source, expected string, reader io.Reader) (Asset, error) {
	if err := ctx.Err(); err != nil {
		return Asset{}, err
	}
	if reader == nil {
		return Asset{}, ErrRead
	}
	data, err := io.ReadAll(io.LimitReader(reader, int64(MaxBytes)+1))
	if err != nil {
		return Asset{}, ErrRead
	}
	if len(data) > MaxBytes || Verify(kind, data) != nil || (expected != "" && expected != Digest(data)) {
		return Asset{}, ErrFormat
	}
	return s.publish(ctx, kind, origin, source, data)
}

func (s *Store) file(kind Kind, origin, source string) string {
	key := origin + "-" + string(kind)
	if origin != "manual" {
		key += "-" + Digest([]byte(source))[7:]
	}
	return filepath.Join(s.root, key+".geo")
}

func (s *Store) publish(ctx context.Context, kind Kind, origin, source string, data []byte) (Asset, error) {
	write, err := s.lock(kind, "write", false, false)
	if err != nil {
		return Asset{}, err
	}
	defer write.Close()
	asset := Asset{Kind: kind, Origin: origin, Digest: Digest(data), ByteLength: int64(len(data))}
	header, err := json.Marshal(asset)
	if err != nil {
		return Asset{}, ErrWrite
	}
	err = s.writeAtomic(ctx, s.file(kind, origin, source), func(file *os.File) error {
		return writeAsset(file, header, data)
	})
	if err != nil {
		return Asset{}, err
	}
	return asset, nil
}

func (s *Store) writeAtomic(ctx context.Context, destination string, write func(*os.File) error) error {
	staging := filepath.Join(s.root, "staging")
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return ErrWrite
	}
	file, err := os.CreateTemp(staging, "geo-*")
	if err != nil {
		return ErrWrite
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := write(file); err != nil {
		return ErrWrite
	}
	if err := file.Sync(); err != nil {
		return ErrWrite
	}
	if err := file.Close(); err != nil {
		return ErrWrite
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), destination); err != nil {
		return ErrWrite
	}
	return nil
}

func writeAsset(file *os.File, header, data []byte) error {
	if err := binary.Write(file, binary.BigEndian, uint32(len(header))); err != nil {
		return err
	}
	if _, err := file.Write(header); err != nil {
		return err
	}
	_, err := file.Write(data)
	return err
}

func (s *Store) read(kind Kind, origin, source string) (Asset, []byte, error) {
	var asset Asset
	file, err := os.Open(s.file(kind, origin, source))
	if errors.Is(err, os.ErrNotExist) {
		return asset, nil, ErrMissing
	}
	if err != nil {
		return asset, nil, ErrRead
	}
	defer file.Close()
	var length uint32
	if err := binary.Read(file, binary.BigEndian, &length); err != nil || length == 0 || length > 512 {
		return Asset{}, nil, ErrRead
	}
	header := make([]byte, length)
	if _, err := io.ReadFull(file, header); err != nil {
		return Asset{}, nil, ErrRead
	}
	if err := json.NewDecoder(bytes.NewReader(header)).Decode(&asset); err != nil || asset.Kind != kind || asset.Origin != origin ||
		asset.ByteLength < 1 || asset.ByteLength > MaxBytes {
		return Asset{}, nil, ErrRead
	}
	data, err := io.ReadAll(io.LimitReader(file, asset.ByteLength+1))
	if err != nil || int64(len(data)) != asset.ByteLength || Digest(data) != asset.Digest {
		return Asset{}, nil, fmt.Errorf("%w: stored Geo record is incomplete", ErrRead)
	}
	return asset, data, nil
}
