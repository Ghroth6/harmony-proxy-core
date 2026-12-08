package fakeip

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/metacubex/bbolt"
	"github.com/metacubex/mihomo/component/profile/cachefile"
)

func TestStoreStateConfirmsCursorAndReportsDatabaseFailure(t *testing.T) {
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "fakeip.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ipnet := netip.MustParsePrefix("198.18.0.0/24")
	store := newCachefileStore(&cachefile.CacheFile{DB: db}, ipnet)
	offset := netip.MustParseAddr("198.18.0.9")
	p := &Pool{offset: offset, cycle: true, store: store}
	if err := p.StoreState(); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{cycleKey, offsetKey} {
		if persisted, ok := store.GetByHost(key); !ok || persisted != offset {
			t.Fatalf("%s: %v", key, persisted)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.StoreState(); !errors.Is(err, bbolt.ErrDatabaseNotOpen) {
		t.Fatalf("closed cache: %v", err)
	}
}
