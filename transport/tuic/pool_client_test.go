package tuic

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tuic/types"
	"github.com/metacubex/quic-go"
)

func TestClosedPoolCannotDialOrRecreateEitherLane(t *testing.T) {
	var dials atomic.Int32
	pool := NewPoolClientV5(&ClientOptionV5{}, func(context.Context) (*quic.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected dial")
	})
	tcp := pool.getClient(false)
	udp := pool.getClient(true)
	if tcp == udp || tcp == nil || udp == nil {
		t.Fatal("expected separate TCP and UDP clients")
	}
	var closers sync.WaitGroup
	for worker := 0; worker < 2; worker++ {
		closers.Add(1)
		go func() {
			defer closers.Done()
			if err := pool.Close(); err != nil {
				t.Errorf("close pool: %v", err)
			}
		}()
	}
	closers.Wait()
	ctx := context.Background()
	target := &C.Metadata{}
	if _, err := pool.DialContext(ctx, target); !errors.Is(err, types.ClientClosed) {
		t.Fatalf("closed pool accepted a stream: %v", err)
	}
	if _, err := pool.ListenPacket(ctx, target); !errors.Is(err, types.ClientClosed) {
		t.Fatalf("closed pool accepted packets: %v", err)
	}
	if _, err := tcp.DialContext(ctx, target); !errors.Is(err, types.ClientClosed) {
		t.Fatalf("retired stream client accepted a dial: %v", err)
	}
	if _, err := udp.ListenPacket(ctx, target); !errors.Is(err, types.ClientClosed) {
		t.Fatalf("retired packet client accepted a dial: %v", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("retired clients dialed %d times", dials.Load())
	}
}

func TestClosingPoolCancelsAnUnfinishedDial(t *testing.T) {
	entered := make(chan struct{})
	pool := NewPoolClientV5(&ClientOptionV5{}, func(ctx context.Context) (*quic.Conn, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	result := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		_, err := pool.DialContext(ctx, &C.Metadata{})
		result <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("dial was not admitted")
	}
	closed := make(chan error, 1)
	go func() { closed <- pool.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("pool did not cancel its unfinished dial")
	}
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("unfinished dial returned %v", err)
	}
}
