package tuic

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tuic/types"

	list "github.com/bahlo/generic-list-go"
	"github.com/metacubex/quic-go"
)

type PoolClient struct {
	newClientOptionV4 *ClientOptionV4
	newClientOptionV5 *ClientOptionV5

	dialFn          DialFunc
	tcpClients      list.List[Client]
	tcpClientsMutex sync.Mutex
	udpClients      list.List[Client]
	udpClientsMutex sync.Mutex
	closed          atomic.Bool
	closeOnce       sync.Once
	lifetime        context.Context
	cancel          context.CancelFunc
}

func (t *PoolClient) DialContext(ctx context.Context, metadata *C.Metadata) (net.Conn, error) {
	client := t.getClient(false)
	if client == nil {
		return nil, types.ClientClosed
	}
	conn, err := client.DialContext(ctx, metadata)
	if errors.Is(err, TooManyOpenStreams) {
		client = t.newClient(false)
		if client == nil {
			return nil, types.ClientClosed
		}
		conn, err = client.DialContext(ctx, metadata)
	}
	if err != nil {
		return nil, err
	}
	return N.NewRefConn(conn, t), err
}

func (t *PoolClient) ListenPacket(ctx context.Context, metadata *C.Metadata) (net.PacketConn, error) {
	client := t.getClient(true)
	if client == nil {
		return nil, types.ClientClosed
	}
	pc, err := client.ListenPacket(ctx, metadata)
	if errors.Is(err, TooManyOpenStreams) {
		client = t.newClient(true)
		if client == nil {
			return nil, types.ClientClosed
		}
		pc, err = client.ListenPacket(ctx, metadata)
	}
	if err != nil {
		return nil, err
	}
	return N.NewRefPacketConn(pc, t), nil
}

// A retired proxy owns these pools, including streams still using a client.
func (t *PoolClient) Close() error {
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		t.cancel()
		shutdownClients(&t.tcpClients, &t.tcpClientsMutex)
		shutdownClients(&t.udpClients, &t.udpClientsMutex)
	})
	return nil
}

func (t *PoolClient) dial(ctx context.Context) (*quic.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(t.lifetime, cancel)
	defer stop()
	return t.dialFn(ctx)
}

func shutdownClients(clients *list.List[Client], mutex *sync.Mutex) {
	mutex.Lock()
	var retired []Client
	for node := clients.Front(); node != nil; node = node.Next() {
		if node.Value != nil {
			retired = append(retired, node.Value)
		}
	}
	*clients = list.List[Client]{}
	mutex.Unlock()
	for _, client := range retired {
		client.Shutdown()
	}
}

func (t *PoolClient) newClient(udp bool) (client Client) {
	clients := &t.tcpClients
	clientsMutex := &t.tcpClientsMutex
	if udp {
		clients = &t.udpClients
		clientsMutex = &t.udpClientsMutex
	}

	clientsMutex.Lock()
	defer clientsMutex.Unlock()
	if t.closed.Load() {
		return nil
	}

	if t.newClientOptionV4 != nil {
		client = NewClientV4(t.newClientOptionV4, udp, t.dial)
	} else {
		client = NewClientV5(t.newClientOptionV5, udp, t.dial)
	}

	client.SetLastVisited(time.Now())

	clients.PushFront(client)
	return client
}

func (t *PoolClient) getClient(udp bool) Client {
	if t.closed.Load() {
		return nil
	}
	clients := &t.tcpClients
	clientsMutex := &t.tcpClientsMutex
	if udp {
		clients = &t.udpClients
		clientsMutex = &t.udpClientsMutex
	}
	var bestClient Client

	func() {
		clientsMutex.Lock()
		defer clientsMutex.Unlock()
		for it := clients.Front(); it != nil; {
			client := it.Value
			if client == nil {
				next := it.Next()
				clients.Remove(it)
				it = next
				continue
			}
			if bestClient == nil {
				bestClient = client
			} else {
				if client.OpenStreams() < bestClient.OpenStreams() {
					bestClient = client
				}
			}
			it = it.Next()
		}
		for it := clients.Front(); it != nil; {
			client := it.Value
			if client != bestClient && client.OpenStreams() == 0 && time.Now().Sub(client.LastVisited()) > 30*time.Minute {
				client.Close()
				next := it.Next()
				clients.Remove(it)
				it = next
				continue
			}
			it = it.Next()
		}
	}()

	if bestClient == nil {
		return t.newClient(udp)
	} else {
		bestClient.SetLastVisited(time.Now())
		return bestClient
	}
}

func NewPoolClientV4(clientOption *ClientOptionV4, dialFn DialFunc) *PoolClient {
	lifetime, cancel := context.WithCancel(context.Background())
	p := &PoolClient{
		dialFn:   dialFn,
		lifetime: lifetime,
		cancel:   cancel,
	}
	newClientOption := *clientOption
	p.newClientOptionV4 = &newClientOption
	return p
}

func NewPoolClientV5(clientOption *ClientOptionV5, dialFn DialFunc) *PoolClient {
	lifetime, cancel := context.WithCancel(context.Background())
	p := &PoolClient{
		dialFn:   dialFn,
		lifetime: lifetime,
		cancel:   cancel,
	}
	newClientOption := *clientOption
	p.newClientOptionV5 = &newClientOption
	return p
}
