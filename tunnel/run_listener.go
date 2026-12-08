package tunnel

import (
	"context"
	"errors"
	"net"
	"sync"
)

type runListener struct {
	net.Listener
	run       *Run
	mu        sync.Mutex
	closed    bool
	accepting sync.WaitGroup
}

func (r *Run) BindListener(l net.Listener) net.Listener { return &runListener{Listener: l, run: r} }

func (l *runListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	l.accepting.Add(1)
	l.mu.Unlock()
	defer l.accepting.Done()
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.run.OwnConn(c)
}

func (r *Run) OwnConn(c net.Conn) (net.Conn, error) {
	r.mu.Lock()
	if r.ctx.Err() != nil {
		r.mu.Unlock()
		r.recordSocketError(c.Close())
		return nil, net.ErrClosed
	}
	socket := &ownedSocket{run: r, Conn: c}
	r.work.Add(1)
	socket.stop = context.AfterFunc(r.ctx, func() { _ = socket.Close() })
	r.mu.Unlock()
	if tcp, ok := c.(*net.TCPConn); ok {
		return &ownedTCP{tcp, socket}, nil
	}
	if p, ok := c.(net.PacketConn); ok {
		return &ownedPacket{socket, p}, nil
	}
	return socket, nil
}

func (l *runListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	err := l.Listener.Close()
	l.accepting.Wait()
	return err
}

type ownedSocket struct {
	net.Conn
	run  *Run
	once sync.Once
	stop func() bool
	err  error
}

func (s *ownedSocket) Close() error {
	s.once.Do(func() {
		s.stop()
		s.err = s.Conn.Close()
		s.run.recordSocketError(s.err)
		s.run.leave()
	})
	return s.err
}

// DNS clients use the packet interface to select datagram framing.
type ownedPacket struct {
	*ownedSocket
	packet net.PacketConn
}

func (c *ownedPacket) ReadFrom(buf []byte) (int, net.Addr, error)   { return c.packet.ReadFrom(buf) }
func (c *ownedPacket) WriteTo(buf []byte, to net.Addr) (int, error) { return c.packet.WriteTo(buf, to) }

// Keep TCP half-closes and socket control available to the original protocol.
type ownedTCP struct {
	*net.TCPConn
	socket *ownedSocket
}

func (c *ownedTCP) Close() error { return c.socket.Close() }

func (r *Run) recordSocketError(err error) {
	if err != nil && !errors.Is(err, net.ErrClosed) {
		r.mu.Lock()
		r.socketErr = errors.Join(r.socketErr, err)
		r.mu.Unlock()
	}
}
