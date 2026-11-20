//go:build linux && with_gvisor

package vpntun

import (
	"context"
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

type descriptorDevice struct {
	fd, wakeRead, wakeWrite int
	once                    sync.Once
	closeErr                error
}

type DescriptorSetupError struct {
	Cause, Release error
}

func (e *DescriptorSetupError) Error() string { return errors.Join(e.Cause, e.Release).Error() }
func (e *DescriptorSetupError) Unwrap() error { return e.Cause }

// TakeDescriptor consumes the supplied duplicate, including on failure. OHOS
// may deny Fstat on VPN descriptors. Nonblocking setup uses the actual fd.
func TakeDescriptor(fd int) (PacketDevice, error) {
	if fd < 0 {
		return nil, &DescriptorSetupError{Cause: unix.EBADF}
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		closeErr := unix.Close(fd)
		if errors.Is(err, unix.EBADF) && errors.Is(closeErr, unix.EBADF) {
			closeErr = nil
		}
		return nil, &DescriptorSetupError{Cause: err, Release: closeErr}
	}
	wake := [2]int{-1, -1}
	if err := unix.Pipe2(wake[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return nil, &DescriptorSetupError{Cause: err, Release: unix.Close(fd)}
	}
	return &descriptorDevice{fd: fd, wakeRead: wake[0], wakeWrite: wake[1]}, nil
}

func (d *descriptorDevice) ReadPacket(ctx context.Context, packet []byte) (int, error) {
	for ctx.Err() == nil {
		n, err := unix.Read(d.fd, packet)
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			return n, err
		}
		if err = d.wait(ctx, unix.POLLIN); err != nil {
			return 0, err
		}
	}
	return 0, ctx.Err()
}

func (d *descriptorDevice) WritePacket(ctx context.Context, packet []byte) (int, error) {
	for ctx.Err() == nil {
		n, err := unix.Write(d.fd, packet)
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			return n, err
		}
		if err = d.wait(ctx, unix.POLLOUT); err != nil {
			return 0, err
		}
	}
	return 0, ctx.Err()
}

func (d *descriptorDevice) wait(ctx context.Context, events int16) error {
	poll := []unix.PollFd{{Fd: int32(d.fd), Events: events}, {Fd: int32(d.wakeRead), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		_, err := unix.Poll(poll, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if poll[1].Revents != 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			return errors.New("unexpected VPN descriptor wake")
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return errors.New("VPN descriptor poll failed")
		}
		if poll[0].Revents&events != 0 {
			return nil
		}
	}
	return ctx.Err()
}

func (d *descriptorDevice) Wake() error {
	_, err := unix.Write(d.wakeWrite, []byte{1})
	if errors.Is(err, unix.EAGAIN) {
		return nil
	}
	return err
}

func (d *descriptorDevice) Close() error {
	d.once.Do(func() {
		d.closeErr = errors.Join(unix.Close(d.fd), unix.Close(d.wakeRead), unix.Close(d.wakeWrite))
	})
	return d.closeErr
}
