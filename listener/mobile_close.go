package listener

import (
	"errors"
	"io"
	"sync"
)

// CloseMobileIngress closes independent listener groups concurrently. Each
// group's lock still excludes replacement until all of its sockets close.
func CloseMobileIngress() error {
	return closeParallel(
		closeGroup(&httpMux, func(b *closeBatch) { takeBound(b, &httpListener) }),
		closeGroup(&socksMux, func(b *closeBatch) { takeBound(b, &socksListener); takeBound(b, &socksUDPListener) }),
		closeGroup(&mixedMux, func(b *closeBatch) { takeBound(b, &mixedListener); takeBound(b, &mixedUDPLister) }),
		closeGroup(&redirMux, func(b *closeBatch) { takeBound(b, &redirListener); takeBound(b, &redirUDPListener) }),
		closeGroup(&tproxyMux, func(b *closeBatch) { takeBound(b, &tproxyListener); takeBound(b, &tproxyUDPListener) }),
		closeGroup(&ssMux, func(b *closeBatch) { takeBound(b, &shadowSocksListener) }),
		closeGroup(&vmessMux, func(b *closeBatch) { takeBound(b, &vmessListener) }),
		closeGroup(&tuicMux, func(b *closeBatch) { takeBound(b, &tuicListener) }),
		closeGroup(&inboundMux, func(b *closeBatch) { takeBindings(b, inboundListeners) }),
		closeGroup(&tunnelMux, func(b *closeBatch) {
			takeBindings(b, tunnelTCPListeners)
			takeBindings(b, tunnelUDPListeners)
		}),
	)
}

type closeBatch []func() error

func closeGroup(mu *sync.Mutex, collect func(*closeBatch)) func() error {
	return func() error {
		mu.Lock()
		defer mu.Unlock()
		var batch closeBatch
		collect(&batch)
		return closeParallel(batch...)
	}
}

func closeParallel(calls ...func() error) error {
	if len(calls) == 1 {
		return calls[0]()
	}
	var work sync.WaitGroup
	results := make([]error, len(calls))
	work.Add(len(calls))
	for i, call := range calls {
		go func(i int, call func() error) {
			defer work.Done()
			results[i] = call()
		}(i, call)
	}
	work.Wait()
	return errors.Join(results...)
}

func takeBound[T interface {
	io.Closer
	comparable
}](b *closeBatch, slot *T) {
	var zero T
	if *slot != zero {
		*b = append(*b, (*slot).Close)
		*slot = zero
	}
}

func takeBindings[T io.Closer](b *closeBatch, bindings map[string]T) {
	for key, l := range bindings {
		*b = append(*b, l.Close)
		delete(bindings, key)
	}
}
