package resource_test

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/resource"
)

func TestManagedCancellationPausesEvenBeforeFirstCacheAndResumesAfterManualSuccess(t *testing.T) {
	var requests atomic.Int32
	entered := make(chan struct{})
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(entered)
			<-r.Context().Done()
			return
		}
		_, _ = w.Write([]byte("safe managed content"))
	}))
	defer peer.Close()
	path := filepath.Join(t.TempDir(), "resource")
	create := func() *resource.Fetcher[string] {
		vehicle := resource.NewHTTPVehicle(peer.URL, path, "", nil, 3*time.Second, 2048)
		fetcher := resource.NewFetcher("shared-policy", time.Hour, vehicle, nil, func(content []byte) (string, error) {
			return string(content), nil
		}, nil)
		fetcher.EnableManaged(context.Background(), path, "")
		return fetcher
	}
	first := create()
	finished := make(chan string, 1)
	go func() {
		_, code := first.RefreshManaged("", false)
		finished <- code
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("managed GET did not start")
	}
	if out, code := first.CancelManaged(first.ManagedStatus().Attempt); code != "" || !out.Paused {
		t.Fatalf("cancellation: %+v, %s", out, code)
	}
	if code := <-finished; code != "RESOURCE_CANCELLED" {
		t.Fatalf("actual transfer was not cancelled: %s", code)
	}
	_ = first.Close()

	reopened := create()
	defer reopened.Close()
	_, _ = reopened.Initial()
	if out := reopened.ManagedStatus(); out.State != "paused" || !out.Paused || requests.Load() != 1 {
		t.Fatalf("restart bypassed deliberate pause before any cache existed: %+v, %d requests", out, requests.Load())
	}
	if out, code := reopened.RefreshManaged("", false); code != "" || out.Paused || out.State != "updated" || out.RetryAt <= 0 {
		t.Fatalf("successful explicit update did not restore its schedule: %+v, %s", out, code)
	}
	_ = reopened.Close()
	again := create()
	defer again.Close()
	if _, err := again.Initial(); err != nil {
		t.Fatal(err)
	}
	if out := again.ManagedStatus(); out.Paused || out.State != "cached" || requests.Load() != 2 {
		t.Fatalf("restart did not preserve accepted resume and cache: %+v, %d requests", out, requests.Load())
	}
}

func TestManagedResumeCertifiesTheSameCommittedBodyWithoutASecondPolicyWrite(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{})
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 2 {
			close(entered)
			<-r.Context().Done()
			return
		}
		_, _ = w.Write([]byte("body " + string(rune('0'+calls.Load()))))
	}))
	defer peer.Close()
	path := filepath.Join(t.TempDir(), "resource")
	policy := path + ".policy"
	var adopted string
	create := func() *resource.Fetcher[string] {
		vehicle := resource.NewHTTPVehicle(peer.URL, path, "", nil, 3*time.Second, 2048)
		fetcher := resource.NewFetcher("atomic-resume", 0, vehicle, nil, func(content []byte) (string, error) {
			return string(content), nil
		}, func(value string) { adopted = value })
		fetcher.EnableManaged(context.Background(), path, "")
		return fetcher
	}
	first := create()
	defer first.Close()
	if _, err := first.Initial(); err != nil || adopted != "body 1" {
		t.Fatalf("seed: %q, %v", adopted, err)
	}
	done := make(chan struct{})
	go func() {
		first.RefreshManaged("", false)
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("second transfer did not enter")
	}
	if _, code := first.CancelManaged(first.ManagedStatus().Attempt); code != "" {
		t.Fatal(code)
	}
	<-done
	if err := os.Rename(policy, policy+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(policy, 0o700); err != nil {
		t.Fatal(err)
	}
	if next, code := first.RefreshManaged("", false); code != "" || next.Paused || adopted != "body 3" {
		t.Fatalf("one accepted record did not commit and resume together: %+v %s %q", next, code, adopted)
	}
	if err := os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(policy+".original", policy); err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	second := create()
	defer second.Close()
	if _, err := second.Initial(); err != nil || adopted != "body 3" || second.ManagedStatus().Paused || calls.Load() != 3 {
		t.Fatalf("restart returned older control state/body: %q, %v, %+v", adopted, err, second.ManagedStatus())
	}
}

func TestManagedHTTPDowngradeRequiresExactConsentAcrossReopen(t *testing.T) {
	var actualCleartext atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		actualCleartext.Add(1)
		_, _ = w.Write([]byte("accepted fixture"))
	}))
	defer origin.Close()
	var redirect atomic.Value
	redirect.Store(origin.URL + "/first")
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirect.Load().(string), http.StatusFound)
	}))
	defer source.Close()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: source.Certificate().Raw})
	if err := ca.AddCertificate(string(certificate)); err != nil {
		t.Fatal(err)
	}
	defer ca.ResetCertificate()
	path := filepath.Join(t.TempDir(), "resource")
	create := func() *resource.Fetcher[string] {
		vehicle := resource.NewHTTPVehicle(source.URL, path, "", nil, 3*time.Second, 2048)
		fetcher := resource.NewFetcher("exact-downgrade", 0, vehicle, nil, func(data []byte) (string, error) {
			return string(data), nil
		}, nil)
		fetcher.EnableManaged(context.Background(), path, "")
		return fetcher
	}
	first := create()
	defer first.Close()
	pending, code := first.RefreshManaged("", false)
	if code != "RESOURCE_HTTPS_DOWNGRADE" || pending.Challenge == "" || actualCleartext.Load() != 0 {
		t.Fatalf("downgrade did not stop before HTTP: %+v %s (%d)", pending, code, actualCleartext.Load())
	}
	if _, code = first.AbortManaged("unrelated"); code != "RESOURCE_CONSENT_STALE" {
		t.Fatalf("accepted stale abort: %s", code)
	}
	if paused, code := first.AbortManaged(pending.Challenge); code != "" || !paused.Paused || paused.Challenge != "" {
		t.Fatalf("explicit abort did not pause: %+v %s", paused, code)
	}
	_ = first.Close()
	second := create()
	defer second.Close()
	if _, err := second.Initial(); err != nil || !second.ManagedStatus().Paused || actualCleartext.Load() != 0 {
		t.Fatalf("reopen sent HTTP after abort: %+v %v", second.ManagedStatus(), err)
	}
	pending, code = second.RefreshManaged("", false)
	if code != "RESOURCE_HTTPS_DOWNGRADE" || pending.Challenge == "" || actualCleartext.Load() != 0 {
		t.Fatalf("manual retry reused aborted consent: %+v %s", pending, code)
	}
	if next, code := second.RefreshManaged(pending.Challenge, false); code != "" || next.Paused || actualCleartext.Load() != 1 {
		t.Fatalf("one-time consent did not allow one real request: %+v %s", next, code)
	}
	pending, code = second.RefreshManaged("", false)
	if code != "RESOURCE_HTTPS_DOWNGRADE" || actualCleartext.Load() != 1 {
		t.Fatalf("one-time consent survived another request: %+v %s", pending, code)
	}
	if next, code := second.RefreshManaged(pending.Challenge, true); code != "" || next.State != "unchanged" ||
		actualCleartext.Load() != 2 {
		t.Fatalf("remember consent on existing accepted bytes: %+v %s", next, code)
	}
	_ = second.Close()
	third := create()
	defer third.Close()
	if _, err := third.Initial(); err != nil {
		t.Fatal(err)
	}
	if next, code := third.RefreshManaged("", false); code != "" || next.State != "unchanged" || actualCleartext.Load() != 3 {
		t.Fatalf("same source did not reuse remembered exact route: %+v %s", next, code)
	}
	redirect.Store(origin.URL + "/changed")
	if next, code := third.RefreshManaged("", false); code != "RESOURCE_HTTPS_DOWNGRADE" ||
		next.Challenge == pending.Challenge || actualCleartext.Load() != 3 {
		t.Fatalf("changed redirect reused old consent: %+v %s", next, code)
	}
}
