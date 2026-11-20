package resource

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	P "github.com/metacubex/mihomo/constant/provider"
)

// ManagedStatus describes the resource's own last attempt and adopted data.
// It carries neither the resource URL nor any configured request headers.
type ManagedStatus struct {
	State        string `json:"state"`
	Paused       bool   `json:"paused"`
	CheckedAt    int64  `json:"checkedAt"`
	UpdatedAt    int64  `json:"updatedAt"`
	RetryAt      int64  `json:"retryAt"`
	Attempt      uint64 `json:"attempt"`
	Code         string `json:"code"`
	Challenge    string `json:"challenge,omitempty"`
	RedirectHost string `json:"redirectHost,omitempty"`
}

type managedResource struct {
	cachePath      string
	fileRoot       string
	policyPath     string
	active         *managedAttempt
	sequence       uint64
	wake           chan struct{}
	state          string
	code           string
	paused         bool
	due            time.Time
	metadata       managedMetadata
	redirect       redirectChallenge
	policyRevision uint64
	policyBroken   bool
}

type managedAttempt struct {
	id     uint64
	cancel context.CancelFunc
}

// EnableManaged opts a provider into request cancellation, validated cache
// adoption and redirect consent. Configure it before the provider is loaded.
func (f *Fetcher[V]) EnableManaged(owner context.Context, httpCachePath, fileRoot string) {
	policyPath := ""
	if httpCachePath != "" {
		policyPath = httpCachePath + ".policy"
	}
	f.EnableManagedWithPolicy(owner, httpCachePath, fileRoot, policyPath)
}

// EnableManagedWithPolicy uses a source-specific control record even for file
// resources that do not publish an HTTP cache.
func (f *Fetcher[V]) EnableManagedWithPolicy(owner context.Context, httpCachePath, fileRoot, policyPath string) {
	f.ctxCancel()
	f.ctx, f.ctxCancel = context.WithCancel(owner)
	f.managed = &managedResource{
		cachePath:  httpCachePath,
		fileRoot:   fileRoot,
		policyPath: policyPath,
		state:      "not-loaded",
		wake:       make(chan struct{}, 1),
	}
}

func (f *Fetcher[V]) Managed() bool {
	return f.managed != nil
}

func (f *Fetcher[V]) ManagedStatus() ManagedStatus {
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	return f.managedStatusLocked()
}

func (f *Fetcher[V]) managedStatusLocked() ManagedStatus {
	m := f.managed
	status := ManagedStatus{
		State: m.state, Paused: m.paused, Code: m.code,
		CheckedAt: m.metadata.CheckedAt, UpdatedAt: m.metadata.UpdatedAt, RetryAt: millis(m.due),
		Challenge: m.redirect.id, RedirectHost: m.redirect.host,
	}
	if m.active != nil {
		status.Attempt = m.active.id
	}
	return status
}

func (f *Fetcher[V]) CancelManaged(expected uint64) (ManagedStatus, string) {
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	m := f.managed
	if f.ctx.Err() != nil {
		return f.managedStatusLocked(), "RESOURCE_NOT_RUNNING"
	}
	if m.active == nil || m.active.id != expected {
		return f.managedStatusLocked(), "RESOURCE_NO_ACTIVE_TRANSFER"
	}
	m.active.cancel()
	return f.pauseManagedLocked()
}

func (f *Fetcher[V]) AbortManaged(challenge string) (ManagedStatus, string) {
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	m := f.managed
	switch {
	case f.ctx.Err() != nil:
		return f.managedStatusLocked(), "RESOURCE_NOT_RUNNING"
	case m.active != nil:
		return f.managedStatusLocked(), "RESOURCE_BUSY"
	case challenge == "" || challenge != m.redirect.id:
		return f.managedStatusLocked(), "RESOURCE_CONSENT_STALE"
	default:
		m.redirect = redirectChallenge{}
		return f.pauseManagedLocked()
	}
}

func (f *Fetcher[V]) pauseManagedLocked() (ManagedStatus, string) {
	m := f.managed
	m.paused, m.state, m.code = true, "paused", "RESOURCE_CANCELLED"
	m.due = time.Time{}
	m.notify()
	if err := m.persistPolicy(true, m.redirect); err != nil {
		m.code = "RESOURCE_POLICY_WRITE_FAILED"
		return f.managedStatusLocked(), m.code
	}
	return f.managedStatusLocked(), ""
}

func (f *Fetcher[V]) RefreshManaged(challenge string, remember bool) (ManagedStatus, string) {
	return f.refreshManaged(true, challenge, remember)
}

func (f *Fetcher[V]) refreshManaged(manual bool, challenge string, remember bool) (ManagedStatus, string) {
	f.loadBufMutex.Lock()
	m := f.managed
	switch {
	case f.ctx.Err() != nil:
		status := f.managedStatusLocked()
		f.loadBufMutex.Unlock()
		return status, "RESOURCE_NOT_RUNNING"
	case m.active != nil:
		status := f.managedStatusLocked()
		f.loadBufMutex.Unlock()
		return status, "RESOURCE_BUSY"
	case !manual && (m.paused || m.redirect.id != ""):
		status := f.managedStatusLocked()
		f.loadBufMutex.Unlock()
		return status, ""
	case (challenge != "" && challenge != m.redirect.id) || (remember && challenge == ""):
		status := f.managedStatusLocked()
		f.loadBufMutex.Unlock()
		return status, "RESOURCE_CONSENT_STALE"
	}
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	m.sequence++
	attempt := &managedAttempt{id: m.sequence, cancel: cancel}
	m.active, m.state, m.code = attempt, "updating", ""
	previous, digest := m.metadata, f.hash
	f.loadBufMutex.Unlock()

	var next managedInput
	var parse V
	if h, ok := f.vehicle.(*HTTPVehicle); ok {
		next = h.readManaged(ctx, previous, challenge)
	} else {
		next = readManagedFile(f.vehicle.Path(), m.fileRoot)
	}
	unchanged := next.notModified || (digest.IsValid() && next.code == "" && digest.Equal(utils.MakeHash(next.body)))
	if !unchanged && next.code == "" && ctx.Err() == nil {
		var err error
		parse, err = f.parser(next.body)
		if err != nil {
			next.code = "RESOURCE_INVALID"
		}
	}

	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	defer m.notify()
	m.active = nil
	if ctx.Err() != nil {
		return f.managedStatusLocked(), "RESOURCE_CANCELLED"
	}
	now := time.Now()
	if next.code != "" {
		m.metadata.CheckedAt = millis(now)
		return f.managedFailureLocked(next, now)
	}
	metadata := previous
	metadata.CheckedAt = millis(now)
	if !unchanged {
		metadata.UpdatedAt = millis(now)
		if !next.modifiedAt.IsZero() {
			metadata.UpdatedAt = millis(next.modifiedAt)
		}
	}
	if code := f.commitManaged(ctx, next, &metadata, challenge, remember); code != "" {
		if ctx.Err() != nil {
			return f.managedStatusLocked(), "RESOURCE_CANCELLED"
		}
		m.metadata.CheckedAt = millis(now)
		return f.managedFailureLocked(managedInput{code: code}, now)
	}
	m.metadata = metadata
	f.updatedAt = time.UnixMilli(metadata.UpdatedAt)
	if !unchanged {
		f.hash = utils.MakeHash(next.body)
		if f.onUpdate != nil {
			f.onUpdate(parse)
		}
	}
	m.paused, m.state, m.code, m.redirect = false, "updated", "", redirectChallenge{}
	if unchanged {
		m.state = "unchanged"
	}
	f.backoff.Reset()
	f.planManagedLocked(now, f.interval)
	return f.managedStatusLocked(), ""
}

func (f *Fetcher[V]) commitManaged(ctx context.Context, next managedInput, metadata *managedMetadata, challenge string, remember bool) string {
	m := f.managed
	hasControl := m.paused || m.redirect.id != ""
	if m.policyBroken {
		// Restore a durable pause before trying to publish. If cache
		// replacement then fails, the recovery cannot silently unpause.
		if err := m.persistPolicy(true, m.redirect); err != nil {
			return "RESOURCE_POLICY_WRITE_FAILED"
		}
	}
	if m.cachePath == "" {
		if hasControl {
			if err := m.persistPolicy(false, redirectChallenge{}); err != nil {
				return "RESOURCE_POLICY_WRITE_FAILED"
			}
		}
		return ""
	}
	body := next.body
	if next.notModified {
		if !hasControl {
			return ""
		}
		cachedBody, cached, err := readManagedCache(m.cachePath)
		if err != nil || cached.Digest != m.metadata.Digest {
			return "RESOURCE_CACHE_READ_FAILED"
		}
		body = cachedBody
	} else {
		metadata.ETag, metadata.Endpoint = next.etag, next.endpoint
	}
	if remember && next.usedChallenge {
		metadata.Confirmed = challenge
	}
	// The exact record that publishes the bytes also consumes the verified
	// pause or challenge. A newer control record still wins at reopen.
	metadata.PolicyRevision = m.policyRevision
	metadata.Digest = cacheDigest(body)
	if err := writeManagedCache(ctx, m.cachePath, body, *metadata); err != nil {
		return "RESOURCE_CACHE_WRITE_FAILED"
	}
	return ""
}

func (f *Fetcher[V]) managedFailureLocked(next managedInput, now time.Time) (ManagedStatus, string) {
	m := f.managed
	m.state, m.code = "failed", next.code
	switch {
	case next.redirect.id != "":
		m.state, m.redirect = "confirmation-required", next.redirect
		m.due = time.Time{}
		if err := m.persistPolicy(m.paused, m.redirect); err != nil {
			m.code = "RESOURCE_POLICY_WRITE_FAILED"
			return f.managedStatusLocked(), m.code
		}
	case m.paused:
		m.state = "paused"
	default:
		f.backoff.AddAttempt()
		wait := f.backoff.ForAttempt(f.backoff.Attempt() - 1)
		if wait > f.interval {
			wait = f.interval
		}
		f.planManagedLocked(now, wait)
	}
	return f.managedStatusLocked(), next.code
}

func (f *Fetcher[V]) planManagedLocked(now time.Time, wait time.Duration) {
	f.managed.due = time.Time{}
	if f.interval > 0 && f.vehicle.Type() == P.HTTP {
		f.managed.due = now.Add(wait)
	}
}

func (f *Fetcher[V]) initialManaged() error {
	var code string
	cached := f.restoreManagedCache()
	f.restoreManagedPolicy()
	if !cached || f.vehicle.Type() == P.File {
		_, code = f.refreshManaged(false, "", false)
	}
	if f.vehicle.Type() == P.File && f.ctx.Err() == nil {
		if err := f.startPullLoop(false); err != nil {
			return err
		}
	} else if f.interval > 0 && f.ctx.Err() == nil {
		go f.pullManaged()
	}
	return managedError(code)
}

func (f *Fetcher[V]) restoreManagedCache() bool {
	m := f.managed
	if m.cachePath == "" {
		return false
	}
	data, metadata, err := readManagedCache(m.cachePath)
	if err != nil {
		return false
	}
	value, err := f.parser(data)
	if err != nil {
		return false
	}
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	if f.ctx.Err() != nil {
		return false
	}
	f.hash, f.updatedAt = utils.MakeHash(data), time.UnixMilli(metadata.UpdatedAt)
	m.metadata, m.state = metadata, "cached"
	lastCheck := f.updatedAt
	if metadata.CheckedAt > metadata.UpdatedAt {
		lastCheck = time.UnixMilli(metadata.CheckedAt)
	}
	f.planManagedLocked(lastCheck, f.interval)
	if f.onUpdate != nil {
		f.onUpdate(value)
	}
	return true
}

func (f *Fetcher[V]) pullManaged() {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		f.loadBufMutex.Lock()
		m := f.managed
		due := m.due
		if m.active != nil || m.paused || m.redirect.id != "" {
			due = time.Time{}
		}
		f.loadBufMutex.Unlock()
		var next <-chan time.Time
		if !due.IsZero() {
			timer.Reset(time.Until(due))
			next = timer.C
		}
		select {
		case <-f.ctx.Done():
			return
		case <-m.wake:
			timer.Stop()
		case <-next:
			f.refreshManaged(false, "", false)
		}
	}
}

func (m *managedResource) notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func managedError(code string) error {
	if code == "" {
		return nil
	}
	return errors.New(code)
}

func readManagedFile(path, root string) managedInput {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return managedInput{code: "RESOURCE_FILE_READ_FAILED"}
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || !filepath.IsLocal(relative) || relative == "." {
		return managedInput{code: "RESOURCE_FILE_READ_FAILED"}
	}
	file, err := os.Open(resolved)
	if err != nil {
		return managedInput{code: "RESOURCE_FILE_READ_FAILED"}
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return managedInput{code: "RESOURCE_FILE_READ_FAILED"}
	}
	body, code := readManagedBody(file, managedBodyLimit)
	if code != "" {
		return managedInput{code: code}
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return managedInput{code: "RESOURCE_FILE_CHANGED"}
	}
	return managedInput{body: body, modifiedAt: after.ModTime()}
}
