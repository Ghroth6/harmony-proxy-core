package resource

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
)

type managedPolicy struct {
	Version int    `json:"version"`
	Paused  bool   `json:"paused"`
	ID      string `json:"challenge,omitempty"`
	Host    string `json:"redirectHost,omitempty"`
}

func (m *managedResource) persistPolicy(paused bool, redirect redirectChallenge) error {
	if m.policyPath == "" {
		return nil
	}
	policy := managedPolicy{Version: 1, Paused: paused, ID: redirect.id, Host: redirect.host}
	return writeManagedAtomic(context.Background(), m.policyPath, func(file *os.File) error {
		return json.NewEncoder(file).Encode(policy)
	})
}

func (f *Fetcher[V]) restoreManagedPolicy() {
	m := f.managed
	if m.policyPath == "" {
		return
	}
	policy, err := readManagedPolicy(m.policyPath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	if err != nil {
		m.paused, m.state, m.code = true, "paused", "RESOURCE_POLICY_READ_FAILED"
		m.due = time.Time{}
		return
	}
	m.paused = policy.Paused
	if policy.ID != "" {
		m.redirect = redirectChallenge{id: policy.ID, host: policy.Host}
		m.state, m.code = "confirmation-required", "RESOURCE_HTTPS_DOWNGRADE"
		m.due = time.Time{}
	} else if policy.Paused {
		m.state, m.code = "paused", "RESOURCE_CANCELLED"
		m.due = time.Time{}
	}
}

func readManagedPolicy(path string) (managedPolicy, error) {
	var policy managedPolicy
	file, err := os.Open(path)
	if err != nil {
		return policy, err
	}
	defer file.Close()
	const maximum = 2048
	input, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		return policy, err
	}
	if len(input) > maximum || json.Unmarshal(input, &policy) != nil || policy.Version != 1 ||
		(policy.ID == "") != (policy.Host == "") || (policy.ID != "" && !validManagedRedirect(policy)) {
		return managedPolicy{}, errors.New("invalid managed provider policy")
	}
	return policy, nil
}

func validManagedRedirect(policy managedPolicy) bool {
	_, err := hex.DecodeString(policy.ID)
	return len(policy.ID) == 64 && err == nil && len(policy.Host) <= 255 &&
		!strings.ContainsFunc(policy.Host, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
}
