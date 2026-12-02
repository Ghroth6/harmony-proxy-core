package georesource

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/metacubex/mihomo/mobile/subscription"
)

const (
	consentPrefix = "geo-consent-"
	consentSuffix = ".json"
)

var ErrConsentStale = errors.New("GEO_CONSENT_STALE")

// Challenge describes a real first-required download. Hosts are for display.
// Exact URLs and any query parameters stay in the private store.
type Challenge struct {
	Kind       Kind   `json:"kind"`
	ID         string `json:"id"`
	FromHost   string `json:"fromHost"`
	TargetHost string `json:"targetHost"`
	Choice     string `json:"choice"`
}

type consentRecord struct {
	Kind   Kind   `json:"kind"`
	ID     string `json:"id"`
	Owner  string `json:"owner"`
	Source string `json:"source"`
	subscription.DowngradeConsent
	Choice string `json:"choice"`
	Seen   int64  `json:"seen"`
}

func validOwner(owner string) bool {
	return owner != "" && len(owner) <= 256 && !strings.ContainsFunc(owner, unicode.IsControl)
}

func validChoice(choice string) bool {
	return choice == "once" || choice == "remember" || choice == "decline"
}

func validTransition(hop subscription.DowngradeConsent) bool {
	return len(hop.From) <= subscription.MaxTransitionBytes && len(hop.Target) <= subscription.MaxTransitionBytes &&
		strings.HasPrefix(hop.From, "https://") && strings.HasPrefix(hop.Target, "http://") &&
		ValidSource(hop.From) && ValidSource(hop.Target)
}

func (s *Store) consentPath(kind Kind, source string) string {
	return filepath.Join(s.root, consentPrefix+string(kind)+"-"+Digest([]byte(source))[7:]+consentSuffix)
}

func (s *Store) oncePath(id string) string { return filepath.Join(s.root, "geo-once-"+id) }

func loadConsent(path string) (consentRecord, error) {
	var record consentRecord
	f, err := os.Open(path)
	if err != nil {
		return record, err
	}
	defer f.Close()
	const maxConsentSize = 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(f, maxConsentSize+1))
	if err != nil || len(body) > maxConsentSize || json.Unmarshal(body, &record) != nil {
		return record, ErrRead
	}
	id, err := hex.DecodeString(record.ID)
	if err != nil || len(id) != 16 || !record.Kind.valid() || !validOwner(record.Owner) ||
		!ValidSource(record.Source) || len(record.Source) > subscription.MaxTransitionBytes ||
		!validTransition(record.DowngradeConsent) || (record.Choice != "" && !validChoice(record.Choice)) || record.Seen < 1 {
		return consentRecord{}, ErrRead
	}
	return record, nil
}

func (s *Store) writeConsent(ctx context.Context, record consentRecord) error {
	return s.writeAtomic(ctx, s.consentPath(record.Kind, record.Source), func(file *os.File) error {
		return json.NewEncoder(file).Encode(record)
	})
}

func (s *Store) record(ctx context.Context, owner string, kind Kind, source string, hop subscription.DowngradeConsent) error {
	if !validOwner(owner) || !kind.valid() || len(source) > subscription.MaxTransitionBytes ||
		!ValidSource(source) || !validTransition(hop) {
		return ErrSource
	}
	previous, err := loadConsent(s.consentPath(kind, source))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrRead
	}
	if err == nil {
		if previous.Kind != kind || previous.Source != source {
			return ErrRead
		}
		if previous.DowngradeConsent == hop && (previous.Choice != "once" || previous.Owner == owner) {
			previous.Owner, previous.Seen = owner, time.Now().UnixNano()
			return s.writeConsent(ctx, previous)
		}
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return ErrWrite
	}
	next := consentRecord{Owner: owner, Kind: kind, Source: source, DowngradeConsent: hop,
		ID: hex.EncodeToString(token[:]), Seen: time.Now().UnixNano()}
	if err := s.writeConsent(ctx, next); err != nil {
		return err
	}
	if previous.ID != "" {
		_ = os.Remove(s.oncePath(previous.ID))
	}
	return nil
}

func (s *Store) authorize(owner string, kind Kind, source string, hop subscription.DowngradeConsent) (bool, error) {
	record, err := loadConsent(s.consentPath(kind, source))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, ErrRead
	}
	if record.Kind != kind || record.Source != source || record.DowngradeConsent != hop {
		return false, nil
	}
	switch record.Choice {
	case "remember":
		return true, nil
	case "once":
		if record.Owner != owner {
			return false, nil
		}
		// Removing the single-use marker is the claim. A crashed process or
		// a failed transfer cannot grant another cleartext attempt afterward.
		marker := s.oncePath(record.ID)
		stat, err := os.Lstat(marker)
		if err == nil && !stat.Mode().IsRegular() {
			return false, ErrRead
		}
		if err == nil {
			err = os.Remove(marker)
		}
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, ErrWrite
		}
		current, err := loadConsent(s.consentPath(kind, source))
		if err != nil {
			return false, ErrRead
		}
		return current == record, nil
	default:
		return false, nil
	}
}

// RedirectObservation describes verified acquisition and grant facts. The app chooses
// which prompts to display. Exact URLs never leave the private store.
type RedirectObservation struct {
	Kind               Kind   `json:"kind"`
	ID                 string `json:"id"`
	FromHost           string `json:"fromHost"`
	TargetHost         string `json:"targetHost"`
	Grant              string `json:"grant"`
	SingleUseAvailable bool   `json:"singleUseAvailable"`
	Missing            bool   `json:"missing"`
}

func (s *Store) Redirects(owner string) ([]RedirectObservation, error) {
	records, err := s.latestRecords(owner)
	if err != nil {
		return nil, err
	}
	result := make([]RedirectObservation, 0, len(records))
	for _, record := range records {
		missing, err := s.missing(record)
		if err != nil {
			return nil, err
		}
		result = append(result, s.observation(record, missing))
	}
	return result, nil
}

func (s *Store) missing(record consentRecord) (bool, error) {
	_, _, err := s.Current(record.Kind, record.Source)
	if errors.Is(err, ErrMissing) {
		return true, nil
	}
	return false, err
}

func (s *Store) latestRecords(owner string) ([]consentRecord, error) {
	if !validOwner(owner) {
		return nil, ErrConsentStale
	}
	files, err := os.ReadDir(s.root)
	if err != nil {
		return nil, ErrRead
	}
	latest := map[Kind]consentRecord{}
	for _, file := range files {
		if file.IsDir() || !strings.HasPrefix(file.Name(), consentPrefix) || !strings.HasSuffix(file.Name(), consentSuffix) {
			continue
		}
		record, err := loadConsent(filepath.Join(s.root, file.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || file.Name() != filepath.Base(s.consentPath(record.Kind, record.Source)) {
			continue // This record cannot authorize a transfer.
		}
		if record.Owner == owner && record.Seen > latest[record.Kind].Seen {
			latest[record.Kind] = record
		}
	}
	kinds := []Kind{GeoIP, GeoSite, Country, ASN}
	result := make([]consentRecord, 0, len(kinds))
	for _, kind := range kinds {
		record, exists := latest[kind]
		if !exists {
			continue
		}
		result = append(result, record)
	}
	return result, nil
}

// ChangeGrant checks the current profile, redirect and asset before issuing a permission.
func (s *Store) ChangeGrant(owner, id, choice string) (RedirectObservation, error) {
	if !validChoice(choice) {
		return RedirectObservation{}, ErrConsentStale
	}
	records, err := s.latestRecords(owner)
	if err != nil {
		return RedirectObservation{}, err
	}
	for _, record := range records {
		if record.ID != id {
			continue
		}
		missing, err := s.missing(record)
		if err != nil {
			return RedirectObservation{}, err
		}
		if !missing {
			break
		}
		return s.decide(record, choice)
	}
	return RedirectObservation{}, ErrConsentStale
}

func (s *Store) decide(record consentRecord, choice string) (RedirectObservation, error) {
	ctx := context.Background()
	current := s.observation(record, true)
	if record.Choice == choice && (choice != "once" || current.SingleUseAvailable) {
		return current, nil
	}
	once := s.oncePath(record.ID)
	if choice == "once" {
		err := s.writeAtomic(ctx, once, func(*os.File) error { return nil })
		if err != nil {
			return RedirectObservation{}, err
		}
	}
	record.Choice = choice
	if err := s.writeConsent(ctx, record); err != nil {
		if choice == "once" {
			_ = os.Remove(once)
		}
		return RedirectObservation{}, err
	}
	if choice != "once" {
		_ = os.Remove(once)
	}
	return s.observation(record, true), nil
}

func (s *Store) observation(record consentRecord, missing bool) RedirectObservation {
	from, _ := url.Parse(record.From)
	target, _ := url.Parse(record.Target)
	result := RedirectObservation{Kind: record.Kind, ID: record.ID, FromHost: from.Host, TargetHost: target.Host, Grant: record.Choice, Missing: missing}
	if record.Choice == "once" {
		stat, err := os.Lstat(s.oncePath(record.ID))
		result.SingleUseAvailable = err == nil && stat.Mode().IsRegular()
	}
	return result
}

// Pending and Decide preserve the original standalone cb_geo_file_v1 protocol.
func (s *Store) Pending(owner string) ([]Challenge, error) {
	observations, err := s.Redirects(owner)
	if err != nil {
		return nil, err
	}
	result := make([]Challenge, 0, len(observations))
	for _, observed := range observations {
		if observed.Missing {
			result = append(result, observed.legacyChallenge())
		}
	}
	return result, nil
}

func (s *Store) Decide(owner, id, choice string) (Challenge, error) {
	observed, err := s.ChangeGrant(owner, id, choice)
	if err != nil {
		return Challenge{}, err
	}
	return observed.legacyChallenge(), nil
}

func (o RedirectObservation) legacyChallenge() Challenge {
	choice := o.Grant
	if choice == "once" && !o.SingleUseAvailable {
		choice = ""
	}
	return Challenge{Kind: o.Kind, ID: o.ID, FromHost: o.FromHost, TargetHost: o.TargetHost, Choice: choice}
}
