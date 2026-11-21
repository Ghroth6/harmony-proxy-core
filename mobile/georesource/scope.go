package georesource

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/subscription"
	RC "github.com/metacubex/mihomo/rules/common"
)

var ErrMatcher = errors.New("GEO_MATCHER_UNAVAILABLE")

type downloadFailure struct{ code string }

func (f downloadFailure) Error() string { return f.code }

func RuntimeCode(err error) string {
	var transfer downloadFailure
	if errors.As(err, &transfer) {
		return transfer.code
	}
	for _, failure := range []error{ErrRead, ErrWrite, ErrFormat, ErrSource, ErrMatcher, ErrConsentStale} {
		if errors.Is(err, failure) {
			return failure.Error()
		}
	}
	return ""
}

type Settings struct {
	Owner   string
	Sources map[Kind]string
	Loader  string
	Matcher string
	DATMode bool
}

// Scope owns the readers used by a single actual configuration. Rule
// instances look up their scoped matcher, so replacement does not rebuild
// the listener, proxy graph, or another configuration's readers.
type Scope struct {
	mu       sync.Mutex
	ctx      context.Context
	root     string
	settings Settings
	loaded   map[Kind]Asset
	data     *geodata.Prepared
}

func NewScope(ctx context.Context, root string, settings Settings) (*Scope, error) {
	data, err := geodata.NewPrepared(nil, settings.Loader, settings.Matcher)
	if err != nil {
		return nil, ErrMatcher
	}
	return &Scope{ctx: ctx, root: root, settings: settings, loaded: make(map[Kind]Asset), data: data}, nil
}

func (s *Scope) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Close()
}

func RuleKind(kind, payload string, dat bool) Kind {
	switch kind {
	case "GEOSITE":
		return GeoSite
	case "GEOIP", "SRC-GEOIP":
		if strings.EqualFold(payload, "lan") {
			return ""
		}
		if dat {
			return GeoIP
		}
		return Country
	case "IP-ASN", "SRC-IP-ASN":
		return ASN
	default:
		return ""
	}
}

func IsGeoRule(kind string) bool {
	return kind == "GEOSITE" || kind == "GEOIP" || kind == "SRC-GEOIP" || kind == "IP-ASN" || kind == "SRC-IP-ASN"
}

// Parser is a structural parser when scope is absent. It constructs the
// same rule types without acquiring or changing any shared resource.
func Parser(scope *Scope, dat bool) RC.ParseRuleFunc {
	return func(kind, payload, target string, params []string, _ map[string][]C.Rule) (C.Rule, error) {
		if !IsGeoRule(kind) || strings.TrimSpace(payload) == "" {
			return nil, ErrMatcher
		}
		sourceIP, noResolve := RC.ParseParams(params)
		if strings.HasPrefix(kind, "SRC-") {
			sourceIP, noResolve = true, true
		}
		resource := RuleKind(kind, payload, dat)
		if scope != nil && resource != "" {
			if err := scope.acquire(resource, payload); err != nil {
				return nil, err
			}
		}
		switch resource {
		case GeoSite:
			return RC.NewPreparedGEOSITE(payload, target, func() (router.DomainMatcher, error) {
				if scope == nil {
					return nil, ErrMissing
				}
				return scope.data.Site(payload)
			}), nil
		case GeoIP:
			getter := func() (router.IPMatcher, error) {
				if scope == nil {
					return nil, ErrMissing
				}
				return scope.data.IP(payload)
			}
			match := func(ip netip.Addr) bool {
				matcher, err := getter()
				return err == nil && matcher.Match(ip)
			}
			return RC.NewPreparedGEOIP(payload, target, sourceIP, noResolve, match, getter), nil
		case Country:
			country := strings.ToLower(payload)
			return RC.NewPreparedGEOIP(country, target, sourceIP, noResolve, func(ip netip.Addr) bool {
				return scope != nil && slices.Contains(scope.data.LookupCode(ip), country)
			}, nil), nil
		case ASN:
			return RC.NewPreparedIPASN(payload, target, sourceIP, noResolve, func(ip netip.Addr) (string, string) {
				if scope == nil {
					return "", ""
				}
				return scope.data.LookupASN(ip)
			}), nil
		default:
			return RC.NewGEOIP(payload, target, sourceIP, noResolve)
		}
	}
}

func (s *Scope) acquire(kind Kind, selector string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if _, ok := s.loaded[kind]; ok {
		return checkMatcher(s.data, kind, selector)
	}
	store, err := NewStore(s.root)
	if err != nil {
		return err
	}
	acquire := func(ctx context.Context, source string) ([]byte, error) {
		return store.fetchFirst(ctx, s.settings.Owner, kind, source)
	}
	asset, body, err := store.Acquire(s.ctx, kind, s.settings.Sources[kind], acquire, func(data []byte) error {
		candidate, err := geodata.NewPrepared(map[string][]byte{string(kind): data}, s.settings.Loader, s.settings.Matcher)
		if err != nil {
			return ErrMatcher
		}
		defer candidate.Close()
		return checkMatcher(candidate, kind, selector)
	})
	if err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := s.data.Replace(string(kind), body); err != nil {
		return ErrMatcher
	}
	if err := checkMatcher(s.data, kind, selector); err != nil {
		return err
	}
	s.loaded[kind] = asset
	return nil
}

type Adoption struct {
	State string `json:"state"`
	Code  string `json:"code"`
	Asset Asset  `json:"asset"`
}

func (s *Scope) Adopt(kind Kind, digest string) Adoption {
	s.mu.Lock()
	defer s.mu.Unlock()
	receipt := Adoption{State: "failed", Asset: Asset{Kind: kind, Digest: digest}}
	if s.ctx.Err() != nil {
		receipt.Code = "GEO_RUN_CHANGED"
		return receipt
	}
	if _, used := s.loaded[kind]; !used {
		receipt.State = "unused"
		return receipt
	}
	store, err := NewStore(s.root)
	if err != nil {
		receipt.Code = ErrRead.Error()
		return receipt
	}
	asset, data, err := store.Current(kind, "")
	if err != nil || asset.Digest != digest {
		receipt.Code = "GEO_SAVED_VERSION_CHANGED"
		return receipt
	}
	if s.ctx.Err() != nil {
		receipt.Code = "GEO_RUN_CHANGED"
		return receipt
	}
	receipt.Asset = asset
	if err := s.data.Replace(string(kind), data); err != nil {
		receipt.Code = ErrMatcher.Error()
		return receipt
	}
	s.loaded[kind] = asset
	receipt.State = "applied"
	return receipt
}

func checkMatcher(data *geodata.Prepared, kind Kind, selector string) error {
	var err error
	switch kind {
	case GeoSite:
		_, err = data.Site(selector)
	case GeoIP:
		_, err = data.IP(selector)
	}
	if err != nil {
		return ErrMatcher
	}
	return nil
}

func (s *Store) fetchFirst(ctx context.Context, owner string, kind Kind, rawURL string) ([]byte, error) {
	// First-required data is needed to construct the routing graph itself.
	// Use the admitted platform dialer before that graph enters service.
	var decisionErr error
	result := subscription.FetchThrough(ctx, rawURL, MaxBytes, dialer.NewDialer(), func(actual subscription.DowngradeConsent) bool {
		allowed, err := s.authorize(owner, kind, rawURL, actual)
		decisionErr = err
		return allowed
	})
	if decisionErr != nil {
		return nil, decisionErr
	}
	if result.Code == "HTTP_HTTPS_DOWNGRADE" && owner != "" {
		actual := subscription.DowngradeConsent{From: result.RedirectFrom, Target: result.RedirectURL}
		if err := s.record(ctx, owner, kind, rawURL, actual); err != nil {
			return nil, err
		}
	}
	if result.Code != "" {
		return nil, downloadFailure{code: "GEO_" + result.Code}
	}
	return result.Body, nil
}
