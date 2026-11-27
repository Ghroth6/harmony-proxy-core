// Package subscription fetches original subscription bytes through Mihomo.
// It returns download evidence for the app to validate and commit separately.
package subscription

import (
	"context"
	"errors"
	"io"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/http"
	clashHTTP "github.com/metacubex/mihomo/component/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tls"
)

const MaxBodyBytes = 1<<31 - 1   // signed byte length used across the app/core boundary
const MaxRequestID = 1<<53 - 1   // exactly representable by the app's number type
const MaxTransitionBytes = 40959 // application IPC URL bound

type DowngradeConsent struct {
	From   string `json:"from"`
	Target string `json:"target"`
}

type Result struct {
	Code           string `json:"code"`
	HTTPStatus     int    `json:"httpStatus"`
	Route          string `json:"route"`
	UserInfo       string `json:"userInfo"`
	UpdateInterval string `json:"updateInterval"`
	RedirectURL    string `json:"redirectUrl"`
	RedirectFrom   string `json:"redirectFrom"`
	DowngradeUsed  bool   `json:"downgradeUsed"`
	Body           []byte `json:"-"`
}

var (
	errDowngrade     = errors.New("HTTPS redirect needs confirmation")
	errRedirectLimit = errors.New("too many HTTP redirects")
	errRedirectURL   = errors.New("unsupported HTTP redirect target")
)

func Fetch(ctx context.Context, rawURL string, maxBytes int64) Result {
	return FetchWithConsent(ctx, rawURL, maxBytes, nil)
}

// FetchWithConsent can authorize one exact HTTP transition. A changed secure
// or cleartext URL gets a fresh challenge before its request leaves the client.
func FetchWithConsent(ctx context.Context, rawURL string, maxBytes int64, consent *DowngradeConsent) (result Result) {
	authorize := func(actual DowngradeConsent) bool { return consent != nil && *consent == actual }
	return fetch(ctx, rawURL, maxBytes, authorize, nil)
}

// FetchThrough acquires a first-required resource when a verified platform
// network is ready and the new routing graph has not been constructed yet.
// The caller's authorization is checked on the exact hop before dialing.
func FetchThrough(ctx context.Context, rawURL string, maxBytes int64, path C.Dialer, authorize func(DowngradeConsent) bool) Result {
	return fetch(ctx, rawURL, maxBytes, authorize, path)
}

func fetch(ctx context.Context, rawURL string, maxBytes int64, authorize func(DowngradeConsent) bool, path C.Dialer) (result Result) {
	result.Route = "none"
	if maxBytes <= 0 || maxBytes > MaxBodyBytes {
		result.Code = "HTTP_BODY_LIMIT"
		return result
	}
	target, err := url.Parse(rawURL)
	if err != nil || !validHTTPURL(target) {
		result.Code = "HTTP_INVALID_URL"
		return result
	}
	target.Scheme = strings.ToLower(target.Scheme)
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	var usedInner, usedDirect atomic.Bool
	policy := clashHTTP.WithTransferPolicy(func(next *http.Request, via []*http.Request) error {
		if !validHTTPURL(next.URL) {
			return errRedirectURL
		}
		if len(via) >= 10 {
			return errRedirectLimit
		}
		prior := via[len(via)-1].URL
		if strings.EqualFold(prior.Scheme, "https") && strings.EqualFold(next.URL.Scheme, "http") {
			from := endpoint(prior)
			target := endpoint(next.URL)
			if from == "" || target == "" {
				return errRedirectURL
			}
			if authorize != nil && !result.DowngradeUsed && ctx.Err() == nil &&
				authorize(DowngradeConsent{From: from, Target: target}) {
				result.DowngradeUsed = true
				return nil
			}
			result.RedirectFrom, result.RedirectURL = from, target
			return errDowngrade
		}
		return nil
	}, func(inner bool) {
		if inner {
			usedInner.Store(true)
		} else {
			usedDirect.Store(true)
		}
	})
	defer func() {
		switch {
		case usedInner.Load() && usedDirect.Load():
			result.Route = "mixed"
		case usedInner.Load():
			result.Route = "inner"
		case usedDirect.Load():
			result.Route = "direct"
		}
	}()

	options := []clashHTTP.Option{policy}
	if path != nil {
		options = append(options, clashHTTP.WithDialer(path))
		usedDirect.Store(true)
	}
	response, err := clashHTTP.HttpRequest(ctx, target.String(), http.MethodGet,
		http.Header{"User-Agent": {"clashoh"}}, nil, options...)
	if err != nil {
		if response != nil {
			result.HTTPStatus = response.StatusCode
		}
		result.Code = fetchFailure(err)
		return result
	}
	defer response.Body.Close()
	result.HTTPStatus = response.StatusCode
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		result.Code = "HTTP_RESPONSE_ERROR"
		return result
	}
	if response.ContentLength > maxBytes {
		result.Code = "HTTP_BODY_LIMIT"
		return result
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		result.Code = fetchFailure(err)
		return result
	}
	if err := ctx.Err(); err != nil {
		result.Code = fetchFailure(err)
		return result
	}
	if int64(len(body)) > maxBytes {
		result.Code = "HTTP_BODY_LIMIT"
		return result
	}
	result.Body = body
	if values := response.Header.Values("subscription-userinfo"); len(values) == 1 && len(values[0]) <= 4096 {
		result.UserInfo = values[0]
	}
	if values := response.Header.Values("profile-update-interval"); len(values) == 1 && len(values[0]) <= 32 {
		result.UpdateInterval = values[0]
	}
	return result
}

func endpoint(input *url.URL) string {
	if input.User != nil {
		return ""
	}
	value := *input
	value.Fragment, value.RawFragment = "", ""
	value.Scheme = strings.ToLower(value.Scheme)
	result := value.String()
	if len(result) > MaxTransitionBytes {
		return ""
	}
	return result
}

func validHTTPURL(target *url.URL) bool {
	return target != nil && target.Hostname() != "" && target.Opaque == "" &&
		(strings.EqualFold(target.Scheme, "http") || strings.EqualFold(target.Scheme, "https"))
}

func fetchFailure(err error) string {
	var certificate *tls.CertificateVerificationError
	var alert tls.AlertError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, errDowngrade):
		return "HTTP_HTTPS_DOWNGRADE"
	case errors.Is(err, errRedirectLimit):
		return "HTTP_REDIRECT_LIMIT"
	case errors.Is(err, errRedirectURL):
		return "HTTP_REDIRECT_INVALID"
	case errors.Is(err, context.Canceled):
		return "HTTP_CANCELLED"
	case errors.Is(err, context.DeadlineExceeded):
		return "HTTP_TIMEOUT"
	case errors.As(err, &certificate) || errors.As(err, &alert) || errors.As(err, &record):
		return "HTTP_TLS_FAILED"
	default:
		return "HTTP_DOWNLOAD_FAILED"
	}
}
