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
	"github.com/metacubex/tls"
)

const MaxBodyBytes = 1<<31 - 1 // signed byte length used across the app/core boundary
const MaxRequestID = 1<<53 - 1 // exactly representable by the app's number type

type Result struct {
	Code           string `json:"code"`
	HTTPStatus     int    `json:"httpStatus"`
	Route          string `json:"route"`
	UserInfo       string `json:"userInfo"`
	UpdateInterval string `json:"updateInterval"`
	RedirectURL    string `json:"redirectUrl"`
	Body           []byte `json:"-"`
}

var (
	errDowngrade     = errors.New("HTTPS redirect needs confirmation")
	errRedirectLimit = errors.New("too many HTTP redirects")
	errRedirectURL   = errors.New("unsupported HTTP redirect target")
)

func Fetch(ctx context.Context, rawURL string, maxBytes int64) (result Result) {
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
		if strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && strings.EqualFold(next.URL.Scheme, "http") {
			publicURL := *next.URL
			publicURL.User = nil
			result.RedirectURL = publicURL.String()
			return errDowngrade
		}
		if len(via) >= 10 {
			return errRedirectLimit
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

	response, err := clashHTTP.HttpRequest(ctx, target.String(), http.MethodGet,
		http.Header{"User-Agent": {"clashoh"}}, nil, policy)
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
	result.UserInfo = response.Header.Get("subscription-userinfo")
	result.UpdateInterval = response.Header.Get("profile-update-interval")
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
