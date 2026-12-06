package resource

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/metacubex/http"
	mihomoHTTP "github.com/metacubex/mihomo/component/http"
)

const (
	managedBodyLimit   = 32 << 20
	managedHeaderLimit = 8 << 10
)

var errManagedRedirect = errors.New("provider redirect denied")

type redirectChallenge struct {
	id   string
	host string
}

type managedInput struct {
	body          []byte
	modifiedAt    time.Time
	etag          string
	endpoint      string
	notModified   bool
	code          string
	redirect      redirectChallenge
	usedChallenge bool
}

type managedMetadata struct {
	ETag           string `json:"etag,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	Digest         string `json:"digest"`
	Confirmed      string `json:"confirmed,omitempty"`
	CheckedAt      int64  `json:"checkedAt"`
	UpdatedAt      int64  `json:"updatedAt"`
	PolicyRevision uint64 `json:"policyRevision,omitempty"`
}

func (h *HTTPVehicle) readManaged(ctx context.Context, prior managedMetadata, consent string) (next managedInput) {
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	initial, err := url.Parse(h.url)
	if err != nil || !providerHTTPURL(initial) {
		next.code = "RESOURCE_URL_INVALID"
		return
	}
	setETag := func(header http.Header, destination *url.URL) {
		header.Del("If-None-Match")
		if consent == "" && destination != nil && prior.ETag != "" && prior.Endpoint == cacheDigest([]byte(providerEndpoint(destination))) {
			header.Set("If-None-Match", prior.ETag)
		}
	}
	header := make(http.Header, len(h.header)+1)
	for key, values := range h.header {
		for _, value := range values {
			header.Add(key, value)
		}
	}
	setETag(header, initial)
	policy := mihomoHTTP.WithTransferPolicy(func(request *http.Request, via []*http.Request) error {
		if len(via) >= 10 || !providerHTTPURL(request.URL) {
			return errManagedRedirect
		}
		from := via[len(via)-1].URL
		if strings.EqualFold(from.Scheme, "https") && strings.EqualFold(request.URL.Scheme, "http") {
			match := cacheDigest([]byte(providerEndpoint(from) + "\x00" + providerEndpoint(request.URL)))
			switch {
			case match == prior.Confirmed:
			case match == consent && !next.usedChallenge:
				next.usedChallenge = true
			default:
				if len(request.URL.Host) > 255 {
					return errManagedRedirect
				}
				next.redirect = redirectChallenge{id: match, host: request.URL.Host}
				return errManagedRedirect
			}
		}
		setETag(request.Header, request.URL)
		return nil
	}, nil)
	response, err := mihomoHTTP.HttpRequest(ctx, h.url, http.MethodGet, header, nil, mihomoHTTP.WithSpecialProxy(h.proxy), policy)
	if err != nil {
		next.code = "RESOURCE_DOWNLOAD_FAILED"
		if next.redirect.id != "" {
			next.code = "RESOURCE_HTTPS_DOWNGRADE"
		}
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified && response.Request != nil &&
		prior.ETag != "" && response.Request.Header.Get("If-None-Match") == prior.ETag {
		next.notModified = true
		return
	}
	if response.StatusCode/100 != 2 {
		next.code = "RESOURCE_DOWNLOAD_FAILED"
		return
	}
	limit := int64(managedBodyLimit)
	if h.sizeLimit > 0 && h.sizeLimit < limit {
		limit = h.sizeLimit
	}
	if response.ContentLength > limit {
		next.code = "RESOURCE_BODY_LIMIT"
		return
	}
	next.body, next.code = readManagedBody(response.Body, limit)
	if values := response.Header.Values("ETag"); len(values) == 1 && len(values[0]) <= 4096 && response.Request != nil {
		next.etag = values[0]
		next.endpoint = cacheDigest([]byte(providerEndpoint(response.Request.URL)))
	}
	return
}

func providerHTTPURL(value *url.URL) bool {
	return value != nil && value.Hostname() != "" && value.Opaque == "" &&
		(strings.EqualFold(value.Scheme, "https") || strings.EqualFold(value.Scheme, "http"))
}

func providerEndpoint(value *url.URL) string {
	endpoint := *value
	endpoint.Scheme = strings.ToLower(value.Scheme)
	endpoint.Fragment, endpoint.RawFragment = "", ""
	return endpoint.String()
}

func readManagedBody(reader io.Reader, limit int64) ([]byte, string) {
	body, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, "RESOURCE_READ_FAILED"
	}
	if int64(len(body)) > limit {
		return nil, "RESOURCE_BODY_LIMIT"
	}
	return body, ""
}

func cacheDigest(body []byte) string {
	hash := sha256.Sum256(body)
	return hex.EncodeToString(hash[:])
}

// The validator and the original accepted body share a single commit. A
// failure before rename leaves the existing cache and rule strategy intact.
func writeManagedCache(ctx context.Context, path string, body []byte, metadata managedMetadata) error {
	header, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return writeManagedAtomic(ctx, path, func(file *os.File) error {
		if err := binary.Write(file, binary.BigEndian, uint32(len(header))); err != nil {
			return err
		}
		if _, err := file.Write(header); err != nil {
			return err
		}
		_, err := file.Write(body)
		return err
	})
}

func writeManagedAtomic(ctx context.Context, path string, write func(file *os.File) error) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".provider-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := write(file); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func readManagedCache(path string) ([]byte, managedMetadata, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, managedMetadata{}, err
	}
	defer file.Close()
	return decodeManagedCache(file)
}

// ReadManagedCacheBody validates a previously committed snapshot without
// consulting its remote source.
func ReadManagedCacheBody(reader io.Reader) ([]byte, error) {
	body, _, err := decodeManagedCache(reader)
	return body, err
}

func decodeManagedCache(reader io.Reader) ([]byte, managedMetadata, error) {
	var metadata managedMetadata
	var length uint32
	if err := binary.Read(reader, binary.BigEndian, &length); err != nil {
		return nil, metadata, err
	}
	if length == 0 || length > managedHeaderLimit {
		return nil, metadata, errors.New("invalid provider cache header")
	}
	header := make([]byte, length)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, metadata, err
	}
	if err := json.Unmarshal(header, &metadata); err != nil {
		return nil, metadata, err
	}
	body, code := readManagedBody(reader, managedBodyLimit)
	if code != "" || metadata.Digest != cacheDigest(body) || metadata.UpdatedAt <= 0 {
		return nil, metadata, errors.New("invalid provider cache body")
	}
	return body, metadata, nil
}
