package provider

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/errgroup"
)

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type extraOption struct {
	expectedStatus utils.IntRanges[uint16]
	filters        map[string]struct{}
}

type HealthTarget struct {
	URL            string `json:"url"`
	TimeoutMs      int64  `json:"timeoutMs"`
	ExpectedStatus string `json:"expectedStatus"`
}

type HealthMemberResult struct {
	Name       string `json:"name"`
	State      string `json:"state"`
	DelayMs    uint16 `json:"delayMs,omitempty"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
}

type HealthTargetResult struct {
	HealthTarget
	Members []HealthMemberResult `json:"members"`
}

type healthTest struct {
	target        HealthTarget
	expected      utils.IntRanges[uint16]
	filters       []string
	recordHistory bool
}

type healthTargetKey struct{ url, expectedStatus string }

type healthRegistration struct {
	url    string
	option extraOption
}

// Keep request paths, query strings and credentials distinct. Fragments are not sent.
func healthProbeURL(raw string) string {
	target, err := url.Parse(raw)
	if err != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return ""
	}
	host, port := strings.ToLower(target.Hostname()), target.Port()
	if port == "" || target.Scheme == "http" && port == "80" || target.Scheme == "https" && port == "443" {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		target.Host = host
	} else {
		target.Host = net.JoinHostPort(host, port)
	}
	if target.Path == "" {
		target.Path = "/"
	}
	target.Fragment, target.RawFragment = "", ""
	return target.String()
}

func canonicalHealthKey(raw string, expected utils.IntRanges[uint16]) healthTargetKey {
	return healthTargetKey{healthProbeURL(strings.TrimSpace(raw)), slices.Clone(expected).Merge().String()}
}

type HealthCheck struct {
	ctx            context.Context
	ctxCancel      context.CancelFunc
	url            string
	extra          map[string]*extraOption
	registrations  map[healthTargetKey]*healthRegistration
	mu             sync.Mutex
	proxies        []C.Proxy
	interval       time.Duration
	lazy           bool
	expectedStatus utils.IntRanges[uint16]
	lastTouch      atomic.TypedValue[time.Time]
	singleDo       *singledo.Single[struct{}]
	timeout        time.Duration
	workGate       chan struct{}
}

func (hc *HealthCheck) process() {
	ticker := time.NewTicker(hc.interval)
	go hc.check()
	for {
		select {
		case <-ticker.C:
			lastTouch := hc.lastTouch.Load()
			since := time.Since(lastTouch)
			if !hc.lazy || since < hc.interval {
				hc.check()
			} else {
				log.Debugln("Skip once health check because we are lazy")
			}
		case <-hc.ctx.Done():
			ticker.Stop()
			return
		}
	}
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	hc.proxies = proxies
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	url = strings.TrimSpace(url)
	hc.mu.Lock()
	defer hc.mu.Unlock()
	hc.registerObservedTask(url, expectedStatus, filter)
	if len(url) == 0 || url == hc.url {
		log.Debugln("ignore invalid health check url: %s", url)
		return
	}

	// if the provider has not set up health checks, then modify it to be the same as the group's interval
	if hc.interval == 0 {
		hc.interval = time.Duration(interval) * time.Second
	}

	if hc.extra == nil {
		hc.extra = make(map[string]*extraOption)
	}

	// prioritize the use of previously registered configurations, especially those from provider
	if _, ok := hc.extra[url]; ok {
		// provider default health check does not set filter
		if url != hc.url && len(filter) != 0 {
			splitAndAddFiltersToExtra(filter, hc.extra[url])
		}

		log.Debugln("health check url: %s exists", url)
		return
	}

	option := &extraOption{filters: map[string]struct{}{}, expectedStatus: expectedStatus}
	splitAndAddFiltersToExtra(filter, option)
	hc.extra[url] = option
}

func (hc *HealthCheck) registerObservedTask(raw string, expected utils.IntRanges[uint16], filter string) {
	key := canonicalHealthKey(raw, expected)
	if key.url == "" {
		return
	}
	incoming := extraOption{expectedStatus: expected, filters: make(map[string]struct{})}
	splitAndAddFiltersToExtra(filter, &incoming)
	if existing := hc.registrations[key]; existing != nil {
		if len(incoming.filters) == 0 {
			// One unfiltered registration makes every member eligible.
			existing.option.filters = nil
		} else if len(existing.option.filters) > 0 {
			for rule := range incoming.filters {
				existing.option.filters[rule] = struct{}{}
			}
		}
		return
	}
	hc.registrations[key] = &healthRegistration{url: raw, option: incoming}
}

func splitAndAddFiltersToExtra(filter string, option *extraOption) {
	filter = strings.TrimSpace(filter)
	if len(filter) != 0 {
		for _, regex := range strings.Split(filter, "`") {
			regex = strings.TrimSpace(regex)
			if len(regex) != 0 {
				option.filters[regex] = struct{}{}
			}
		}
	}
}

func (hc *HealthCheck) auto() bool {
	return hc.interval != 0
}

func (hc *HealthCheck) touch() {
	hc.lastTouch.Store(time.Now())
}

func (hc *HealthCheck) check() {
	_, _, _ = hc.singleDo.Do(func() (struct{}, error) {
		hc.run(hc.ctx, false, false)
		return struct{}{}, nil
	})
}

func (hc *HealthCheck) targetsLocked() []healthTest {
	tests := []healthTest{}
	add := func(url string, expected utils.IntRanges[uint16], filterSet map[string]struct{}) {
		if url = strings.TrimSpace(url); url == "" {
			return
		}
		filters := make([]string, 0, len(filterSet))
		for filter := range filterSet {
			filters = append(filters, filter)
		}
		sort.Strings(filters)
		tests = append(tests, healthTest{target: HealthTarget{URL: url, TimeoutMs: hc.timeout.Milliseconds(),
			ExpectedStatus: expected.String()}, expected: expected, filters: filters, recordHistory: true})
	}
	add(hc.url, hc.expectedStatus, nil)
	urls := make([]string, 0, len(hc.extra))
	for url := range hc.extra {
		urls = append(urls, url)
	}
	sort.Strings(urls)
	for _, url := range urls {
		option := hc.extra[url]
		add(url, option.expectedStatus, option.filters)
	}
	return tests
}

func (hc *HealthCheck) allTargetsLocked() []healthTest {
	if len(hc.proxies) == 0 {
		return nil
	}
	// A provider keeps one routing history per URL. Supplementary predicates
	// still run and report outcomes without replacing that shared history.
	primary := make(map[string]healthTest)
	for _, test := range hc.targetsLocked() {
		key := canonicalHealthKey(test.target.URL, test.expected)
		if _, found := primary[key.url]; !found {
			primary[key.url] = test
		}
	}
	keys := make([]healthTargetKey, 0, len(hc.registrations))
	for key := range hc.registrations {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].url == keys[j].url {
			return keys[i].expectedStatus < keys[j].expectedStatus
		}
		return keys[i].url < keys[j].url
	})
	tests := make([]healthTest, 0, len(keys))
	for _, key := range keys {
		registration := hc.registrations[key]
		target := HealthTarget{URL: registration.url, TimeoutMs: hc.timeout.Milliseconds(), ExpectedStatus: key.expectedStatus}
		route := primary[key.url]
		updateHistory := route.target.URL != "" && canonicalHealthKey(route.target.URL, route.expected) == key
		if updateHistory {
			target.URL = route.target.URL
		}
		filters := make([]string, 0, len(registration.option.filters))
		for filter := range registration.option.filters {
			filters = append(filters, filter)
		}
		sort.Strings(filters)
		tests = append(tests, healthTest{target: target, expected: registration.option.expectedStatus, filters: filters, recordHistory: updateHistory})
	}
	return tests
}

func (hc *HealthCheck) planLocked(all bool) []healthTest {
	if all {
		return hc.allTargetsLocked()
	}
	return hc.targetsLocked()
}

func (hc *HealthCheck) targets(all bool) []HealthTarget {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	tests := hc.planLocked(all)
	targets := make([]HealthTarget, 0, len(tests))
	for _, test := range tests {
		targets = append(targets, test.target)
	}
	return targets
}

func (hc *HealthCheck) run(ctx context.Context, observed, all bool) []HealthTargetResult {
	select {
	case hc.workGate <- struct{}{}:
		defer func() { <-hc.workGate }()
	case <-ctx.Done():
		return nil
	}
	hc.mu.Lock()
	tests := hc.planLocked(all)
	proxies := slices.Clone(hc.proxies)
	hc.mu.Unlock()
	if len(proxies) == 0 {
		return nil
	}
	id := utils.NewUUIDV4().String()
	log.Debugln("Start New Health Checking {%s}", id)
	work := new(errgroup.Group)
	work.SetLimit(10)
	results := make([]HealthTargetResult, len(tests))
	for index, test := range tests {
		test := test
		result := &results[index]
		result.HealthTarget = test.target
		result.Members = []HealthMemberResult{}
		var filter *regexp2.Regexp
		if len(test.filters) != 0 {
			var err error
			filter, err = regexp2.Compile(strings.Join(test.filters, "|"), regexp2.None)
			if err != nil {
				log.Warnln("Health check filter is invalid")
				continue
			}
		}
		members := make([]C.Proxy, 0, len(proxies))
		for _, proxy := range proxies {
			if filter == nil {
				members = append(members, proxy)
			} else if match, _ := filter.MatchString(proxy.Name()); match {
				members = append(members, proxy)
			}
		}
		if observed {
			result.Members = make([]HealthMemberResult, len(members))
		}
		for item, proxy := range members {
			item, proxy := item, proxy
			work.Go(func() error {
				if ctx.Err() != nil {
					if observed {
						result.Members[item] = HealthMemberResult{Name: proxy.Name(), State: "cancelled"}
					}
					return nil
				}
				measurement, cancel := context.WithTimeout(ctx, hc.timeout)
				defer cancel()
				log.Debugln("Health Checking, proxy: %s, url: %s, id: {%s}", proxy.Name(), test.target.URL, id)
				if observed {
					result.Members[item] = observeHealth(measurement, proxy, test)
				} else {
					_, _ = proxy.URLTest(measurement, test.target.URL, test.expected)
				}
				log.Debugln("Health Checked, proxy: %s, url: %s, alive: %t, delay: %d ms uid: {%s}", proxy.Name(), test.target.URL,
					proxy.AliveForTestUrl(test.target.URL), proxy.LastDelayForTestUrl(test.target.URL), id)
				return nil
			})
		}
	}
	_ = work.Wait()
	log.Debugln("Finish A Health Checking {%s}", id)
	return results
}

func observeHealth(ctx context.Context, proxy C.Proxy, test healthTest) HealthMemberResult {
	out := HealthMemberResult{Name: proxy.Name(), State: "failed"}
	tester, ok := proxy.(interface {
		URLTestWithResult(context.Context, string, utils.IntRanges[uint16]) (adapter.URLTestResult, error)
		ProbeURLTest(context.Context, string, utils.IntRanges[uint16]) (adapter.URLTestResult, error)
	})
	if !ok {
		return out
	}
	probe := tester.URLTestWithResult
	if !test.recordHistory {
		probe = tester.ProbeURLTest
	}
	result, err := probe(ctx, test.target.URL, test.expected)
	if errors.Is(ctx.Err(), context.Canceled) {
		out.State = "cancelled"
		return out
	}
	out.HTTPStatus = result.HTTPStatus
	switch {
	case err == nil && result.Accepted:
		out.State, out.DelayMs = "passed", result.Delay
	case err == nil && result.HTTPStatus != 0:
		out.State = "unexpected-status"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		out.State = "timeout"
	}
	return out
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16]) *HealthCheck {
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())

	hc := &HealthCheck{
		ctx:            ctx,
		ctxCancel:      cancel,
		proxies:        proxies,
		url:            url,
		timeout:        time.Duration(timeout) * time.Millisecond,
		extra:          map[string]*extraOption{},
		registrations:  make(map[healthTargetKey]*healthRegistration),
		interval:       time.Duration(interval) * time.Second,
		lazy:           lazy,
		expectedStatus: expectedStatus,
		singleDo:       singledo.NewSingle[struct{}](time.Second),
		workGate:       make(chan struct{}, 1),
	}
	hc.registerObservedTask(url, expectedStatus, "")
	return hc
}
