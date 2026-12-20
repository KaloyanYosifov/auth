// Package metrics keeps the counters and gauges of auth-server and serves
// them in the Prometheus text format.
package metrics

import (
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// The metrics of the server. The label values are fixed strings, never a URL
// path or an email.
var (
	Logins = NewCounterVec("auth_logins_total",
		"Login attempts on the auth host, by result.", "result")
	TokenGrants = NewCounterVec("auth_token_grants_total",
		"Token requests, by grant type and result.", "grant", "result")
	RefreshReuse = NewCounterVec("auth_refresh_reuse_total",
		"Refresh tokens used again after rotation.")
	CleanupRuns = NewCounterVec("auth_cleanup_runs_total",
		"Cleanup passes, by result.", "result")
	CleanupDeleted = NewCounterVec("auth_cleanup_deleted_total",
		"Rows deleted by the cleanup, by table.", "table")
	CleanupLastSuccess = NewGauge("auth_cleanup_last_success_timestamp_seconds",
		"Unix time of the last cleanup pass without an error.")
)

func init() {
	for _, r := range []string{"ok", "bad_credentials", "locked", "bad_code", "disabled", "setup_incomplete"} {
		Logins.Init(r)
	}
	for _, g := range []string{"authorization_code", "refresh_token"} {
		for _, r := range []string{"ok", "invalid_grant", "error"} {
			TokenGrants.Init(g, r)
		}
	}
	RefreshReuse.Init()
	for _, r := range []string{"ok", "error"} {
		CleanupRuns.Init(r)
	}
	for _, t := range []string{"auth_requests", "invites", "refresh_tokens", "auth_sessions"} {
		CleanupDeleted.Init(t)
	}
}

// writer is a metric in the output of Handler.
type writer interface {
	write(b *strings.Builder)
}

var (
	registryMu sync.Mutex
	registry   []writer
)

func register(w writer) {
	registryMu.Lock()
	registry = append(registry, w)
	registryMu.Unlock()
}

// CounterVec is a counter with one value for each combination of label values.
type CounterVec struct {
	name   string
	help   string
	labels []string

	mu     sync.Mutex
	counts map[string]uint64
}

// NewCounterVec makes a counter and adds it to the output of Handler.
func NewCounterVec(name, help string, labels ...string) *CounterVec {
	c := &CounterVec{name: name, help: help, labels: labels, counts: map[string]uint64{}}
	register(c)
	return c
}

// Init shows the series with the value 0, so that the first Inc is an increase.
func (c *CounterVec) Init(values ...string) { c.Add(0, values...) }

// Inc adds 1 to the series of values.
func (c *CounterVec) Inc(values ...string) { c.Add(1, values...) }

// Add adds n to the series of values.
func (c *CounterVec) Add(n uint64, values ...string) {
	k := c.key(values)
	c.mu.Lock()
	c.counts[k] += n
	c.mu.Unlock()
}

// Value returns the count of the series of values.
func (c *CounterVec) Value(values ...string) uint64 {
	k := c.key(values)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.counts[k]
}

func (c *CounterVec) key(values []string) string {
	if len(values) != len(c.labels) {
		panic(fmt.Sprintf("metrics: %s has %d labels, got %d values", c.name, len(c.labels), len(values)))
	}
	pairs := make([]string, len(values))
	for i, v := range values {
		pairs[i] = c.labels[i] + "=" + strconv.Quote(v)
	}
	return strings.Join(pairs, ",")
}

func (c *CounterVec) write(b *strings.Builder) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s counter\n", c.name, c.help, c.name)
	keys := make([]string, 0, len(c.counts))
	for k := range c.counts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if k == "" {
			fmt.Fprintf(b, "%s %d\n", c.name, c.counts[k])
			continue
		}
		fmt.Fprintf(b, "%s{%s} %d\n", c.name, k, c.counts[k])
	}
}

// Gauge is a value without labels that can go up and down.
type Gauge struct {
	name string
	help string
	bits atomic.Uint64
}

// NewGauge makes a gauge and adds it to the output of Handler.
func NewGauge(name, help string) *Gauge {
	g := &Gauge{name: name, help: help}
	register(g)
	return g
}

// Set sets the value.
func (g *Gauge) Set(v float64) { g.bits.Store(math.Float64bits(v)) }

// Value returns the value.
func (g *Gauge) Value() float64 { return math.Float64frombits(g.bits.Load()) }

func (g *Gauge) write(b *strings.Builder) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n%s %s\n",
		g.name, g.help, g.name, g.name, strconv.FormatFloat(g.Value(), 'f', -1, 64))
}

// Handler serves all metrics.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		registryMu.Lock()
		for _, m := range registry {
			m.write(&b)
		}
		registryMu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(b.String()))
	})
}
