package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func scrape(t *testing.T) (string, http.Header) {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	return rec.Body.String(), rec.Header()
}

func TestCounterOutput(t *testing.T) {
	c := NewCounterVec("test_counter_total", "A test counter.", "label")
	c.Inc("a")
	c.Inc("a")
	c.Init("b")

	body, header := scrape(t)
	if got, want := header.Get("Content-Type"), "text/plain; version=0.0.4; charset=utf-8"; got != want {
		t.Errorf("Content-Type = %q, want %q", got, want)
	}
	for _, want := range []string{
		"# HELP test_counter_total A test counter.\n",
		"# TYPE test_counter_total counter\n",
		"test_counter_total{label=\"a\"} 2\n",
		"test_counter_total{label=\"b\"} 0\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("output has no %q\n%s", want, body)
		}
	}
	if got := c.Value("a"); got != 2 {
		t.Errorf("Value(a) = %d, want 2", got)
	}
}

func TestCounterAdd(t *testing.T) {
	c := NewCounterVec("test_add_total", "A test counter.")
	c.Add(5)
	if got := c.Value(); got != 5 {
		t.Errorf("Value() = %d, want 5", got)
	}
}

func TestGaugeOutput(t *testing.T) {
	g := NewGauge("test_gauge", "A test gauge.")
	g.Set(1700000000)

	body, _ := scrape(t)
	for _, want := range []string{
		"# HELP test_gauge A test gauge.\n",
		"# TYPE test_gauge gauge\n",
		"test_gauge 1700000000\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("output has no %q\n%s", want, body)
		}
	}
	if got := g.Value(); got != 1700000000 {
		t.Errorf("Value() = %v, want 1700000000", got)
	}
}

func TestWrongLabelCountPanics(t *testing.T) {
	c := NewCounterVec("test_panic_total", "A test counter.", "label")
	defer func() {
		if recover() == nil {
			t.Error("Inc() without a label value did not panic")
		}
	}()
	c.Inc()
}
