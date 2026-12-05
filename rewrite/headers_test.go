package rewrite

import (
	"net/http"
	"strings"
	"testing"

	"impersonate-proxy/browser"
	"impersonate-proxy/config"
)

func TestApplyUserAgentAuto(t *testing.T) {
	r := New(config.HTTPConfig{UserAgent: "auto"}, nil)
	for _, preset := range browser.Presets() {
		p, _ := browser.Get(preset)
		want := p.UserAgent
		req, _ := http.NewRequest("GET", "https://example.com", nil)
		req.Header.Set("User-Agent", "curl/8.0")
		r.Apply(req, preset)
		if got := req.Header.Get("User-Agent"); got != want {
			t.Errorf("preset %s: got %q, want %q", preset, got, want)
		}
	}
	for _, preset := range []string{"random", "golang", "custom"} {
		req, _ := http.NewRequest("GET", "https://example.com", nil)
		req.Header.Set("User-Agent", "curl/8.0")
		r.Apply(req, preset)
		if got := req.Header.Get("User-Agent"); got != "curl/8.0" {
			t.Errorf("preset %s: UA should pass through, got %q", preset, got)
		}
	}
}

// A real Chrome behind the proxy sends its own Client Hints; with user_agent
// "auto" they must describe the impersonated browser, not the real one.
func TestApplyAutoAlignsClientHints(t *testing.T) {
	r := New(config.HTTPConfig{UserAgent: "auto"}, nil)
	realChrome := func() *http.Request {
		req, _ := http.NewRequest("GET", "https://example.com", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 ... Chrome/156.0.0.0 Safari/537.36")
		req.Header.Set("sec-ch-ua", `"Google Chrome";v="156", "Chromium";v="156", "Not.A/Brand";v="99"`)
		req.Header.Set("sec-ch-ua-mobile", "?0")
		req.Header.Set("sec-ch-ua-platform", `"Windows"`)
		req.Header.Set("sec-ch-ua-full-version-list", `"Google Chrome";v="156.0.8078.80"`)
		req.Header.Set("sec-ch-ua-platform-version", `"19.0.0"`)
		req.Header.Set("sec-ch-prefers-color-scheme", "dark")
		return req
	}

	for preset, want := range map[string]map[string]string{
		"chrome": {
			"sec-ch-ua":          `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`,
			"sec-ch-ua-mobile":   "?0",
			"sec-ch-ua-platform": `"macOS"`,
		},
		"edge": {
			"sec-ch-ua":          `"Chromium";v="158", "Not.A/Brand";v="24", "Microsoft Edge";v="158"`,
			"sec-ch-ua-mobile":   "?0",
			"sec-ch-ua-platform": `"Windows"`,
		},
	} {
		req := realChrome()
		r.Apply(req, preset)
		for name, v := range want {
			if got := req.Header.Get(name); got != v {
				t.Errorf("%s: %s = %q, want %q", preset, name, got, v)
			}
		}
		for _, name := range []string{"sec-ch-ua-full-version-list", "sec-ch-ua-platform-version"} {
			if got := req.Header.Get(name); got != "" {
				t.Errorf("%s: high-entropy %s should be dropped, got %q", preset, name, got)
			}
		}
		if got := req.Header.Get("sec-ch-prefers-color-scheme"); got != "dark" {
			t.Errorf("%s: non-UA hint should pass through, got %q", preset, got)
		}
	}

	for _, preset := range []string{"firefox", "safari", "ios"} {
		req := realChrome()
		r.Apply(req, preset)
		for name := range req.Header {
			if strings.HasPrefix(strings.ToLower(name), "sec-ch-") {
				t.Errorf("%s: %s should be dropped", preset, name)
			}
		}
	}

	// Presets without a fixed browser leave the client's hints alone.
	for _, preset := range []string{"random", "golang", "custom"} {
		req := realChrome()
		r.Apply(req, preset)
		if got := req.Header.Get("sec-ch-ua-platform"); got != `"Windows"` {
			t.Errorf("%s: hints should pass through, got %q", preset, got)
		}
	}

	// No hints in, no hints out (curl).
	req, _ := http.NewRequest("GET", "https://example.com", nil)
	r.Apply(req, "chrome")
	if got := req.Header.Get("sec-ch-ua"); got != "" {
		t.Errorf("hints must not be added, got sec-ch-ua %q", got)
	}
}

// Only "auto" ties the hints to a browser; an explicit UA leaves them alone.
func TestApplyExplicitUserAgentKeepsClientHints(t *testing.T) {
	r := New(config.HTTPConfig{UserAgent: "my-agent"}, nil)
	req, _ := http.NewRequest("GET", "https://example.com", nil)
	req.Header.Set("sec-ch-ua", "x")
	r.Apply(req, "firefox")
	if got := req.Header.Get("sec-ch-ua"); got != "x" {
		t.Errorf("got %q, want pass-through", got)
	}
}

func TestIsPublicIPv4(t *testing.T) {
	tests := []struct {
		name       string
		a, b, c, d int
		wantPublic bool
	}{
		{"public 8.8.8.8", 8, 8, 8, 8, true},
		{"public 1.1.1.1", 1, 1, 1, 1, true},
		{"public 172.32.0.1", 172, 32, 0, 1, true},
		{"public 172.15.0.1", 172, 15, 0, 1, true},
		{"public 11.0.0.1", 11, 0, 0, 1, true},
		{"this-network 0.0.0.0", 0, 0, 0, 0, false},
		{"private 10.0.0.1", 10, 0, 0, 1, false},
		{"shared 100.64.0.1", 100, 64, 0, 1, false},
		{"loopback 127.0.0.1", 127, 0, 0, 1, false},
		{"link-local 169.254.1.1", 169, 254, 1, 1, false},
		{"private 172.16.0.1", 172, 16, 0, 1, false},
		{"private 172.31.255.255", 172, 31, 255, 255, false},
		{"test-net-1 192.0.2.1", 192, 0, 2, 1, false},
		{"private 192.168.1.1", 192, 168, 1, 1, false},
		{"benchmark 198.18.0.1", 198, 18, 0, 1, false},
		{"benchmark 198.19.255.255", 198, 19, 255, 255, false},
		{"test-net-2 198.51.100.1", 198, 51, 100, 1, false},
		{"test-net-3 203.0.113.1", 203, 0, 113, 1, false},
		{"multicast 224.0.0.1", 224, 0, 0, 1, false},
		{"reserved 240.0.0.1", 240, 0, 0, 1, false},
		{"broadcast 255.255.255.255", 255, 255, 255, 255, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isPublicIPv4(tt.a, tt.b, tt.c, tt.d); got != tt.wantPublic {
				t.Errorf("isPublicIPv4(%d, %d, %d, %d) = %v, want %v", tt.a, tt.b, tt.c, tt.d, got, tt.wantPublic)
			}
		})
	}
}
