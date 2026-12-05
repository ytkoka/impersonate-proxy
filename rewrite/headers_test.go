package rewrite

import (
	"net/http"
	"strings"
	"testing"

	"impersonate-proxy/browser"
	"impersonate-proxy/config"
	"impersonate-proxy/hdrprofile"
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

// realChromeRequest is a request from a real Chrome 156 on Windows, with its
// own Client Hints.
func realChromeRequest() *http.Request {
	req, _ := http.NewRequest("GET", "https://example.com", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36")
	req.Header.Set("sec-ch-ua", `"Google Chrome";v="156", "Chromium";v="156", "Not.A/Brand";v="99"`)
	req.Header.Set("sec-ch-ua-mobile", "?0")
	req.Header.Set("sec-ch-ua-platform", `"Windows"`)
	req.Header.Set("sec-ch-ua-full-version-list", `"Google Chrome";v="156.0.8078.80"`)
	req.Header.Set("sec-ch-prefers-color-scheme", "dark")
	return req
}

// A fixed User-Agent gets the Client Hints of the browser it names.
func TestApplyFixedUserAgentAlignsClientHints(t *testing.T) {
	for _, tc := range []struct {
		ua                   string
		uaHint, mobile, plat string // "" = header absent
		prefers              string
	}{
		{"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Mobile Safari/537.36",
			hdrprofile.ChromiumBrandList("Google Chrome", 150), "?1", `"Android"`, "dark"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0",
			hdrprofile.ChromiumBrandList("Microsoft Edge", 158), "?0", `"macOS"`, "dark"},
		// Opera: Chromium, brand list unknown — UA hints dropped, others kept.
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 OPR/120.0.0.0",
			"", "", "", "dark"},
		// Not Chromium: every sec-ch-* dropped.
		{"Mozilla/5.0 (X11; Linux x86_64; rv:155.0) Gecko/20100101 Firefox/155.0", "", "", "", ""},
		{"my-agent/1.0", "", "", "", ""},
	} {
		r := New(config.HTTPConfig{UserAgent: tc.ua}, nil)
		req := realChromeRequest()
		r.Apply(req, "chrome")
		for name, want := range map[string]string{
			"User-Agent": tc.ua, "sec-ch-ua": tc.uaHint, "sec-ch-ua-mobile": tc.mobile,
			"sec-ch-ua-platform": tc.plat, "sec-ch-ua-full-version-list": "",
			"sec-ch-prefers-color-scheme": tc.prefers,
		} {
			if got := req.Header.Get(name); got != want {
				t.Errorf("UA %q: %s = %q, want %q", tc.ua, name, got, want)
			}
		}
	}
}

// "random" stays within the TLS preset's browser and version, and the hints
// follow the platform it picked.
func TestApplyRandomUserAgentFollowsPreset(t *testing.T) {
	r := New(config.HTTPConfig{UserAgent: "random"}, nil)
	for _, preset := range browser.Presets() {
		p, _ := browser.Get(preset)
		allowed := map[string]bool{}
		for _, ua := range p.UserAgents() {
			allowed[ua] = true
		}
		seen := map[string]bool{}
		for range 200 {
			req := realChromeRequest()
			r.Apply(req, preset)
			ua := req.Header.Get("User-Agent")
			if !allowed[ua] {
				t.Fatalf("%s: random picked %q, not one of the profile's", preset, ua)
			}
			seen[ua] = true
			want, ok := hdrprofile.ClientHintsForUA(ua)
			if !ok {
				if got := req.Header.Get("sec-ch-ua"); got != "" {
					t.Errorf("%s: %q sends no hints, got sec-ch-ua %q", preset, ua, got)
				}
				continue
			}
			for _, h := range want {
				if got := req.Header.Get(h.Name); got != h.Value {
					t.Errorf("%s: UA %q: %s = %q, want %q", preset, ua, h.Name, got, h.Value)
				}
			}
		}
		if len(seen) != len(allowed) {
			t.Errorf("%s: random used %d of %d User-Agents in 200 tries", preset, len(seen), len(allowed))
		}
	}
	// Presets that imitate no browser draw from every profile.
	browsers := map[hdrprofile.Family]bool{}
	for range 500 {
		req := realChromeRequest()
		r.Apply(req, "golang")
		browsers[hdrprofile.UAFamily(req.Header.Get("User-Agent"))] = true
	}
	if len(browsers) < 4 {
		t.Errorf("golang preset: random drew from only %v", browsers)
	}
}

func TestUserAgentMismatch(t *testing.T) {
	chrome158 := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	for _, tc := range []struct {
		ua, preset string
		mismatch   bool
	}{
		{"", "chrome", false},
		{"auto", "firefox", false},
		{"random", "safari", false},
		{chrome158, "chrome", false},
		{chrome158, "golang", false}, // no single browser to contradict
		{chrome158, "firefox", true},
		{chrome158, "edge", true},
		{strings.Replace(chrome158, "158", "131", 1), "chrome", true},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6.2 Safari/605.1.15", "safari", false},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15", "safari", true},
		{"curl/8.7.1", "chrome", true},
	} {
		if got := UserAgentMismatch(tc.ua, tc.preset); (got != "") != tc.mismatch {
			t.Errorf("UserAgentMismatch(%q, %s) = %q, want mismatch=%v", tc.ua, tc.preset, got, tc.mismatch)
		}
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
