package rewrite

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"

	"impersonate-proxy/browser"
	"impersonate-proxy/config"
	"impersonate-proxy/hdrprofile"
	"impersonate-proxy/upstream"
)

// allUserAgents is the pool user_agent "random" uses for presets that imitate
// no single browser (random, golang, custom): every browser profile's
// User-Agents. Browser presets pick from their own profile's only.
var allUserAgents = func() []string {
	presets := browser.Presets()
	sort.Strings(presets)
	var out []string
	for _, preset := range presets {
		p, _ := browser.Get(preset)
		out = append(out, p.UserAgents()...)
	}
	return out
}()

// randomUserAgent picks a User-Agent for user_agent "random": one of the TLS
// preset's browser (same version, any platform it lists), so the User-Agent
// never contradicts the TLS and HTTP/2 layers; any browser's for the presets
// that imitate none.
func randomUserAgent(tlsPreset string) string {
	pool := allUserAgents
	if p, ok := browser.Get(tlsPreset); ok {
		pool = p.UserAgents()
	}
	return pool[rand.N(len(pool))]
}

type Rewriter struct {
	cfg         config.HTTPConfig
	upstreamMgr *upstream.Manager
}

// New builds a Rewriter. upstreamMgr may be nil in tests that don't care
// about IP-header suppression; production callers always pass the shared
// Manager so a live upstream enabled/disabled toggle is reflected without
// needing to rebuild the Rewriter.
func New(cfg config.HTTPConfig, upstreamMgr *upstream.Manager) *Rewriter {
	return &Rewriter{cfg: cfg, upstreamMgr: upstreamMgr}
}

// Apply modifies req headers in place: remove → add → User-Agent → client IP.
// Setting either field to "random" generates a new random value per request.
// user_agent "auto" picks the User-Agent matching tlsPreset.
func (r *Rewriter) Apply(req *http.Request, tlsPreset string) {
	for _, h := range r.cfg.RemoveHeaders {
		req.Header.Del(h)
	}
	for k, v := range r.cfg.AddHeaders {
		req.Header.Set(k, v)
	}
	// Whenever the proxy sets the User-Agent, the Client Hints are made to
	// describe that User-Agent. A passed-through User-Agent keeps the
	// client's own hints, which already match it.
	ua := ""
	switch r.cfg.UserAgent {
	case "random":
		ua = randomUserAgent(tlsPreset)
	case "auto":
		// Presets without a browser profile (random, golang, custom) pass
		// the client's User-Agent through.
		if p, ok := browser.Get(tlsPreset); ok {
			ua = p.UserAgent
		}
	case "":
		// pass through
	default:
		ua = r.cfg.UserAgent
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
		alignClientHints(req.Header, ua)
	}

	if r.upstreamMgr != nil && r.upstreamMgr.SuppressIPHeaders() {
		// An upstream proxy is actively changing the real egress IP —
		// don't also claim a spoofed one via headers, which would just
		// contradict the connection's real source IP.
		return
	}
	switch r.cfg.ClientIP {
	case "random":
		ip := randomPublicIP()
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("True-Client-IP", ip)
	case "":
		// disabled
	default:
		req.Header.Set("X-Forwarded-For", r.cfg.ClientIP)
		req.Header.Set("True-Client-IP", r.cfg.ClientIP)
	}
}

// alignClientHints makes the request's User-Agent Client Hints agree with
// ua, the User-Agent the proxy just set, so a real browser behind the proxy
// doesn't leak its own brand and version next to another one:
//
//   - Chrome and Edge User-Agents: if the client sent any low-entropy hint
//     (sec-ch-ua, -mobile, -platform), all three are set to what that
//     browser, version and platform send (hdrprofile.ClientHintsForUA).
//     High-entropy hints (sec-ch-ua-full-version-list, -platform-version,
//     -arch, -model, ...) describe the client's real browser and machine and
//     can't be derived from a User-Agent, so they are dropped.
//   - Other Chromium browsers (Opera, ...): their brand list is not known, so
//     every sec-ch-ua* hint is dropped.
//   - Anything else (Firefox, Safari, curl, ...) sends no Client Hints at
//     all: every sec-ch-* header is dropped.
//
// Hints are never added: a client that sends none (curl) still sends none.
func alignClientHints(h http.Header, ua string) {
	hints, derived := hdrprofile.ClientHintsForUA(ua)
	chromium := derived || hdrprofile.UAFamily(ua) == hdrprofile.FamilyChromium
	sentLowEntropy := false
	for name := range h {
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "sec-ch-") {
			continue
		}
		if !chromium {
			delete(h, name)
			continue
		}
		if !strings.HasPrefix(lower, "sec-ch-ua") {
			continue // sec-ch-prefers-color-scheme, sec-ch-viewport-width, ...
		}
		switch lower {
		case "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform":
			sentLowEntropy = true
		}
		delete(h, name)
	}
	if sentLowEntropy {
		for _, hint := range hints {
			h.Set(hint.Name, hint.Value)
		}
	}
}

// UserAgentMismatch says how a fixed user_agent contradicts the browser the
// TLS preset imitates, or returns "" when it doesn't (or when the setting is
// "", "auto" or "random", or the preset imitates no single browser).
func UserAgentMismatch(userAgent, tlsPreset string) string {
	switch userAgent {
	case "", "auto", "random":
		return ""
	}
	p, ok := browser.Get(tlsPreset)
	if !ok {
		return ""
	}
	want := hdrprofile.Family(strings.ToLower(p.Browser))
	got := hdrprofile.UAFamily(userAgent)
	if got != want {
		name := string(got)
		if name == "" {
			name = "no known browser"
		}
		return fmt.Sprintf("user_agent names %s but TLS preset %q imitates %s %s; "+
			"the User-Agent contradicts the TLS and HTTP/2 fingerprint (use user_agent \"auto\")",
			name, tlsPreset, p.Browser, p.Version)
	}
	if v := hdrprofile.UAMajor(userAgent); v != "" && v != p.Major() {
		return fmt.Sprintf("user_agent names %s %s but TLS preset %q imitates %s %s; "+
			"the versions contradict each other (use user_agent \"auto\")",
			p.Browser, v, tlsPreset, p.Browser, p.Version)
	}
	return ""
}

func (r *Rewriter) Order() []string {
	return r.cfg.HeaderOrder
}

// randomPublicIP returns a random public IPv4 address, skipping private,
// loopback, link-local, and IANA-reserved ranges (RFC 5735 / RFC 6890).
func randomPublicIP() string {
	for {
		a, b, c, d := rand.N(256), rand.N(256), rand.N(256), rand.N(256)
		if isPublicIPv4(a, b, c, d) {
			return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
		}
	}
}

func isPublicIPv4(a, b, c, _ int) bool {
	switch {
	case a == 0: // 0.0.0.0/8
		return false
	case a == 10: // 10.0.0.0/8 private
		return false
	case a == 100 && b >= 64 && b <= 127: // 100.64.0.0/10 shared address space
		return false
	case a == 127: // 127.0.0.0/8 loopback
		return false
	case a == 169 && b == 254: // 169.254.0.0/16 link-local
		return false
	case a == 172 && b >= 16 && b <= 31: // 172.16.0.0/12 private
		return false
	case a == 192 && b == 0 && c == 2: // 192.0.2.0/24 TEST-NET-1
		return false
	case a == 192 && b == 168: // 192.168.0.0/16 private
		return false
	case a == 198 && b >= 18 && b <= 19: // 198.18.0.0/15 benchmarking
		return false
	case a == 198 && b == 51 && c == 100: // 198.51.100.0/24 TEST-NET-2
		return false
	case a == 203 && b == 0 && c == 113: // 203.0.113.0/24 TEST-NET-3
		return false
	case a >= 224: // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
		return false
	}
	return true
}
