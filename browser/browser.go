// Package browser says which real browser each TLS preset imitates: its name,
// version and platform, the User-Agent it sends, and where every layer of the
// imitation comes from.
//
// It is the one place a preset's browser version is set. The layers live in
// their own packages, keyed by the same preset name:
//
//	TLS ClientHello        fp/        (chrome.go, firefox.go, safari.go)
//	HTTP/2 connection      h2fp/      (profiles.go)
//	request headers, CH    hdrprofile/
//	User-Agent             here
//
// and each of them must describe the version given here. The test in
// package proxy checks that they agree. When a browser is updated, update all
// of them together and record the new source and date below.
//
// `make measure` (scripts/measure-browsers.py) compares the installed Chrome,
// Edge and Safari with what the proxy sends and reports any difference.
package browser

import "strings"

// Source says where one layer of a profile comes from.
type Source struct {
	// Kind is "measured" (observed from the real browser through
	// tls.peet.ws), "published" (a capture published by another project) or
	// "derived" (worked out from another profile; see Ref).
	Kind string `json:"kind"`
	// Ref names the capture: browser build and platform, tool, and date.
	Ref string `json:"ref"`
}

// Profile is the browser a TLS preset imitates.
type Profile struct {
	Browser   string `json:"browser"`  // e.g. "Chrome"
	Version   string `json:"version"`  // the version imitated, e.g. "158.0.8127.108"
	Platform  string `json:"platform"` // e.g. "macOS"
	UserAgent string `json:"user_agent"`
	// OtherUserAgents are the same browser and version on other platforms.
	// user_agent "random" picks from UserAgent and these, so it varies the
	// platform only and never contradicts the TLS and HTTP/2 layers.
	OtherUserAgents []string `json:"other_user_agents,omitempty"`
	TLS             Source   `json:"tls"`
	HTTP2           Source   `json:"http2"`
	Headers         Source   `json:"headers"` // request headers and Client Hints
}

// Major returns the major version, e.g. "158".
func (p Profile) Major() string {
	major, _, _ := strings.Cut(p.Version, ".")
	return major
}

const (
	chromeMeasured = "Google Chrome 158.0.8127.108, macOS 26.6.2, headless --dump-dom https://tls.peet.ws/api/all, 2026-12-05"
	safariMeasured = "Safari 26.6.2, macOS 26.6.2, https://tls.peet.ws/api/all, 2026-12-05"
	firefoxTLS     = "curl-impersonate tests/signatures/firefox155.yaml (Windows; key shares, ECH and record_size_limit from firefox_144.0.0_linux.yaml)"
	firefoxH2      = "curl-impersonate tests/signatures/firefox155.yaml and firefox_144.0.0_linux.yaml (first stream 15)"
	firefoxHeaders = "curl-impersonate tests/signatures/firefox_144.0.0_linux.yaml (macOS navigation; 155 only has a fetch() capture)"
	iosCapture     = "curl-impersonate tests/signatures/safari_26.0_iOS.yaml"
)

var profiles = map[string]Profile{
	"chrome": {
		Browser:   "Chrome",
		Version:   "158.0.8127.108",
		Platform:  "macOS",
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		OtherUserAgents: []string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
			"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
			"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
		},
		TLS:     Source{"measured", chromeMeasured},
		HTTP2:   Source{"measured", chromeMeasured},
		Headers: Source{"measured", chromeMeasured},
	},
	"edge": {
		Browser:   "Edge",
		Version:   "158",
		Platform:  "Windows",
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0",
		OtherUserAgents: []string{
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0",
		},
		TLS:     Source{"derived", "Chrome 158: Edge is Chromium and sends Chrome's ClientHello"},
		HTTP2:   Source{"derived", "Chrome 158: same network stack"},
		Headers: Source{"derived", "Chrome 158 with Edge's brand in sec-ch-ua and the Windows platform"},
	},
	"firefox": {
		Browser:   "Firefox",
		Version:   "155.0",
		Platform:  "macOS",
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:155.0) Gecko/20100101 Firefox/155.0",
		OtherUserAgents: []string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0",
			"Mozilla/5.0 (X11; Linux x86_64; rv:155.0) Gecko/20100101 Firefox/155.0",
		},
		TLS:     Source{"published", firefoxTLS},
		HTTP2:   Source{"published", firefoxH2},
		Headers: Source{"published", firefoxHeaders},
	},
	"safari": {
		Browser:   "Safari",
		Version:   "26.6.2",
		Platform:  "macOS",
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6.2 Safari/605.1.15",
		TLS:       Source{"measured", safariMeasured},
		HTTP2:     Source{"measured", safariMeasured},
		Headers:   Source{"measured", safariMeasured},
	},
	"ios": {
		Browser:   "Safari",
		Version:   "26.0",
		Platform:  "iOS",
		UserAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
		TLS:       Source{"published", iosCapture},
		HTTP2:     Source{"published", iosCapture},
		Headers:   Source{"published", iosCapture},
	},
}

// UserAgents returns UserAgent followed by OtherUserAgents.
func (p Profile) UserAgents() []string {
	return append([]string{p.UserAgent}, p.OtherUserAgents...)
}

// Get returns the profile of preset. ok is false for presets that imitate no
// single browser (random, golang, custom).
func Get(preset string) (p Profile, ok bool) {
	p, ok = profiles[preset]
	return p, ok
}

// Presets returns the presets that have a profile.
func Presets() []string {
	out := make([]string, 0, len(profiles))
	for k := range profiles {
		out = append(out, k)
	}
	return out
}
