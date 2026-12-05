package proxy

import (
	"strings"
	"testing"

	"impersonate-proxy/browser"
	"impersonate-proxy/config"
	"impersonate-proxy/fp"
	"impersonate-proxy/h2fp"
	"impersonate-proxy/hdrprofile"
	"impersonate-proxy/rewrite"
)

// Every layer of a browser preset must describe the browser and version that
// package browser sets for it, so that a version bump in one layer can't leave
// another behind.
func TestBrowserProfilesAgreeAcrossLayers(t *testing.T) {
	uaVersion := map[string]func(p browser.Profile) string{
		"Chrome":  func(p browser.Profile) string { return "Chrome/" + p.Major() + ".0.0.0 " },
		"Edge":    func(p browser.Profile) string { return "Edg/" + p.Major() + ".0.0.0" },
		"Firefox": func(p browser.Profile) string { return "rv:" + p.Version + ") Gecko/20100101 Firefox/" + p.Version },
		"Safari":  func(p browser.Profile) string { return "Version/" + p.Version + " " },
	}
	for _, preset := range browser.Presets() {
		p, _ := browser.Get(preset)
		t.Run(preset, func(t *testing.T) {
			want, ok := uaVersion[p.Browser]
			if !ok {
				t.Fatalf("no User-Agent rule for browser %q", p.Browser)
			}
			for _, ua := range p.UserAgents() {
				if !strings.Contains(ua, want(p)) {
					t.Errorf("User-Agent %q does not carry %q", ua, want(p))
				}
				if msg := rewrite.UserAgentMismatch(ua, preset); msg != "" {
					t.Errorf("User-Agent %q: %s", ua, msg)
				}
			}
			if _, err := fp.NewDialer(preset); err != nil {
				t.Errorf("no TLS preset: %v", err)
			}
			if !h2fp.HasProfile(preset) {
				t.Error("no HTTP/2 profile of its own")
			}
			for _, s := range []browser.Source{p.TLS, p.HTTP2, p.Headers} {
				if s.Ref == "" || (s.Kind != "measured" && s.Kind != "published" && s.Kind != "derived") {
					t.Errorf("bad source %+v", s)
				}
			}

			hints := map[string]string{}
			for _, h := range hdrprofile.ClientHints(preset) {
				hints[h.Name] = h.Value
			}
			chromium := p.Browser == "Chrome" || p.Browser == "Edge"
			if !chromium {
				if len(hints) != 0 {
					t.Errorf("%s sends no Client Hints, profile has %v", p.Browser, hints)
				}
				return
			}
			brand := map[string]string{"Chrome": "Google Chrome", "Edge": "Microsoft Edge"}[p.Browser]
			if ua := hints["sec-ch-ua"]; !strings.Contains(ua, `"`+brand+`";v="`+p.Major()+`"`) ||
				!strings.Contains(ua, `"Chromium";v="`+p.Major()+`"`) {
				t.Errorf("sec-ch-ua %q does not match %s %s", ua, brand, p.Major())
			}
			if got := hints["sec-ch-ua-platform"]; got != `"`+p.Platform+`"` {
				t.Errorf("sec-ch-ua-platform %s, profile platform %s", got, p.Platform)
			}
		})
	}
}

// The management API reports the profile of the preset in use, and none for
// presets that imitate no single browser.
func TestActiveConfigReportsBrowserProfile(t *testing.T) {
	s := newH2TestServer(t, config.HTTP2Config{Enabled: true})
	if bp := s.GetActiveConfig().BrowserProfile; bp == nil || bp.Browser != "Chrome" {
		t.Errorf("chrome: %+v", bp)
	}
	setPreset(t, s, "golang")
	if bp := s.GetActiveConfig().BrowserProfile; bp != nil {
		t.Errorf("golang: want no profile, got %+v", bp)
	}
}
