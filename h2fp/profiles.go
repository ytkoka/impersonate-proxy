package h2fp

import (
	"fmt"
	"slices"
	"strings"

	"impersonate-proxy/config"
	"impersonate-proxy/hdrprofile"
)

// Per-preset HTTP/2 fingerprints.
//
// Each profile is the HTTP/2 connection setup a real browser sends: the SETTINGS
// frame (values and order), the connection-level WINDOW_UPDATE, optional PRIORITY
// data, and the pseudo-header order. They are reported by tls.peet.ws as an
// "akamai_fingerprint" of the form
//
//	SETTINGS | WINDOW_UPDATE | PRIORITY frames | pseudo-header order
//
// The values are taken from observed browser traffic, not guessed. Each profile
// says whether it was measured here or taken from a published source, and
// which browser version it describes. The versions are the ones package
// browser sets for each preset, so the layers do not contradict each other.
//
// Sources:
//   - [measured] Google Chrome 158.0.8127.108 (macOS), run headless with
//     `--dump-dom https://tls.peet.ws/api/all` on 2026-12-05 (and Chrome
//     156.0.8078.80 on 2026-11-08, with the same values).
//   - [tls-client] github.com/bogdanfinn/tls-client, profiles/
//     internal_browser_profiles.go and contributed_browser_profiles.go (profiles
//     built from captured browser traffic; Chrome_152 in it matches [measured]).
//   - [curl-impersonate] github.com/lexiforest/curl-impersonate, bin/curl_*
//     wrapper scripts (--http2-settings, --http2-window-update,
//     --http2-pseudo-headers-order).
//   - [capture] the same project's tests/signatures/*.yaml: captures of real
//     browsers (Firefox 144 and 155, Safari 26.0 iOS, Safari 27).
var profiles = map[string]config.HTTP2Config{
	// Chrome / Chromium. [measured] Chrome 158 (and 156): SETTINGS 1:65536;2:0;4:6291456;6:262144,
	// WINDOW_UPDATE 15663105, pseudo-headers m,a,s,p, and every HEADERS frame
	// carries priority {depends_on 0, weight 256, exclusive}. [tls-client]
	// Chrome_131 and Chrome_152 give the same SETTINGS/WINDOW_UPDATE/order.
	"chrome": {
		Settings:          []config.H2Setting{{ID: 1, Val: 65536}, {ID: 2, Val: 0}, {ID: 4, Val: 6291456}, {ID: 6, Val: 262144}},
		WindowUpdate:      15663105,
		PseudoHeaderOrder: []string{"method", "authority", "scheme", "path"},
		HeadersPriority:   &config.H2Priority{DependsOn: 0, Weight: 256, Exclusive: true},
	},

	// Firefox 155: 1:65536;2:0;4:131072;5:16384 | 12517377 | 0 | m,p,a,s.
	// [capture] firefox155.yaml and firefox_144.0.0_linux.yaml agree, as do
	// [tls-client] Firefox_133 to _148. Firefox up to about 123 also sent
	// PRIORITY frames (streams 3,5,7,9,11); current versions don't. Not measured
	// here (no Firefox on the build machine), and the sources disagree about a
	// HEADERS priority, so none is sent.
	//
	// The first request goes out on stream 15, not 1: [capture] of Firefox 133,
	// 135 and 144. The 155 signature says stream 1, but it is curl-impersonate's
	// target definition of a fetch() request, not a full capture.
	"firefox": {
		Settings:          []config.H2Setting{{ID: 1, Val: 65536}, {ID: 2, Val: 0}, {ID: 4, Val: 131072}, {ID: 5, Val: 16384}},
		WindowUpdate:      12517377,
		PseudoHeaderOrder: []string{"method", "path", "authority", "scheme"},
		FirstStreamID:     15,
	},

	// Safari 26 on macOS: 2:0;3:100;4:2097152;9:1 | 10420225 | 0 | m,s,a,p.
	// [measured] Safari 26.6.2. Setting 9 is SETTINGS_NO_RFC7540_PRIORITIES;
	// HEADERS frames carry no priority. Safari 18.4 to 27 send the same
	// ([curl-impersonate] curl_safari184, curl_safari260, safari270.yaml).
	// Safari 17 sent 2:0;4:4194304;3:100 | 10485760 | m,s,p,a.
	"safari": {
		Settings:          []config.H2Setting{{ID: 2, Val: 0}, {ID: 3, Val: 100}, {ID: 4, Val: 2097152}, {ID: 9, Val: 1}},
		WindowUpdate:      10420225,
		PseudoHeaderOrder: []string{"method", "scheme", "authority", "path"},
	},

	// Safari 26 on iOS: the same as macOS. [capture] safari_26.0_iOS.yaml.
	// Not measured here (no iOS device or Simulator available).
	"ios": {
		Settings:          []config.H2Setting{{ID: 2, Val: 0}, {ID: 3, Val: 100}, {ID: 4, Val: 2097152}, {ID: 9, Val: 1}},
		WindowUpdate:      10420225,
		PseudoHeaderOrder: []string{"method", "scheme", "authority", "path"},
	},
}

func init() {
	// Edge is Chromium: same network stack, same HTTP/2 connection setup as
	// Chrome (the `edge` TLS preset is Chrome's ClientHello for the same reason).
	profiles["edge"] = profiles["chrome"]
}

// HasProfile reports whether preset has an HTTP/2 profile of its own (rather
// than falling back to Chrome's).
func HasProfile(preset string) bool {
	_, ok := profiles[preset]
	return ok
}

// defaultProfile is used for presets that don't imitate one browser: custom
// (whose ClientHello is user-defined), random and golang.
const defaultProfile = "chrome"

// Resolve returns the HTTP/2 configuration to use for a connection made with
// the given TLS preset. Fields set in user override the preset's profile;
// empty fields follow it. Enabled always comes from user.
func Resolve(preset string, user config.HTTP2Config) config.HTTP2Config {
	base, ok := profiles[preset]
	if !ok {
		base = profiles[defaultProfile]
	}
	out := config.HTTP2Config{
		Enabled:           user.Enabled,
		Settings:          slices.Clone(base.Settings),
		WindowUpdate:      base.WindowUpdate,
		PseudoHeaderOrder: slices.Clone(base.PseudoHeaderOrder),
		Priorities:        slices.Clone(base.Priorities),
		FirstStreamID:     base.FirstStreamID,
		HeaderOrder:       hdrprofile.Order(preset),
	}
	if base.HeadersPriority != nil {
		hp := *base.HeadersPriority
		out.HeadersPriority = &hp
	}
	if len(user.Settings) > 0 {
		out.Settings = user.Settings
	}
	if user.WindowUpdate > 0 {
		out.WindowUpdate = user.WindowUpdate
	}
	if len(user.PseudoHeaderOrder) > 0 {
		out.PseudoHeaderOrder = user.PseudoHeaderOrder
	}
	if len(user.Priorities) > 0 {
		out.Priorities = user.Priorities
	}
	if user.HeadersPriority != nil {
		out.HeadersPriority = user.HeadersPriority
	}
	if user.FirstStreamID > 0 {
		out.FirstStreamID = user.FirstStreamID
	}
	if len(user.HeaderOrder) > 0 {
		out.HeaderOrder = user.HeaderOrder
	}
	return out
}

// Fingerprint renders cfg the way tls.peet.ws reports it ("akamai_fingerprint"):
// SETTINGS|WINDOW_UPDATE|PRIORITY frames|pseudo-header order. PRIORITY frames
// are written stream:exclusive:depends_on:weight.
func Fingerprint(cfg config.HTTP2Config) string {
	settings := make([]string, 0, len(cfg.Settings))
	for _, s := range cfg.Settings {
		settings = append(settings, fmt.Sprintf("%d:%d", s.ID, s.Val))
	}
	prio := "0"
	if len(cfg.Priorities) > 0 {
		ps := make([]string, 0, len(cfg.Priorities))
		for _, p := range cfg.Priorities {
			ex := 0
			if p.Exclusive {
				ex = 1
			}
			ps = append(ps, fmt.Sprintf("%d:%d:%d:%d", p.StreamID, ex, p.DependsOn, p.Weight))
		}
		prio = strings.Join(ps, ",")
	}
	letters := make([]string, 0, len(cfg.PseudoHeaderOrder))
	for _, ph := range cfg.PseudoHeaderOrder {
		switch ph {
		case "method":
			letters = append(letters, "m")
		case "authority":
			letters = append(letters, "a")
		case "scheme":
			letters = append(letters, "s")
		case "path":
			letters = append(letters, "p")
		}
	}
	return fmt.Sprintf("%s|%d|%s|%s", strings.Join(settings, ";"), cfg.WindowUpdate, prio, strings.Join(letters, ","))
}
