package hdrprofile

import "testing"

// The algorithm must reproduce what the real browsers sent.
func TestChromiumBrandListMatchesMeasured(t *testing.T) {
	for _, tc := range []struct {
		brand string
		major int
		want  string
	}{
		// Measured: Chrome 158.0.8127.108, 2026-12-05.
		{"Google Chrome", 158, `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`},
		// Captured: curl-impersonate chrome_131.0.6778.86.yaml.
		{"Google Chrome", 131, `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`},
	} {
		if got := ChromiumBrandList(tc.brand, tc.major); got != tc.want {
			t.Errorf("%s %d:\n got  %s\n want %s", tc.brand, tc.major, got, tc.want)
		}
	}
}

// The chrome and edge profiles carry the hints their User-Agents imply.
func TestProfileHintsMatchDerivation(t *testing.T) {
	for preset, ua := range map[string]string{
		"chrome": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		"edge":   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0",
	} {
		derived, ok := ClientHintsForUA(ua)
		if !ok {
			t.Fatalf("%s: no hints derived", preset)
		}
		profile := ClientHints(preset)
		if len(profile) != len(derived) {
			t.Fatalf("%s: profile %v, derived %v", preset, profile, derived)
		}
		for i := range derived {
			if derived[i] != profile[i] {
				t.Errorf("%s: profile %v, derived from UA %v", preset, profile[i], derived[i])
			}
		}
	}
}

func TestClientHintsForUA(t *testing.T) {
	for _, tc := range []struct {
		ua                    string
		family                Family
		ok                    bool
		ua0, mobile, platform string
	}{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
			FamilyChrome, true, `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`, "?0", `"Windows"`},
		{"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
			FamilyChrome, true, `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`, "?1", `"Android"`},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
			FamilyChrome, true, ChromiumBrandList("Google Chrome", 157), "?0", `"Linux"`},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0",
			FamilyEdge, true, `"Chromium";v="158", "Not.A/Brand";v="24", "Microsoft Edge";v="158"`, "?0", `"macOS"`},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 OPR/120.0.0.0",
			FamilyChromium, false, "", "", ""},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:155.0) Gecko/20100101 Firefox/155.0", FamilyFirefox, false, "", "", ""},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6.2 Safari/605.1.15", FamilySafari, false, "", "", ""},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1", FamilySafari, false, "", "", ""},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/158.0.0.0 Mobile/15E148 Safari/604.1", FamilySafari, false, "", "", ""},
		{"curl/8.7.1", FamilyOther, false, "", "", ""},
	} {
		if got := UAFamily(tc.ua); got != tc.family {
			t.Errorf("UAFamily(%q) = %q, want %q", tc.ua, got, tc.family)
		}
		hints, ok := ClientHintsForUA(tc.ua)
		if ok != tc.ok {
			t.Errorf("ClientHintsForUA(%q) ok = %v", tc.ua, ok)
			continue
		}
		if !ok {
			continue
		}
		want := []Header{{"sec-ch-ua", tc.ua0}, {"sec-ch-ua-mobile", tc.mobile}, {"sec-ch-ua-platform", tc.platform}}
		for i := range want {
			if hints[i] != want[i] {
				t.Errorf("%q: %v, want %v", tc.ua, hints[i], want[i])
			}
		}
	}
}
