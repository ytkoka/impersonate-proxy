package hdrprofile

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Client Hints derived from a User-Agent string, so the hints a request
// carries can always describe the User-Agent it carries, whatever set it:
// user_agent "auto", "random" or a fixed string.

// Family is the browser a User-Agent names.
type Family string

const (
	FamilyChrome  Family = "chrome"
	FamilyEdge    Family = "edge"
	FamilyFirefox Family = "firefox"
	FamilySafari  Family = "safari"
	// FamilyChromium is another Chromium-based browser (Opera, Samsung
	// Internet, …) whose brand list this package does not know.
	FamilyChromium Family = "chromium"
	FamilyOther    Family = ""
)

var (
	reChrome  = regexp.MustCompile(`\bChrome/(\d+)\.`)
	reEdge    = regexp.MustCompile(`\bEdg/(\d+)\.`)
	reFirefox = regexp.MustCompile(`\bFirefox/\d+`)
	reSafari  = regexp.MustCompile(`\bVersion/[\d.]+ (?:Mobile/\w+ )?Safari/`)
	// Chromium-based browsers that add their own token after Chrome/….
	reOtherChromium = regexp.MustCompile(`\b(?:OPR|SamsungBrowser|YaBrowser|Vivaldi|UCBrowser)/`)
)

// UAFamily returns the browser ua names. Chrome on iOS (CriOS) and other iOS
// browsers are WebKit, so they count as Safari.
func UAFamily(ua string) Family {
	switch {
	case reFirefox.MatchString(ua):
		return FamilyFirefox
	case reEdge.MatchString(ua):
		return FamilyEdge
	case reChrome.MatchString(ua):
		if reOtherChromium.MatchString(ua) {
			return FamilyChromium
		}
		return FamilyChrome
	case reSafari.MatchString(ua), strings.Contains(ua, "CriOS/"):
		return FamilySafari
	}
	return FamilyOther
}

var reSafariVersion = regexp.MustCompile(`\bVersion/(\d+)`)
var reFirefoxVersion = regexp.MustCompile(`\bFirefox/(\d+)`)

// UAMajor returns the major version of the browser ua names, or "" if it
// names none.
func UAMajor(ua string) string {
	var re *regexp.Regexp
	switch UAFamily(ua) {
	case FamilyChrome, FamilyChromium:
		re = reChrome
	case FamilyEdge:
		re = reEdge
	case FamilyFirefox:
		re = reFirefoxVersion
	case FamilySafari:
		re = reSafariVersion
	default:
		return ""
	}
	if m := re.FindStringSubmatch(ua); m != nil {
		return m[1]
	}
	return ""
}

// ClientHintsForUA returns the low-entropy Client Hints (sec-ch-ua,
// sec-ch-ua-mobile, sec-ch-ua-platform) the browser named by ua sends. ok is
// false when that browser sends no Client Hints (Firefox, Safari, anything
// that isn't a browser) or when they can't be derived from ua (a Chromium
// browser other than Chrome and Edge).
func ClientHintsForUA(ua string) (hints []Header, ok bool) {
	var brand, major string
	switch UAFamily(ua) {
	case FamilyChrome:
		brand, major = "Google Chrome", reChrome.FindStringSubmatch(ua)[1]
	case FamilyEdge:
		brand, major = "Microsoft Edge", reEdge.FindStringSubmatch(ua)[1]
	default:
		return nil, false
	}
	m, err := strconv.Atoi(major)
	if err != nil {
		return nil, false
	}
	mobile := "?0"
	if strings.Contains(ua, " Mobile ") || strings.Contains(ua, " Mobile/") {
		mobile = "?1"
	}
	return []Header{
		{"sec-ch-ua", ChromiumBrandList(brand, m)},
		{"sec-ch-ua-mobile", mobile},
		{"sec-ch-ua-platform", `"` + uaPlatform(ua) + `"`},
	}, true
}

// uaPlatform is the sec-ch-ua-platform value for a Chromium User-Agent.
func uaPlatform(ua string) string {
	switch {
	case strings.Contains(ua, "Windows"):
		return "Windows"
	case strings.Contains(ua, "Android"):
		return "Android"
	case strings.Contains(ua, "CrOS"):
		return "Chrome OS"
	case strings.Contains(ua, "Macintosh"):
		return "macOS"
	case strings.Contains(ua, "Linux"):
		return "Linux"
	}
	return "Unknown"
}

// ChromiumBrandList returns the sec-ch-ua value Chromium sends for brand at
// the given major version. Chromium derives the GREASE brand, its version and
// the order of the three entries from the major version alone (see
// GenerateBrandVersionList in Chromium's
// components/embedder_support/user_agent_utils.cc); the values measured from
// Chrome 131 and 158 are checked in the tests.
func ChromiumBrandList(brand string, major int) string {
	greaseyChars := []string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}
	greasedVersions := []string{"8", "99", "24"}
	orders := [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}

	seed := major
	grease := fmt.Sprintf(`"Not%sA%sBrand";v="%s"`,
		greaseyChars[seed%len(greaseyChars)], greaseyChars[(seed+1)%len(greaseyChars)],
		greasedVersions[seed%len(greasedVersions)])
	chromium := fmt.Sprintf(`"Chromium";v="%d"`, major)
	named := fmt.Sprintf(`"%s";v="%d"`, brand, major)

	order := orders[seed%len(orders)]
	var list [3]string
	list[order[0]] = grease
	list[order[1]] = chromium
	list[order[2]] = named
	return strings.Join(list[:], ", ")
}
