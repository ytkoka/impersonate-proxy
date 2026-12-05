package config

import (
	"os"

	"gopkg.in/yaml.v3"

	"impersonate-proxy/browser"
)

type Config struct {
	Listen     string         `yaml:"listen"`
	MgmtListen string         `yaml:"mgmt_listen"`
	CACert     string         `yaml:"ca_cert"`
	CAKey      string         `yaml:"ca_key"`
	TLS        TLSConfig      `yaml:"tls"`
	HTTP       HTTPConfig     `yaml:"http"`
	HTTP2      HTTP2Config    `yaml:"http2"`
	Upstream   UpstreamConfig `yaml:"upstream"`
	Filter     FilterConfig   `yaml:"filter"`

	// FetchAllowHosts restricts which hosts the MCP server's fetch_url tool may
	// reach: each entry allows that host and its subdomains; empty allows all
	// (private/loopback destinations are always refused by the MCP server).
	// It is read-only at runtime — shown by the management API but deliberately
	// absent from ConfigPatch, so it can only be changed in config.yaml or with
	// the -fetch-allow-hosts startup flag.
	FetchAllowHosts []string `yaml:"fetch_allow_hosts"`
}

// FilterConfig limits impersonation to some target hosts. Hosts that are not
// impersonated are tunnelled through untouched (HTTPS) or forwarded without
// header rewriting (plain HTTP). Host patterns are validated by package filter.
type FilterConfig struct {
	Mode  string   `yaml:"mode"`  // "off" (default) | "include" | "exclude"
	Hosts []string `yaml:"hosts"` // "example.com" (exact) or "*.example.com" (subdomains only)
}

// ActiveConfig holds the subset of Config that can be changed at runtime via the management API.
type ActiveConfig struct {
	TLSPreset   string      `json:"tls_preset"`
	CustomHello CustomHello `json:"custom_hello"`
	ClientIP    string      `json:"client_ip"`
	UserAgent   string      `json:"user_agent"`
	Listen      string      `json:"listen"`

	UpstreamEnabled           bool     `json:"upstream_enabled"`
	UpstreamSelect            string   `json:"upstream_select"`
	UpstreamProxies           []string `json:"upstream_proxies"` // names only — never URLs/credentials
	UpstreamSuppressIPHeaders bool     `json:"upstream_suppress_ip_headers"`

	FilterMode  string   `json:"filter_mode"`
	FilterHosts []string `json:"filter_hosts"`

	// FetchAllowHosts is informational: it is not part of ConfigPatch.
	FetchAllowHosts []string `json:"fetch_allow_hosts"`

	// HTTP2Fingerprint is the HTTP/2 fingerprint now in effect, in the
	// SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-headers form tls.peet.ws reports as
	// akamai_fingerprint. It follows the TLS preset unless config.yaml pins
	// http2 values. Read-only.
	HTTP2Fingerprint string `json:"http2_fingerprint"`

	// BrowserProfile is the browser the TLS preset imitates in every layer
	// (TLS, HTTP/2, headers, User-Agent): its version, platform, auto
	// User-Agent and the source of each layer. Nil for presets that imitate
	// no single browser (custom, random, golang). Read-only.
	BrowserProfile *browser.Profile `json:"browser_profile"`
}

// ConfigPatch is a partial update to the runtime-mutable settings, as decoded
// from a POST /api/config body. A nil field means "leave this setting
// unchanged" — this is why every field is a pointer rather than a plain
// value: JSON can't otherwise distinguish "field omitted" from "field sent
// as its zero value" (false / "" / etc.).
type ConfigPatch struct {
	TLSPreset   *string      `json:"tls_preset"`
	CustomHello *CustomHello `json:"custom_hello"`
	ClientIP    *string      `json:"client_ip"`
	UserAgent   *string      `json:"user_agent"`

	UpstreamEnabled *bool   `json:"upstream_enabled"`
	UpstreamSelect  *string `json:"upstream_select"`

	FilterMode  *string   `json:"filter_mode"`
	FilterHosts *[]string `json:"filter_hosts"`
}

// UpstreamProxy is one named upstream proxy entry.
type UpstreamProxy struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"` // e.g. socks5://user:pass@host:port or http://user:pass@host:port
}

// UpstreamConfig controls routing outbound (proxy → target) connections
// through an upstream SOCKS5 or HTTP CONNECT proxy instead of dialing
// directly. Only tunnel-capable schemes are supported so the uTLS
// ClientHello and HTTP/2 framing pass through unmodified — see upstream/.
type UpstreamConfig struct {
	Enabled                     bool            `yaml:"enabled"`
	Proxies                     []UpstreamProxy `yaml:"proxies"`
	Select                      string          `yaml:"select"` // proxy name | "rotate" | "random" | "" (first proxy)
	DialTimeoutMS               int             `yaml:"dial_timeout_ms"`
	SuppressIPHeadersWhenActive bool            `yaml:"suppress_ip_headers_when_active"`
}

type TLSConfig struct {
	Preset      string      `yaml:"preset"`
	CustomHello CustomHello `yaml:"custom_hello"`
}

// CustomHello defines the raw TLS ClientHello parameters used when preset is "custom".
// Specify these fields to target a specific JA3 / JA4 fingerprint.
type CustomHello struct {
	// CipherSuites is the ordered list of cipher suite IDs (hex or decimal).
	// Use 0x0a0a as a GREASE placeholder; uTLS randomises it per connection.
	CipherSuites []uint16 `yaml:"cipher_suites" json:"cipher_suites"`

	// Curves is the supported_groups list: X25519 | X25519Kyber768 | P256 | P384 | P521
	Curves []string `yaml:"curves" json:"curves"`

	// Versions is the supported TLS versions: "1.2" | "1.3"
	Versions []string `yaml:"versions" json:"versions"`

	// Extensions is the ordered list of extension type IDs.
	// The order directly controls the extensions component of JA3.
	// Values with the 0xXAXA pattern are treated as GREASE extensions.
	Extensions []uint16 `yaml:"extensions" json:"extensions"`
}

type HTTPConfig struct {
	UserAgent     string            `yaml:"user_agent"`
	ClientIP      string            `yaml:"client_ip"`
	HeaderOrder   []string          `yaml:"header_order"`
	AddHeaders    map[string]string `yaml:"add_headers"`
	RemoveHeaders []string          `yaml:"remove_headers"`
}

// HTTP2Config describes the HTTP/2 connection fingerprint. Every field except
// Enabled is an optional override: left empty, it follows the TLS preset (see
// package h2fp), so switching the preset also switches the HTTP/2 fingerprint.
// Set a field to pin it for every preset.
type HTTP2Config struct {
	Enabled           bool        `yaml:"enabled"`
	Settings          []H2Setting `yaml:"settings"`
	WindowUpdate      uint32      `yaml:"window_update"`
	PseudoHeaderOrder []string    `yaml:"pseudo_header_order"`

	// Priorities are standalone PRIORITY frames sent right after the connection
	// preface (Firefox did this up to about version 123; current browsers don't).
	Priorities []H2Priority `yaml:"priorities"`

	// HeadersPriority is the priority carried in each request's HEADERS frame.
	// nil sends none.
	HeadersPriority *H2Priority `yaml:"headers_priority"`

	// FirstStreamID is the ID of the first request stream (odd; 0 means 1).
	// Firefox starts at 15, the other browsers at 1.
	FirstStreamID uint32 `yaml:"first_stream_id"`

	// HeaderOrder is the order of regular request headers over HTTP/2 (names,
	// any case). Empty follows the preset's browser; http.header_order applies
	// to HTTP/1.1 only.
	HeaderOrder []string `yaml:"header_order"`
}

// H2Priority is HTTP/2 stream priority information.
type H2Priority struct {
	StreamID  uint32 `yaml:"stream_id"`  // PRIORITY frames only; ignored for headers_priority
	DependsOn uint32 `yaml:"depends_on"` // stream this one depends on (0 = root)
	Weight    uint16 `yaml:"weight"`     // 1-256, as reported by tls.peet.ws (the wire value is weight-1)
	Exclusive bool   `yaml:"exclusive"`
}

// H2Setting is one entry in the HTTP/2 SETTINGS frame.
// ID follows RFC 7540 §11.3 (1=HEADER_TABLE_SIZE, 2=ENABLE_PUSH,
// 3=MAX_CONCURRENT_STREAMS, 4=INITIAL_WINDOW_SIZE, 5=MAX_FRAME_SIZE,
// 6=MAX_HEADER_LIST_SIZE).
type H2Setting struct {
	ID  uint16 `yaml:"id"`
	Val uint32 `yaml:"val"`
}

func Load(path string) (*Config, error) {
	cfg := defaults()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, err
	}
	return cfg, yaml.Unmarshal(data, cfg)
}

func defaults() *Config {
	return &Config{
		Listen:     "127.0.0.1:8080",
		MgmtListen: "127.0.0.1:8081",
		CACert:     "ca.crt",
		CAKey:      "ca.key",
		TLS:        TLSConfig{Preset: "chrome"},
		Upstream: UpstreamConfig{
			Enabled:                     false,
			DialTimeoutMS:               15000,
			SuppressIPHeadersWhenActive: true,
		},
		// SETTINGS, WINDOW_UPDATE and pseudo-header order come from the TLS
		// preset's profile in package h2fp unless config.yaml overrides them.
		HTTP2: HTTP2Config{Enabled: true},
	}
}
