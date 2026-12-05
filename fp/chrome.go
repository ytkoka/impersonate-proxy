package fp

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// Chrome 158's TLS ClientHello.
//
// Measured from Google Chrome 158.0.8127.108 (macOS), run headless with
// `--dump-dom https://tls.peet.ws/api/all` on 2026-12-05:
//
//	JA4 t13d1517h2_8daaf6152771_cb7bf5808d99
//
// uTLS v1.8.2 stops at Chrome 133 (JA4 t13d1516h2_8daaf6152771_d8a2da3f94cd).
// Chrome 158 sends the same cipher suites, groups, key shares and extensions,
// plus two changes this spec adds to uTLS's Chrome 133 spec:
//
//   - signature_algorithms starts with a GREASE value and the ML-DSA schemes
//     0x0904, 0x0905, 0x0906 (ML-DSA-44/65/87);
//   - a trust_anchors extension (0xca34, draft-ietf-tls-trust-anchor-ids)
//     listing the trust anchor IDs below.
//
// When this is updated, update the User-Agent (package rewrite), the Client
// Hints and headers (package hdrprofile) and the HTTP/2 profile (package h2fp)
// to the same version.

const extTrustAnchors uint16 = 0xca34

// chromeTrustAnchorIDs are the trust anchor IDs (relative OIDs) Chrome 158
// sent, in its order. They come from Chrome's root store, which Chrome updates
// apart from the browser version.
var chromeTrustAnchorIDs = []string{
	"44947.2.1", "44947.2.6", "44947.2.13", "44947.2.14", "44947.2.15",
	"44947.2.18", "44947.2.19", "44947.2.20",
	"52580.200109.1.7", "52580.200109.1.8", "52580.200109.1.9",
	"52580.200109.1.10", "52580.200109.1.11", "52580.200109.1.12",
	"52580.200109.1.13", "52580.200109.1.18", "52580.200109.1.19",
	"11129.9.1", "11129.9.4", "11129.9.5", "11129.9.6", "11129.9.7",
	"11129.9.8", "11129.9.10", "11129.9.11", "11129.9.12", "11129.9.13",
	"11129.9.15",
}

// trustAnchorsBody is the trust_anchors extension body, built once.
var trustAnchorsBody = mustEncodeTrustAnchors(chromeTrustAnchorIDs)

// chromeSigAlgs is Chrome 158's signature_algorithms after the GREASE value.
var chromeSigAlgs = []utls.SignatureScheme{
	0x0904, 0x0905, 0x0906, // ML-DSA-44, ML-DSA-65, ML-DSA-87
	utls.ECDSAWithP256AndSHA256,
	utls.PSSWithSHA256,
	utls.PKCS1WithSHA256,
	utls.ECDSAWithP384AndSHA384,
	utls.PSSWithSHA384,
	utls.PKCS1WithSHA384,
	utls.PSSWithSHA512,
	utls.PKCS1WithSHA512,
}

// chromeSpec returns a fresh Chrome 158 ClientHelloSpec. Call it once per
// connection: like Chrome, every call shuffles the extension order and picks
// a new GREASE signature algorithm (uTLS fills the other GREASE values).
func chromeSpec() (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return nil, err
	}
	found := false
	for _, ext := range spec.Extensions {
		if sa, ok := ext.(*utls.SignatureAlgorithmsExtension); ok {
			sa.SupportedSignatureAlgorithms = append(
				[]utls.SignatureScheme{utls.SignatureScheme(randomGREASE())}, chromeSigAlgs...)
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("uTLS Chrome 133 spec has no signature_algorithms extension")
	}
	// The trailing GREASE extension stays last; ShuffleChromeTLSExtensions
	// keeps GREASE in place and shuffles the rest.
	exts := spec.Extensions
	last := len(exts) - 1
	withTA := make([]utls.TLSExtension, 0, len(exts)+1)
	withTA = append(withTA, exts[:last]...)
	withTA = append(withTA, &utls.GenericExtension{Id: extTrustAnchors, Data: trustAnchorsBody})
	withTA = append(withTA, exts[last])
	spec.Extensions = utls.ShuffleChromeTLSExtensions(withTA)
	return &spec, nil
}

// randomGREASE returns one of the 16 GREASE values 0x0a0a, 0x1a1a, … 0xfafa.
func randomGREASE() uint16 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	v := uint16(b[0]&0xf0) | 0x0a
	return v<<8 | v
}

// encodeTrustAnchors encodes a TrustAnchorIDList:
//
//	opaque TrustAnchorID<1..2^8-1>;   // a relative OID, BER-encoded
//	TrustAnchorID trust_anchors<0..2^16-1>;
func encodeTrustAnchors(ids []string) ([]byte, error) {
	var list []byte
	for _, id := range ids {
		oid, err := encodeRelativeOID(id)
		if err != nil {
			return nil, fmt.Errorf("trust anchor ID %q: %w", id, err)
		}
		if len(oid) == 0 || len(oid) > 255 {
			return nil, fmt.Errorf("trust anchor ID %q: bad length %d", id, len(oid))
		}
		list = append(list, byte(len(oid)))
		list = append(list, oid...)
	}
	if len(list) > 0xffff {
		return nil, fmt.Errorf("trust anchor list too long")
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...), nil
}

func mustEncodeTrustAnchors(ids []string) []byte {
	body, err := encodeTrustAnchors(ids)
	if err != nil {
		panic(err)
	}
	return body
}

// encodeRelativeOID encodes "a.b.c" as a BER relative OID: each arc in base
// 128, high bit set on every byte but the last of an arc.
func encodeRelativeOID(s string) ([]byte, error) {
	var out []byte
	for _, part := range strings.Split(s, ".") {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, err
		}
		var arc []byte
		arc = append(arc, byte(n&0x7f))
		for n >>= 7; n > 0; n >>= 7 {
			arc = append([]byte{byte(n&0x7f) | 0x80}, arc...)
		}
		out = append(out, arc...)
	}
	return out, nil
}
