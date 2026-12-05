package fp

import (
	"bytes"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestEncodeRelativeOID(t *testing.T) {
	for in, want := range map[string][]byte{
		"44947.2.1":      {0x82, 0xdf, 0x13, 0x02, 0x01},
		"11129.9.15":     {0xd6, 0x79, 0x09, 0x0f},
		"52580.200109.1": {0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01},
	} {
		got, err := encodeRelativeOID(in)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: got % x (%v), want % x", in, got, err, want)
		}
	}
	if _, err := encodeRelativeOID("1.x"); err == nil {
		t.Error("want an error for a non-numeric arc")
	}
}

func TestTrustAnchorsBody(t *testing.T) {
	b := trustAnchorsBody
	if n := int(b[0])<<8 | int(b[1]); n != len(b)-2 {
		t.Fatalf("list length %d, body has %d", n, len(b)-2)
	}
	count := 0
	for i := 2; i < len(b); i += 1 + int(b[i]) {
		count++
	}
	if count != len(chromeTrustAnchorIDs) {
		t.Errorf("decoded %d IDs, want %d", count, len(chromeTrustAnchorIDs))
	}
}

// chromeSpec must add Chrome 158's two changes to uTLS's Chrome 133 spec and
// keep a GREASE extension first and last.
func TestChromeSpec(t *testing.T) {
	spec, err := chromeSpec()
	if err != nil {
		t.Fatal(err)
	}
	exts := spec.Extensions
	if _, ok := exts[0].(*utls.UtlsGREASEExtension); !ok {
		t.Errorf("first extension is %T, want GREASE", exts[0])
	}
	if _, ok := exts[len(exts)-1].(*utls.UtlsGREASEExtension); !ok {
		t.Errorf("last extension is %T, want GREASE", exts[len(exts)-1])
	}
	var ta *utls.GenericExtension
	var sa *utls.SignatureAlgorithmsExtension
	for _, e := range exts {
		switch e := e.(type) {
		case *utls.GenericExtension:
			if e.Id == extTrustAnchors {
				ta = e
			}
		case *utls.SignatureAlgorithmsExtension:
			sa = e
		}
	}
	if ta == nil || !bytes.Equal(ta.Data, trustAnchorsBody) {
		t.Error("trust_anchors extension missing or wrong")
	}
	if sa == nil {
		t.Fatal("signature_algorithms missing")
	}
	algs := sa.SupportedSignatureAlgorithms
	if g := uint16(algs[0]); g&0x0f0f != 0x0a0a || g>>8 != g&0xff {
		t.Errorf("first signature algorithm %#04x is not GREASE", g)
	}
	if len(algs) != 1+len(chromeSigAlgs) || algs[1] != 0x0904 {
		t.Errorf("signature algorithms %v", algs)
	}
	// uTLS's own spec must be left alone (a fresh one per call).
	base, _ := utls.UTLSIdToSpec(utls.HelloChrome_133)
	for _, e := range base.Extensions {
		if s, ok := e.(*utls.SignatureAlgorithmsExtension); ok && len(s.SupportedSignatureAlgorithms) != 8 {
			t.Errorf("uTLS Chrome 133 spec was modified: %v", s.SupportedSignatureAlgorithms)
		}
	}
}

func TestRandomGREASE(t *testing.T) {
	for range 64 {
		g := randomGREASE()
		if g&0x0f0f != 0x0a0a || g>>8 != g&0xff {
			t.Fatalf("%#04x is not a GREASE value", g)
		}
	}
}
