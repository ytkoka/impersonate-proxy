package mitm

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCertForHostRenewsNearExpiry(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	ca.now = func() time.Time { return now }

	first, err := ca.CertForHost("tls.peet.ws")
	if err != nil {
		t.Fatal(err)
	}
	if first.Leaf == nil {
		t.Fatal("generated cert has no parsed Leaf")
	}
	if want := now.Add(leafValidity); !first.Leaf.NotAfter.Equal(want) {
		t.Fatalf("NotAfter = %v, want %v", first.Leaf.NotAfter, want)
	}

	// Well within validity: the cached cert is reused.
	now = now.Add(leafValidity - leafRenewBefore - time.Minute)
	second, err := ca.CertForHost("tls.peet.ws")
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatal("fresh cached cert was not reused")
	}

	// Within leafRenewBefore of expiry: a new cert is issued.
	now = now.Add(2 * time.Minute)
	third, err := ca.CertForHost("tls.peet.ws")
	if err != nil {
		t.Fatal(err)
	}
	if third == first {
		t.Fatal("near-expiry cached cert was reused")
	}
	if !third.Leaf.NotAfter.After(now.Add(leafRenewBefore)) {
		t.Fatalf("renewed cert NotAfter = %v, still near expiry at %v", third.Leaf.NotAfter, now)
	}

	// Already expired: a new cert is issued.
	now = third.Leaf.NotAfter.Add(time.Hour)
	fourth, err := ca.CertForHost("tls.peet.ws")
	if err != nil {
		t.Fatal(err)
	}
	if fourth == third {
		t.Fatal("expired cached cert was reused")
	}
}
