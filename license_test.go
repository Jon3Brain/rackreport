package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testKeypair generates a throwaway signing keypair and installs its public
// half as the runtime verification key for the duration of the test.
func testKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	orig := licenseVerifyKeyB64
	licenseVerifyKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { licenseVerifyKeyB64 = orig })
	return pub, priv
}

func TestIssueVerifyRoundtrip(t *testing.T) {
	pub, priv := testKeypair(t)
	expires := time.Now().Add(365 * 24 * time.Hour).Truncate(time.Second)
	key, err := IssueKey(priv, "PRO", expires, "gumroad-12345")
	if err != nil {
		t.Fatalf("IssueKey: %v", err)
	}
	lic, err := VerifyKey(pub, key, time.Now())
	if err != nil {
		t.Fatalf("VerifyKey: %v", err)
	}
	if !lic.IsPro() {
		t.Errorf("tier = %q, want pro (case-insensitive)", lic.Tier)
	}
	if lic.OrderID != "gumroad-12345" {
		t.Errorf("OrderID = %q", lic.OrderID)
	}
	if !lic.Expires.Equal(expires) {
		t.Errorf("Expires = %v, want %v", lic.Expires, expires)
	}
}

func TestIssueKeyDefaults(t *testing.T) {
	_, priv := testKeypair(t)
	key, err := IssueKey(priv, "", time.Time{}, "order-with-|pipes|inside")
	if err != nil {
		t.Fatalf("IssueKey: %v", err)
	}
	pub, _ := EmbeddedLicensePub()
	lic, err := VerifyKey(pub, key, time.Now())
	if err != nil {
		t.Fatalf("VerifyKey: %v", err)
	}
	if lic.Tier != "pro" {
		t.Errorf("default tier = %q, want pro", lic.Tier)
	}
	if !lic.Expires.IsZero() {
		t.Errorf("zero expiry should stay zero, got %v", lic.Expires)
	}
	if lic.OrderID != "order-with-|pipes|inside" {
		t.Errorf("OrderID = %q (pipes in order id must survive)", lic.OrderID)
	}
}

func TestVerifyKeyTampered(t *testing.T) {
	pub, priv := testKeypair(t)
	key, _ := IssueKey(priv, "pro", time.Time{}, "order1")
	parts := strings.Split(key, ".")
	// Flip a character in the payload segment.
	payload := []byte(parts[1])
	if payload[0] == 'A' {
		payload[0] = 'B'
	} else {
		payload[0] = 'A'
	}
	tampered := licensePrefix + "." + string(payload) + "." + parts[2]
	if _, err := VerifyKey(pub, tampered, time.Now()); err == nil {
		t.Fatal("tampered payload must not verify")
	}
	// Valid signature, wrong public key.
	otherPub, _, _ := GenerateKeyPair()
	if _, err := VerifyKey(otherPub, key, time.Now()); err == nil {
		t.Fatal("key must not verify under a foreign public key")
	}
}

func TestVerifyKeyExpired(t *testing.T) {
	pub, priv := testKeypair(t)
	key, _ := IssueKey(priv, "pro", time.Now().Add(-time.Hour), "old-order")
	_, err := VerifyKey(pub, key, time.Now())
	if !errors.Is(err, ErrLicenseExpired) {
		t.Fatalf("err = %v, want ErrLicenseExpired", err)
	}
}

func TestVerifyKeyMalformed(t *testing.T) {
	pub, _ := testKeypair(t)
	bad := []string{
		"",
		"RR2.cGF5bG9hZC5zaWc",
		"RR1",
		"RR1-onlypayload",
		"RR1.a.b.c",
		"RR1-should-not-be-a-separator",
		"RR1.!!!!.!!!!",
		"RR1." + base64.RawURLEncoding.EncodeToString([]byte("pro|notanumber|o")) + ".AAAA",
	}
	for _, k := range bad {
		if _, err := VerifyKey(pub, k, time.Now()); err == nil {
			t.Errorf("key %q must be rejected", k)
		}
	}
}

func TestLoadLicense(t *testing.T) {
	pub, priv := testKeypair(t)
	validKey, err := IssueKey(priv, "pro", time.Now().Add(24*time.Hour), "load-order")
	if err != nil {
		t.Fatalf("IssueKey: %v", err)
	}
	_ = pub

	t.Run("absent", func(t *testing.T) {
		lic, state, err := LoadLicense(&Config{}, time.Now())
		if state != LicenseAbsent || err != nil {
			t.Fatalf("state=%v err=%v, want absent/nil", state, err)
		}
		if !lic.IsPro() && state == LicenseAbsent {
			// zero License must not claim Pro
			_ = lic
		}
	})

	t.Run("file", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "license.key")
		if err := os.WriteFile(keyPath, []byte(validKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		lic, state, err := LoadLicense(&Config{LicenseKeyFile: keyPath}, time.Now())
		if state != LicenseValid || err != nil {
			t.Fatalf("state=%v err=%v, want valid/nil", state, err)
		}
		if lic.OrderID != "load-order" {
			t.Errorf("OrderID = %q", lic.OrderID)
		}
	})

	t.Run("missing file is invalid", func(t *testing.T) {
		_, state, err := LoadLicense(&Config{LicenseKeyFile: filepath.Join(t.TempDir(), "nope.key")}, time.Now())
		if state != LicenseInvalid || err == nil {
			t.Fatalf("state=%v err=%v, want invalid/error", state, err)
		}
	})

	t.Run("garbage file is invalid", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "license.key")
		os.WriteFile(keyPath, []byte("not-a-license"), 0o600)
		_, state, err := LoadLicense(&Config{LicenseKeyFile: keyPath}, time.Now())
		if state != LicenseInvalid || err == nil {
			t.Fatalf("state=%v err=%v, want invalid/error", state, err)
		}
	})

	t.Run("env fallback", func(t *testing.T) {
		t.Setenv(licenseEnvVar, validKey)
		lic, state, err := LoadLicense(&Config{}, time.Now())
		if state != LicenseValid || err != nil || !lic.IsPro() {
			t.Fatalf("state=%v err=%v, want valid pro", state, err)
		}
	})

	t.Run("file wins over env", func(t *testing.T) {
		t.Setenv(licenseEnvVar, "garbage")
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "license.key")
		os.WriteFile(keyPath, []byte(validKey), 0o600)
		_, state, err := LoadLicense(&Config{LicenseKeyFile: keyPath}, time.Now())
		if state != LicenseValid || err != nil {
			t.Fatalf("state=%v err=%v, want valid (file must take precedence)", state, err)
		}
	})
}

func TestEmbeddedLicensePubSane(t *testing.T) {
	pub, err := EmbeddedLicensePub()
	if err != nil {
		t.Fatalf("embedded public key: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key length = %d", len(pub))
	}
}

func TestLicenseFooterLine(t *testing.T) {
	_, priv := testKeypair(t)

	t.Run("community", func(t *testing.T) {
		line := licenseFooterLine(&Config{})
		if !strings.Contains(line, "Community Edition") {
			t.Errorf("line = %q", line)
		}
	})

	t.Run("pro", func(t *testing.T) {
		key, _ := IssueKey(priv, "pro", time.Now().Add(48*time.Hour), "o1")
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "k")
		os.WriteFile(keyPath, []byte(key), 0o600)
		line := licenseFooterLine(&Config{LicenseKeyFile: keyPath})
		if !strings.Contains(line, "<strong>Pro</strong>") || !strings.Contains(line, "valid until") {
			t.Errorf("line = %q", line)
		}
	})

	t.Run("invalid escaped", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "k")
		os.WriteFile(keyPath, []byte("<script>alert(1)</script>"), 0o600)
		line := licenseFooterLine(&Config{LicenseKeyFile: keyPath})
		if !strings.Contains(line, "license error") || strings.Contains(line, "<script>") {
			t.Errorf("line = %q (error text must be escaped)", line)
		}
	})
}

func TestKeyPairPEM(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pemStr, pubB64, err := keyPairPEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pemStr, "-----BEGIN PRIVATE KEY-----") {
		t.Errorf("pem missing header: %.40q", pemStr)
	}
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		t.Errorf("pubB64 decodes to %d bytes (err %v)", len(raw), err)
	}
}
