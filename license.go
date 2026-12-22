package main

// Offline-signed license keys for RackReport Pro (P3 foundation).
//
// Design: a license key is an ed25519 signature over a small payload, so
// verification needs only the public key — no network, no Gumroad API, no
// database. The signing private key lives OUTSIDE this repository (operator
// secrets); losing it means new keys can't be issued, leaking it means anyone
// can mint keys. Rotate with `rackreport keygen` + re-embed the public key.
//
// Key format:  RR1.<base64url(payload)>.<base64url(signature)>
// (dot separator: base64url's alphabet includes '-' and '_', which would make
// a dash separator ambiguous). Payload: <tier>|<expires-unix>|<order-id> —
// order id is free text and may itself contain '|', e.g. a Gumroad receipt id.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	licensePrefix  = "RR1"
	licenseEnvVar  = "RACKREPORT_LICENSE_KEY"
	licenseTierPro = "pro"
)

// embeddedLicensePubB64 is the std-base64 ed25519 PUBLIC key compiled into
// this binary; only it can ever verify a key. The matching private key is
// held outside the repo (D:/IncomeEngine/secrets/) and is required to issue
// new licenses. Generated 2026-12-19 with `rackreport keygen`.
const embeddedLicensePubB64 = "22vVrUK34rh8lIh9OcdpI3P2qWlIngES0DFNeNlhddE="

// licenseVerifyKeyB64 is the verification key actually used at runtime.
// Initialized from the embedded constant; tests override it to inject a
// throwaway keypair (the production private key never lives in this repo).
var licenseVerifyKeyB64 = embeddedLicensePubB64

// ErrLicenseExpired is returned when a signature verifies but the license is
// past its expiry.
var ErrLicenseExpired = errors.New("license expired")

// License is a verified RackReport license.
type License struct {
	Tier    string    // "pro" (future tiers possible)
	OrderID string    // purchase/order reference (free text)
	Expires time.Time // zero = never expires
}

// IsPro reports whether the license unlocks Pro features.
func (l License) IsPro() bool { return strings.EqualFold(l.Tier, licenseTierPro) }

// LicenseState distinguishes "no license configured" (normal for open-core
// users) from "license configured but broken" (needs attention).
type LicenseState int

const (
	LicenseAbsent  LicenseState = iota // nothing configured — Community Edition
	LicenseValid                       // verified and (if set) unexpired
	LicenseInvalid                     // present but malformed/expired/forged
)

// GenerateKeyPair returns a fresh ed25519 signing keypair. Used by the
// operator (`rackreport keygen`) and by tests.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate keypair: %w", err)
	}
	return pub, priv, nil
}

// IssueKey signs a license key with priv. tier is normalized to lowercase
// (empty defaults to "pro"); a zero expires means "never expires"; orderID
// is stored verbatim.
func IssueKey(priv ed25519.PrivateKey, tier string, expires time.Time, orderID string) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid signing key")
	}
	tier = strings.ToLower(strings.TrimSpace(tier))
	if tier == "" {
		tier = licenseTierPro
	}
	expUnix := int64(0) // 0 = never expires (time.Time{} .Unix() is a huge negative)
	if !expires.IsZero() {
		expUnix = expires.Unix()
	}
	payload := fmt.Sprintf("%s|%d|%s", tier, expUnix, orderID)
	sig := ed25519.Sign(priv, []byte(payload))
	return licensePrefix + "." +
		base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyKey checks format, signature and expiry of a key string against pub.
// now is injectable for tests; pass time.Now() in production.
func VerifyKey(pub ed25519.PublicKey, key string, now time.Time) (License, error) {
	if len(pub) != ed25519.PublicKeySize {
		return License{}, errors.New("invalid verification key")
	}
	key = strings.TrimSpace(key)
	parts := strings.Split(key, ".")
	if len(parts) != 3 || parts[0] != licensePrefix {
		return License{}, fmt.Errorf("malformed license key (want %s.<payload>.<signature>)", licensePrefix)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return License{}, errors.New("malformed license key (bad payload encoding)")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return License{}, errors.New("malformed license key (bad signature encoding)")
	}
	if !ed25519.Verify(pub, payload, sig) {
		return License{}, errors.New("license key signature does not verify (forged or wrong edition)")
	}
	fields := strings.SplitN(string(payload), "|", 3)
	if len(fields) != 3 {
		return License{}, errors.New("malformed license payload")
	}
	unix, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || unix < 0 {
		return License{}, errors.New("malformed license payload (bad expiry)")
	}
	var expires time.Time
	if unix > 0 {
		expires = time.Unix(unix, 0)
		if now.After(expires) {
			return License{}, fmt.Errorf("%w (on %s)", ErrLicenseExpired, expires.Format("2006-01-02"))
		}
	}
	return License{Tier: fields[0], OrderID: fields[2], Expires: expires}, nil
}

// EmbeddedLicensePub decodes the public key compiled into this binary.
func EmbeddedLicensePub() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(licenseVerifyKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("embedded license public key is corrupt")
	}
	return ed25519.PublicKey(raw), nil
}

// LoadLicense resolves the configured license key (license_key_file in the
// YAML config, else the RACKREPORT_LICENSE_KEY env var) and verifies it
// against the embedded public key. Returns (license, state, error):
//   - state=LicenseAbsent,  err=nil  → no key configured (Community Edition)
//   - state=LicenseValid,   err=nil  → verified
//   - state=LicenseInvalid, err!=nil → configured but broken; err explains
//
// A missing/unreadable license file or an unverifiable key is LicenseInvalid:
// silently ignoring a configured license would hide typos and expired keys.
func LoadLicense(cfg *Config, now time.Time) (License, LicenseState, error) {
	key := ""
	if cfg != nil && cfg.LicenseKeyFile != "" {
		raw, err := os.ReadFile(cfg.LicenseKeyFile)
		if err != nil {
			return License{}, LicenseInvalid, fmt.Errorf("read license key file: %w", err)
		}
		key = strings.TrimSpace(string(raw))
	} else if env := strings.TrimSpace(os.Getenv(licenseEnvVar)); env != "" {
		key = env
	}
	if key == "" {
		return License{}, LicenseAbsent, nil
	}
	pub, err := EmbeddedLicensePub()
	if err != nil {
		return License{}, LicenseInvalid, err
	}
	lic, err := VerifyKey(pub, key, now)
	if err != nil {
		return License{}, LicenseInvalid, err
	}
	return lic, LicenseValid, nil
}

// licenseFooterLine renders the edition line shown in the HTML digest footer.
func licenseFooterLine(cfg *Config) string {
	lic, state, err := LoadLicense(cfg, time.Now())
	const suffix = " &middot; single-file digest (no JS, inline CSS)"
	// The footer carries the build version (version.go): every digest a buyer
	// receives says which build produced it — support answers without asking.
	head := "rackreport " + version + " &middot; "
	switch state {
	case LicenseValid:
		switch {
		case lic.IsPro() && lic.Expires.IsZero():
			return head + "<strong>Pro</strong>" + suffix
		case lic.IsPro():
			return fmt.Sprintf("%s<strong>Pro</strong> (valid until %s)%s",
				head, lic.Expires.Format("2006-01-02"), suffix)
		default:
			return fmt.Sprintf("%slicensed (%s)%s", head, lic.Tier, suffix)
		}
	case LicenseInvalid:
		return fmt.Sprintf("%s<strong>license error:</strong> %s%s",
			head, htmltemplate.HTMLEscapeString(err.Error()), suffix)
	default:
		return head + "Community Edition" + suffix
	}
}

// keyPairPEM renders priv as a PKCS#8 PEM block (for secure offline storage)
// and returns the matching public key as std-base64 (for embedding).
func keyPairPEM(priv ed25519.PrivateKey) (pemStr, pubB64 string, err error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	pub := priv.Public().(ed25519.PublicKey)
	return string(pemBytes), base64.StdEncoding.EncodeToString(pub), nil
}
