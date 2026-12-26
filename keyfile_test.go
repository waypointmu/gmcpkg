package gmcpkg

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	k := must(NewKey())
	locked, open := filepath.Join(dir, "locked.key"), filepath.Join(dir, "open.key")
	if err := k.Save(locked, ""); !errors.Is(err, ErrNoPassphrase) {
		t.Fatal("empty passphrase:", err)
	}
	if _, err := os.Stat(locked); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a refused save left a file")
	}
	if err := k.Save(locked, "throwaway passphrase"); err != nil {
		t.Fatal(err)
	}
	if err := k.SaveUnprotected(open); err != nil {
		t.Fatal(err)
	}
	if err := k.SaveUnprotected(open); !errors.Is(err, fs.ErrExist) {
		t.Fatal("overwrote:", err)
	}
	for path, encrypted := range map[string]bool{locked: true, open: false} {
		info, err := InspectKeyFile(path)
		if err != nil || info.Public != k.Public() || info.ID != k.ID() || info.Encrypted != encrypted {
			t.Fatal(path, info, err)
		}
		if got, err := LoadKey(path, "throwaway passphrase"); err != nil || got.ID() != k.ID() {
			t.Fatal(path, err)
		}
		if !IsSecretKey(must(os.ReadFile(path))) {
			t.Error("not seen as a key:", path)
		}
		if st := must(os.Stat(path)); st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Error("open to others:", path)
		}
	}
	for name, body := range map[string]string{
		"no public": `{"seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`,
		"no secret": `{"public_key":"` + k.Public() + `"}`,
		"mismatch":  `{"public_key":"` + must(NewKey()).Public() + `","seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`,
		"not json":  "hello",
	} {
		p := filepath.Join(dir, "bad")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := InspectKeyFile(p); err == nil {
			t.Error("accepted:", name)
		}
	}
}

func TestSecretKeyNeverPacks(t *testing.T) {
	s := newSolo(t)
	keyPath := filepath.Join(t.TempDir(), "k")
	if err := must(NewKey()).SaveUnprotected(keyPath); err != nil {
		t.Fatal(err)
	}
	body := string(must(os.ReadFile(keyPath)))
	dir := app(t, "dev/waypointmu/vitals")
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "colours.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, o := range []BuildOptions{{}, {NoDefaults: true}} {
		if _, err := PackFolder(dir, s.everyday, s.cert, t0, nil, o); err == nil || !strings.Contains(err.Error(), "data/colours.json") {
			t.Fatal("packed a key:", err)
		}
		if _, err := Build(dir, o); err == nil {
			t.Fatal("built a key")
		}
		r, err := CheckSource(dir, o)
		if err != nil || len(r.Errors) != 1 || r.Errors[0].Field != "data/colours.json" || r.Errors[0].Message != SecretKeyMessage {
			t.Fatal(r.Errors, err)
		}
	}
	// What does not ship is no concern.
	if _, err := PackFolder(dir, s.everyday, s.cert, t0, nil, BuildOptions{Ignore: []string{"/data/"}}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckCertificate(t *testing.T) {
	s := newSolo(t)
	public, id, at := s.everyday.Public(), "dev/waypointmu/vitals", t0.Add(time.Hour)
	if err := CheckCertificate(s.chain, nil, s.cert, public, id, at); err != nil {
		t.Fatal(err)
	}
	altered := Object{}
	for k, v := range s.cert {
		altered[k] = v
	}
	altered["valid_until"] = "2027-12-31T00:00:00Z"
	revs := Revocations{}
	if err := revs.Add(s.chain, must(Revoke(s.rootKey, s.everyday.ID(), "compromised", at, false))); err != nil {
		t.Fatal(err)
	}
	other := newSolo(t)
	for want, got := range map[CertificateReason]error{
		CertNoRoot:       CheckCertificate(nil, nil, s.cert, public, id, at),
		CertBadSignature: CheckCertificate(s.chain, nil, altered, public, id, at),
		CertWrongKey:     CheckCertificate(s.chain, nil, s.cert, other.everyday.Public(), id, at),
		CertNamespace:    CheckCertificate(s.chain, nil, s.cert, public, "dev/elsewhere/vitals", at),
		CertExpired:      CheckCertificate(s.chain, nil, s.cert, public, id, t0.AddDate(1, 0, 1)),
		CertNotYetValid:  CheckCertificate(s.chain, nil, s.cert, public, id, t0.Add(-time.Hour)),
		CertRevoked:      CheckCertificate(s.chain, revs, s.cert, public, id, at),
	} {
		var ce *CertificateError
		if !errors.As(got, &ce) || ce.Reason != want {
			t.Errorf("%s: got %v", want, got)
		}
	}
	var ce *CertificateError
	if err := CheckCertificate(other.chain, nil, s.cert, public, id, at); !errors.As(err, &ce) || ce.Reason != CertBadSignature {
		t.Error("another root:", err)
	}
}
