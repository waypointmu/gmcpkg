package gmcpkg

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Key is a private signing key.
type Key struct {
	priv ed25519.PrivateKey
	// unprotected: read from a file with no password, so it signs only what a delegate signs.
	unprotected bool
}

// NewKey makes a random key.
func NewKey() (Key, error) {
	_, p, err := ed25519.GenerateKey(rand.Reader)
	return Key{priv: p}, err
}

// Public is the "ed25519:<base64>" form (document 12, section 1).
func (k Key) Public() string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(k.priv.Public().(ed25519.PublicKey))
}

// ID is the key id, which is also the fingerprint shown to people.
func (k Key) ID() string { return Hash(k.priv.Public().(ed25519.PublicKey)) }

// ParsePublic reads a public key and returns it with its id.
func ParsePublic(s string) (ed25519.PublicKey, string, error) {
	b64, ok := strings.CutPrefix(s, "ed25519:")
	if !ok {
		return nil, "", errors.New("unknown key scheme")
	}
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, "", errors.New("bad ed25519 public key")
	}
	return b, Hash(b), nil
}

type keyFile struct {
	Public     string `json:"public_key"`
	Seed       []byte `json:"seed,omitempty"`
	Salt       []byte `json:"salt,omitempty"`
	Nonce      []byte `json:"nonce,omitempty"`
	Sealed     []byte `json:"sealed_seed,omitempty"`
	Iterations int    `json:"iterations,omitempty"`
}

func sealer(passphrase string, salt []byte, iter int) (cipher.AEAD, error) {
	k, err := pbkdf2.Key(sha256.New, passphrase, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ErrNoPassphrase is Save's answer to an empty passphrase.
var ErrNoPassphrase = errors.New("an empty passphrase would store the key unencrypted; use SaveUnprotected if that is meant")

// Save writes the key file, encrypted with the passphrase, with owner-only access. It never
// overwrites. An empty passphrase is refused with ErrNoPassphrase.
func (k Key) Save(path, passphrase string) error {
	if passphrase == "" {
		return ErrNoPassphrase
	}
	f := keyFile{Public: k.Public(), Salt: make([]byte, 16), Nonce: make([]byte, 12), Iterations: 600_000}
	rand.Read(f.Salt)
	rand.Read(f.Nonce)
	a, err := sealer(passphrase, f.Salt, f.Iterations)
	if err != nil {
		return err
	}
	f.Sealed = a.Seal(nil, f.Nonce, k.priv.Seed(), []byte(f.Public))
	return f.write(path)
}

// SaveUnprotected is Save without encryption, for a key that must be usable unattended:
// whoever can read the file can sign with it.
func (k Key) SaveUnprotected(path string) error {
	return keyFile{Public: k.Public(), Seed: k.priv.Seed()}.write(path)
}

func (f keyFile) write(path string) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	w, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

// KeyFileInfo is what a key file says without its passphrase.
type KeyFileInfo struct {
	Public    string `json:"public_key"`
	ID        string `json:"key_id"` // the fingerprint, as Key.ID
	Encrypted bool   `json:"encrypted"`
}

// parseKeyFile reports whether b is a secret key file.
func parseKeyFile(b []byte) (keyFile, bool) {
	var f keyFile
	err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &f)
	return f, err == nil && strings.HasPrefix(f.Public, "ed25519:") && (len(f.Seed) > 0 || len(f.Sealed) > 0)
}

// IsSecretKey reports whether b is the content of a key file, encrypted or not.
func IsSecretKey(b []byte) bool {
	_, ok := parseKeyFile(b)
	return ok
}

// InspectKeyFile reads a key file's public key without opening its secret. For an encrypted
// file this is what the file says: only LoadKey, with the passphrase, proves that the secret
// belongs to it.
func InspectKeyFile(path string) (KeyFileInfo, error) {
	b, err := readLocal(path, maxKeyFile)
	if err != nil {
		return KeyFileInfo{}, err
	}
	f, ok := parseKeyFile(b)
	if !ok {
		return KeyFileInfo{}, fmt.Errorf("%s is not a key file with a public key", path)
	}
	_, id, err := ParsePublic(f.Public)
	if err != nil {
		return KeyFileInfo{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(f.Sealed) == 0 && (len(f.Seed) != ed25519.SeedSize || (Key{priv: ed25519.NewKeyFromSeed(f.Seed)}).Public() != f.Public) {
		return KeyFileInfo{}, fmt.Errorf("%s: key file's public key does not match", path)
	}
	return KeyFileInfo{Public: f.Public, ID: id, Encrypted: len(f.Sealed) > 0}, nil
}

const maxKeyFile = 64 << 10

// LoadKey reads a key file.
func LoadKey(path, passphrase string) (Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	var f keyFile
	if err := json.Unmarshal(b, &f); err != nil {
		return Key{}, fmt.Errorf("%s: %w", path, err)
	}
	seed := f.Seed
	if f.Sealed != nil {
		a, err := sealer(passphrase, f.Salt, f.Iterations)
		if err != nil {
			return Key{}, err
		}
		if seed, err = a.Open(nil, f.Nonce, f.Sealed, []byte(f.Public)); err != nil {
			return Key{}, errors.New("wrong passphrase or damaged key file")
		}
	}
	if len(seed) != ed25519.SeedSize {
		return Key{}, errors.New("bad key file")
	}
	k := Key{priv: ed25519.NewKeyFromSeed(seed), unprotected: f.Sealed == nil}
	if k.Public() != f.Public {
		return Key{}, errors.New("key file's public key does not match")
	}
	return k, nil
}

// delegateSigns are the records a delegate, or someone asking to be one, signs.
var delegateSigns = []string{"author", "repo", "tool-release", SigRequest, SigLogin}

// Unprotected reports that the key was read from a file with no password.
func (k Key) Unprotected() bool { return k.unprotected }

// signingInput is document 12, section 2.
func signingInput(typ string, o Object) ([]byte, error) {
	c := Object{}
	for k, v := range o {
		if k != "sig" && k != "sigs" && k != "timestamp" {
			c[k] = v
		}
	}
	b, err := Canonical(c)
	if err != nil {
		return nil, err
	}
	return append([]byte("gmcpkg/1 "+typ+"\n"), b...), nil
}

func (k Key) signature(typ string, o Object) (string, error) {
	if k.unprotected && !slices.Contains(delegateSigns, typ) {
		return "", fmt.Errorf("a key stored without a password is for delegation only and cannot sign a %s", typ)
	}
	in, err := signingInput(typ, o)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, in)), nil
}

// signOne sets "sig"; signMany appends to "sigs".
func (k Key) signOne(typ string, o Object) (err error) {
	o["sig"], err = k.signature(typ, o)
	return err
}

func (k Key) signMany(typ string, o Object) error {
	s, err := k.signature(typ, o)
	if err != nil {
		return err
	}
	sigs, _ := o["sigs"].([]any)
	o["sigs"] = append(sigs, Object{"key_id": k.ID(), "sig": s})
	return nil
}

func verifyOne(typ string, o Object, public string) error {
	pk, _, err := ParsePublic(public)
	if err != nil {
		return err
	}
	s, _ := o["sig"].(string)
	return check(typ, o, pk, s)
}

func check(typ string, o Object, pk ed25519.PublicKey, sig string) error {
	in, err := signingInput(typ, o)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || !ed25519.Verify(pk, in, raw) {
		return fmt.Errorf("bad %s signature", typ)
	}
	return nil
}

// verifyThreshold counts distinct known keys with a good signature in "sigs".
func verifyThreshold(typ string, o Object, keys map[string]ed25519.PublicKey, threshold int) error {
	good := map[string]bool{}
	sigs, _ := o["sigs"].([]any)
	for _, e := range sigs {
		m, _ := e.(Object)
		id, _ := m["key_id"].(string)
		s, _ := m["sig"].(string)
		if pk, ok := keys[id]; ok && check(typ, o, pk, s) == nil {
			good[id] = true
		}
	}
	if threshold < 1 || len(good) < threshold {
		return fmt.Errorf("%s needs %d signature(s), has %d", typ, threshold, len(good))
	}
	return nil
}

const timeFormat = "2006-01-02T15:04:05Z"

func stamp(t time.Time) string { return t.UTC().Format(timeFormat) }

func parseTime(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }
