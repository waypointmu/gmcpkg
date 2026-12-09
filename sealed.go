package gmcpkg

// Seal and Unseal protect any bytes with a passphrase, the way a key file protects a seed (PBKDF2-SHA256 with
// 600 000 iterations, AES-256-GCM), so a vault of other secrets needs no cryptography of its own.

import (
	"crypto/rand"
	"encoding/json"
	"errors"
)

type sealedFile struct {
	Format     int    `json:"format"`
	Kind       string `json:"kind"`
	Label      string `json:"label"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Iterations int    `json:"iterations"`
	Sealed     []byte `json:"sealed"`
}

// Seal encrypts plaintext. label is authenticated with it (a wrong label fails to open).
func Seal(passphrase, label string, plaintext []byte) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrNoPassphrase
	}
	f := sealedFile{Format: 1, Kind: "gmcpkg-sealed", Label: label, Salt: make([]byte, 16), Nonce: make([]byte, 12), Iterations: 600_000}
	if _, err := rand.Read(f.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(f.Nonce); err != nil {
		return nil, err
	}
	a, err := sealer(passphrase, f.Salt, f.Iterations)
	if err != nil {
		return nil, err
	}
	f.Sealed = a.Seal(nil, f.Nonce, plaintext, []byte(label))
	return json.MarshalIndent(f, "", "  ")
}

// Unseal opens what Seal made, returning the label too.
func Unseal(passphrase string, b []byte) (label string, plaintext []byte, err error) {
	var f sealedFile
	if err := json.Unmarshal(b, &f); err != nil || f.Kind != "gmcpkg-sealed" || f.Format != 1 {
		return "", nil, errors.New("not a sealed file")
	}
	a, err := sealer(passphrase, f.Salt, f.Iterations)
	if err != nil {
		return "", nil, err
	}
	plaintext, err = a.Open(nil, f.Nonce, f.Sealed, []byte(f.Label))
	if err != nil {
		return "", nil, errors.New("wrong passphrase or damaged file")
	}
	return f.Label, plaintext, nil
}
