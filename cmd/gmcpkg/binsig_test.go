package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"
)

func TestCheckBinary(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(tmpl, parent *x509.Certificate) []byte {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	// long expired, like an Azure signing certificate a week later
	from, to := time.Now().AddDate(-1, 0, 0), time.Now().AddDate(-1, 0, 3)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: from,
		NotAfter: time.Now().AddDate(9, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "us"}, NotBefore: from,
		NotAfter: to, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{publisherEKU}}
	root, signer := cert(ca, ca), cert(leaf, ca)

	program := []byte("\x7fELF pretend program")
	sum := sha256.Sum256(program)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	block := append(pem.EncodeToMemory(&pem.Block{Type: "WPMU SIGNATURE", Bytes: sig}), signer...)
	signed := fmt.Appendf(append(bytes.Clone(program), block...), "%08x%s", len(block), binSigMagic)

	if who, err := checkBinary(signed, root, publisherEKU); err != nil || who != "CN=us" {
		t.Fatalf("good file: %q, %v", who, err)
	}
	changed := bytes.Clone(signed)
	changed[0] ^= 1
	for name, c := range map[string]struct {
		data, root []byte
		who        asn1.ObjectIdentifier
	}{
		"changed":         {changed, root, publisherEKU},
		"unsigned":        {program, root, publisherEKU},
		"other publisher": {signed, root, asn1.ObjectIdentifier{1, 2, 3}},
		"other root":      {signed, signingRoot, publisherEKU},
		"cut short":       {signed[len(program)+10:], root, publisherEKU},
	} {
		if _, err := checkBinary(c.data, c.root, c.who); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSigningRootCopiesMatch(t *testing.T) {
	b, err := os.ReadFile("../../scripts/signing-root.pem")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, signingRoot) {
		t.Fatal("scripts/signing-root.pem and cmd/gmcpkg/signing-root.pem differ")
	}
}
