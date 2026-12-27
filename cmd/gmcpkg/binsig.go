package main

// verify-binary: checks the signature carried inside one of our Linux programs, as scripts/elfsig.sh writes it:
// [program][PEM "WPMU SIGNATURE" and certificates][8 hex digits: that block's length]["WPMUSIG1"].
// Azure Artifact Signing made the signature (RSA, SHA-256, over the program).

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"
)

// signingRoot is Microsoft's Identity Verification Root CA 2020, SHA-256 5367f20c...292e1270.
//
//go:embed signing-root.pem
var signingRoot []byte

// publisherEKU is what Artifact Signing puts in every certificate of our verified identity, and nobody else's. The
// certificates themselves change every few days.
var publisherEKU = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 97, 259263392, 563377701, 452804647, 716827516}

const binSigMagic = "WPMUSIG1"

// checkBinary returns the signer's name if data is an unchanged program signed by publisher under root.
func checkBinary(data, rootPEM []byte, publisher asn1.ObjectIdentifier) (string, error) {
	const trailer = 8 + len(binSigMagic)
	if len(data) < trailer || string(data[len(data)-len(binSigMagic):]) != binSigMagic {
		return "", errors.New("carries no signature")
	}
	n, err := strconv.ParseUint(string(data[len(data)-trailer:len(data)-len(binSigMagic)]), 16, 32)
	if err != nil || n == 0 || n > uint64(len(data)-trailer) {
		return "", errors.New("damaged signature length")
	}
	end := len(data) - trailer
	program, rest := data[:end-int(n)], data[end-int(n):end]

	var sig []byte
	var certs []*x509.Certificate
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		switch b.Type {
		case "WPMU SIGNATURE":
			sig = b.Bytes
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return "", fmt.Errorf("bad certificate in the signature: %w", err)
			}
			certs = append(certs, c)
		}
	}
	i := slices.IndexFunc(certs, func(c *x509.Certificate) bool {
		return slices.ContainsFunc(c.UnknownExtKeyUsage, publisher.Equal)
	})
	if sig == nil || i < 0 {
		return "", errors.New("not signed by us")
	}
	leaf := certs[i]

	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return "", errors.New("no root certificate")
	}
	for _, c := range certs {
		inter.AddCert(c)
	}
	// The signing certificates live for days, so the chain is checked as of when this one began.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
		CurrentTime: leaf.NotBefore.Add(time.Minute), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		return "", fmt.Errorf("certificate does not lead to the trusted root: %w", err)
	}
	key, ok := leaf.PublicKey.(*rsa.PublicKey)
	sum := sha256.Sum256(program)
	if !ok || rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return "", errors.New("BAD signature: the program was changed")
	}
	return leaf.Subject.String(), nil
}

func verifyBinaryCommand(files []string) error {
	if len(files) == 0 {
		return errors.New("usage: gmcpkg verify-binary FILE...")
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		who, err := checkBinary(data, signingRoot, publisherEKU)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		fmt.Printf("%s: genuine, signed by %s\n", f, who)
	}
	return nil
}
