// Command gmcpkg is the signer and repository tool. See README.md.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/waypointmu/gmcpkg"
)

const usage = `usage:
  gmcpkg keygen  -out FILE
  gmcpkg root    -key ROOTKEY -namespaces ns/*,... -out root-1.json
  gmcpkg certify -key ROOTKEY -root root-1.json -subject everyday.key -namespaces ns/* -out cert.json
  gmcpkg pack    -key everyday.key -cert cert.json -dir SRC -out NAME.mudcpk
  gmcpkg repo    -key everyday.key -cert cert.json -root root-1.json -id ns/name -namespaces ns/* -sequence N -out DIR [-revocations a.json,b.json] FILE.mudcpk...
  gmcpkg revoke  -key ROOTKEY -target KEYID [-reason compromised] -out revocation.json
  gmcpkg verify  -root root-1.json FILE.mudcpk...

Set GMCPKG_PASSPHRASE to encrypt new keys and to open encrypted ones.`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gmcpkg:", err)
		os.Exit(1)
	}
}

func readObject(path string) (gmcpkg.Object, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return gmcpkg.Parse(b)
}

func writeObject(path string, o gmcpkg.Object) error {
	b, err := gmcpkg.Canonical(o)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	cmd := args[0]
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	var (
		out      = f.String("out", "", "output")
		keyPath  = f.String("key", "", "key file")
		rootPath = f.String("root", "", "root version file(s), comma separated, oldest first")
		certPath = f.String("cert", "", "certificate")
		subject  = f.String("subject", "", "key file to certify")
		ns       = f.String("namespaces", "", "comma separated")
		dir      = f.String("dir", ".", "source folder")
		id       = f.String("id", "", "repository id")
		seq      = f.Int("sequence", 0, "repository sequence, higher every publish")
		revs     = f.String("revocations", "", "revocation files, comma separated")
		target   = f.String("target", "", "key id to revoke")
		reason   = f.String("reason", "compromised", "rotated, expired, compromised or retired")
	)
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	pass := os.Getenv("GMCPKG_PASSPHRASE")
	now := time.Now().UTC().Truncate(time.Second)
	list := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, ",")
	}
	key := func() (gmcpkg.Key, error) { return gmcpkg.LoadKey(*keyPath, pass) }
	roots := func() (objs []gmcpkg.Object, err error) {
		for _, p := range list(*rootPath) {
			o, err := readObject(p)
			if err != nil {
				return nil, err
			}
			objs = append(objs, o)
		}
		if len(objs) == 0 {
			return nil, errors.New("-root is required")
		}
		return objs, nil
	}
	if *out == "" && cmd != "verify" {
		return errors.New("-out is required")
	}

	switch cmd {
	case "keygen":
		k, err := gmcpkg.NewKey()
		if err != nil {
			return err
		}
		if err := k.Save(*out, pass); err != nil {
			return err
		}
		if pass == "" {
			fmt.Fprintln(os.Stderr, "warning: key stored unencrypted (set GMCPKG_PASSPHRASE to encrypt)")
		}
		fmt.Println("key id", k.ID())
		return nil
	case "root":
		k, err := key()
		if err != nil {
			return err
		}
		o, err := gmcpkg.NewBootstrapRoot(k, list(*ns), now, now.AddDate(1, 0, 0))
		if err != nil {
			return err
		}
		return writeObject(*out, o)
	case "certify":
		k, err := key()
		if err != nil {
			return err
		}
		r, err := roots()
		if err != nil {
			return err
		}
		sub, err := gmcpkg.LoadKey(*subject, pass)
		if err != nil {
			return err
		}
		o, err := gmcpkg.CertifySole(k, len(r), sub.Public(), list(*ns), now, now.AddDate(1, 0, 0))
		if err != nil {
			return err
		}
		return writeObject(*out, o)
	case "revoke":
		k, err := key()
		if err != nil {
			return err
		}
		o, err := gmcpkg.Revoke(k, *target, *reason, now, false)
		if err != nil {
			return err
		}
		return writeObject(*out, o)
	case "pack":
		k, err := key()
		if err != nil {
			return err
		}
		var cert gmcpkg.Object
		if *certPath != "" {
			if cert, err = readObject(*certPath); err != nil {
				return err
			}
		}
		b, err := gmcpkg.Pack(*dir, k, cert, now)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, b, 0o644)
	case "repo":
		k, err := key()
		if err != nil {
			return err
		}
		o := gmcpkg.RepoOptions{ID: *id, Name: *id, Role: "independent", Namespaces: list(*ns), Sequence: *seq,
			Now: now, Expires: now.AddDate(1, 0, 0), Signer: k}
		if *id == "" || *seq < 1 {
			return errors.New("-id and -sequence are required")
		}
		if *certPath != "" {
			o.Role = "registry"
			if o.Cert, err = readObject(*certPath); err != nil {
				return err
			}
			if o.Roots, err = roots(); err != nil {
				return err
			}
		}
		for _, p := range list(*revs) {
			r, err := readObject(p)
			if err != nil {
				return err
			}
			o.Revocations = append(o.Revocations, r)
		}
		var archives [][]byte
		for _, p := range f.Args() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			archives = append(archives, b)
		}
		return gmcpkg.BuildRepo(filepath.Clean(*out), o, archives)
	case "verify":
		r, err := roots()
		if err != nil {
			return err
		}
		chain, err := gmcpkg.VerifyChain(r[0], r[1:]...)
		if err != nil {
			return err
		}
		c := gmcpkg.NewClient(chain, "any", "0.0.0")
		for _, p := range f.Args() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			pk, err := gmcpkg.Open(b)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			path, err := c.Verify(pk, nil)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			fmt.Printf("%s: %s %s, %s\n", p, pk.Manifest.ID, pk.Manifest.Version, path)
		}
		return nil
	}
	return errors.New(usage)
}
