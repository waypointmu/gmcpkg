package main

// key-check, key-rekey and cert-check: small building blocks for key administration (the vault program that sits
// beside the keys uses them). Each prints one JSON object. The passphrase is only ever read from the environment.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/waypointmu/gmcpkg"
)

func keyAdminCommand(cmd string, args []string) error {
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var (
		keyPath  = f.String("key", "", "key file")
		out      = f.String("out", "", "where to write the re-encrypted key file")
		cert     = f.String("cert", "", "certificate file")
		rootPath = f.String("root", "", "root files, comma separated, oldest first")
		id       = f.String("id", "", "an id the certificate must let the key sign")
		revFile  = f.String("revocations", "", "a revocations.json to honour")
		asRole   = f.String("role", "sole-signer", "cert-check: sole-signer or intermediate")
		in       = f.String("in", "", "file to seal or unseal")
		label    = f.String("label", "", "label authenticated with a sealed file")
		plain    = f.Bool("plain", false, "key-rekey: write the copy UNPROTECTED, for unattended signing by a delegate")
	)
	if err := f.Parse(args); err != nil {
		return err
	}
	switch cmd {
	case "key-check":
		info, err := gmcpkg.InspectKeyFile(*keyPath)
		if err != nil {
			return refusal("bad_key_file", err)
		}
		if _, err := gmcpkg.LoadKey(*keyPath, os.Getenv("GMCPKG_PASSPHRASE")); err != nil {
			return refusal("wrong_passphrase", err)
		}
		return printJSON(map[string]any{"ok": true, "key_id": info.ID, "public_key": info.Public, "encrypted": info.Encrypted})
	case "key-rekey":
		if *out == "" {
			return errors.New("-out is required")
		}
		if *plain {
			k, err := gmcpkg.LoadKey(*keyPath, os.Getenv("GMCPKG_PASSPHRASE"))
			if err != nil {
				return refusal("wrong_passphrase", err)
			}
			if err := k.SaveUnprotected(*out); err != nil {
				return err
			}
			return printJSON(map[string]any{"ok": true, "key_id": k.ID(), "encrypted": false})
		}
		newPass := os.Getenv("GMCPKG_NEW_PASSPHRASE")
		if newPass == "" {
			return errors.New("GMCPKG_NEW_PASSPHRASE is required (an empty one would store the key unprotected)")
		}
		k, err := gmcpkg.LoadKey(*keyPath, os.Getenv("GMCPKG_PASSPHRASE"))
		if err != nil {
			return refusal("wrong_passphrase", err)
		}
		if err := k.Save(*out, newPass); err != nil {
			return err
		}
		// prove the new file opens before anyone replaces the old one
		if _, err := gmcpkg.LoadKey(*out, newPass); err != nil {
			os.Remove(*out)
			return refusal("rekey_failed", err)
		}
		return printJSON(map[string]any{"ok": true, "key_id": k.ID()})
	case "seal":
		b, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		sealed, err := gmcpkg.Seal(os.Getenv("GMCPKG_PASSPHRASE"), *label, b)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, sealed, 0o600)
	case "unseal":
		b, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		lab, plain, err := gmcpkg.Unseal(os.Getenv("GMCPKG_PASSPHRASE"), b)
		if err != nil {
			return refusal("wrong_passphrase", err)
		}
		if *out == "" {
			_, err = os.Stdout.Write(plain)
			return err
		}
		_ = lab
		return os.WriteFile(*out, plain, 0o600)
	case "cert-check":
		var objs []gmcpkg.Object
		for _, p := range strings.Split(*rootPath, ",") {
			o, err := readObject(p)
			if err != nil {
				return refusal("bad_root", err)
			}
			objs = append(objs, o)
		}
		chain, err := gmcpkg.VerifyChain(objs[0], objs[1:]...)
		if err != nil {
			return refusal("bad_root", err)
		}
		info, err := gmcpkg.InspectKeyFile(*keyPath)
		if err != nil {
			return refusal("bad_key_file", err)
		}
		co, parents, err := readCerts(*cert)
		if err != nil {
			return refusal("bad_certificate", err)
		}
		revs := gmcpkg.Revocations{}
		if *revFile != "" {
			b, err := os.ReadFile(*revFile)
			if err != nil {
				return refusal("bad_revocations", err)
			}
			if _, err := revs.AddRevocationList(chain, b); err != nil {
				return refusal("bad_revocations", err)
			}
		}
		now := time.Now()
		check := gmcpkg.CheckPath
		if *asRole == "intermediate" {
			check = gmcpkg.CheckIntermediate
		}
		if err := check(chain, revs, append([]gmcpkg.Object{co}, parents...), info.Public, *id, now); err != nil {
			code := "not_valid"
			var ce *gmcpkg.CertificateError
			if errors.As(err, &ce) {
				code = string(ce.Reason)
			}
			return refusal(code, err)
		}
		var c gmcpkg.Certificate
		b, _ := gmcpkg.Canonical(co)
		_ = json.Unmarshal(b, &c)
		until, _ := time.Parse(time.RFC3339, c.ValidUntil)
		return printJSON(map[string]any{"ok": true, "key_id": info.ID, "role": c.Role, "namespaces": c.Scope.Namespaces,
			"valid_from": c.ValidFrom, "valid_until": c.ValidUntil, "days_left": int(until.Sub(now).Hours() / 24), "root_version": c.RootVersion})
	}
	return fmt.Errorf("unknown command %s", cmd)
}
