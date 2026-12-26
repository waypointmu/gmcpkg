package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/waypointmu/gmcpkg"
)

const originUsage = `gmcpkg origin: bind releases to a game's addresses (part V, L4)
  origin root   -key origin.key -out origin.json [-days 365] [-previous old.key]
  origin staff  -key origin.key -record origin.json -subject staff.key -origins host:port,... -namespaces ns/*
                -kinds world,skin,library -out staff.json [-days 180] [-loopback]
                 (-origins "localhost:*" with -loopback: a test key for any port on this computer, at most 90 days)
  origin vouch  -key staff.key -record origin.json -staff staff.json [-origins host:port,...] -out DIR pack.mudcpk...
  origin verify -host H -port N [-pin KEYID] [-revocations file,...] pack.mudcpk...
  origin revoke -key origin.key -target KEYID [-reason compromised] -out revocation.json
Passphrases come from GMCPKG_PASSPHRASE (-previous: GMCPKG_PREVIOUS_PASSPHRASE).`

func originCommand(args []string) error {
	if len(args) == 0 {
		return errors.New(originUsage)
	}
	f := flag.NewFlagSet("origin "+args[0], flag.ContinueOnError)
	var (
		out      = f.String("out", "", "output file, or folder for vouch")
		keyPath  = f.String("key", "", "key file")
		record   = f.String("record", "", "the game's origin record")
		staff    = f.String("staff", "", "staff certificate")
		subject  = f.String("subject", "", "key file to certify")
		previous = f.String("previous", "", "origin key being replaced")
		origins  = f.String("origins", "", "host:port pairs, comma separated")
		ns       = f.String("namespaces", "", "namespace patterns, comma separated")
		kinds    = f.String("kinds", "", "package kinds, comma separated")
		days     = f.Int("days", 0, "days of validity")
		loopback = f.Bool("loopback", false, "allow this computer's own addresses")
		host     = f.String("host", "", "the connected host")
		port     = f.Int("port", 0, "the connected port")
		pin      = f.String("pin", "", "the pinned origin key id")
		revs     = f.String("revocations", "", "origin revocation files")
		target   = f.String("target", "", "key id to revoke")
		reason   = f.String("reason", "compromised", "rotated, expired, retired, compromised or distrusted")
	)
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	key := func() (gmcpkg.Key, error) { return gmcpkg.LoadKey(*keyPath, os.Getenv("GMCPKG_PASSPHRASE")) }
	write := func(o gmcpkg.Object) error {
		if *out == "" {
			return errors.New("-out is required")
		}
		b, err := json.MarshalIndent(o, "", "  ")
		if err != nil {
			return err
		}
		w, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		defer w.Close()
		_, err = w.Write(append(b, '\n'))
		return err
	}
	lasting := func(def int) time.Time {
		if *days > 0 {
			return now.AddDate(0, 0, *days)
		}
		return now.AddDate(0, 0, def)
	}
	switch args[0] {
	case "root":
		k, err := key()
		if err != nil {
			return err
		}
		var old *gmcpkg.Key
		if *previous != "" {
			p, err := gmcpkg.LoadKey(*previous, os.Getenv("GMCPKG_PREVIOUS_PASSPHRASE"))
			if err != nil {
				return err
			}
			old = &p
		}
		o, err := gmcpkg.NewOriginRoot(k, now, lasting(365), old)
		if err != nil {
			return err
		}
		fmt.Println("origin key id", k.ID())
		return write(o)
	case "staff":
		k, err := key()
		if err != nil {
			return err
		}
		root, err := readObject(*record)
		if err != nil {
			return err
		}
		info, err := gmcpkg.InspectKeyFile(*subject)
		if err != nil {
			return err
		}
		o, err := gmcpkg.CertifyOriginStaff(k, root, info.Public, gmcpkg.OriginScope{Origins: list(*origins), Namespaces: list(*ns), Kinds: list(*kinds)}, *loopback, now, lasting(180))
		if err != nil {
			return err
		}
		if gmcpkg.IsTestScope(list(*origins)) {
			fmt.Println(gmcpkg.OriginTestLabel + ": any port on this computer, at most 90 days")
		}
		return write(o)
	case "vouch":
		k, err := key()
		if err != nil {
			return err
		}
		root, err := readObject(*record)
		if err != nil {
			return err
		}
		cert, err := readObject(*staff)
		if err != nil {
			return err
		}
		if *out == "" || f.NArg() == 0 {
			return errors.New(originUsage)
		}
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return err
		}
		for _, p := range f.Args() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if b, err = gmcpkg.VouchPackage(b, k, cert, root, list(*origins), now); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			dst := strings.TrimRight(*out, "/") + "/" + p[strings.LastIndexByte(p, '/')+1:]
			if err := os.WriteFile(dst, b, 0o644); err != nil {
				return err
			}
			fmt.Println(dst)
		}
		return nil
	case "verify":
		c := gmcpkg.OriginCheck{Host: *host, Port: *port, Pinned: *pin, Now: now}
		for _, p := range list(*revs) {
			o, err := readObject(p)
			if err != nil {
				return err
			}
			c.Revocations = append(c.Revocations, o)
		}
		for _, p := range f.Args() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			pk, err := gmcpkg.Open(b)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			res, err := gmcpkg.VerifyOrigin(pk, c)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			first := ""
			if res.FirstContact {
				first = " (first contact: the player has not pinned it)"
			}
			if res.Test {
				first += " [" + gmcpkg.OriginTestLabel + "]"
			}
			fmt.Println(p + ": bound to " + res.Origin + " by origin key " + res.OriginKey + first + ", port " + strconv.Itoa(*port))
		}
		return nil
	case "revoke":
		k, err := key()
		if err != nil {
			return err
		}
		o, err := gmcpkg.RevokeOrigin(k, *target, *reason, now, true)
		if err != nil {
			return err
		}
		return write(o)
	}
	return errors.New(originUsage)
}
