package main

// "root add-holder" and "root remove-holder": the next root version with other holders. Each holder signs for the root
// alone.

import (
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"time"

	"github.com/waypointmu/gmcpkg"
)

func holderCommand(cmd string, args []string) error {
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var (
		keyPath  = f.String("key", "", "")
		rootPath = f.String("root", "", "")
		added    = f.String("new", "", "")
		removed  = f.String("remove", "", "")
		minCert  = f.Int("min-cert-version", 0, "")
		out      = f.String("out", "", "")
	)
	if err := f.Parse(args); err != nil {
		return err
	}
	other := *added
	if cmd == "remove-holder" {
		other = *removed
	}
	if *keyPath == "" || *rootPath == "" || *out == "" || other == "" || f.NArg() != 0 ||
		cmd == "add-holder" && *removed != "" || cmd == "remove-holder" && *added != "" {
		return errors.New(usage)
	}
	var chain []gmcpkg.Object
	for _, p := range list(*rootPath) {
		o, err := readObject(p)
		if err != nil {
			return err
		}
		chain = append(chain, o)
	}
	if len(chain) == 0 {
		return errors.New(usage)
	}
	if _, err := gmcpkg.VerifyChain(chain[0], chain[1:]...); err != nil {
		return err
	}
	// the other key is only named: its public half needs no passphrase
	info, err := gmcpkg.InspectKeyFile(other)
	id := ""
	switch {
	case err == nil:
		id = info.ID
	case cmd == "remove-holder" && errors.Is(err, os.ErrNotExist) && !strings.ContainsAny(other, `/\.`):
		id = other // a key id, for a holder whose file is lost
	default:
		return err
	}
	k, err := gmcpkg.LoadKey(*keyPath, os.Getenv("GMCPKG_PASSPHRASE"))
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	prev, opt := chain[len(chain)-1], gmcpkg.RootOptions{MinCertificateRootVersion: *minCert}
	var next gmcpkg.Object
	if cmd == "add-holder" {
		next, err = gmcpkg.AddRootHolder(prev, k, info.Public, now, now.AddDate(1, 0, 0), opt)
	} else {
		next, err = gmcpkg.RemoveRootHolder(prev, k, id, now, now.AddDate(1, 0, 0), opt)
	}
	if err != nil {
		return err
	}
	if _, err := gmcpkg.VerifyChain(chain[0], append(chain[1:], next)...); err != nil {
		return err
	}
	return writeObject(*out, next)
}
