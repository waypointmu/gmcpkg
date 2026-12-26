package main

// sign-record and verify-record: the tool-release record that signs a release's SHA256SUMS (document 12, section 8).
// Both run unattended: the key comes from a file, the passphrase from GMCPKG_PASSPHRASE, and nothing prompts.

import (
	"context"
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

func recordCommand(cmd string, args []string) error {
	if len(args) == 0 || args[0] != "tool-release" {
		return fmt.Errorf("usage: gmcpkg %s tool-release ...", cmd)
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var (
		keyPath  = f.String("key", "", "signing key file")
		certPath = f.String("cert", "", "the key's sole-signer certificate")
		rootPath = f.String("root", "", "root files, comma separated")
		id       = f.String("id", "", "tool id, for example c/waypointmu/gmcpkg-tool")
		ver      = f.String("pkg-version", "", "tool version")
		seq      = f.Int("sequence", 0, "release sequence, higher every release")
		plats    = f.String("platforms", "", "platforms in the release, comma separated")
		sums     = f.String("sums", "", "the SHA256SUMS file")
		out      = f.String("out", "", "where to write the record")
		record   = f.String("record", "", "the record to verify")
		revFile  = f.String("revocations", "", "the root's revocations list, already fetched")
		fetch    = f.Bool("fetch-revocations", false, "fetch the root's revocations_url over https")
		minSeq   = f.Int("min-sequence", 0, "the highest sequence seen before")
		minVer   = f.String("min-version", "", "the version seen before")
		revSeq   = f.Int("min-revocations-sequence", 0, "the highest revocation list sequence seen before")
		timeout  = f.Duration("timeout", 60*time.Second, "time limit for fetching")
	)
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	sumsBytes, err := os.ReadFile(*sums)
	if err != nil {
		return fmt.Errorf("-sums: %w", err)
	}
	var chain *gmcpkg.Chain
	if *rootPath != "" {
		var objs []gmcpkg.Object
		for _, p := range strings.Split(*rootPath, ",") {
			o, err := readObject(p)
			if err != nil {
				return err
			}
			objs = append(objs, o)
		}
		if chain, err = gmcpkg.VerifyChain(objs[0], objs[1:]...); err != nil {
			return err
		}
	}
	if cmd == "sign-record" {
		if *out == "" || *keyPath == "" || *certPath == "" {
			return errors.New("-key, -cert and -out are required")
		}
		k, err := gmcpkg.LoadKey(*keyPath, os.Getenv("GMCPKG_PASSPHRASE"))
		if err != nil {
			return err
		}
		cert, parents, err := readCerts(*certPath)
		if err != nil {
			return err
		}
		var platforms []string
		if *plats != "" {
			platforms = strings.Split(*plats, ",")
		}
		rec, err := gmcpkg.SignToolRelease(k, cert, parents, chain, *id, *ver, *seq, platforms, sumsBytes, time.Now())
		if err != nil {
			return err
		}
		return writeObject(*out, rec)
	}
	// verify-record: prints one JSON object; exit status 1 (the run error) when the record is refused
	if chain == nil {
		return errors.New("-root is required")
	}
	rb, err := readObject(*record)
	if err != nil {
		return err
	}
	revs := gmcpkg.Revocations{}
	revSequence := 0
	url := chain.RevocationsURL()
	switch {
	case *revFile != "":
		b, err := os.ReadFile(*revFile)
		if err != nil {
			return fmt.Errorf("-revocations: %w", err)
		}
		l, err := revs.AddRevocationList(chain, b)
		if err != nil {
			return refusal(gmcpkg.ToolNotCertified, err)
		}
		revSequence = l.Sequence
	case *fetch && url != "":
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		b, err := gmcpkg.FetchRevocationList(ctx, url)
		if err != nil {
			return refusal(gmcpkg.ToolNeedRevocation, fmt.Errorf("the revocation list at %s could not be read: %w", url, err))
		}
		l, err := revs.AddRevocationList(chain, b)
		if err != nil {
			return refusal(gmcpkg.ToolNotCertified, err)
		}
		revSequence = l.Sequence
	case url != "":
		return refusal(gmcpkg.ToolNeedRevocation, fmt.Errorf("the root names a revocation list (%s); give it with -revocations or -fetch-revocations. A tool update never goes ahead without it", url))
	}
	if revSequence < *revSeq {
		return refusal(gmcpkg.ToolRollback, fmt.Errorf("the revocation list has sequence %d, lower than the %d already seen", revSequence, *revSeq))
	}
	tr, err := gmcpkg.VerifyToolRelease(rb, sumsBytes, gmcpkg.ToolVerify{Chain: chain, Revocations: revs, Now: time.Now(), ID: *id, MinSequence: *minSeq, MinVersion: *minVer})
	if err != nil {
		return refusal(toolCode(err), err)
	}
	return printJSON(map[string]any{"ok": true, "record": tr, "revocations_sequence": revSequence, "revocations_url": url})
}

func toolCode(err error) string {
	var te *gmcpkg.ToolError
	if errors.As(err, &te) {
		return te.Code
	}
	return gmcpkg.ToolBadRecord
}

type refused struct {
	code string
	err  error
}

func (r *refused) Error() string { return r.code + ": " + r.err.Error() }

// refusal prints the machine-readable answer and returns the error that makes the exit status 1.
func refusal(code string, err error) error {
	_ = printJSON(map[string]any{"ok": false, "code": code, "message": err.Error()})
	return &refused{code, err}
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
