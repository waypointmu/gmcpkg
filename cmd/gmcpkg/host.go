package main

// `gmcpkg host ...`: the command family for games and other non-GUI MU* hosts. Always JSON: stdout is exactly one
// object and a newline; stderr is free text, plus NDJSON progress lines with -progress. Exit status 0 when an
// envelope was printed (ok true or false), 2 for a command-line mistake, 1 only for a crash.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/waypointmu/gmcpkg"
)

var hostCommands = []string{"verify", "repos", "fetch", "updates", "contract"}

// hostCapabilities are advertised by `host contract`, so a caller can refuse a program that lacks one.
var hostCapabilities = []string{"lifeline", "revocations", "pinned_keys"}

type hostEnv struct {
	Contract int            `json:"contract"`
	OK       bool           `json:"ok"`
	Result   any            `json:"result,omitempty"`
	Error    *hostErr       `json:"error,omitempty"`
	Extra    map[string]any `json:"-"`
}

type hostErr struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func hostPrint(w io.Writer, env hostEnv) {
	var obj map[string]any
	b, _ := json.Marshal(env)
	_ = json.Unmarshal(b, &obj)
	for k, v := range env.Extra {
		obj[k] = v
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(obj)
}

func hostFail(w io.Writer, code string, err error) int {
	hostPrint(w, hostEnv{Contract: gmcpkg.HostContract, Error: &hostErr{Code: code, Message: err.Error()}})
	return 0
}

// hostMain runs `gmcpkg host args...` and returns the exit status.
// hostMain runs `gmcpkg host args...` and returns the exit status. Everything for stdout is collected and written once at
// the end, so stdout is always exactly one JSON object, even when the lifeline (-lifeline) cuts a command short.
func hostMain(args []string, realOut, stderr io.Writer, stdin io.Reader) (status int) {
	collected := &bytes.Buffer{}
	stdout := io.Writer(collected)
	var lifelineHit, flushed, lifelineOn atomic.Bool
	finished := make(chan struct{})
	lifelineEnv := hostEnv{Contract: gmcpkg.HostContract, Error: &hostErr{Code: "lifeline", Message: "the caller went away (standard input closed), so the command was cancelled"}}
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(stderr, "gmcpkg host: internal error:", r)
			status = 1
		}
		if lifelineOn.Load() && !lifelineHit.Load() {
			// A fast command can finish before the watcher has read an already-closed standard input. Give it a moment, so a
			// caller that was already gone is reported the same way on every machine.
			time.Sleep(25 * time.Millisecond)
		}
		close(finished)
		if flushed.CompareAndSwap(false, true) {
			if lifelineHit.Load() {
				hostPrint(realOut, lifelineEnv)
				status = 1
			} else {
				_, _ = realOut.Write(collected.Bytes())
			}
		}
	}()
	if len(args) == 0 {
		hostPrint(stdout, hostEnv{Contract: gmcpkg.HostContract, Error: &hostErr{Code: gmcpkg.CodeBadRequest, Message: "usage: gmcpkg host " + strings.Join(hostCommands, "|") + " [flags]"}})
		return 2
	}
	cmd := args[0]
	if cmd == "contract" {
		hostPrint(stdout, hostEnv{Contract: gmcpkg.HostContract, OK: true,
			Result: map[string]any{"version": buildVersion(), "commands": hostCommands, "capabilities": hostCapabilities},
			Extra:  map[string]any{"version": buildVersion(), "commands": hostCommands, "capabilities": hostCapabilities}})
		return 0
	}
	f := flag.NewFlagSet("host "+cmd, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var (
		state     = f.String("state", os.Getenv("GMCPKG_DATA"), "state folder")
		rootPath  = f.String("root", os.Getenv("GMCPKG_ROOT"), "root files, comma separated")
		platform  = f.String("platform", "any", "the host's platform id")
		platVer   = f.String("platform-version", "0.0.0", "the host's version")
		gmcpPlus  = f.String("gmcp-plus", "", "the GMCP+ edition the host speaks")
		timeout   = f.Duration("timeout", 60*time.Second, "overall time limit")
		lifeline  = f.Bool("lifeline", false, "watch standard input: when it closes, cancel everything, clean up and exit 1 with the error code lifeline")
		maxBytes  = f.Int("max-bytes", 0, "largest archive accepted")
		progress  = f.Bool("progress", false, "NDJSON progress lines on stderr")
		trust     = f.String("trust-keys", "", "pinned author keys (the game's data/gnext_trust)")
		eID       = f.String("expect-id", "", "")
		eVer      = f.String("expect-version", "", "")
		eMan      = f.String("expect-manifest", "", "")
		eSHA      = f.String("expect-sha256", "", "")
		eSize     = f.Int64("expect-size", -1, "")
		revList   = f.String("revocations", "", "revocation list(s) to honour, comma separated")
		repos     = f.String("repos", "", "repositories file")
		probe     = f.Bool("probe", false, "open each repository")
		only      = f.String("only", "", "only this repository")
		repo      = f.String("repo", "", "this repository")
		out       = f.String("out", "", "where to write the archive")
		rng       = f.String("version", "", "version range")
		installed = f.String("installed", "", "installed packages JSON, a file or -")
	)
	if err := f.Parse(args[1:]); err != nil {
		hostFail(stdout, gmcpkg.CodeBadRequest, err)
		return 2
	}
	if !contains(hostCommands, cmd) {
		hostFail(stdout, gmcpkg.CodeBadRequest, fmt.Errorf("unknown host command %q", cmd))
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if *lifeline && stdin != nil {
		lifelineOn.Store(true)
		// The caller keeps the write end of a pipe on our standard input. When it dies, the operating system closes that end
		// on every platform, and this reads EOF (or an error): the caller is gone.
		go func() {
			_, _ = io.Copy(io.Discard, stdin)
			select {
			case <-finished:
				return // the command had already finished
			default:
			}
			lifelineHit.Store(true)
			cancel()
			select {
			case <-finished:
				return
			case <-time.After(2 * time.Second):
			}
			// something is still running that does not honour the context: say so, release everything and go
			if flushed.CompareAndSwap(false, true) {
				hostPrint(realOut, lifelineEnv)
			}
			os.Exit(1)
		}()
	}
	say := func(phase string, done, total int) {
		if *progress {
			fmt.Fprintf(stderr, "{\"progress\":{\"phase\":%q,\"done\":%d,\"total\":%d}}\n", phase, done, total)
		}
	}
	done := func(result any) int {
		hostPrint(stdout, hostEnv{Contract: gmcpkg.HostContract, OK: true, Result: result})
		return 0
	}
	fail := func(err error) int { return hostFail(stdout, gmcpkg.ErrorCode(err), err) }
	bad := func(err error) int { return hostFail(stdout, gmcpkg.CodeBadRequest, err) }

	var chain *gmcpkg.Chain
	if *rootPath != "" {
		var objs []gmcpkg.Object
		for _, p := range strings.Split(*rootPath, ",") {
			o, err := readObject(p)
			if err != nil {
				return bad(fmt.Errorf("root file: %w", err))
			}
			objs = append(objs, o)
		}
		c, err := gmcpkg.VerifyChain(objs[0], objs[1:]...)
		if err != nil {
			return bad(fmt.Errorf("root file: %w", err))
		}
		chain = c
	}

	switch cmd {
	case "verify":
		if f.NArg() != 1 {
			return bad(errors.New("host verify takes one archive file"))
		}
		var keys []gmcpkg.TrustKey
		if *trust != "" {
			b, err := os.ReadFile(*trust)
			if err != nil {
				return bad(fmt.Errorf("trust keys: %w", err))
			}
			if keys, err = gmcpkg.ParseTrustKeys(string(b)); err != nil {
				return bad(fmt.Errorf("trust keys: %w", err))
			}
		}
		b, err := readArchive(f.Arg(0), *maxBytes)
		if errors.Is(err, errTooLarge) {
			return hostFail(stdout, gmcpkg.CodeTooLarge, err)
		} else if err != nil {
			return bad(err)
		}
		revs := gmcpkg.Revocations{}
		if *revList != "" {
			var rb [][]byte
			for _, rp := range strings.Split(*revList, ",") {
				x, err := os.ReadFile(strings.TrimSpace(rp))
				if err != nil {
					return bad(fmt.Errorf("revocations: %w", err))
				}
				rb = append(rb, x)
			}
			if chain == nil {
				return bad(errors.New("-revocations needs -root"))
			}
			if err := revs.AddRevocationFiles(chain, rb); err != nil {
				return bad(fmt.Errorf("revocations: %w", err))
			}
		}
		res, err := gmcpkg.HostVerify(b, gmcpkg.HostVerifyOptions{Trust: keys, Chain: chain, Revocations: revs, ExpectID: *eID, ExpectVersion: *eVer,
			ExpectManifest: *eMan, ExpectSHA256: *eSHA, ExpectSize: *eSize, MaxBytes: *maxBytes})
		if err != nil {
			return fail(err)
		}
		return done(res)
	case "repos", "fetch", "updates":
		if *repos == "" {
			return bad(errors.New("-repos is required"))
		}
		text, err := os.ReadFile(*repos)
		if err != nil {
			return hostFail(stdout, gmcpkg.CodeBadReposFile, err)
		}
		lines, lineErrs := gmcpkg.ParseReposFile(string(text))
		if lineErrs == nil {
			lineErrs = []gmcpkg.RepoLineError{}
		}
		pick := *only
		if cmd != "repos" {
			pick = *repo
		}
		if pick != "" {
			var one []gmcpkg.RepoLine
			for _, l := range lines {
				if l.Name == pick {
					one = append(one, l)
				}
			}
			if len(one) == 0 {
				return hostFail(stdout, gmcpkg.CodeUnknownName, fmt.Errorf("no repository named %q in %s", pick, *repos))
			}
			lines = one
		}
		if cmd == "repos" && !*probe {
			c := gmcpkg.NewClient(chain, *platform, *platVer)
			return done(map[string]any{"repos": c.HostRepos(ctx, lines, false, 0), "errors": lineErrs})
		}
		c := gmcpkg.NewClient(chain, *platform, *platVer)
		c.GMCPPlus = *gmcpPlus
		if *state == "" {
			return bad(errors.New("-state (or GMCPKG_DATA) is required"))
		}
		release, err := gmcpkg.OpenHostState(*state, c)
		if err != nil {
			return fail(err)
		}
		defer release()
		save := func() {
			if !lifelineHit.Load() {
				_ = gmcpkg.SaveHostState(*state, c)
			}
		}
		if cmd == "repos" {
			say("index", 0, len(lines))
			res := c.HostRepos(ctx, lines, true, 10*time.Second)
			save()
			return done(map[string]any{"repos": res, "errors": lineErrs})
		}
		// fetch and updates open the repositories in file order, one after another
		var firstErr error
		unreachable := []map[string]string{}
		say("index", 0, len(lines))
		for i, l := range lines {
			rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
			_, err := c.AddRepoLine(rctx, l)
			rcancel()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				unreachable = append(unreachable, map[string]string{"repo": l.Name, "message": err.Error()})
			}
			say("index", i+1, len(lines))
		}
		defer save()
		if cmd == "fetch" {
			if f.NArg() != 1 || *out == "" {
				return bad(errors.New("host fetch takes one package id and -out FILE"))
			}
			say("download", 0, 0)
			res, archive, err := c.FetchOne(c.Sources(), f.Arg(0), *rng, *maxBytes)
			if err != nil {
				if gmcpkg.ErrorCode(err) == gmcpkg.CodeUnknownName && firstErr != nil {
					err = firstErr
				}
				return fail(err)
			}
			say("verify", 1, 1)
			if lifelineHit.Load() || ctx.Err() != nil {
				return fail(ctx.Err())
			}
			if err := writeNew(*out, archive); err != nil {
				return bad(fmt.Errorf("-out: %w", err))
			}
			return done(struct {
				gmcpkg.HostFetched
				File string `json:"file"`
			}{res, *out})
		}
		// updates
		var in []gmcpkg.HostInstalled
		if *installed == "" {
			return bad(errors.New("-installed is required"))
		}
		if *installed == "-" && *lifeline {
			// standard input is the lifeline: it cannot also carry the list
			hostFail(stdout, gmcpkg.CodeBadFlags, errors.New("-installed - reads standard input, which -lifeline uses; pass -installed FILE"))
			return 2
		}
		var raw []byte
		if *installed == "-" {
			raw, err = io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
		} else {
			raw, err = os.ReadFile(*installed)
		}
		if err == nil {
			err = json.Unmarshal(raw, &in)
		}
		if err != nil {
			return bad(fmt.Errorf("-installed: %w", err))
		}
		if len(in) > 200 {
			return bad(errors.New("-installed lists more than 200 packages"))
		}
		up, wd := c.HostUpdates(in)
		return done(map[string]any{"updates": up, "withdrawn": wd, "unreachable": unreachable, "checked": len(in)})
	}
	return hostFail(stdout, gmcpkg.CodeBadRequest, errors.New("unknown command"))
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// readArchive reads a regular file, not a link, of at most max bytes (0: 64 MiB).
func readArchive(path string, max int) ([]byte, error) {
	if max <= 0 {
		max = 64 << 20
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st.Size() > int64(max) {
		return nil, fmt.Errorf("%w: the file is %d bytes, over the limit of %d", errTooLarge, st.Size(), max)
	}
	return os.ReadFile(path)
}

var errTooLarge = errors.New("too large")

// writeNew writes through a temp file and a rename, so a reader never sees half an archive.
func writeNew(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".gmcpkg-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
