package main

// The trust commands: certify, revoke, the trust list, requests and signing in. Each prints one JSON object, and the
// passphrase is only ever read from the environment.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/waypointmu/gmcpkg"
)

const trustUsage = `  gmcpkg trust certify -key K -root R[,R2] [-signer-path P] -role X (-request F | -subject-public PUB) -days N -repo DIR -out F [-namespaces -origins -platforms -rights -attestations -kinds]
  gmcpkg trust revoke -key K -root R [-signer-path P] -path TARGET -reason X -effective T -start-known=BOOL -out F [-repo DIR]
  gmcpkg trust block -key K -root R [-signer-path P] -source mudlet|mudforge -sha SHA256 -action block|unblock -reason X -out F [-repo DIR]
      (no -signer-path: signed as the root; run again on the same -out with each further root key)
  gmcpkg trust list -key K -root R -signer-path P -repo DIR -days 14 -sequence-after N [-previous list.json]   (also: trust build )
  gmcpkg trust check -repo DIR -root R   (also: trust verify )
  gmcpkg trust verify-path -path F -root R [-repo DIR]
  gmcpkg request make -key K -kind X -days N -out F [-namespaces -origins -community]   (for a game, prints the connect-screen lines)
  gmcpkg request check -in F
  gmcpkg approve -key K -root R [-signer-path P] -request F -days N -repo DIR -out REPLY [-namespaces -origins ...]
  gmcpkg device approve -key K -root R -signer-path P -request F -days N -repo DIR -out REPLY -rights approve-games,...
  gmcpkg login -key K -server URL -code CODE [-root R]   (prints the body of POST /api/v1/login/key)
`

// trustCommand handles "trust", "request", "approve", "device" and "login"; args starts with the command.
func trustCommand(args []string) error {
	cmd, rest := args[0], args[1:]
	if cmd == "trust" || cmd == "request" || cmd == "device" {
		if len(rest) == 0 {
			return errors.New(usage)
		}
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	switch cmd {
	case "trust build":
		cmd = "trust list"
	case "trust verify":
		cmd = "trust check"
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var (
		keyPath    = f.String("key", "", "")
		rootPath   = f.String("root", "", "")
		signerPath = f.String("signer-path", "", "")
		role       = f.String("role", "", "")
		reqFile    = f.String("request", "", "")
		subjectPub = f.String("subject-public", "", "")
		days       = f.Int("days", 0, "")
		repoDir    = f.String("repo", "", "")
		out        = f.String("out", "", "")
		ns         = f.String("namespaces", "", "")
		origins    = f.String("origins", "", "")
		platforms  = f.String("platforms", "", "")
		rights     = f.String("rights", "", "")
		attest     = f.String("attestations", "", "")
		kinds      = f.String("kinds", "", "")
		target     = f.String("path", "", "")
		reason     = f.String("reason", "", "")
		effective  = f.String("effective", "", "")
		startKnown = f.Bool("start-known", false, "")
		after      = f.Int("sequence-after", 0, "")
		previous   = f.String("previous", "", "")
		kind       = f.String("kind", "", "")
		community  = f.String("community", "", "")
		in         = f.String("in", "", "")
		source     = f.String("source", "", "")
		sha        = f.String("sha", "", "")
		action     = f.String("action", "", "")
		server     = f.String("server", "", "")
		code       = f.String("code", "", "")
	)
	if err := f.Parse(rest); err != nil {
		return refusal("usage", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	key := func() (gmcpkg.Key, error) { return gmcpkg.LoadKey(*keyPath, os.Getenv("GMCPKG_PASSPHRASE")) }
	bad := func(err error) error {
		if r := gmcpkg.ReasonOf(err); r != "" {
			return refusal(string(r), err)
		}
		return refusal("failed", err)
	}
	need := func(flags ...string) error {
		for _, name := range flags {
			if v := f.Lookup(name).Value.String(); v == "" || v == "0" {
				return refusal("usage", fmt.Errorf("-%s is required", name))
			}
		}
		return nil
	}
	chain := func() (*gmcpkg.Chain, int, error) {
		var objs []gmcpkg.Object
		for _, p := range list(*rootPath) {
			o, err := readObject(p)
			if err != nil {
				return nil, 0, err
			}
			objs = append(objs, o)
		}
		if len(objs) == 0 {
			return nil, 0, errors.New("-root is required")
		}
		c, err := gmcpkg.VerifyChain(objs[0], objs[1:]...)
		if err != nil {
			return nil, 0, err
		}
		var v struct{ Version int }
		b, _ := gmcpkg.Canonical(objs[len(objs)-1])
		err = json.Unmarshal(b, &v)
		return c, v.Version, err
	}
	// folder is the trust/ folder of a repository as it stands, empty when there is none yet.
	folder := func(c *gmcpkg.Chain) (map[string][]byte, *gmcpkg.TrustSet, error) {
		files := map[string][]byte{}
		if *repoDir != "" {
			dir := filepath.Join(*repoDir, "trust")
			if _, err := os.Stat(dir); err == nil {
				if files, err = gmcpkg.ReadTrustDir(dir); err != nil {
					return nil, nil, err
				}
			}
		}
		t, err := gmcpkg.FolderView(c, files)
		return files, t, err
	}
	signer := func() ([]gmcpkg.Object, error) {
		if *signerPath == "" {
			return nil, nil
		}
		return readPath(*signerPath)
	}

	switch cmd {
	case "trust certify", "approve", "device approve":
		if err := need("key", "root", "repo", "out"); err != nil {
			return err
		}
		if cmd != "trust certify" {
			if err := need("request"); err != nil {
				return err
			}
		}
		c, version, err := chain()
		if err != nil {
			return refusal("bad_root", err)
		}
		var req gmcpkg.CertRequest
		if *reqFile != "" {
			o, err := readObject(*reqFile)
			if err != nil {
				return bad(err)
			}
			if req, err = gmcpkg.VerifyRequest(o, now); err != nil {
				return bad(err)
			}
			if *subjectPub != "" && *subjectPub != req.Public {
				return refusal("usage", errors.New("-subject-public is not the key of the request"))
			}
			*subjectPub = req.Public
			if *role == "" {
				*role = req.Kind
			}
			if cmd == "device approve" {
				*role = gmcpkg.RoleDevice
			}
			if *role != req.Kind {
				return refusal("scope", fmt.Errorf("the request asks for a %s certificate", req.Kind))
			}
		}
		if err := need("role", "subject-public"); err != nil {
			return err
		}
		// the flags may only narrow what was asked for
		narrowed := func(flagValue string, asked []string) ([]string, error) {
			v := list(flagValue)
			if *reqFile == "" {
				return v, nil
			}
			if v == nil {
				return asked, nil
			}
			for _, x := range v {
				ns, wild := strings.CutSuffix(x, "*")
				if !slices.ContainsFunc(asked, func(a string) bool {
					p, ok := strings.CutSuffix(a, "/*")
					return a == x || ok && (strings.HasPrefix(x, p+"/") || wild && ns == p+"/")
				}) {
					return nil, fmt.Errorf("%s was not asked for", x)
				}
			}
			return v, nil
		}
		scope := gmcpkg.Scope{Platforms: list(*platforms), Rights: list(*rights), Attestations: list(*attest), Kinds: list(*kinds)}
		if scope.Namespaces, err = narrowed(*ns, req.Namespaces); err != nil {
			return refusal("scope", err)
		}
		if scope.Origins, err = narrowed(*origins, req.Origins); err != nil {
			return refusal("scope", err)
		}
		// a role that has one thing to hold gets it; nothing else is ever assumed
		defaultRights := map[string]string{gmcpkg.RoleGame: gmcpkg.RightPublish, gmcpkg.RoleAuthor: gmcpkg.RightPublish,
			gmcpkg.RoleList: gmcpkg.RightSignList, gmcpkg.RoleRepository: gmcpkg.RightSignRepo, gmcpkg.RoleDelegate: gmcpkg.RightPublish,
			gmcpkg.RoleConverter: gmcpkg.RightPublish}
		defaultAttest := map[string]string{gmcpkg.RoleSole: gmcpkg.AttestSole, gmcpkg.RoleNotary: gmcpkg.AttestNotarized,
			gmcpkg.RoleScanner: gmcpkg.AttestScanned, gmcpkg.RoleReviewer: gmcpkg.AttestAudited}
		if scope.Rights == nil && defaultRights[*role] != "" {
			scope.Rights = []string{defaultRights[*role]}
		}
		if scope.Attestations == nil && defaultAttest[*role] != "" {
			scope.Attestations = []string{defaultAttest[*role]}
		}
		if *role == gmcpkg.RoleConverter && len(scope.Namespaces) == 0 {
			scope.Namespaces = []string{gmcpkg.KindConverted + "/" + gmcpkg.SourceMudForge + "/*", gmcpkg.KindConverted + "/" + gmcpkg.SourceMudlet + "/*"}
		}
		// a web key gets what its community may hand on
		if *role == gmcpkg.RoleWeb {
			community, err := signer()
			if err != nil {
				return bad(err)
			}
			if len(community) == 0 {
				return refusal("issuer", errors.New("only a community certifies a web key: -signer-path is needed"))
			}
			all, err := gmcpkg.WebScope(community[0])
			if err != nil {
				return refusal("issuer", err)
			}
			if len(scope.Namespaces) == 0 {
				scope.Namespaces = all.Namespaces
			}
			if len(scope.Rights) == 0 {
				scope.Rights = all.Rights
			}
			if len(scope.Attestations) == 0 {
				scope.Attestations = all.Attestations
			}
			scope.Platforms, scope.Kinds = all.Platforms, all.Kinds
			if *days == 0 {
				*days = gmcpkg.MaxDays(gmcpkg.RoleWeb)
			}
		}
		if *days == 0 && *role == gmcpkg.RoleDelegate {
			*days = gmcpkg.DefaultDelegateDays
		}
		if *days < 1 || *days > gmcpkg.MaxDays(*role) {
			return refusal("dates", fmt.Errorf("-days is from 1 to %d for a %s", gmcpkg.MaxDays(*role), *role))
		}
		_, view, err := folder(c)
		if err != nil {
			return bad(err)
		}
		issuer, err := signer()
		if err != nil {
			return bad(err)
		}
		if r, ok := view.Revocations.Revoked(issuer, now); ok {
			return refusal("revoked", fmt.Errorf("the signer's certificate path is revoked (%s)", r.Reason))
		}
		k, err := key()
		if err != nil {
			return refusal("wrong_passphrase", err)
		}
		cert, err := gmcpkg.Certify(k, gmcpkg.CertificateSpec{Role: *role, Public: *subjectPub, Scope: scope, IssuedAt: now,
			ValidFrom: now, ValidUntil: now.AddDate(0, 0, *days), IssuerPath: issuer, RootVersion: version, Chain: c, Trust: view})
		if err != nil {
			return bad(err)
		}
		path := append([]gmcpkg.Object{cert}, issuer...)
		name, err := gmcpkg.CertificateFileName(cert)
		if err != nil {
			return bad(err)
		}
		file, err := gmcpkg.CertificateFile(path)
		if err != nil {
			return bad(err)
		}
		dest := filepath.Join(*repoDir, "trust", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return bad(err)
		}
		if err := os.WriteFile(dest, file, 0o644); err != nil {
			return bad(err)
		}
		reply := gmcpkg.Object{"path": anyList(path)}
		if cmd != "trust certify" {
			reply["format"], reply["nonce"], reply["key_id"] = json.Number("1"), req.Nonce, cert["key_id"]
		}
		if err := writeObject(*out, reply); err != nil {
			return bad(err)
		}
		return printJSON(map[string]any{"ok": true, "leaf_sha256": strings.TrimSuffix(filepath.Base(name), ".json"),
			"key_id": cert["key_id"], "valid_from": cert["valid_from"], "valid_until": cert["valid_until"]})

	case "trust revoke":
		if err := need("key", "root", "path", "reason", "effective", "out"); err != nil {
			return err
		}
		c, _, err := chain()
		if err != nil {
			return refusal("bad_root", err)
		}
		at, err := time.Parse(time.RFC3339, *effective)
		if err != nil {
			if at, err = time.Parse(time.DateOnly, *effective); err != nil {
				return refusal("usage", errors.New("-effective is a date or an RFC3339 time"))
			}
		}
		victim, err := readPath(*target)
		if err != nil {
			return bad(err)
		}
		id, _ := victim[0]["key_id"].(string)
		issuer, err := signer()
		if err != nil {
			return bad(err)
		}
		if len(issuer) > 0 && !slices.ContainsFunc(victim[1:], func(o gmcpkg.Object) bool { return o["key_id"] == issuer[0]["key_id"] }) {
			return refusal("issuer", errors.New("only the root or a key above it in its path can revoke a certificate"))
		}
		o, err := gmcpkg.NewRevocation(id, *reason, at, *startKnown, issuer)
		if err != nil {
			return bad(err)
		}
		k, err := key()
		if err != nil {
			return refusal("wrong_passphrase", err)
		}
		if err := gmcpkg.SignObject(k, gmcpkg.SigRevocation, o); err != nil {
			return bad(err)
		}
		// nothing is written that a client would not accept
		if err := (gmcpkg.Revocations{}).Add(c, o); err != nil {
			return bad(err)
		}
		if err := writeObject(*out, o); err != nil {
			return bad(err)
		}
		sum, err := gmcpkg.CanonicalHash(o)
		if err != nil {
			return bad(err)
		}
		if *repoDir != "" {
			if err := fileRevocation(filepath.Join(*repoDir, "trust"), o, sum, len(issuer) == 0, now); err != nil {
				return bad(err)
			}
		}
		return printJSON(map[string]any{"ok": true, "sha256": sum, "target": id})

	case "trust block":
		if err := need("key", "root", "source", "sha", "action", "out"); err != nil {
			return err
		}
		c, _, err := chain()
		if err != nil {
			return refusal("bad_root", err)
		}
		path, err := signer()
		if err != nil {
			return bad(err)
		}
		o, err := gmcpkg.NewBlock(gmcpkg.Block{Source: *source, SourceSHA: *sha, Action: *action, Reason: *reason,
			Time: now.Format(time.RFC3339)}, path)
		if err != nil {
			return bad(err)
		}
		k, err := key()
		if err != nil {
			return refusal("wrong_passphrase", err)
		}
		if len(path) == 0 {
			// a further root key signs what the first wrote
			if old, e := readObject(*out); e == nil && old["source_sha256"] == *sha && old["action"] == *action && old["path"] == nil {
				o = old
			}
			err = gmcpkg.AddRootSignature(k, o)
		} else {
			err = gmcpkg.SignObject(k, gmcpkg.SigBlock, o)
		}
		if err != nil {
			return bad(err)
		}
		// nothing is filed that a client would not accept
		if _, err := gmcpkg.VerifyBlock(c, gmcpkg.Revocations{}, o, now); err != nil {
			if len(path) == 0 {
				if err := writeObject(*out, o); err != nil {
					return bad(err)
				}
				return printJSON(map[string]any{"ok": true, "complete": false, "needs": "another root key's signature"})
			}
			return bad(err)
		}
		if err := writeObject(*out, o); err != nil {
			return bad(err)
		}
		if *repoDir != "" {
			name, err := gmcpkg.BlockFileName(o)
			if err != nil {
				return bad(err)
			}
			name = filepath.Join(*repoDir, "trust", filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
				return bad(err)
			}
			if err := writeObject(name, o); err != nil {
				return bad(err)
			}
		}
		return printJSON(map[string]any{"ok": true, "complete": true})

	case "trust list":
		if err := need("key", "root", "signer-path", "repo"); err != nil {
			return err
		}
		c, _, err := chain()
		if err != nil {
			return refusal("bad_root", err)
		}
		path, err := signer()
		if err != nil {
			return bad(err)
		}
		k, err := key()
		if err != nil {
			return refusal("wrong_passphrase", err)
		}
		b := gmcpkg.TrustBuild{Key: k, Path: path, Now: now, Life: time.Duration(*days) * 24 * time.Hour, After: *after}
		if *previous != "" {
			if b.Previous, err = readObject(*previous); err != nil {
				return bad(err)
			}
		}
		bundle, set, err := gmcpkg.BuildTrust(c, filepath.Join(*repoDir, "trust"), b)
		if err != nil {
			return bad(err)
		}
		if err := os.WriteFile(filepath.Join(*repoDir, gmcpkg.TrustFile), bundle, 0o644); err != nil {
			return bad(err)
		}
		return printJSON(map[string]any{"ok": true, "sequence": set.Sequence, "expires": set.Expires.Format(time.RFC3339)})

	case "trust check":
		if err := need("repo", "root"); err != nil {
			return err
		}
		c, _, err := chain()
		if err != nil {
			return refusal("bad_root", err)
		}
		problems := checkTrustTree(c, *repoDir, now)
		if err := printJSON(map[string]any{"ok": len(problems) == 0, "problems": problems}); err != nil {
			return err
		}
		if len(problems) > 0 {
			return &refused{"problems", errors.New(strings.Join(problems, "; "))}
		}
		return nil

	case "trust verify-path":
		if err := need("path", "root"); err != nil {
			return err
		}
		c, _, err := chain()
		if err != nil {
			return refusal("bad_root", err)
		}
		path, err := readPath(*target)
		if err != nil {
			return refusal("malformed", err)
		}
		q := gmcpkg.PathCheck{Now: now, Revocations: gmcpkg.Revocations{}}
		q.Public, _ = path[0]["public_key"].(string)
		// a game's certificate is good at its own addresses: check it at the first it names
		if scope, ok := path[0]["scope"].(gmcpkg.Object); ok {
			if l, ok := scope["origins"].([]any); ok && len(l) > 0 {
				q.Origin, _ = l[0].(string)
				q.Origin = strings.Replace(q.Origin, "localhost:*", "localhost:1", 1)
			}
		}
		if len(path) > 1 && path[0]["role"] == gmcpkg.RoleDelegate {
			if scope, ok := path[1]["scope"].(gmcpkg.Object); ok {
				if l, ok := scope["origins"].([]any); ok && len(l) > 0 {
					q.Origin, _ = l[0].(string)
				}
			}
		}
		if *repoDir != "" {
			files, view, err := folder(c)
			if err != nil {
				return bad(err)
			}
			q.Revocations, q.Trust = view.Revocations, view
			if _, listed := files["list.json"]; listed {
				if q.Trust, err = gmcpkg.VerifyTrustFiles(c, q.Revocations, files, now, gmcpkg.TrustFloor{}); err != nil {
					// a folder changed since it was signed: judge by what it holds
					q.Trust = view
				}
			}
		}
		res, err := gmcpkg.VerifyPath(c, path, q)
		if err != nil {
			return bad(err)
		}
		if res.ListExpired && q.Trust != nil && !q.Trust.Expires.IsZero() {
			return refusal("list_expired", errors.New("the trust list has expired"))
		}
		return printJSON(map[string]any{"ok": true, "code": "ok", "role": path[0]["role"], "key_id": path[0]["key_id"], "valid_until": path[0]["valid_until"]})

	case "request make":
		if err := need("key", "kind", "out"); err != nil {
			return err
		}
		k, err := key()
		if err != nil {
			return refusal("wrong_passphrase", err)
		}
		r := gmcpkg.CertRequest{Kind: *kind, Public: k.Public(), Namespaces: list(*ns), Origins: list(*origins), Community: *community}
		if *days > 0 {
			r.Expires = now.AddDate(0, 0, *days).Format(time.RFC3339)
		}
		o, err := gmcpkg.NewRequest(r, now)
		if err != nil {
			return bad(err)
		}
		if err := gmcpkg.SignObject(k, gmcpkg.SigRequest, o); err != nil {
			return bad(err)
		}
		if _, err := gmcpkg.VerifyRequest(o, now); err != nil {
			return bad(err)
		}
		if err := writeObject(*out, o); err != nil {
			return bad(err)
		}
		said := map[string]any{"ok": true, "key_id": k.ID(), "nonce": o["nonce"], "expires": o["expires"]}
		if lines, err := proofLines(k, r.Kind, o["nonce"], r.Origins); err != nil {
			return bad(err)
		} else if lines != nil {
			said["proof_lines"] = lines
		}
		return printJSON(said)

	case "request check":
		if err := need("in"); err != nil {
			return err
		}
		o, err := readObject(*in)
		if err != nil {
			return refusal("malformed", err)
		}
		r, err := gmcpkg.VerifyRequest(o, now)
		if err != nil {
			return bad(err)
		}
		_, id, err := gmcpkg.ParsePublic(r.Public)
		if err != nil {
			return bad(err)
		}
		return printJSON(map[string]any{"ok": true, "kind": r.Kind, "public_key": r.Public, "key_id": id, "namespaces": r.Namespaces,
			"origins": r.Origins, "community": r.Community, "nonce": r.Nonce, "expires": r.Expires})

	case "login":
		if err := need("key", "server", "code"); err != nil {
			return err
		}
		k, err := key()
		if err != nil {
			return refusal("wrong_passphrase", err)
		}
		if *rootPath != "" {
			c, _, err := chain()
			if err != nil {
				return refusal("bad_root", err)
			}
			if c.IsRootKey(k.ID()) {
				return refusal("root_key", errors.New("a root key is never used to sign in"))
			}
		}
		o, err := gmcpkg.SignLogin(k, *server, *code)
		if err != nil {
			return bad(err)
		}
		return printJSON(o)
	}
	return errors.New(usage)
}

func anyList(path []gmcpkg.Object) []any {
	out := make([]any, len(path))
	for i, p := range path {
		out[i] = p
	}
	return out
}

// readPath reads a certificate path: {"path":[leaf, ..., topmost]}, or one bare certificate.
func readPath(file string) ([]gmcpkg.Object, error) {
	o, err := readObject(file)
	if err != nil {
		return nil, err
	}
	l, ok := o["path"].([]any)
	if !ok {
		return []gmcpkg.Object{o}, nil
	}
	var out []gmcpkg.Object
	for _, e := range l {
		m, ok := e.(gmcpkg.Object)
		if !ok {
			return nil, errors.New(file + ": not a certificate path")
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, errors.New(file + ": an empty certificate path")
	}
	return out, nil
}

// fileRevocation puts a revocation where the trust list covers it: the root's in revocations.json, any other under
// revoked/.
func fileRevocation(dir string, o gmcpkg.Object, sum string, byRoot bool, now time.Time) error {
	if !byRoot {
		if err := os.MkdirAll(filepath.Join(dir, "revoked"), 0o755); err != nil {
			return err
		}
		return writeObject(filepath.Join(dir, "revoked", sum+".json"), o)
	}
	name := filepath.Join(dir, "revocations.json")
	l := gmcpkg.Object{"format": json.Number("1"), "sequence": json.Number("0"), "entries": []any{}}
	if old, err := readObject(name); err == nil {
		l = old
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	n, _ := strconv.Atoi(fmt.Sprint(l["sequence"]))
	entries, _ := l["entries"].([]any)
	l["sequence"], l["generated_at"], l["entries"] = json.Number(strconv.Itoa(n+1)), now.Format(time.RFC3339), append(entries, o)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return writeObject(name, l)
}

// checkTrustTree reads a repository's trust tree as a client would, and says what is wrong with it.
func checkTrustTree(c *gmcpkg.Chain, repo string, now time.Time) []string {
	problems := []string{}
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	files, err := gmcpkg.ReadTrustDir(filepath.Join(repo, "trust"))
	if err != nil {
		add("%v", err)
		return problems
	}
	revs := gmcpkg.Revocations{}
	set, err := gmcpkg.VerifyTrustFiles(c, revs, files, now, gmcpkg.TrustFloor{})
	if err != nil {
		add("%v", err)
		return problems
	}
	if set.Expired(now) {
		add("the trust list expired on %s", set.Expires.Format(time.RFC3339))
	}
	bundle, err := os.ReadFile(filepath.Join(repo, gmcpkg.TrustFile))
	if err != nil {
		add("%v", err)
	} else if inside, err := gmcpkg.UnpackTrust(bundle); err != nil {
		add("%s: %v", gmcpkg.TrustFile, err)
	} else if len(inside) != len(files) || slices.ContainsFunc(sortedNames(files), func(n string) bool { return string(inside[n]) != string(files[n]) }) {
		add("%s does not hold what trust/ holds", gmcpkg.TrustFile)
	}
	for _, path := range set.Paths {
		q := gmcpkg.PathCheck{Now: now, Revocations: revs, Trust: set, Release: true, Installed: true}
		q.Public, _ = path[0]["public_key"].(string)
		if path[0]["role"] == gmcpkg.RoleGame || len(path) > 1 && path[1]["role"] == gmcpkg.RoleGame {
			continue // good only at the game's addresses
		}
		// a revoked certificate belongs on the list; anything else wrong is a fault of the tree
		if _, err := gmcpkg.VerifyPath(c, path, q); err != nil && gmcpkg.ReasonOf(err) != gmcpkg.CertRevoked {
			add("certificate %v: %v", path[0]["key_id"], err)
		}
	}
	slices.Sort(problems)
	return problems
}

func sortedNames(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// proofLines are what a game's connect screen shows, one line for each address, to prove that whoever made the request
// with this nonce runs the game there. The line must be on the screen before the request is sent: the site looks for
// it then. Nothing is made for another kind of request, or for the test address.
func proofLines(k gmcpkg.Key, kind string, nonce any, origins []string) ([]string, error) {
	var out []string
	if kind != gmcpkg.RoleGame {
		return out, nil
	}
	n, _ := nonce.(string)
	for _, origin := range origins {
		if origin == gmcpkg.LocalWildcard {
			continue
		}
		line, err := gmcpkg.OriginProofLine(k, n, origin)
		if err != nil {
			return nil, err
		}
		out = append(out, line)
	}
	return out, nil
}
