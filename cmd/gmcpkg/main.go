// Command gmcpkg is the signer and repository tool. See README.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/waypointmu/gmcpkg"
)

const usage = `usage:
  gmcpkg keygen  -out FILE [-delegate]   (only a delegate key may be stored without a password)
  gmcpkg root    -key ROOTKEY -namespaces ns/*,... [-revocations-url https://...] -out root-1.json
  gmcpkg renew-root -key ROOTKEY -root root-1.json[,root-2.json...] [-revocations-url URL]
                    [-min-cert-version N] -out root-2.json
  gmcpkg root add-holder    -key HOLDERKEY -root root-1.json[,...] -new NEWKEY -out root-2.json
  gmcpkg root remove-holder -key HOLDERKEY -root root-1.json[,...] -remove KEY|KEYID [-min-cert-version N] -out root-3.json
                    (any one holder signs for the root; NEWKEY and KEY are key files, read without a passphrase)
  gmcpkg certify -key ROOTKEY -root root-1.json -subject everyday.key -namespaces ns/* -out cert.json
  gmcpkg pack    -key everyday.key -cert cert.json -dir SRC -out NAME.mudcpk [-rotation rotation.json] [-with BASE.mudcpk,...]
  gmcpkg check   [-json] [-ignore PATTERN,...] [-no-default-ignore] [-art-pack DIR,...] [-with BASE.mudcpk,...] [-key KEY] SRC     check a source folder, list what ships
  gmcpkg build   -dir SRC -out NAME.mudcpk                                  unsigned, for developer mode
  gmcpkg --version
  gmcpkg open    -out DIR [-root R] FILE.mudcpk|FILE.wpkz        write it out as a source folder (installs nothing)
  gmcpkg open    -out DIR -data DATA -from SOURCE [-pkg-version RANGE] ID   the same, from a source or repository
  gmcpkg rotate  -key OLDKEY -subject new.key -out rotation.json
  gmcpkg wpkz    -out NAME.wpkz FILE.mudcpk
  gmcpkg repo    -key everyday.key -cert cert.json -root root-1.json -id ns/name -namespaces ns/* -sequence N -out DIR [-withdraw SHA,...] [-trust trust.tar.zst] [-wpkz] [-rotation rotation.json] [-asset-url https://...] [-replace] FILE.mudcpk...
  gmcpkg certify ... [-days N] [-attestations sole] [-kinds doc,script] [-rights -origins -platforms]
  gmcpkg sign-record tool-release -key K -cert cert.json -id ID -pkg-version V -sequence N -sums SHA256SUMS -out SHA256SUMS.sig.json [-platforms a,b] [-root R]
  gmcpkg verify-record tool-release -root R[,R2] -record SHA256SUMS.sig.json -sums SHA256SUMS -id ID [-revocations FILE|-fetch-revocations] [-min-sequence N] [-min-version V]
  gmcpkg key-check -key K                 (opens a key with GMCPKG_PASSPHRASE and prints its id)
  gmcpkg key-rekey -key K -out K2         (re-encrypts: GMCPKG_PASSPHRASE old, GMCPKG_NEW_PASSPHRASE new)
  gmcpkg seal -in F -out F.sealed -label L   (encrypts any file with GMCPKG_PASSPHRASE); gmcpkg unseal -in F.sealed [-out F]
  gmcpkg cert-check -root R -cert C -key K -id ID [-revocations FILE]
  gmcpkg revoke  -key ROOTKEY -target KEYID [-reason compromised] -out revocation.json
  gmcpkg verify  -root root-1.json FILE.mudcpk...
  gmcpkg verify-binary FILE...            (is this Linux program ours and unchanged)
` + trustUsage + `
` + webUsage + `
Set GMCPKG_PASSPHRASE to encrypt new keys and to open encrypted ones.

` + managerUsage

// version may be set when building: -ldflags "-X main.version=1.2.3".
var version string

func buildVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	v := info.Main.Version
	if v == "" || v == "(devel)" {
		v = "devel"
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				v += "-" + s.Value[:12]
			}
		}
	}
	return v
}

// sourceRef is a source's name, or a repository location made absolute.
func sourceRef(s string) string {
	if _, err := os.Stat(s); err == nil {
		return location(s)
	}
	return s
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if !errors.Is(err, errShown) {
			fmt.Fprintln(os.Stderr, "gmcpkg:", err)
		}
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
	if cmd == "--version" || cmd == "-version" || cmd == "version" {
		fmt.Println("gmcpkg", buildVersion())
		return nil
	}
	if cmd == "key-check" || cmd == "key-rekey" || cmd == "cert-check" || cmd == "seal" || cmd == "unseal" {
		return keyAdminCommand(cmd, args[1:])
	}
	if cmd == "trust" || cmd == "request" || cmd == "approve" || cmd == "device" || cmd == "login" {
		return trustCommand(args)
	}
	if cmd == "apply" || cmd == "submit" {
		return webCommand(cmd, args[1:])
	}
	if cmd == "root" && len(args) > 1 && (args[1] == "add-holder" || args[1] == "remove-holder") {
		return holderCommand(args[1], args[2:])
	}
	if cmd == "origin" {
		return originCommand(args[1:])
	}
	if cmd == "sign-record" || cmd == "verify-record" {
		return recordCommand(cmd, args[1:])
	}
	if cmd == "verify-binary" {
		return verifyBinaryCommand(args[1:])
	}
	if cmd == "host" {
		os.Exit(hostMain(args[1:], os.Stdout, os.Stderr, os.Stdin))
	}
	if slices.Contains(managerCommands, cmd) {
		return manage(cmd, args[1:], os.Stdout)
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	var (
		out        = f.String("out", "", "output")
		keyPath    = f.String("key", "", "key file")
		rootPath   = f.String("root", "", "root version file(s), comma separated, oldest first")
		certPath   = f.String("cert", "", "certificate, or the path: own certificate first, then each one above it, up to the one the root issued (comma separated)")
		issuerCert = f.String("issuer-cert", "", "certify/revoke: the issuing key is an intermediate; its own certificate path (comma separated, its own first)")
		role       = f.String("role", "sole-signer", "certify: the role")
		subject    = f.String("subject", "", "key file to certify")
		ns         = f.String("namespaces", "", "comma separated")
		attest     = f.String("attestations", "", "certify: attestations granted, comma separated")
		rights     = f.String("rights", "", "certify: rights granted, comma separated")
		origins    = f.String("origins", "", "certify: host:port, comma separated")
		platforms  = f.String("platforms", "", "certify: narrow to these platforms, comma separated")
		withdraw   = f.String("withdraw", "", "repo: manifest hashes of releases taken back, comma separated")
		trustFile  = f.String("trust", "", "repo: the trust.tar.zst to publish with it")
		delegate   = f.Bool("delegate", false, "keygen: a delegate's key, which may be stored without a password")
		kinds      = f.String("kinds", "", "certify: narrow the certificate to these package kinds, comma separated")
		days       = f.Int("days", 0, "certify: days the certificate lasts (default: the longest, up to 365)")
		dir        = f.String("dir", ".", "source folder")
		id         = f.String("id", "", "repository id")
		seq        = f.Int("sequence", 0, "repository sequence, higher every publish")
		revs       = f.String("revocations", "", "revocation files, comma separated")
		target     = f.String("target", "", "key id to revoke")
		revURL     = f.String("revocations-url", "", "https address of the revocation list, kept in the root")
		minCert    = f.Int("min-cert-version", 0, "refuse certificates of root versions before this one")
		reason     = f.String("reason", "compromised", "rotated, expired, retired, compromised or distrusted")
		rotation   = f.String("rotation", "", "rotation record to carry")
		wpkz       = f.Bool("wpkz", false, "also post tar+zstd renditions")
		assetURL   = f.String("asset-url", "", "repo: the https address this publish's release assets are uploaded under")
		replace    = f.Bool("replace", false, "rehearsals only: rewrite a published version with a different manifest")
		ignore     = f.String("ignore", "", "further patterns that do not ship, comma separated")
		noIgnore   = f.Bool("no-default-ignore", false, "ship what is left out by default")
		artPacks   = f.String("art-pack", "", "art library folders to check names against, comma separated")
		with       = f.String("with", "", "releases of dependencies in the same namespace, to check they link, comma separated")
		keepXML    = f.Bool("keep-xml", false, "ship a GMCP+ package's XML beside the compiled files")
		asJSON     = f.Bool("json", false, "machine-readable output")
		pkgVer     = f.String("pkg-version", "", "package version")
		data       = f.String("data", os.Getenv("GMCPKG_DATA"), "data folder, for opening from a source")
		fromSrc    = f.String("from", "", "source name or repository location")
	)
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	pass := os.Getenv("GMCPKG_PASSPHRASE")
	now := time.Now().UTC().Truncate(time.Second)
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
	if *out == "" && cmd != "verify" && cmd != "check" {
		return errors.New("-out is required")
	}
	opts := gmcpkg.BuildOptions{Ignore: list(*ignore), NoDefaults: *noIgnore, KeepXML: *keepXML, ArtPacks: list(*artPacks), LinkWith: list(*with)}
	// signing describes who signs, for the link check; the public key needs no passphrase.
	signing := func() (*gmcpkg.Signing, error) {
		if *keyPath == "" {
			return nil, nil
		}
		info, err := gmcpkg.InspectKeyFile(*keyPath)
		if err != nil {
			return nil, err
		}
		s := &gmcpkg.Signing{Public: info.Public, Now: now}
		if *certPath != "" {
			if s.Cert, s.Parents, err = readCerts(*certPath); err != nil {
				return nil, err
			}
		}
		if *rotation != "" {
			if s.Rotation, err = readObject(*rotation); err != nil {
				return nil, err
			}
		}
		if *rootPath != "" {
			built, err := roots()
			if err != nil {
				return nil, err
			}
			if s.Chain, err = gmcpkg.VerifyChain(built[0], built[1:]...); err != nil {
				return nil, err
			}
		}
		return s, nil
	}

	switch cmd {
	case "keygen":
		k, err := gmcpkg.NewKey()
		if err != nil {
			return err
		}
		switch {
		case pass != "":
			err = k.Save(*out, pass)
		case !*delegate:
			return errors.New("set GMCPKG_PASSPHRASE: only a delegate key (-delegate) may be stored without a password")
		default:
			if err = k.SaveUnprotected(*out); err == nil {
				fmt.Fprintln(os.Stderr, "warning: key stored unencrypted: it signs only what a delegate signs")
			}
		}
		if err != nil {
			return err
		}
		fmt.Println("key id", k.ID())
		return nil
	case "root":
		k, err := key()
		if err != nil {
			return err
		}
		o, err := gmcpkg.NewBootstrapRootWith(k, list(*ns), now, now.AddDate(1, 0, 0),
			gmcpkg.RootOptions{RevocationsURL: *revURL, MinCertificateRootVersion: *minCert})
		if err != nil {
			return err
		}
		return writeObject(*out, o)
	case "renew-root":
		// The next root version, signed by the same holder. Clients that have only an older
		// version accept it from a repository that carries it (root/<n>.json).
		k, err := key()
		if err != nil {
			return err
		}
		chain, err := roots()
		if err != nil {
			return err
		}
		if _, err := gmcpkg.VerifyChain(chain[0], chain[1:]...); err != nil {
			return err
		}
		prev := chain[len(chain)-1]
		var reserved []string
		for _, n := range prev["reserved_namespaces"].([]any) {
			reserved = append(reserved, fmt.Sprint(n))
		}
		if add := list(*ns); add != nil {
			reserved = add
		}
		o, err := gmcpkg.NextRootWith(prev, k, k, reserved, now, now.AddDate(1, 0, 0),
			gmcpkg.RootOptions{RevocationsURL: *revURL, MinCertificateRootVersion: *minCert})
		if err != nil {
			return err
		}
		if _, err := gmcpkg.VerifyChain(chain[0], append(chain[1:], o)...); err != nil {
			return fmt.Errorf("this key is not the current root holder: %w", err)
		}
		return writeObject(*out, o)
	case "certify":
		k, err := key()
		if err != nil {
			return err
		}
		// only the public part of the key being certified is needed: no passphrase for it
		sub, err := gmcpkg.InspectKeyFile(*subject)
		if err != nil {
			return err
		}
		if !sub.Encrypted && *role != gmcpkg.RoleDelegate {
			return errors.New("only a delegate key may be stored without a password")
		}
		defaulted := *days == 0
		if *role == gmcpkg.RoleWeb && *issuerCert != "" {
			community, _, err := readCerts(*issuerCert)
			if err != nil {
				return err
			}
			all, err := gmcpkg.WebScope(community)
			if err != nil {
				return err
			}
			if *ns == "" {
				*ns = strings.Join(all.Namespaces, ",")
			}
			if *rights == "" {
				*rights = strings.Join(all.Rights, ",")
			}
			if *attest == "" {
				*attest = strings.Join(all.Attestations, ",")
			}
		}
		if defaulted {
			*days = min(gmcpkg.MaxDays(*role), 365)
			if *role == gmcpkg.RoleDelegate {
				*days = gmcpkg.DefaultDelegateDays
			}
		}
		if *days < 1 || *days > gmcpkg.MaxDays(*role) {
			return fmt.Errorf("-days is from 1 to %d", gmcpkg.MaxDays(*role))
		}
		scope := gmcpkg.Scope{Namespaces: list(*ns), Attestations: list(*attest), Kinds: list(*kinds), Rights: list(*rights),
			Origins: list(*origins), Platforms: list(*platforms)}
		if scope.Attestations == nil && *role == gmcpkg.RoleSole {
			scope.Attestations = []string{gmcpkg.AttestSole}
		}
		if scope.Rights == nil && *role == gmcpkg.RoleRepository {
			scope.Rights = []string{gmcpkg.RightSignRepo}
		}
		spec := gmcpkg.CertificateSpec{Role: *role, Public: sub.Public, Scope: scope, ValidFrom: now, ValidUntil: now.AddDate(0, 0, *days)}
		if *issuerCert != "" {
			ic, ip, err := readCerts(*issuerCert)
			if err != nil {
				return err
			}
			spec.IssuerPath = append([]gmcpkg.Object{ic}, ip...)
		} else {
			r, err := roots()
			if err != nil {
				return err
			}
			spec.RootVersion = len(r)
			// the longest by default is no longer than the root has left
			var top struct {
				Expires time.Time `json:"expires"`
			}
			b, err := gmcpkg.Canonical(r[len(r)-1])
			if err != nil {
				return err
			}
			if err := json.Unmarshal(b, &top); err != nil {
				return err
			}
			if defaulted && spec.ValidUntil.After(top.Expires) {
				spec.ValidUntil = top.Expires
			}
		}
		o, err := gmcpkg.Certify(k, spec)
		if err != nil {
			return err
		}
		return writeObject(*out, o)
	case "revoke":
		k, err := key()
		if err != nil {
			return err
		}
		var o gmcpkg.Object
		if *issuerCert != "" {
			ic, ip, err := readCerts(*issuerCert)
			if err != nil {
				return err
			}
			o, err = gmcpkg.RevokeUnder(k, append([]gmcpkg.Object{ic}, ip...), *target, *reason, now, false)
			if err != nil {
				return err
			}
		} else {
			o, err = gmcpkg.Revoke(k, *target, *reason, now, false)
			if err != nil {
				return err
			}
		}
		return writeObject(*out, o)
	case "pack":
		k, err := key()
		if err != nil {
			return err
		}
		cert, parents, err := readCerts(*certPath)
		if err != nil {
			return err
		}
		opts.Parents = parents
		records := map[string]gmcpkg.Object{}
		if *rotation != "" {
			if records["rotation"], err = readObject(*rotation); err != nil {
				return err
			}
		}
		b, err := gmcpkg.PackFolder(*dir, k, cert, now, records, opts)
		if err != nil {
			return err
		}
		if opts.Signing, err = signing(); err != nil {
			return err
		}
		report, err := gmcpkg.CheckSource(*dir, opts)
		if err != nil {
			return err
		}
		for _, w := range report.Warnings {
			if strings.HasPrefix(w.Code, "link_") || w.Code == "bundled_cairn" {
				fmt.Fprintln(os.Stderr, "warning:", w.File, w.Code, w.Message)
			}
		}
		return os.WriteFile(*out, b, 0o644)
	case "build":
		b, err := gmcpkg.Build(*dir, opts)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, b, 0o644)
	case "check":
		if f.NArg() == 1 {
			*dir = f.Arg(0)
		}
		var err error
		if opts.Signing, err = signing(); err != nil {
			return err
		}
		r, err := gmcpkg.CheckSource(*dir, opts)
		if err != nil {
			return err
		}
		if *asJSON {
			if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
				return err
			}
		} else {
			for _, file := range r.Files {
				fmt.Printf("ships     %s (%d bytes)\n", file.Path, file.Size)
			}
			for _, x := range r.Excluded {
				fmt.Println("left out ", x)
			}
			for _, e := range r.Errors {
				fmt.Println("problem  ", e.Field, e.Message)
			}
			for _, w := range r.Warnings {
				if w.Line > 0 {
					w.File = fmt.Sprintf("%s:%d", w.File, w.Line)
				}
				fmt.Println("warning  ", w.File, w.Code, w.Message)
			}
		}
		if len(r.Errors) > 0 {
			return fmt.Errorf("%d problem(s)", len(r.Errors))
		}
		return nil
	case "open":
		if f.NArg() != 1 {
			return errors.New(usage)
		}
		var chain *gmcpkg.Chain
		var built []gmcpkg.Object
		var err error
		if *rootPath != "" {
			if built, err = roots(); err != nil {
				return err
			}
			if chain, err = gmcpkg.VerifyChain(built[0], built[1:]...); err != nil {
				return err
			}
		}
		var project gmcpkg.Project
		if *fromSrc == "" {
			b, err := os.ReadFile(f.Arg(0))
			if err != nil {
				return err
			}
			if project, err = gmcpkg.Unpack(b, *out, f.Arg(0), chain); err != nil {
				return err
			}
		} else {
			if *data == "" {
				return errors.New("-data or $GMCPKG_DATA names the data folder")
			}
			m, err := gmcpkg.OpenManager(gmcpkg.Config{Dir: *data, Roots: built, Platform: "studio", Version: "0.1.0"})
			if err != nil {
				return err
			}
			if project, err = m.OpenProject(context.Background(), gmcpkg.ProjectRequest{Dir: *out, ID: f.Arg(0),
				Version: *pkgVer, Source: sourceRef(*fromSrc)}); err != nil {
				return err
			}
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(project)
		}
		fmt.Printf("%s %s opened in %s; signature %s\n", project.ID, project.Version, project.Dir, project.Signature.Status)
		for _, w := range project.Warnings {
			fmt.Println("warning:", w)
		}
		return nil
	case "rotate":
		k, err := key()
		if err != nil {
			return err
		}
		next, err := gmcpkg.LoadKey(*subject, pass)
		if err != nil {
			return err
		}
		o, err := gmcpkg.Rotate(k, next.Public(), now)
		if err != nil {
			return err
		}
		return writeObject(*out, o)
	case "wpkz":
		if f.NArg() != 1 {
			return errors.New(usage)
		}
		b, err := os.ReadFile(f.Arg(0))
		if err != nil {
			return err
		}
		z, err := gmcpkg.ToTarZstd(b)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, z, 0o644)
	case "repo":
		if *revs != "" {
			return errors.New("repo takes no -revocations: keys are revoked under trust/ (-trust), and -withdraw takes back releases by manifest hash")
		}
		k, err := key()
		if err != nil {
			return err
		}
		o := gmcpkg.RepoOptions{ID: *id, Name: *id, Role: "independent", Namespaces: list(*ns), Sequence: *seq,
			Now: now, Expires: now.AddDate(1, 0, 0), Signer: k, TarZstd: *wpkz, Replace: *replace}
		if *id == "" || *seq < 1 {
			return errors.New("-id and -sequence are required")
		}
		if *certPath != "" {
			o.Role = "registry"
			if o.Cert, o.Parents, err = readCerts(*certPath); err != nil {
				return err
			}
			if o.Roots, err = roots(); err != nil {
				return err
			}
		}
		o.Withdrawn = list(*withdraw)
		if *assetURL != "" {
			if !strings.HasPrefix(*assetURL, "https://") {
				return errors.New("-asset-url takes an https address")
			}
			o.AssetURL = *assetURL
			o.Asset = func(file, url string) { fmt.Printf("release asset: %s -> %s\n", filepath.Join(*out, file), url) }
		}
		if *trustFile != "" {
			if o.Trust, err = os.ReadFile(*trustFile); err != nil {
				return err
			}
		}
		if *rotation != "" {
			if o.Rotation, err = readObject(*rotation); err != nil {
				return err
			}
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
		if *revs != "" {
			var rb [][]byte
			for _, rp := range strings.Split(*revs, ",") {
				b, err := os.ReadFile(strings.TrimSpace(rp))
				if err != nil {
					return err
				}
				rb = append(rb, b)
			}
			if err := c.Revocations().AddRevocationFiles(chain, rb); err != nil {
				return fmt.Errorf("-revocations: %w", err)
			}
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

// readCerts reads a certificate path given as a comma separated list of files, the signer's own certificate first and
// the one the root issued last (document 12, section 4). The first is the certificate, the rest its parents.
func readCerts(spec string) (cert gmcpkg.Object, parents []gmcpkg.Object, err error) {
	if spec == "" {
		return nil, nil, nil
	}
	var all []gmcpkg.Object
	for _, f := range strings.Split(spec, ",") {
		p, err := readPath(strings.TrimSpace(f))
		if err != nil {
			return nil, nil, err
		}
		all = append(all, p...)
	}
	return all[0], all[1:], nil
}
