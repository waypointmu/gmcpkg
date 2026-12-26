package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/waypointmu/gmcpkg"
)

// The release flow of the tool itself: the root certifies a release key for six months, CI signs SHA256SUMS with it
// without a prompt, and a verifier checks the record, the chain, the rollback numbers and the revocations.
func TestToolReleaseRecord(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "ci passphrase")
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	mustRun(t, "keygen", "-out", p("root.key"))
	mustRun(t, "keygen", "-out", p("release.key"))
	mustRun(t, "root", "-key", p("root.key"), "-namespaces", "dev/waypointmu/*", "-out", p("root-1.json"))
	mustRun(t, "certify", "-key", p("root.key"), "-root", p("root-1.json"), "-subject", p("release.key"),
		"-namespaces", "dev/waypointmu/gmcpkg-tool", "-rights", "publish,sign-release", "-days", "180", "-out", p("cert.json"))
	if err := os.WriteFile(p("SHA256SUMS"), []byte("aaaa  gmcpkg-linux-amd64\nbbbb  gmcpkg-darwin-arm64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const id = "dev/waypointmu/gmcpkg-tool"
	sign := func(seq string) error {
		return run([]string{"sign-record", "tool-release", "-key", p("release.key"), "-cert", p("cert.json"), "-root", p("root-1.json"),
			"-id", id, "-pkg-version", "1.2.0", "-sequence", seq, "-platforms", "linux-amd64,darwin-arm64", "-sums", p("SHA256SUMS"), "-out", p("rec.json")})
	}
	verify := func(extra ...string) error {
		return run(append([]string{"verify-record", "tool-release", "-root", p("root-1.json"), "-record", p("rec.json"), "-sums", p("SHA256SUMS"), "-id", id}, extra...))
	}
	if err := sign("7"); err != nil {
		t.Fatal(err)
	}
	if err := verify(); err != nil {
		t.Fatal("a good record", err)
	}
	var r *refused
	if err := verify("-min-sequence", "8"); !errors.As(err, &r) || r.code != "rollback" {
		t.Fatal("a lower sequence is a rollback", err)
	}
	if err := verify("-min-version", "1.3.0"); !errors.As(err, &r) || r.code != "rollback" {
		t.Fatal("a lower version is a downgrade", err)
	}
	if err := run([]string{"verify-record", "tool-release", "-root", p("root-1.json"), "-record", p("rec.json"), "-sums", p("SHA256SUMS"), "-id", "dev/waypointmu/other"}); !errors.As(err, &r) || r.code != "wrong_id" {
		t.Fatal("a record for another id", err)
	}
	if err := os.WriteFile(p("SHA256SUMS2"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify-record", "tool-release", "-root", p("root-1.json"), "-record", p("rec.json"), "-sums", p("SHA256SUMS2"), "-id", id}); !errors.As(err, &r) || r.code != "sums_mismatch" {
		t.Fatal("altered sums", err)
	}
	// signing outside the certificate's scope, or with a wrong passphrase, is refused before anything is written
	if err := run([]string{"sign-record", "tool-release", "-key", p("release.key"), "-cert", p("cert.json"), "-root", p("root-1.json"), "-id", "dev/waypointmu/help",
		"-pkg-version", "1.0.0", "-sequence", "1", "-sums", p("SHA256SUMS"), "-out", p("x.json")}); err == nil {
		t.Fatal("the certificate does not cover dev/waypointmu/help")
	}
	// a revoked key is refused once the root's list says so
	mustRun(t, "revoke", "-key", p("root.key"), "-target", keyIDOf(t, p("release.key")), "-reason", "compromised", "-out", p("rev1.json"))
	revs := `{"format":1,"sequence":3,"generated_at":"2026-12-09T00:00:00Z","entries":[` + string(mustRead(t, p("rev1.json"))) + `]}`
	if err := os.WriteFile(p("revocations.json"), []byte(revs), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verify("-revocations", p("revocations.json")); !errors.As(err, &r) || r.code != "revoked" {
		t.Fatal("a revoked key", err)
	}
	if err := verify("-revocations", p("revocations.json"), "-min-revocations-sequence", "9"); !errors.As(err, &r) || r.code != "rollback" {
		t.Fatal("an older revocation list is a rollback", err)
	}
	// a root that names a revocations_url makes an update fail closed when the list is not given
	mustRun(t, "root", "-key", p("root.key"), "-namespaces", "dev/waypointmu/*", "-revocations-url", "https://example.org/revocations.json", "-out", p("root-u.json"))
	mustRun(t, "certify", "-key", p("root.key"), "-root", p("root-u.json"), "-subject", p("release.key"), "-namespaces", "dev/waypointmu/gmcpkg-tool", "-rights", "sign-release", "-days", "180", "-out", p("cert-u.json"))
	if err := run([]string{"sign-record", "tool-release", "-key", p("release.key"), "-cert", p("cert-u.json"), "-id", id, "-pkg-version", "1.2.0", "-sequence", "1", "-sums", p("SHA256SUMS"), "-out", p("rec-u.json")}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify-record", "tool-release", "-root", p("root-u.json"), "-record", p("rec-u.json"), "-sums", p("SHA256SUMS"), "-id", id}); !errors.As(err, &r) || r.code != "revocations_required" {
		t.Fatal("no revocation list: fail closed", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func keyIDOf(t *testing.T, key string) string {
	t.Helper()
	info, err := gmcpkg.InspectKeyFile(key)
	if err != nil {
		t.Fatal(err)
	}
	return info.ID
}

// key-check, key-rekey and cert-check: the building blocks of the vault program.
func TestKeyAdminCommands(t *testing.T) {
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	t.Setenv("GMCPKG_PASSPHRASE", "old pass")
	mustRun(t, "keygen", "-out", p("root.key"))
	mustRun(t, "keygen", "-out", p("sub.key"))
	mustRun(t, "root", "-key", p("root.key"), "-namespaces", "dev/waypointmu/*", "-out", p("root-1.json"))
	mustRun(t, "certify", "-key", p("root.key"), "-root", p("root-1.json"), "-subject", p("sub.key"), "-namespaces", "dev/waypointmu/*", "-days", "30", "-out", p("cert.json"))
	if err := run([]string{"cert-check", "-root", p("root-1.json"), "-cert", p("cert.json"), "-key", p("sub.key"), "-id", "dev/waypointmu/x"}); err != nil {
		t.Fatal(err)
	}
	var r *refused
	if err := run([]string{"cert-check", "-root", p("root-1.json"), "-cert", p("cert.json"), "-key", p("sub.key"), "-id", "dev/other/x"}); !errors.As(err, &r) || r.code != "namespace" {
		t.Fatal("wrong namespace", err)
	}
	t.Setenv("GMCPKG_NEW_PASSPHRASE", "new pass")
	if err := run([]string{"key-rekey", "-key", p("root.key"), "-out", p("root2.key")}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"key-check", "-key", p("root2.key")}); !errors.As(err, &r) || r.code != "wrong_passphrase" {
		t.Fatal("the old passphrase must not open the re-encrypted key", err)
	}
	t.Setenv("GMCPKG_PASSPHRASE", "new pass")
	if err := run([]string{"key-check", "-key", p("root2.key")}); err != nil {
		t.Fatal(err)
	}
}

func TestSealUnseal(t *testing.T) {
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	t.Setenv("GMCPKG_PASSPHRASE", "vault pass")
	if err := os.WriteFile(p("secret.txt"), []byte("token-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"seal", "-in", p("secret.txt"), "-out", p("s.sealed"), "-label", "github"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"unseal", "-in", p("s.sealed"), "-out", p("back.txt")}); err != nil {
		t.Fatal(err)
	}
	if string(mustRead(t, p("back.txt"))) != "token-123\n" {
		t.Fatal("round trip")
	}
	t.Setenv("GMCPKG_PASSPHRASE", "other")
	var r *refused
	if err := run([]string{"unseal", "-in", p("s.sealed")}); !errors.As(err, &r) || r.code != "wrong_passphrase" {
		t.Fatal("wrong passphrase", err)
	}
}

func TestRekeyPlain(t *testing.T) {
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	t.Setenv("GMCPKG_PASSPHRASE", "vault pass")
	mustRun(t, "keygen", "-out", p("k.key"))
	if err := run([]string{"key-rekey", "-key", p("k.key"), "-out", p("plain.key"), "-plain"}); err != nil {
		t.Fatal(err)
	}
	info, err := gmcpkg.InspectKeyFile(p("plain.key"))
	if err != nil || info.Encrypted {
		t.Fatal("the delegate copy must be unprotected", info, err)
	}
	t.Setenv("GMCPKG_PASSPHRASE", "")
	if _, err := gmcpkg.LoadKey(p("plain.key"), ""); err != nil {
		t.Fatal("an unprotected key opens without a passphrase", err)
	}
}

// A repository takes back releases, not keys: a key revocation handed to it is refused, not dropped.
func TestRepoRefusesKeyRevocations(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "repo passphrase")
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	mustRun(t, "keygen", "-out", p("key"))
	for _, bad := range [][]string{{"-revocations", p("revocation.json")}, {"-withdraw", p("revocation.json")}} {
		args := append([]string{"repo", "-key", p("key"), "-id", "dev/me/main", "-namespaces", "dev/me/*", "-sequence", "1", "-out", p("repo")}, bad...)
		if err := run(args); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, err := os.Stat(p("repo")); err == nil {
		t.Fatal("something was written")
	}
}
