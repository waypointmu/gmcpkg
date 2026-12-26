package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The offline vault's whole round, with throwaway keys: a root, an intermediate, a list key, a request, its approval,
// a delegate, the list, a revocation and a login.
func TestTrustCommands(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "throwaway passphrase")
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }
	repo := p("repo")
	for _, k := range []string{"root", "mid", "list", "author"} {
		mustRun(t, "keygen", "-out", p(k+".key"))
	}
	mustRun(t, "root", "-key", p("root.key"), "-namespaces", "c/waypointmu/*", "-out", p("root.json"))
	certify := func(key, signer, role, subject, out string, more ...string) []string {
		args := []string{"trust", "certify", "-key", p(key + ".key"), "-root", p("root.json"), "-role", role, "-repo", repo, "-out", p(out)}
		if signer != "" {
			args = append(args, "-signer-path", p(signer))
		}
		if subject != "" {
			args = append(args, "-subject-public", pubOf(t, p(subject+".key")))
		}
		return append(args, more...)
	}
	mustRun(t, certify("root", "", "intermediate", "mid", "mid.path", "-days", "300", "-namespaces", "c/waypointmu/*", "-rights", "approve-authors,approve-games,sign-release,block")...)
	mustRun(t, certify("root", "", "list", "list", "list.path", "-days", "180")...)

	mustRun(t, "request", "make", "-key", p("author.key"), "-kind", "author", "-days", "14", "-namespaces", "c/waypointmu/quill", "-out", p("req.json"))
	mustRun(t, "request", "check", "-in", p("req.json"))
	if run([]string{"approve", "-key", p("mid.key"), "-root", p("root.json"), "-signer-path", p("mid.path"), "-request", p("req.json"),
		"-namespaces", "c/waypointmu/other", "-days", "90", "-repo", repo, "-out", p("bad.path")}) == nil {
		t.Fatal("an approval gave what was not asked for")
	}
	mustRun(t, "approve", "-key", p("mid.key"), "-root", p("root.json"), "-signer-path", p("mid.path"), "-request", p("req.json"),
		"-days", "90", "-repo", repo, "-out", p("author.path"))

	// an agent's key: no password, and only a delegate certificate
	t.Setenv("GMCPKG_PASSPHRASE", "")
	mustRun(t, "keygen", "-delegate", "-out", p("agent.key"))
	t.Setenv("GMCPKG_PASSPHRASE", "throwaway passphrase")
	mustRun(t, certify("author", "author.path", "delegate", "agent", "agent.path", "-namespaces", "c/waypointmu/quill")...)
	if run(certify("mid", "mid.path", "sole-signer", "agent", "no.path", "-days", "30", "-namespaces", "c/waypointmu/x")) == nil {
		t.Fatal("an intermediate without the sole attestation certified a sole signer")
	}

	// a block by the community, and one by the root; a key without the right cannot
	block := func(key, out string, more ...string) []string {
		return append([]string{"trust", "block", "-key", p(key + ".key"), "-root", p("root.json"), "-source", "mudlet",
			"-sha", strings.Repeat("ab", 32), "-action", "block", "-reason", "bad", "-out", p(out), "-repo", repo}, more...)
	}
	mustRun(t, block("mid", "block.json", "-signer-path", p("mid.path"))...)
	mustRun(t, block("root", "rootblock.json")...)
	if run(block("author", "no.json", "-signer-path", p("author.path"))) == nil {
		t.Fatal("an author blocked a package")
	}

	mustRun(t, "trust", "list", "-key", p("list.key"), "-root", p("root.json"), "-signer-path", p("list.path"), "-repo", repo, "-days", "14", "-sequence-after", "4")
	mustRun(t, "trust", "check", "-repo", repo, "-root", p("root.json"))
	mustRun(t, "trust", "verify-path", "-path", p("agent.path"), "-root", p("root.json"), "-repo", repo)

	mustRun(t, "trust", "revoke", "-key", p("mid.key"), "-root", p("root.json"), "-signer-path", p("mid.path"), "-path", p("author.path"),
		"-reason", "compromised", "-effective", "2000-01-01", "-start-known=true", "-out", p("rev.json"), "-repo", repo)
	if run([]string{"trust", "verify-path", "-path", p("author.path"), "-root", p("root.json"), "-repo", repo}) == nil {
		t.Fatal("a revoked certificate verified")
	}
	mustRun(t, "trust", "build", "-key", p("list.key"), "-root", p("root.json"), "-signer-path", p("list.path"), "-repo", repo, "-sequence-after", "5")
	mustRun(t, "trust", "verify", "-repo", repo, "-root", p("root.json"))
	if _, err := os.Stat(filepath.Join(repo, "trust.tar.zst")); err != nil {
		t.Fatal(err)
	}

	mustRun(t, "login", "-key", p("agent.key"), "-server", "https://packages.example", "-code", "K7QJ", "-root", p("root.json"))
	if run([]string{"login", "-key", p("root.key"), "-server", "https://packages.example", "-code", "K7QJ", "-root", p("root.json")}) == nil {
		t.Fatal("a root key signed in")
	}
}

// giveList certifies a list key and signs a trust list into a repository: without one nothing runs unasked.
func giveList(t *testing.T, rootKey, root, repo string) {
	t.Helper()
	dir := t.TempDir()
	key, path := filepath.Join(dir, "list.key"), filepath.Join(dir, "list.path")
	mustRun(t, "keygen", "-out", key)
	mustRun(t, "trust", "certify", "-key", rootKey, "-root", root, "-role", "list", "-subject-public", pubOf(t, key), "-days", "30", "-repo", repo, "-out", path)
	mustRun(t, "trust", "list", "-key", key, "-root", root, "-signer-path", path, "-repo", repo)
}
