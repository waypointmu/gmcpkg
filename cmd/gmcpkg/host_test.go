package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/waypointmu/gmcpkg"
)

type hostOut struct {
	OK     bool                  `json:"ok"`
	Result map[string]any        `json:"result"`
	Error  struct{ Code string } `json:"error"`
	Raw    string
}

func host(t *testing.T, args ...string) (hostOut, int) {
	t.Helper()
	var out, errb bytes.Buffer
	status := hostMain(args, &out, &errb, nil)
	if strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("stdout is not exactly one line: %q", out.String())
	}
	var o hostOut
	if err := json.Unmarshal(out.Bytes(), &o); err != nil {
		t.Fatalf("stdout is not JSON: %q", out.String())
	}
	o.Raw = out.String()
	return o, status
}

func mustRun(t *testing.T, args ...string) {
	t.Helper()
	if err := run(args); err != nil {
		t.Fatal(args, err)
	}
}

func pubOf(t *testing.T, key string) string {
	t.Helper()
	info, err := gmcpkg.InspectKeyFile(key)
	if err != nil {
		t.Fatal(err)
	}
	return info.Public
}

func source(t *testing.T, dir, id string) string {
	t.Helper()
	src := filepath.Join(dir, strings.ReplaceAll(id, "/", "-"))
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	man := `{"format":1,"id":"` + id + `","kind":"doc","version":"1.0.0","title":"T","description":"d","publisher":{"name":"x"},"license":"MIT","attributes":{"categories":["help"]}}`
	if err := os.WriteFile(filepath.Join(src, "mudpackage.json"), []byte(man), 0o644); err != nil {
		t.Fatal(err)
	}
	return src
}

func TestHostCommands(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "throwaway passphrase")
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	// a certified repository (sole signer under the root) and a self-hosted one with its own key
	mustRun(t, "keygen", "-out", p("root.key"))
	mustRun(t, "keygen", "-out", p("day.key"))
	mustRun(t, "keygen", "-out", p("k2.key"))
	mustRun(t, "root", "-key", p("root.key"), "-namespaces", "dev/demo/*", "-out", p("root-1.json"))
	mustRun(t, "certify", "-key", p("root.key"), "-root", p("root-1.json"), "-subject", p("day.key"), "-namespaces", "dev/demo/*", "-out", p("cert.json"))
	mustRun(t, "certify", "-key", p("root.key"), "-root", p("root-1.json"), "-role", "repository", "-subject", p("day.key"), "-namespaces", "dev/demo/*", "-out", p("repocert.json"))
	mustRun(t, "pack", "-key", p("day.key"), "-cert", p("cert.json"), "-dir", source(t, d, "dev/demo/hello"), "-out", p("hello.mudcpk"))
	mustRun(t, "repo", "-key", p("day.key"), "-cert", p("repocert.json"), "-root", p("root-1.json"), "-id", "dev/demo/main", "-namespaces", "dev/demo/*", "-sequence", "1", "-out", p("repo"), p("hello.mudcpk"))
	giveList(t, p("root.key"), p("root-1.json"), p("repo"))
	mustRun(t, "pack", "-key", p("k2.key"), "-dir", source(t, d, "dev/studio/ship"), "-out", p("ship.mudcpk"))
	mustRun(t, "repo", "-key", p("k2.key"), "-id", "dev/studio/main", "-namespaces", "dev/studio/*", "-sequence", "1", "-out", p("repo2"), p("ship.mudcpk"))

	if o, st := host(t, "contract"); !o.OK || st != 0 || o.Result["commands"] == nil {
		t.Fatal("contract", o.Raw)
	}

	// verify: foreign without a trust file, verified with it, bad when the announced identity differs
	if o, _ := host(t, "verify", p("hello.mudcpk")); o.Result["verdict"] != "foreign" {
		t.Fatal("foreign", o.Raw)
	}
	if err := os.WriteFile(p("trust"), []byte("# our keys\n"+pubOf(t, p("day.key"))+" the studio\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o, _ := host(t, "verify", "-trust-keys", p("trust"), "-root", p("root-1.json"), p("hello.mudcpk"))
	if o.Result["verdict"] != "verified" || o.Result["path"] != "sole" || o.Result["label"] != "the studio" {
		t.Fatal("verified", o.Raw)
	}
	if o, _ := host(t, "verify", "-trust-keys", p("trust"), "-expect-id", "dev/demo/other", p("hello.mudcpk")); o.Result["verdict"] != "bad" || o.Result["path"] != "none" {
		t.Fatal("expect-id", o.Raw)
	}
	if err := os.WriteFile(p("badtrust"), []byte("nonsense\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, _ := host(t, "verify", "-trust-keys", p("badtrust"), p("hello.mudcpk")); o.OK || o.Error.Code != "bad_request" {
		t.Fatal("a typo in the trust file must refuse", o.Raw)
	}
	if o, _ := host(t, "verify", "-max-bytes", "100", p("hello.mudcpk")); o.Error.Code != "too_large" {
		t.Fatal("too_large", o.Raw)
	}
	if _, st := host(t, "verify", "-nope"); st != 2 {
		t.Fatal("a command-line mistake exits 2")
	}

	// repositories
	pin := pubOf(t, p("k2.key"))
	lines := "official " + p("repo") + "\nstudio " + p("repo2") + " " + pin + " our studio\nwrong " + p("repo2") + " " + pubOf(t, p("day.key")) + "\nnokey " + p("repo2") + "\nbroken\n"
	if err := os.WriteFile(p("repos"), []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	o, _ = host(t, "repos", "-root", p("root-1.json"), "-state", p("state"), "-repos", p("repos"), "-probe")
	states := map[string]string{}
	for _, r := range o.Result["repos"].([]any) {
		m := r.(map[string]any)
		states[m["name"].(string)] = m["state"].(string)
	}
	want := map[string]string{"official": "ok", "studio": "ok", "wrong": "key_mismatch", "nokey": "uncertified"}
	for k, v := range want {
		if states[k] != v {
			t.Fatalf("repo %s is %q, want %q (%s)", k, states[k], v, o.Raw)
		}
	}
	if errs := o.Result["errors"].([]any); len(errs) != 1 {
		t.Fatal("the broken line is reported and ignored", o.Raw)
	}

	// fetch: sole through the certified repository, trusted through the pinned one, refusals with codes
	args := func(rest ...string) []string {
		return append([]string{"fetch", "-root", p("root-1.json"), "-state", p("state"), "-repos", p("repos")}, rest...)
	}
	o, _ = host(t, args("-repo", "official", "-out", p("got1.mudcpk"), "dev/demo/hello")...)
	if !o.OK || o.Result["trust"] != "sole" {
		t.Fatal("sole fetch", o.Raw)
	}
	o, _ = host(t, args("-repo", "studio", "-out", p("got2.mudcpk"), "dev/studio/ship")...)
	if !o.OK || o.Result["trust"] != "trusted" {
		t.Fatal("trusted fetch", o.Raw)
	}
	for _, f := range []string{"got1.mudcpk", "got2.mudcpk"} {
		if b, err := os.ReadFile(p(f)); err != nil || gmcpkg.Hash(b) != o.Result["sha256"] && f == "got2.mudcpk" {
			t.Fatal("the written file is not the one reported", f, err)
		}
	}
	if o, _ := host(t, args("-repo", "wrong", "-out", p("x.mudcpk"), "dev/studio/ship")...); o.Error.Code != "key_mismatch" {
		t.Fatal("key_mismatch", o.Raw)
	}
	if o, _ := host(t, args("-repo", "official", "-out", p("x.mudcpk"), "dev/demo/none")...); o.Error.Code != "unknown_name" {
		t.Fatal("unknown_name", o.Raw)
	}
	if _, err := os.Stat(p("x.mudcpk")); err == nil {
		t.Fatal("a refused fetch must write nothing")
	}
	if o, _ := host(t, "fetch", "-state", p("s3"), "-repos", p("repos"), "-repo", "official", "-out", p("x.mudcpk"), "dev/demo/hello"); o.Error.Code != "uncertified" {
		t.Fatal("no root: uncertified", o.Raw)
	}

	// updates
	if err := os.WriteFile(p("inst.json"), []byte(`[{"id":"dev/demo/hello","version":"0.9.0","manifest_sha256":"old","repo":"official"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	o, _ = host(t, "updates", "-root", p("root-1.json"), "-state", p("state"), "-repos", p("repos"), "-repo", "official", "-installed", p("inst.json"))
	ups := o.Result["updates"].([]any)
	if !o.OK || len(ups) != 1 || ups[0].(map[string]any)["to"] != "1.0.0" {
		t.Fatal("updates", o.Raw)
	}
}

// The lifeline (-lifeline): the caller keeps the write end of a pipe on our standard input. When it goes, the command is
// cancelled and stdout holds one JSON object with the code lifeline.
func TestHostLifeline(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "throwaway passphrase")
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	mustRun(t, "keygen", "-out", p("k.key"))
	mustRun(t, "pack", "-key", p("k.key"), "-dir", source(t, d, "dev/studio/ship"), "-out", p("ship.mudcpk"))

	// 1. the caller is alive (the pipe stays open): the command runs normally
	pr, pw := io.Pipe()
	var out, errb bytes.Buffer
	if st := hostMain([]string{"verify", "-lifeline", p("ship.mudcpk")}, &out, &errb, pr); st != 0 || !strings.Contains(out.String(), `"verdict"`) {
		t.Fatalf("with the pipe open the command must run: %d %s", st, out.String())
	}
	pw.Close() // the caller goes away after the command finished: nothing must happen
	time.Sleep(50 * time.Millisecond)

	// 2. the caller is already gone (EOF at once): exit 1, one object, code lifeline
	out.Reset()
	if st := hostMain([]string{"verify", "-lifeline", p("ship.mudcpk")}, &out, &errb, strings.NewReader("")); st != 1 {
		t.Fatalf("a dead caller must exit 1, got %d: %s", st, out.String())
	}
	if strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), `"code":"lifeline"`) {
		t.Fatalf("stdout must be exactly one lifeline envelope: %q", out.String())
	}

	// 3. without the flag standard input is ignored, as before
	out.Reset()
	if st := hostMain([]string{"verify", p("ship.mudcpk")}, &out, &errb, strings.NewReader("")); st != 0 {
		t.Fatalf("no flag: stdin is ignored: %d %s", st, out.String())
	}
}

// The contract advertises what a caller may rely on, and -installed - cannot share standard input with the lifeline.
func TestHostCapabilitiesAndLifelineStdin(t *testing.T) {
	o, _ := host(t, "contract")
	caps, _ := o.Result["capabilities"].([]any)
	found := false
	for _, c := range caps {
		found = found || c == "lifeline"
	}
	if !found {
		t.Fatal("the contract must advertise lifeline", o.Raw)
	}
	var out, errb bytes.Buffer
	d := t.TempDir()
	repos := filepath.Join(d, "repos")
	if err := os.WriteFile(repos, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe() // an open pipe, as a live caller keeps
	defer pw.Close()
	st := hostMain([]string{"updates", "-lifeline", "-installed", "-", "-repos", repos, "-state", filepath.Join(d, "s")}, &out, &errb, pr)
	if st != 2 || !strings.Contains(out.String(), `"code":"bad_flags"`) {
		t.Fatalf("-installed - with -lifeline must be bad_flags and exit 2: %d %s", st, out.String())
	}
}

// host verify answers with the manifest's profiles and targets, so a game can require the marker of a GMCP+
// package (profiles["gmcp-plus"] and a target of platform "gnext").
func TestHostVerifyCarriesProfilesAndTargets(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "throwaway passphrase")
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	mustRun(t, "keygen", "-out", p("day.key"))
	src := filepath.Join(d, "pack")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	man := `{"format":1,"id":"dev/demo/ui","kind":"world","version":"1.0.0","title":"T","description":"d","publisher":{"name":"x"},"license":"MIT",` +
		`"scope":"world","profiles":{"gmcp-plus":{"file":"gmcp.json"}},` +
		`"targets":[{"platform":"gnext","versions":"1","features":["gnext-api-1"],"sandbox":"enforced"}]}`
	for name, body := range map[string]string{"mudpackage.json": man, "gmcp.json": `{"format":1}`} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustRun(t, "pack", "-key", p("day.key"), "-dir", src, "-out", p("ui.mudcpk"))
	o, _ := host(t, "verify", p("ui.mudcpk"))
	pkg, _ := o.Result["package"].(map[string]any)
	if pkg == nil || pkg["kind"] != "world" {
		t.Fatalf("package %s", o.Raw)
	}
	if prof, _ := pkg["profiles"].(map[string]any); prof == nil || prof["gmcp-plus"] == nil {
		t.Fatalf("profiles missing: %s", o.Raw)
	}
	if tg, _ := pkg["targets"].([]any); len(tg) != 1 || tg[0].(map[string]any)["platform"] != "gnext" {
		t.Fatalf("targets missing: %s", o.Raw)
	}
}
