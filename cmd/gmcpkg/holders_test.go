package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A root with two holders: each signs certificates and revocations alone, a renewal keeps both, and the last one stays.
func TestRootHolders(t *testing.T) {
	t.Setenv("GMCPKG_PASSPHRASE", "holder pass")
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	for _, k := range []string{"a", "b", "sub"} {
		mustRun(t, "keygen", "-out", p(k+".key"))
	}
	mustRun(t, "root", "-key", p("a.key"), "-namespaces", "c/waypointmu/*", "-out", p("r1.json"))
	no := func(args ...string) {
		t.Helper()
		if run(args) == nil {
			t.Fatal("accepted:", args)
		}
	}
	add := []string{"root", "add-holder", "-root", p("r1.json"), "-out", p("r2.json")}
	no(append(add, "-key", p("b.key"), "-new", p("b.key"))...) // not a holder yet
	no(append(add, "-key", p("a.key"), "-new", p("a.key"))...) // already one
	mustRun(t, append(add, "-key", p("a.key"), "-new", p("b.key"))...)

	two := p("r1.json") + "," + p("r2.json")
	mustRun(t, "renew-root", "-key", p("b.key"), "-root", two, "-out", p("r3.json"))
	three := two + "," + p("r3.json")
	for _, holder := range []string{"a", "b"} {
		cert := p(holder + ".cert.json")
		mustRun(t, "certify", "-key", p(holder+".key"), "-root", three, "-subject", p("sub.key"), "-namespaces", "dev/me/*", "-out", cert)
		check := []string{"cert-check", "-root", three, "-cert", cert, "-key", p("sub.key"), "-id", "dev/me/x"}
		mustRun(t, check...)
		revoked := p(holder + ".revoked.json")
		mustRun(t, "revoke", "-key", p(holder+".key"), "-target", keyIDOf(t, p("sub.key")), "-reason", "retired", "-out", revoked)
		b, err := os.ReadFile(revoked)
		if err != nil {
			t.Fatal(err)
		}
		list := p(holder + ".list.json")
		if err := os.WriteFile(list, []byte(`{"format":1,"sequence":1,"generated_at":"2027-01-01T00:00:00Z","entries":[`+string(b)+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var r *refused
		if err := run(append(check, "-revocations", list)); !errors.As(err, &r) || r.code != "revoked" {
			t.Fatal(holder, "revocation by a holder:", err)
		}
	}

	remove := []string{"root", "remove-holder", "-root", three, "-out", p("r4.json")}
	no(append(remove, "-key", p("a.key"), "-remove", p("a.key"))...) // the signer stays
	no(append(remove, "-key", p("sub.key"), "-remove", p("b.key"))...)
	mustRun(t, append(remove, "-key", p("b.key"), "-remove", keyIDOf(t, p("a.key")))...)
	four := three + "," + p("r4.json")
	no("root", "remove-holder", "-key", p("b.key"), "-root", four, "-remove", p("b.key"), "-out", p("r5.json"))
	no("renew-root", "-key", p("a.key"), "-root", four, "-out", p("r5.json"))
	mustRun(t, "renew-root", "-key", p("b.key"), "-root", four, "-out", p("r5.json"))
}
