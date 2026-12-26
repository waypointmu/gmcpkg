package gmcpkg

import (
	"testing"
	"time"
)

// signedOutside is a package signed with a certificate that does not cover its id, which Pack itself will not make.
func signedOutside(t *testing.T, id string, key Key, path ...Object) []byte {
	t.Helper()
	src, err := walkSource(pkgSpec{id: id, version: "1.0.0"}.app(t), BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mb := must(src.check())
	rec := Object{"record": "author", "scheme": "ed25519", "key_id": key.ID(), "public_key": key.Public(),
		"signed_at": stamp(t0), "manifest_sha256": Hash(mb), "path": pathOf(path[0], path[1:])}
	must0(t, key.signOne("author", rec))
	return must(writeArchive(mb, src.payload, map[string]Object{"author": rec}))
}

// A dev/alice certificate is good for dev/alice only. With a current trust list, and nobody holding dev/bob, a dev/bob
// package it signed is refused for the name itself, when verified and when installed.
func TestCertificateDoesNotReachAnotherPublisher(t *testing.T) {
	for _, role := range []string{RoleSole, RoleDelegate} {
		t.Run(role, func(t *testing.T) {
			b := newBench(t)
			key, until := must(NewKey()), t0.AddDate(0, 2, 0)
			scope := Scope{Namespaces: []string{"dev/alice/*"}, Rights: []string{RightPublish}}
			if role == RoleSole {
				scope.Attestations = []string{AttestSole}
			}
			cert := must(Certify(b.rootKey, CertificateSpec{Role: role, Public: key.Public(), RootVersion: 1,
				ValidFrom: t0, ValidUntil: until, Scope: scope}))
			trust := bundle(t, b.rootKey, b.root, 1, t0, nil, nil)
			client := NewClient(b.chain, "mudlet", "4.19.0")
			client.Now = func() time.Time { return b.now }
			must0(t, client.LoadTrust(trust))

			own := must(Open(must(PackFolder(pkgSpec{id: "dev/alice/map", version: "1.0.0"}.app(t), key, cert, t0, nil, BuildOptions{}))))
			if _, err := client.Verify(own, nil); err != nil {
				t.Fatal("its own name:", err)
			}
			data := signedOutside(t, "dev/bob/map", key, cert)
			if _, err := client.Verify(must(Open(data)), nil); ReasonOf(err) != CertNamespace {
				t.Fatal("verify:", err)
			}

			// the manager takes its list from a source
			b.add("main", b.repo("", 1, nil, false, b.release(pkgSpec{version: "1.0.0"})), SourceConfig{})
			p, err := b.m.PrepareFiles(ctx, FileRequest{Paths: []string{b.file(data)}, World: "w"})
			must0(t, err)
			_, err = p.Commit(Approval{})
			refused(t, err, "nothing in this plan can be installed")
			if len(p.Plan.Changes) != 1 || p.Plan.Changes[0].Action != ActionRefused || p.Plan.Changes[0].Error != "signer may not sign dev/bob/map" {
				t.Fatalf("install: %+v", p.Plan.Changes)
			}
			// packing it is refused too
			_, err = PackFolder(pkgSpec{id: "dev/bob/map", version: "1.0.0"}.app(t), key, cert, t0, nil, BuildOptions{})
			if ReasonOf(err) != CertNamespace {
				t.Fatal("pack:", err)
			}
		})
	}
}
