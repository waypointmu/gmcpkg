package gmcpkg

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// bundle is a signed trust.tar.zst holding the root's revocations and any further files, from a list key the root
// certifies on the spot.
func bundle(t testing.TB, rootKey Key, root Object, seq int, now time.Time, revs []Object, more map[string][]byte) []byte {
	t.Helper()
	chain := must(VerifyChain(root))
	list := must(NewKey())
	cert := must(Certify(rootKey, CertificateSpec{Role: RoleList, Public: list.Public(), RootVersion: 1, ValidFrom: now, ValidUntil: now.AddDate(0, 6, 0),
		Scope: Scope{Rights: []string{RightSignList}}}))
	files := map[string][]byte{}
	for k, v := range more {
		files[k] = v
	}
	if revs != nil {
		entries := []any{}
		for _, r := range revs {
			entries = append(entries, r)
		}
		files["revocations.json"] = must(Canonical(Object{"format": json.Number("1"), "sequence": json.Number(strconv.Itoa(seq)), "generated_at": stamp(now), "entries": entries}))
	}
	l := must(object(must(newTrustList(files, nil, seq-1, now, 0))))
	sig := must(NewListSignature(l, []Object{cert}, list.Public(), must(Sign(list, SigTrustList, l))))
	files["list.json"], files["list.sig.json"] = must(Canonical(l)), must(Canonical(sig))
	b := must(PackTrust(files))
	if _, err := OpenTrust(chain, nil, b, now, TrustFloor{}); err != nil {
		t.Fatal(err)
	}
	return b
}

// under issues a certificate below another.
func under(issuer Key, path []Object, role string, public string, scope Scope, from, until time.Time) (Object, error) {
	return Certify(issuer, CertificateSpec{Role: role, Public: public, Scope: scope, IssuerPath: path, ValidFrom: from, ValidUntil: until})
}

func soleScope(ns ...string) Scope { return Scope{Namespaces: ns, Attestations: []string{AttestSole}} }
