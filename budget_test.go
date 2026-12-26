package gmcpkg

import (
	"strings"
	"testing"
	"time"
)

func TestRepositoryBudgets(t *testing.T) {
	e := newA(t)
	k := must(NewKey())
	repo := e.publish("", "dev/acme/r", []string{"dev/acme/*"}, k, nil, 1,
		e.signed(spec{id: "dev/acme/a", ver: "1.0.0"}, k, nil), e.signed(spec{id: "dev/acme/b", ver: "1.0.0"}, k, nil))
	try := func(about string) {
		t.Helper()
		_, err := e.mgr().AddSource(ctx, SourceConfig{Name: "acme", Location: repo, Fingerprint: k.ID()})
		if err == nil || !strings.Contains(err.Error(), about) {
			t.Fatal(about, err)
		}
	}
	items, bytes, long := maxRepoItems, maxRepoBytes, maxRepoTime
	defer func() { maxRepoItems, maxRepoBytes, maxRepoTime = items, bytes, long }()
	maxRepoItems = 1
	try("items")
	maxRepoItems, maxRepoBytes = items, 10
	try("bytes")
	maxRepoBytes, maxRepoTime = bytes, -time.Second
	try("longer than")
}

func TestLeftoversAndPurge(t *testing.T) {
	b, _, _ := versions(t, "", "1.0.0")
	b.install(Request{ID: appID}, Approval{})
	b.set("w", appID, "kept")
	must(b.m.Uninstall("", appID, RemoveOptions{KeepData: true}))
	left := must(b.m.Leftovers())
	if len(left) != 1 || left[0].ID != appID || left[0].World != "w" || left[0].Bytes == 0 {
		t.Fatalf("%+v", left)
	}
	if err := b.m.Purge(appID); err != nil {
		t.Fatal(err)
	}
	if left := must(b.m.Leftovers()); len(left) != 0 {
		t.Fatalf("%+v", left)
	}
}
