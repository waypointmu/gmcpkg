package main

import (
	"path/filepath"
	"testing"

	"github.com/waypointmu/gmcpkg"
)

// Only a delegate's key may be stored without a password (trust contract, section 9).
func TestKeygen(t *testing.T) {
	out := func() string { return filepath.Join(t.TempDir(), "k.key") }
	t.Setenv("GMCPKG_PASSPHRASE", "")
	if err := run([]string{"keygen", "-out", out()}); err == nil {
		t.Fatal("a key was stored without a password")
	}
	for _, c := range []struct {
		pass      string
		args      []string
		encrypted bool
	}{{"", []string{"-delegate"}, false}, {"throwaway passphrase", nil, true}} {
		t.Setenv("GMCPKG_PASSPHRASE", c.pass)
		f := out()
		if err := run(append([]string{"keygen", "-out", f}, c.args...)); err != nil {
			t.Fatal(err)
		}
		if info, err := gmcpkg.InspectKeyFile(f); err != nil || info.Encrypted != c.encrypted {
			t.Fatal(info, err)
		}
	}
}
