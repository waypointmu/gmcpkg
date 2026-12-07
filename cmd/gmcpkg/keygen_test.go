package main

import (
	"path/filepath"
	"testing"

	"github.com/waypointmu/gmcpkg"
)

// An empty GMCPKG_PASSPHRASE is how an unattended signing key is made.
func TestKeygen(t *testing.T) {
	for pass, encrypted := range map[string]bool{"": false, "throwaway passphrase": true} {
		t.Setenv("GMCPKG_PASSPHRASE", pass)
		out := filepath.Join(t.TempDir(), "k.key")
		if err := run([]string{"keygen", "-out", out}); err != nil {
			t.Fatal(err)
		}
		if info, err := gmcpkg.InspectKeyFile(out); err != nil || info.Encrypted != encrypted {
			t.Fatal(info, err)
		}
	}
}
