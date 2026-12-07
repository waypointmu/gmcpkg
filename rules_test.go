package gmcpkg

import (
	"bytes"
	"os"
	"testing"
)

func TestRulesMatchTheStandard(t *testing.T) {
	spec, err := os.ReadFile("../gmcpkg-std/rules.json")
	if err != nil {
		t.Skip("spec checkout not beside this repository")
	}
	if !bytes.Equal(spec, rulesJSON) {
		t.Fatal("gmcpkg/rules.json is stale: run scripts/sync-rules.sh")
	}
}
