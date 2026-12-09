package gmcpplus

import (
	"strings"
	"testing"
)

func TestBadSend(t *testing.T) {
	for text, bad := range map[string]bool{
		"+where": false, "say {not replaced} 100%": false, "": true,
		"a\nb": true, "a\x00": true, "a b": true, strings.Repeat("x", 512): false, strings.Repeat("x", 513): true,
	} {
		if got := BadSend(text) != ""; got != bad {
			t.Errorf("%q: bad %v, want %v", text, got, bad)
		}
	}
}

func TestSendCompiles(t *testing.T) {
	e, err := parseXML([]byte(`<hit ref="a"><on event="click" send="+where"/></hit>`))
	if err != nil {
		t.Fatal(err)
	}
	as := actions(e)
	if len(as) != 1 || as[0].Send != "+where" {
		t.Fatalf("%+v", as)
	}
}
