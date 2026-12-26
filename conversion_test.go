package gmcpkg

import "testing"

func TestConvertedID(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for name, want := range map[string]string{
		"Map Helper!": "cv/mudlet/map-helper-01234567",
		"__x__":       "cv/mudlet/x-01234567",
		"???":         "cv/mudlet/package-01234567",
	} {
		if got := ConvertedID(SourceMudlet, name, sha); got != want || !idRe.MatchString(got) {
			t.Errorf("%q: %s", name, got)
		}
	}
	long := ConvertedID(SourceMudForge, "aVeryLongNameaVeryLongNameaVeryLongNameaVeryLongNameaVeryLongName", sha)
	if !idRe.MatchString(long) {
		t.Errorf("too long: %s", long)
	}
}
