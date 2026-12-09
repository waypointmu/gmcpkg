package gmcpplus

import "unicode/utf8"

// MaxSend is the longest text of a send action, in bytes of UTF-8 (SPEC.3 3.2.6).
const MaxSend = 512

// BadSend says why text cannot be the text of a send action, or "" when it can: one line of 1 to
// MaxSend bytes with no control character. The text is literal, so nothing else is checked.
func BadSend(text string) string {
	switch {
	case text == "":
		return "send is empty"
	case len(text) > MaxSend:
		return "send is over 512 bytes"
	case !utf8.ValidString(text):
		return "send is not UTF-8"
	}
	for _, r := range text {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029 {
			return "send holds a control character"
		}
	}
	return ""
}
