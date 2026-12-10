package gmcpkg

import (
	"cmp"
	"strconv"
	"strings"
)

type version struct {
	n     [3]int
	parts int
	pre   string
}

func parseVersion(s string) (v version, ok bool) {
	s, _, _ = strings.Cut(s, "+")
	s, v.pre, _ = strings.Cut(s, "-")
	f := strings.Split(s, ".")
	if len(f) > 3 {
		return v, false
	}
	for i, p := range f {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return v, false
		}
		v.n[i] = n
	}
	v.parts = len(f)
	return v, true
}

// compareVersions orders by semantic version precedence.
func compareVersions(a, b version) int {
	for i := range 3 {
		if c := cmp.Compare(a.n[i], b.n[i]); c != 0 {
			return c
		}
	}
	switch {
	case a.pre == b.pre:
		return 0
	case a.pre == "":
		return 1
	case b.pre == "":
		return -1
	}
	p, q := strings.Split(a.pre, "."), strings.Split(b.pre, ".")
	for i := 0; i < len(p) && i < len(q); i++ {
		m, e1 := strconv.Atoi(p[i])
		n, e2 := strconv.Atoi(q[i])
		c := strings.Compare(p[i], q[i])
		switch {
		case e1 == nil && e2 == nil:
			c = cmp.Compare(m, n)
		case e1 == nil:
			c = -1
		case e2 == nil:
			c = 1
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(p), len(q))
}

// InRange reports whether v satisfies a range of part II, section 2.1. An empty range is any
// version. A pre-release matches only a range that names it exactly.
func InRange(v, rng string) bool {
	ver, ok := parseVersion(v)
	if !ok {
		return false
	}
	if ver.pre != "" {
		return v == rng
	}
	for _, c := range strings.Fields(rng) {
		if c == "*" {
			continue
		}
		op := ""
		for _, o := range []string{">=", "<=", "^", "~", ">", "<", "="} {
			if rest, ok := strings.CutPrefix(c, o); ok {
				op, c = o, rest
				break
			}
		}
		want, ok := parseVersion(c)
		if !ok {
			return false
		}
		d := compareVersions(ver, want)
		switch op {
		case ">=":
			ok = d >= 0
		case "<=":
			ok = d <= 0
		case ">":
			ok = d > 0
		case "<":
			ok = d < 0
		case "^":
			// Locks the first non-zero part: ^1.2 is below 2.0.0, ^0.2 below 0.3.0.
			lock := 0
			for lock < want.parts-1 && want.n[lock] == 0 {
				lock++
			}
			ok = d >= 0
			for i := 0; i <= lock; i++ {
				ok = ok && ver.n[i] == want.n[i]
			}
		case "~":
			// ~1.2 is below 1.3.0; ~1 is below 2.0.0.
			ok = d >= 0 && ver.n[0] == want.n[0] && (want.parts < 2 || ver.n[1] == want.n[1])
		default: // bare or "=": the stated parts match
			for i := range want.parts {
				ok = ok && ver.n[i] == want.n[i]
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func newer(a, b string) bool {
	x, _ := parseVersion(a)
	y, _ := parseVersion(b)
	return compareVersions(x, y) > 0
}

// Newer reports whether version a is later than version b, in the order an update uses.
func Newer(a, b string) bool { return newer(a, b) }
