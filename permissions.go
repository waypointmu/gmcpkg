package gmcpkg

import "strings"

// EnginePlatform prefixes the permissions of the WaypointMU engine that the standard does not
// name.
const EnginePlatform = "waypointmu-engine"

// EnginePermission is the permission name for one of the engine's earlier capability strings.
func EnginePermission(capability string) string {
	switch capability {
	case "session:send":
		return "send"
	case "session:lines", "session:capture":
		// session:capture was one grant for quiet reads, sending and reading together. It maps to
		// reading only: a host must not give "send" for it.
		return "lines"
	}
	if _, ok := permission(capability); ok {
		return capability
	}
	return EnginePlatform + "/" + capability
}

// within reports whether path is dir or under it.
func within(dir, p string) bool {
	if p == dir {
		return true
	}
	rest, ok := strings.CutPrefix(p, strings.TrimSuffix(dir, "/")+"/")
	if !ok {
		return false
	}
	for _, s := range strings.Split(rest, "/") {
		if s == ".." {
			return false
		}
	}
	return true
}

// folder splits "fs:read:DIR" or "fs:write:DIR".
func folder(name string) (write bool, dir string, ok bool) {
	if dir, ok = strings.CutPrefix(name, "fs:read:"); ok {
		return false, dir, dir != ""
	}
	dir, ok = strings.CutPrefix(name, "fs:write:")
	return true, dir, ok && dir != ""
}

// covers reports whether a granted or declared name includes the wanted one. For every name:
// itself, a host under a "*." network name (part II, section 3, rule 5), and what is inside a
// granted folder. For a platform's own permissions also: write covers read, and a "gmcp:"
// package covers its sub-packages. old adds write-covers-read for the standard's folder names
// too, as the engine did for packages from before the standard.
func covers(have, want string, old bool) bool {
	if have == want {
		return true
	}
	if platform, ok := platformOf(have); ok {
		h, w := strings.TrimPrefix(have, platform+"/"), ""
		if w, ok = strings.CutPrefix(want, platform+"/"); !ok {
			return false
		}
		if g, ok := strings.CutPrefix(h, "gmcp:"); ok && g != "supports" {
			sub, ok := strings.CutPrefix(w, "gmcp:")
			return ok && strings.HasPrefix(sub, g+".")
		}
		return coversFolder(h, w, true)
	}
	if rule, ok := permission(have); ok && rule.Value == "host" {
		suffix, ok := strings.CutPrefix(have, rule.Name+":*")
		host, ok2 := strings.CutPrefix(want, rule.Name+":")
		return ok && ok2 && strings.HasPrefix(suffix, ".") && len(host) > len(suffix) && strings.HasSuffix(host, suffix) && !strings.ContainsAny(host, ":/")
	}
	return coversFolder(have, want, old)
}

func coversFolder(have, want string, writeReads bool) bool {
	hw, hd, ok1 := folder(have)
	ww, wd, ok2 := folder(want)
	return ok1 && ok2 && (hw == ww || writeReads && hw && !ww) && within(hd, wd)
}

// answer finds the player's answer for a name among one set of grants. The exact name wins;
// otherwise a covering refusal beats a covering yes.
func answer(grants map[string]bool, name string, old bool) (allow, ok bool) {
	if a, ok := grants[name]; ok {
		return a, true
	}
	for have, a := range grants {
		if covers(have, name, old) {
			if !a {
				return false, true
			}
			allow, ok = true, true
		}
	}
	return allow, ok
}
