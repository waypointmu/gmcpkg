package gmcpkg

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// PlatformABI is the host interfaces a platform is known to provide (rules.json host_abi), for
// example cairn 18 for the WaypointMU clients. The engine's own Config uses it, so the number
// lives here once. A platform the table does not name provides none.
func PlatformABI(platform string) map[string]int {
	return maps.Clone(rules.HostABI[platform])
}

// ParseABI reads "name=version,..." (a host interface and the version it provides).
func ParseABI(s string) (map[string]int, error) {
	out := map[string]int{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, v, ok := strings.Cut(part, "=")
		n, err := strconv.Atoi(v)
		if !ok || name == "" || err != nil || n < 0 {
			return nil, fmt.Errorf("bad host interface %q: want name=version, for example cairn=18", part)
		}
		out[name] = n
	}
	return out, nil
}

func describeABI(abi map[string]int) string {
	if len(abi) == 0 {
		return "no host interface"
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(abi)) {
		parts = append(parts, fmt.Sprintf("%s %d", k, abi[k]))
	}
	return strings.Join(parts, ", ")
}
