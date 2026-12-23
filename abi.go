package gmcpkg

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A host profile says what a host provides to dependency resolution, as one JSON file any
// program can supply (gmcpkg -host FILE, $GMCPKG_HOST) without a release of this one. The
// profiles built in for the WaypointMU clients are files of the same schema (profiles/), and
// the engine reads its host interfaces from there too, so the numbers live once.
//
//	{ "platform": "waypointmu-client", "version": "0.4.5", "languages": ["lua","js","tf"],
//	  "contained": ["lua","js"], "features": ["gmcp"], "abi": {"cairn": 18},
//	  "pinned": {"client": "v0.4.5-beta.3", "libraries": [{"id": "waypointmu/cairn-js", "version": "0.9.10"}]} }
//
// Every member is optional. "pinned" is the library set a client release was tested with: it
// is data for installers (install each id at exactly that version); resolution does not read it.
// "from" is only printed by `gmcpkg provides` (where each value came from) and is ignored on load.
type HostProfile struct {
	Platform  string            `json:"platform,omitempty"`
	Version   string            `json:"version,omitempty"`
	Languages []string          `json:"languages,omitempty"`
	Contained []string          `json:"contained,omitempty"`
	Features  []string          `json:"features,omitempty"`
	ABI       map[string]int    `json:"abi,omitempty"`
	Pinned    *PinnedSet        `json:"pinned,omitempty"`
	From      map[string]string `json:"from,omitempty"`
}

// PinnedSet is the library set a client release is paired with.
type PinnedSet struct {
	Client    string          `json:"client,omitempty"`
	Libraries []PinnedLibrary `json:"libraries,omitempty"`
}

// PinnedLibrary is one package at exactly one version.
type PinnedLibrary struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

//go:embed profiles/*.json
var profileFiles embed.FS

var (
	profileVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$`)
	profileIDRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9._-]*$`)
	profileNameRe    = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// ParseProfile reads and checks a profile: unknown members, bad versions and bad names are errors.
func ParseProfile(b []byte) (HostProfile, error) {
	var p HostProfile
	// what `gmcpkg provides -json` prints is the profile in an envelope: load that as it is
	var env struct {
		OK     *bool           `json:"ok"`
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(b, &env) == nil && env.OK != nil && len(env.Result) > 0 {
		b = env.Result
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("host profile: %w", err)
	}
	if dec.More() {
		return p, fmt.Errorf("host profile: more than one JSON value")
	}
	p.From = nil
	if p.Platform != "" && !profileNameRe.MatchString(p.Platform) {
		return p, fmt.Errorf("host profile: bad platform %q", p.Platform)
	}
	if p.Version != "" && !profileVersionRe.MatchString(p.Version) {
		return p, fmt.Errorf("host profile: bad version %q: want a number like 0.4.5", p.Version)
	}
	for name, n := range p.ABI {
		if name == "" || n < 0 {
			return p, fmt.Errorf("host profile: bad host interface %q %d", name, n)
		}
	}
	if p.Pinned != nil {
		seen := map[string]bool{}
		for _, l := range p.Pinned.Libraries {
			switch {
			case !profileIDRe.MatchString(l.ID):
				return p, fmt.Errorf("host profile: pinned library %q is not a package id like waypointmu/cairn-js", l.ID)
			case !profileVersionRe.MatchString(l.Version):
				return p, fmt.Errorf("host profile: pinned %s: bad version %q (an exact version is needed, not a range)", l.ID, l.Version)
			case seen[l.ID]:
				return p, fmt.Errorf("host profile: %s is pinned twice", l.ID)
			}
			seen[l.ID] = true
		}
	}
	return p, nil
}

// LoadProfile reads a profile file.
func LoadProfile(path string) (HostProfile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return HostProfile{}, err
	}
	p, err := ParseProfile(b)
	if err != nil {
		return p, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// BuiltinProfile is the profile built in for a platform, false when there is none.
func BuiltinProfile(platform string) (HostProfile, bool) {
	b, err := profileFiles.ReadFile("profiles/" + platform + ".json")
	if err != nil {
		return HostProfile{}, false
	}
	p, err := ParseProfile(b)
	if err != nil {
		panic("profiles/" + platform + ".json: " + err.Error())
	}
	return p, true
}

// PlatformABI is the host interfaces a platform's built-in profile provides, for example
// cairn 18 for the WaypointMU clients. A platform without one provides none.
func PlatformABI(platform string) map[string]int {
	p, _ := BuiltinProfile(platform)
	return maps.Clone(p.ABI)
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
