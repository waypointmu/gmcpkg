package main

// The package manager commands. Each is one call of the library's management API, so -json
// prints exactly what a client's package window receives.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/waypointmu/gmcpkg"
)

const managerUsage = `package manager (all take -data DIR, -root FILE[,FILE], -platform, -platform-version, -lang,
-contained, -features, -permissions, -accepts, -abi NAME=N,... -host FILE, -gmcp-plus EDITION, -world W, -json; DIR defaults to $GMCPKG_DATA the roots to $GMCPKG_ROOT; $GMCPKG_TRUST is a separate trust location,
$GMCPKG_ALLOW_HOSTS other hosts the player allows):
  gmcpkg search [TEXT] [-kind K] [-role R] [-audience A] [-category C] [-all]
  gmcpkg list              gmcpkg info ID         gmcpkg state
  gmcpkg provides          the host profile in effect (platform, languages, features, host interfaces, pinned set) and where each value came from; -json
  gmcpkg restore-state     put back state.json as it was before its last change
  gmcpkg adopt -shared [NAME=]DIR[,...]   bring what the shared folders (packages.json, pkgs/) hold for this platform into the data folder, read in place
  gmcpkg seed FILE...      install shipped core libraries (named with -core ID@LINE,...), never downgrading
  gmcpkg adopt -shared [NAME=]DIR[,...]   take what shared folders (packages.json, pkgs/) hold for this platform, read in place
  gmcpkg libraries         [-default NAME@LINE]            library versions installed side by side
  gmcpkg export FILE       [-with-data]   gmcpkg import FILE [-trust-source NAME,...] [-run]
  gmcpkg install ID|FILE|URL...   [-version RANGE] [-source NAME] [-no-activate] [-unverified]
  gmcpkg link FOLDER              [-copy]                  (developer mode)
  gmcpkg update [ID]              gmcpkg updates           gmcpkg rollback ID     gmcpkg repair ID
  gmcpkg remove ID                [-keep-data] [-version V]
  gmcpkg leftovers                gmcpkg purge [ID]        data no installed package uses
  gmcpkg versions ID              (doc packages may be kept side by side: install -side-by-side)
  gmcpkg enable|disable|pin|unpin ID
  gmcpkg activate|deactivate ID -in WORLD [-order N]
  gmcpkg autorun ID on|off|default
  gmcpkg client-wide ID on|off
  gmcpkg settings ID [KEY [VALUE|-reset]]
  gmcpkg grants                   gmcpkg allow|deny|forget ID PERMISSION [-where W|*]
  gmcpkg source list|inspect LOCATION|add NAME LOCATION|remove NAME|trust NAME|untrust NAME|enable NAME|disable NAME
        add takes [-trust] [-fingerprint HEX] [-unverified]
  gmcpkg trust-game HOST PORT|untrust-game HOST PORT|developer on|off
  gmcpkg migrate OLDDATA [-dry-run] [-worlds NAME,...]     bring an earlier WaypointMU data folder over (originals kept)

Nothing that adds trust happens without -yes. Running code outside a sandbox also needs -run,
permissions -grant NAME,NAME or -grant all, and trusting an opened file's author -trust-file.
A package from someone else than the installed one gets its data only with -take-over;
client-wide use an update newly allows needs -client-wide.
This program installs packages; it does not run them.`

var managerCommands = []string{"provides", "export", "import", "seed", "adopt", "libraries", "restore-state", "migrate", "search", "list", "info", "versions", "state", "install", "link", "update", "updates", "rollback",
	"repair", "remove", "enable", "disable", "pin", "unpin", "activate", "deactivate", "autorun", "client-wide",
	"leftovers", "purge", "settings", "grants", "allow", "deny", "forget", "source", "trust-game", "untrust-game", "developer"}

type options struct {
	accepts, gmcpPlus                                                                                  string
	all                                                                                                bool
	kind, role, audience, category                                                                     string
	sideBySide                                                                                         bool
	features, permissions, abi                                                                         string
	data, roots, platform, version, lang, contained, world, in, rng, source, grant, where, fingerprint string
	json, yes, run, trustFile, noActivate, unverified, keepData, copyDir, trust, reset                 bool
	order                                                                                              int
	dryRun, takeOver, clientWide                                                                       bool
	core, defaultLine, trustSource, shared                                                             string
	withData                                                                                           bool
	worlds                                                                                             string
	host                                                                                               string
	set                                                                                                map[string]bool // the flags given
}

// parse takes flags before, between or after the other arguments.
func parse(args []string) (options, []string, error) {
	var o options
	f := flag.NewFlagSet("gmcpkg", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.data, "data", os.Getenv("GMCPKG_DATA"), "")
	f.StringVar(&o.roots, "root", os.Getenv("GMCPKG_ROOT"), "")
	f.StringVar(&o.platform, "platform", "waypointmu-engine", "")
	f.StringVar(&o.version, "platform-version", "0.1.0", "")
	f.StringVar(&o.lang, "lang", "lua,js", "")
	f.StringVar(&o.contained, "contained", "", "")
	f.StringVar(&o.world, "world", "", "")
	f.StringVar(&o.accepts, "accepts", "", "")
	f.StringVar(&o.gmcpPlus, "gmcp-plus", "", "")
	f.BoolVar(&o.all, "all", false, "")
	f.StringVar(&o.kind, "kind", "", "")
	f.StringVar(&o.role, "role", "", "")
	f.StringVar(&o.audience, "audience", "", "")
	f.StringVar(&o.category, "category", "", "")
	f.StringVar(&o.features, "features", "", "")
	f.StringVar(&o.permissions, "permissions", "", "")
	f.StringVar(&o.abi, "abi", "", "")
	f.StringVar(&o.host, "host", os.Getenv("GMCPKG_HOST"), "")
	f.StringVar(&o.in, "in", "", "")
	f.StringVar(&o.rng, "version", "", "")
	f.StringVar(&o.source, "source", "", "")
	f.StringVar(&o.grant, "grant", "", "")
	f.StringVar(&o.where, "where", "", "")
	f.StringVar(&o.fingerprint, "fingerprint", "", "")
	f.StringVar(&o.shared, "shared", "", "")
	f.BoolVar(&o.json, "json", false, "")
	f.BoolVar(&o.sideBySide, "side-by-side", false, "")
	f.BoolVar(&o.yes, "yes", false, "")
	f.BoolVar(&o.run, "run", false, "")
	f.BoolVar(&o.trustFile, "trust-file", false, "")
	f.BoolVar(&o.noActivate, "no-activate", false, "")
	f.BoolVar(&o.unverified, "unverified", false, "")
	f.BoolVar(&o.keepData, "keep-data", false, "")
	f.BoolVar(&o.copyDir, "copy", false, "")
	f.BoolVar(&o.trust, "trust", false, "")
	f.BoolVar(&o.reset, "reset", false, "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")
	f.BoolVar(&o.takeOver, "take-over", false, "")
	f.StringVar(&o.core, "core", "", "")
	f.StringVar(&o.trustSource, "trust-source", "", "")
	f.BoolVar(&o.withData, "with-data", false, "")
	f.StringVar(&o.defaultLine, "default", "", "")
	f.BoolVar(&o.clientWide, "client-wide", false, "")
	f.StringVar(&o.worlds, "worlds", "", "")
	f.IntVar(&o.order, "order", 0, "")
	var rest []string
	for {
		if err := f.Parse(args); err != nil {
			return o, nil, err
		}
		if f.NArg() == 0 {
			o.set = map[string]bool{}
			f.Visit(func(fl *flag.Flag) { o.set[fl.Name] = true })
			return o, rest, nil
		}
		rest, args = append(rest, f.Arg(0)), f.Args()[1:]
	}
}

func list(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

type cli struct {
	o   options
	api *gmcpkg.API
	out io.Writer
}

type params map[string]any

// errShown marks a failure already printed as JSON.
var errShown = errors.New("failed")

func (c *cli) call(method string, p params) (json.RawMessage, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	raw := c.api.Call(context.Background(), method, b)
	var res struct {
		OK     bool             `json:"ok"`
		Result json.RawMessage  `json:"result"`
		Error  *gmcpkg.APIError `json:"error"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	if !res.OK {
		if c.o.json {
			fmt.Fprintf(c.out, "%s\n", raw)
			return nil, errShown
		}
		return nil, errors.New(res.Error.Message)
	}
	return res.Result, nil
}

// show prints a result: the API's own JSON with -json, else indented text.
func (c *cli) show(result json.RawMessage) error {
	if c.o.json {
		b, err := json.Marshal(gmcpkg.Response{OK: true, Result: result})
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.out, "%s\n", b)
		return err
	}
	if len(result) == 0 {
		_, err := fmt.Fprintln(c.out, "done")
		return err
	}
	var v any
	if err := json.Unmarshal(result, &v); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.out, "%s\n", b)
	return err
}

func (c *cli) do(method string, p params) error {
	res, err := c.call(method, p)
	if err != nil {
		return err
	}
	return c.show(res)
}

func describe(w io.Writer, v gmcpkg.PlanView) {
	for _, ch := range v.Changes {
		if ch.Action == gmcpkg.ActionRefused {
			fmt.Fprintf(w, "refused   %s%s: %s\n", ch.ID, ch.File, ch.Error)
			continue
		}
		fmt.Fprintf(w, "%-9s %s %s", ch.Action, ch.ID, ch.Version)
		if ch.From != "" {
			fmt.Fprintf(w, " (installed: %s)", ch.From)
		}
		fmt.Fprintf(w, "  %s, %s, %d files\n", ch.Kind, ch.Trust, len(ch.Files))
		if ch.Signer != "" {
			fmt.Fprintf(w, "          author key %s\n", ch.Signer)
		}
		if ch.Replaces != "" {
			fmt.Fprintln(w, "          takes the place of", ch.Replaces)
		}
		if ch.FullAccess {
			fmt.Fprintln(w, "          its code would run with full access (needs -run)")
		}
		if ch.CanTrustFile {
			fmt.Fprintln(w, "          nobody has checked this file; -trust-file runs its code")
		}
		if ch.CanTrustGame != "" {
			fmt.Fprintf(w, "          code runs only if you trust the game %s\n", ch.CanTrustGame)
		}
		for _, p := range ch.Permissions {
			fmt.Fprintf(w, "          asks for %s: %s\n", p.Name, p.Reason)
		}
		if t := ch.Takeover; t != nil {
			fmt.Fprintf(w, "          the installed %s came from %s; -take-over hands over its data (%v), settings %v and permissions %v\n",
				t.Version, t.From, t.Data, t.Settings, t.Permissions)
		}
		if len(ch.UsesCodeOf) > 0 {
			fmt.Fprintf(w, "          uses the code of %s, which runs with its rights\n", strings.Join(ch.UsesCodeOf, ", "))
		}
		if ch.CanClientWide {
			fmt.Fprintln(w, "          could run for the whole client (needs -client-wide)")
		}
	}
	for _, warning := range v.Warnings {
		fmt.Fprintln(w, "warning:", warning)
	}
}

// approve runs a call that returns a plan, and applies it only with -yes. This program is the
// user's own interface, so it may issue the approval.
func (c *cli) approve(method string, p params) error {
	res, err := c.call(method, p)
	if err != nil {
		return err
	}
	var view gmcpkg.PlanView
	if len(res) > 0 {
		if err := json.Unmarshal(res, &view); err != nil {
			return err
		}
	}
	if view.Plan == "" {
		return c.show(res) // it needed no approval
	}
	if !c.o.yes {
		if c.o.json || view.Kind == "import" {
			return c.show(res)
		}
		describe(c.out, view)
		fmt.Fprintf(c.out, "%s\nNothing was changed; run again with -yes to agree.\n", view.Question)
		return nil
	}
	if !c.o.json {
		describe(c.out, view)
	}
	var a gmcpkg.Approval
	a.Grant = map[string][]string{}
	a.TrustSource = list(c.o.trustSource)
	if view.Kind == "import" && c.o.run {
		b, err := json.Marshal(view.Details)
		if err != nil {
			return err
		}
		var plan gmcpkg.ImportPlan
		if err := json.Unmarshal(b, &plan); err != nil {
			return err
		}
		for _, p := range plan.Packages {
			a.Run = append(a.Run, p.ID)
		}
	}
	for _, ch := range view.Changes {
		if c.o.run {
			a.Run = append(a.Run, ch.ID)
		}
		if c.o.trustFile {
			a.TrustFile = append(a.TrustFile, ch.ID)
		}
		if c.o.takeOver {
			a.TakeOver = append(a.TakeOver, ch.ID)
		}
		if c.o.clientWide {
			a.ClientWide = append(a.ClientWide, ch.ID)
		}
		for _, perm := range ch.Permissions {
			if c.o.grant == "all" || slices.Contains(list(c.o.grant), perm.Name) {
				a.Grant[ch.ID] = append(a.Grant[ch.ID], perm.Name)
			}
		}
	}
	token, err := c.api.Approve(view.Plan, a)
	if err != nil {
		return err
	}
	return c.do("apply", params{"plan": view.Plan, "approval": token})
}

func onOff(s string) (bool, error) {
	switch s {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, fmt.Errorf("want on or off, not %q", s)
}

func manage(cmd string, args []string, out io.Writer) error {
	o, rest, err := parse(args)
	if err != nil {
		return err
	}
	if o.data == "" {
		return errors.New("-data or $GMCPKG_DATA names the data folder")
	}
	prof, err := hostProfile(o)
	if err != nil {
		return err
	}
	cfg := gmcpkg.Config{Dir: o.data, Platform: prof.Platform, Version: prof.Version, Languages: prof.Languages, Contained: prof.Contained,
		Features: prof.Features, ABI: prof.ABI, Permissions: map[string]bool{}, Export: true}
	cfg.Accepts = list(o.accepts) // nil takes the platform's default
	if o.gmcpPlus != "" {
		cfg.Capabilities = map[string]string{gmcpkg.GMCPPlusCapability: o.gmcpPlus}
	}
	for _, p := range list(o.permissions) {
		cfg.Permissions[p] = false
	}
	for i, d := range list(o.shared) {
		name, dir, ok := strings.Cut(d, "=") // NAME=DIR, or a folder alone
		if !ok {
			name, dir = fmt.Sprintf("shared%d", i+1), d
		}
		cfg.Shared = append(cfg.Shared, gmcpkg.SharedLayer{Name: name, Dir: dir})
	}
	for _, c := range list(o.core) {
		id, line, _ := strings.Cut(c, "@")
		cfg.Core = append(cfg.Core, gmcpkg.CoreLibrary{ID: id, Line: line})
	}
	for _, p := range list(o.roots) {
		r, err := readObject(p)
		if err != nil {
			return err
		}
		cfg.Roots = append(cfg.Roots, r)
	}
	cfg.TrustLocation = os.Getenv("GMCPKG_TRUST")
	cfg.HTTP.AllowHosts = append(cfg.HTTP.AllowHosts, list(os.Getenv("GMCPKG_ALLOW_HOSTS"))...)
	if cmd == "restore-state" {
		if err := gmcpkg.RestoreState(o.data); err != nil {
			return err
		}
		fmt.Fprintln(out, "done")
		return nil
	}
	if cmd == "provides" {
		return showProfile(out, o, prof)
	}
	m, err := gmcpkg.OpenManager(cfg)
	if err != nil {
		return err
	}
	if cmd == "migrate" {
		if len(rest) != 1 {
			return errors.New(managerUsage)
		}
		report, err := m.Migrate(gmcpkg.MigrateOptions{From: rest[0], Worlds: list(o.worlds), DryRun: o.dryRun})
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	c := &cli{o, gmcpkg.NewAPI(m), out}
	need := func(n int) error {
		if len(rest) < n {
			return errors.New(managerUsage)
		}
		return nil
	}
	arg := func(i int) string {
		if i < len(rest) {
			return rest[i]
		}
		return ""
	}
	id := arg(0)
	at := func(extra params) params {
		p := params{"world": o.world, "id": id}
		for k, v := range extra {
			p[k] = v
		}
		return p
	}
	switch cmd {
	case "export", "import":
		if err := need(1); err != nil {
			return err
		}
		file, err := filepath.Abs(id)
		if err != nil {
			return err
		}
		if cmd == "export" {
			return c.do("export", params{"location": file, "data": o.withData})
		}
		return c.approve("import", params{"location": file})
	case "seed":
		if err := need(1); err != nil {
			return err
		}
		done, err := m.Seed(context.Background(), rest)
		if err != nil {
			return err
		}
		for _, r := range done {
			fmt.Fprintln(out, "installed", r.ID, r.Version)
		}
		return nil
	case "adopt":
		done, err := m.AdoptShared(context.Background())
		if err != nil {
			return err
		}
		for _, r := range done {
			fmt.Fprintln(out, "adopted", r.ID, r.Version, "from", r.Shared)
		}
		return nil
	case "libraries":
		if o.defaultLine != "" {
			name, line, _ := strings.Cut(o.defaultLine, "@")
			return c.do("libraries.default", params{"name": name, "version": line})
		}
		return c.do("libraries", params{"world": o.world})
	case "search":
		return c.do("search", params{"query": strings.Join(rest, " "), "kind": o.kind, "role": o.role, "audience": o.audience, "category": o.category, "all": o.all})
	case "list":
		return c.do("list", params{"world": o.world})
	case "state", "updates":
		return c.do(cmd, params{})
	case "grants":
		return c.do("grants.list", params{})
	case "leftovers":
		return c.do("data.leftovers", params{})
	case "purge":
		return c.approve("data.purge", params{"id": id})
	case "info", "versions", "enable", "disable", "repair":
		if err := need(1); err != nil {
			return err
		}
		return c.do(cmd, at(params{"version": o.rng}))
	case "install":
		if err := need(1); err != nil {
			return err
		}
		// A path or address opens files; anything else is an id from the sources.
		_, statErr := os.Stat(id)
		if len(rest) > 1 || statErr == nil || strings.Contains(id, "://") || strings.HasSuffix(id, ".mudcpk") || strings.HasSuffix(id, ".wpkz") {
			var paths []string
			for _, p := range rest {
				if !strings.Contains(p, "://") {
					if p, err = filepath.Abs(p); err != nil {
						return err
					}
				}
				paths = append(paths, p)
			}
			return c.approve("plan.files", params{"paths": paths, "world": o.world, "unverified": o.unverified, "no_activate": o.noActivate})
		}
		return c.approve("plan.install", at(params{"version": o.rng, "source": o.source, "no_activate": o.noActivate, "side_by_side": o.sideBySide}))
	case "link":
		if err := need(1); err != nil {
			return err
		}
		return c.approve("plan.folder", params{"dir": id, "world": o.world, "link": !o.copyDir})
	case "update":
		if id != "" {
			return c.approve("plan.update", at(nil))
		}
		all, _, err := m.Updates(context.Background())
		if err != nil {
			return err
		}
		var failed []error
		for _, u := range all {
			if u.To == "" || u.Pinned {
				continue
			}
			failed = append(failed, c.approve("plan.update", params{"world": u.World, "id": u.ID}))
		}
		return errors.Join(failed...)
	case "rollback":
		if err := need(1); err != nil {
			return err
		}
		return c.approve("rollback", at(params{"keep_data": o.keepData}))
	case "remove":
		if err := need(1); err != nil {
			return err
		}
		return c.do("remove", at(params{"keep_data": o.keepData, "version": o.rng}))
	case "pin", "unpin":
		if err := need(1); err != nil {
			return err
		}
		return c.do("pin", at(params{"on": cmd == "pin"}))
	case "activate", "deactivate":
		if err := need(1); err != nil {
			return err
		}
		if o.in == "" {
			return errors.New("-in WORLD is required")
		}
		return c.do("activate", at(params{"in": o.in, "active": cmd == "activate", "order": o.order}))
	case "autorun":
		if err := need(2); err != nil {
			return err
		}
		if arg(1) == "default" {
			return c.do("autostart", at(nil))
		}
		on, err := onOff(arg(1))
		if err != nil {
			return err
		}
		return c.do("autostart", at(params{"auto_start": on}))
	case "client-wide":
		on, err := onOff(arg(1))
		if err != nil {
			return err
		}
		return c.approve("client_wide", params{"id": id, "on": on})
	case "settings":
		if err := need(1); err != nil {
			return err
		}
		switch {
		case len(rest) == 1:
			return c.do("settings.list", at(nil))
		case o.reset:
			return c.do("settings.set", at(params{"key": arg(1)}))
		case len(rest) == 2:
			res, err := c.call("settings.list", at(nil))
			if err != nil {
				return err
			}
			var all []json.RawMessage
			if err := json.Unmarshal(res, &all); err != nil {
				return err
			}
			for _, s := range all {
				var head struct {
					Key string `json:"key"`
				}
				if json.Unmarshal(s, &head) == nil && head.Key == arg(1) {
					return c.show(s)
				}
			}
			return fmt.Errorf("%s has no setting %s", id, arg(1))
		}
		return c.do("settings.set", at(params{"key": arg(1), "value": strings.Join(rest[2:], " ")}))
	case "allow", "deny", "forget":
		if err := need(2); err != nil {
			return err
		}
		p := at(params{"name": arg(1), "where": o.where})
		if cmd != "forget" {
			p["allow"] = cmd == "allow"
		}
		return c.approve("grants.set", p)
	case "source":
		switch arg(0) {
		case "list":
			return c.do("sources.list", params{})
		case "inspect":
			if err := need(2); err != nil {
				return err
			}
			return c.do("sources.inspect", params{"location": location(arg(1))})
		case "add":
			if err := need(3); err != nil {
				return err
			}
			return c.approve("sources.add", params{"config": gmcpkg.SourceConfig{Name: arg(1), Location: location(arg(2)),
				Fingerprint: o.fingerprint, TrustCode: o.trust, Unverified: o.unverified}})
		case "remove":
			return c.do("sources.remove", params{"name": arg(1)})
		case "trust", "untrust":
			return c.approve("sources.set", params{"name": arg(1), "change": params{"trust_code": arg(0) == "trust"}})
		case "enable", "disable":
			return c.do("sources.set", params{"name": arg(1), "change": params{"disabled": arg(0) == "disable"}})
		}
	case "trust-game", "untrust-game":
		port, err := strconv.Atoi(arg(1))
		if err != nil {
			return errors.New("want HOST PORT")
		}
		origin, err := gmcpkg.GameOrigin(arg(0), port)
		if err != nil {
			return err
		}
		return c.approve("trust.game", params{"origin": origin, "on": cmd == "trust-game"})
	case "developer":
		on, err := onOff(arg(0))
		if err != nil {
			return err
		}
		return c.approve("trust.developer", params{"on": on})
	}
	return errors.New(managerUsage)
}

// location makes a local folder absolute.
func location(s string) string {
	if strings.Contains(s, "://") {
		return s
	}
	abs, err := filepath.Abs(s)
	if err != nil {
		return s
	}
	return abs
}

// hostProfile is what the host provides, by layers, later ones over earlier: the defaults, the
// profile built in for the platform, the profile file (-host, $GMCPKG_HOST), then the flags.
// From says which layer each member came from.
func hostProfile(o options) (gmcpkg.HostProfile, error) {
	var file gmcpkg.HostProfile
	if o.host != "" {
		var err error
		if file, err = gmcpkg.LoadProfile(o.host); err != nil {
			return file, err
		}
	}
	p := gmcpkg.HostProfile{From: map[string]string{}}
	// platform: flag, else the file, else the default
	switch {
	case o.set["platform"]:
		p.Platform, p.From["platform"] = o.platform, "flag"
	case file.Platform != "":
		p.Platform, p.From["platform"] = file.Platform, "file"
	default:
		p.Platform, p.From["platform"] = o.platform, "default"
	}
	built, hasBuilt := gmcpkg.BuiltinProfile(p.Platform)
	str := func(name, def string, f, b, fl string, set bool) (string, string) {
		switch {
		case set:
			return fl, "flag"
		case f != "":
			return f, "file"
		case b != "":
			return b, "builtin"
		}
		return def, "default"
	}
	var from string
	p.Version, from = str("version", o.version, file.Version, built.Version, o.version, o.set["platform-version"])
	p.From["version"] = from
	lst := func(name string, def, f, b []string, fl string) ([]string, string) {
		switch {
		case o.set[name]:
			return list(fl), "flag"
		case f != nil:
			return f, "file"
		case b != nil:
			return b, "builtin"
		}
		return def, "default"
	}
	p.Languages, p.From["languages"] = lst("lang", list(o.lang), file.Languages, built.Languages, o.lang)
	p.Contained, p.From["contained"] = lst("contained", nil, file.Contained, built.Contained, o.contained)
	p.Features, p.From["features"] = lst("features", nil, file.Features, built.Features, o.features)
	// the host interfaces: the file's replace the built-in ones; -abi adds on top, "none" clears
	switch {
	case file.ABI != nil:
		p.ABI, p.From["abi"] = maps.Clone(file.ABI), "file"
	case hasBuilt && built.ABI != nil:
		p.ABI, p.From["abi"] = maps.Clone(built.ABI), "builtin"
	default:
		p.ABI, p.From["abi"] = map[string]int{}, "default"
	}
	switch o.abi {
	case "":
	case "none":
		p.ABI, p.From["abi"] = map[string]int{}, "flag"
	default:
		add, err := gmcpkg.ParseABI(o.abi)
		if err != nil {
			return p, err
		}
		maps.Copy(p.ABI, add)
		p.From["abi"] += "+flag"
		p.From["abi"] = strings.TrimPrefix(p.From["abi"], "default+")
	}
	if file.Pinned != nil {
		p.Pinned, p.From["pinned"] = file.Pinned, "file"
	} else if built.Pinned != nil {
		p.Pinned, p.From["pinned"] = built.Pinned, "builtin"
	}
	return p, nil
}

// showProfile prints the profile in the file schema, so a person or an installer can see
// what was declared, and the output loads again as a profile (-host).
func showProfile(out io.Writer, o options, p gmcpkg.HostProfile) error {
	if o.json {
		b, err := json.Marshal(map[string]any{"ok": true, "result": p})
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s\n", b)
		return err
	}
	b, _ := json.MarshalIndent(p, "", "  ")
	_, err := fmt.Fprintf(out, "%s\n", b)
	return err
}
