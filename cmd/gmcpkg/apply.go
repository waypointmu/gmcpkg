package main

// "apply" and "submit": sign in to the web app with a key and send it a certificate request or a package. The key
// only ever signs; nothing of its private half leaves this computer.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/waypointmu/gmcpkg"
)

const webUsage = `  gmcpkg apply -server URL -key K -request FILE [-contact HOW-TO-REACH-YOU] [-root R[,R2]]   (sends a "request make" file; a game puts the proof lines on its connect screen first)
  gmcpkg submit -server URL -key K [-root R[,R2]] PACKAGE.mudcpk`

// webServer checks the address a key signs in to: https, or plain http to this computer.
func webServer(address string) (string, error) {
	u, err := url.Parse(strings.TrimRight(address, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q is not a server address", address)
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return "", errors.New("the server must be https (http only for this computer)")
	}
	return u.String(), nil
}

type web struct {
	base, token string
	http        http.Client
}

// refusedByServer is an answer that is not a success.
type refusedByServer struct {
	status  int
	message string
}

func (e *refusedByServer) Error() string {
	return fmt.Sprintf("the server answered %d: %s", e.status, e.message)
}

// call makes one API call. No redirect is followed, so nothing goes anywhere but to the address given.
func (w *web) call(method, path, contentType string, body []byte) (map[string]any, error) {
	r, err := http.NewRequest(method, w.base+"/api/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	if w.token != "" {
		r.Header.Set("Authorization", "Bearer "+w.token)
	}
	res, err := w.http.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return nil, &refusedByServer{res.StatusCode, "a redirect, which is not followed; give the server's own address"}
	}
	var out map[string]any
	jsonErr := json.Unmarshal(b, &out)
	if res.StatusCode < 200 || res.StatusCode > 299 {
		message, _ := out["error"].(string)
		if message == "" {
			message, _ = out["message"].(string)
		}
		if message == "" {
			message = http.StatusText(res.StatusCode)
		}
		return nil, &refusedByServer{res.StatusCode, message}
	}
	if jsonErr != nil {
		return nil, errors.New("the server's answer is not a JSON object")
	}
	return out, nil
}

// isRootKey looks for the key in the roots given and in those the server hands out.
func (w *web) isRootKey(id string, roots []string) (bool, error) {
	in := func(root map[string]any) bool {
		keys, _ := root["keys"].([]any)
		return slices.ContainsFunc(keys, func(k any) bool {
			m, _ := k.(map[string]any)
			return m["key_id"] == id
		})
	}
	for _, p := range roots {
		o, err := readObject(p)
		if err != nil {
			return false, err
		}
		if in(o) {
			return true, nil
		}
	}
	latest, err := w.call(http.MethodGet, "root", "", nil)
	var no *refusedByServer
	if errors.As(err, &no) && (no.status == http.StatusNotFound || no.status == http.StatusServiceUnavailable) {
		return false, nil // it hands out none; it refuses root keys itself
	} else if err != nil {
		return false, err
	}
	if in(latest) {
		return true, nil
	}
	version, _ := latest["version"].(float64)
	for n := 1; n < int(version) && n <= 100; n++ {
		old, err := w.call(http.MethodGet, fmt.Sprintf("root/%d", n), "", nil)
		if errors.As(err, &no) && no.status == http.StatusNotFound {
			continue
		} else if err != nil {
			return false, err
		}
		if in(old) {
			return true, nil
		}
	}
	return false, nil
}

// signIn gets a one-time code and answers it. The signature names the address connected to, never one the server
// says, so it is no good anywhere else.
func (w *web) signIn(k gmcpkg.Key) error {
	got, err := w.call(http.MethodPost, "login/code", "application/json", []byte("{}"))
	if err != nil {
		return err
	}
	code, _ := got["code"].(string)
	login, err := gmcpkg.SignLogin(k, w.base, code)
	if err != nil {
		return err
	}
	b, err := gmcpkg.Canonical(login)
	if err != nil {
		return err
	}
	if got, err = w.call(http.MethodPost, "login/key", "application/json", b); err != nil {
		return fmt.Errorf("signing in (-server must be the server's public address): %w", err)
	}
	if w.token, _ = got["token"].(string); w.token == "" {
		return errors.New("the server gave no token")
	}
	return nil
}

func webCommand(cmd string, args []string) error {
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var (
		server   = f.String("server", "", "")
		keyPath  = f.String("key", "", "")
		rootPath = f.String("root", "", "")
		reqFile  = f.String("request", "", "")
		contact  = f.String("contact", "", "")
	)
	if err := f.Parse(args); err != nil {
		return refusal("usage", err)
	}
	if *server == "" || *keyPath == "" || cmd == "apply" && (*reqFile == "" || f.NArg() != 0) || cmd == "submit" && f.NArg() != 1 {
		return refusal("usage", errors.New(webUsage))
	}
	base, err := webServer(*server)
	if err != nil {
		return refusal("insecure_server", err)
	}
	k, err := gmcpkg.LoadKey(*keyPath, os.Getenv("GMCPKG_PASSPHRASE"))
	if err != nil {
		return refusal("wrong_passphrase", err)
	}

	// what is sent is checked here first, so no other file goes up by mistake
	var request gmcpkg.Object
	var archive []byte
	var pkg *gmcpkg.Package
	var proofs []string
	if cmd == "apply" {
		if request, err = readObject(*reqFile); err != nil {
			return refusal("bad_request", err)
		}
		r, err := gmcpkg.VerifyRequest(request, time.Now())
		if err != nil {
			return refusal("bad_request", err)
		}
		if r.Public != k.Public() {
			return refusal("wrong_key", errors.New("the request was made with another key"))
		}
		if proofs, err = proofLines(k, r.Kind, request["nonce"], r.Origins); err != nil {
			return refusal("bad_request", err)
		}
	} else {
		if archive, err = os.ReadFile(f.Arg(0)); err != nil {
			return refusal("bad_package", err)
		}
		if pkg, err = gmcpkg.Open(archive); err != nil {
			return refusal("bad_package", err)
		}
	}

	w := &web{base: base, http: http.Client{Timeout: 2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	failed := func(err error) error {
		var no *refusedByServer
		if errors.As(err, &no) {
			return refusal("server_refused", err)
		}
		return refusal("failed", err)
	}
	if root, err := w.isRootKey(k.ID(), list(*rootPath)); err != nil {
		return failed(err)
	} else if root {
		return refusal("root_key", errors.New("a root key is never used to sign in"))
	}
	if err := w.signIn(k); err != nil {
		return failed(err)
	}

	if cmd == "submit" {
		got, err := w.call(http.MethodPost, "submissions", "application/octet-stream", archive)
		if err != nil {
			return failed(err)
		}
		out := map[string]any{"ok": true, "id": got["id"], "state": got["state"], "checks": got["checks"],
			"package": pkg.Manifest.ID, "version": pkg.Manifest.Version,
			"status_url": base + "/api/v1/submissions", "page": base + "/me"}
		// the answer may carry no id: the list of one's submissions does
		if got["id"] == nil {
			if all, err := w.call(http.MethodGet, "submissions", "", nil); err == nil {
				entries, _ := all["packages"].([]any)
				for _, e := range entries {
					if m, _ := e.(map[string]any); m["package"] == pkg.Manifest.ID && m["version"] == pkg.Manifest.Version {
						out["id"] = m["id"]
					}
				}
			}
		}
		return printJSON(out)
	}

	send := func(o gmcpkg.Object) (map[string]any, error) {
		b, err := gmcpkg.Canonical(o)
		if err != nil {
			return nil, err
		}
		return w.call(http.MethodPost, "requests", "application/json", b)
	}
	var got map[string]any
	sent := false
	if *contact != "" {
		// contact details go beside the signed request, which they are no part of
		got, err = send(gmcpkg.Object{"request": request, "contact": *contact})
		var no *refusedByServer
		sent = err == nil
		if errors.As(err, &no) && (no.status == http.StatusBadRequest || no.status == http.StatusUnprocessableEntity) {
			got, err = send(request) // a server that takes none
		}
	} else {
		got, err = send(request)
	}
	if err != nil {
		return failed(err)
	}
	id, _ := got["id"].(string)
	if id == "" {
		return failed(errors.New("the server gave no id for the application"))
	}
	out := map[string]any{"ok": true, "id": id, "state": got["state"], "checks": got["checks"],
		"status_url": base + "/api/v1/requests/" + url.PathEscape(id), "page": base + "/me/requests/" + url.PathEscape(id)}
	if *contact != "" {
		out["contact_sent"] = sent
	}
	if proofs != nil {
		out["proof_lines"] = proofs
	}
	return printJSON(out)
}
