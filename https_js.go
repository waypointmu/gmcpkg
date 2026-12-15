//go:build js

package gmcpkg

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall/js"
	"time"
)

// HTTPOptions configures fetching over HTTPS. A browser fetches with its own fetch(), which checks
// certificates itself; there is no client to supply (the program does not carry net/http).
type HTTPOptions struct {
	// AllowHosts are other hosts a redirect (or a game's offer) may lead to. The player
	// allows them (document 07, section 1).
	AllowHosts []string
}

// fetchURL gets at most max bytes. The browser follows redirects itself, so what is checked is the
// address it ended at: it must be https and on an allowed host, or the answer is thrown away.
func fetchURL(ctx context.Context, o HTTPOptions, raw string, max int) (out []byte, err error) {
	u, err := checkHTTPS(raw)
	if err != nil {
		return nil, err
	}
	hosts := append([]string{u.Hostname()}, o.AllowHosts...)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	// a transport failure is a *url.Error, as net/http gives: ErrorCode reads it as unreachable
	failed := func(e error) error {
		if ce := ctx.Err(); ce != nil {
			e = ce
		}
		return &url.Error{Op: "Get", URL: u.Redacted(), Err: e}
	}
	defer func() { // a value fetch() refuses is thrown, not returned
		if r := recover(); r != nil {
			out, err = nil, failed(fmt.Errorf("%v", r))
		}
	}()
	abort := js.Global().Get("AbortController").New()
	stop := context.AfterFunc(ctx, func() { abort.Call("abort") })
	defer stop()
	opt := js.Global().Get("Object").New()
	opt.Set("credentials", "same-origin")
	opt.Set("signal", abort.Get("signal"))
	res, err := await(js.Global().Call("fetch", u.String(), opt))
	if err != nil {
		return nil, failed(err)
	}
	done := false
	defer func() {
		if !done {
			abort.Call("abort") // drop what was not read
		}
	}()
	if res.Get("redirected").Bool() {
		to, err := checkHTTPS(res.Get("url").String())
		if err != nil {
			return nil, fmt.Errorf("refused a redirect: %w", err)
		}
		if !slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, to.Hostname()) }) {
			return nil, fmt.Errorf("refused a redirect to another host, %s", to.Hostname())
		}
	}
	header := func(name string) string {
		if v := res.Get("headers").Call("get", name); v.Type() == js.TypeString {
			return v.String()
		}
		return ""
	}
	switch status := res.Get("status").Int(); {
	case status == 404:
		return nil, fmt.Errorf("%s: %w", u.Redacted(), fs.ErrNotExist)
	case status != 200:
		return nil, fmt.Errorf("%s: %s", u.Redacted(), strings.TrimSpace(strconv.Itoa(status)+" "+res.Get("statusText").String()))
	}
	// the length of a compressed answer says nothing of the bytes read here
	if n, err := strconv.ParseInt(header("Content-Length"), 10, 64); err == nil && header("Content-Encoding") == "" && n > int64(max) {
		return nil, fmt.Errorf("%s: larger than %d bytes", u.Redacted(), max)
	}
	body := res.Get("body")
	if body.IsNull() || body.IsUndefined() {
		done = true
		return []byte{}, nil
	}
	reader := body.Call("getReader")
	b := []byte{}
	for {
		chunk, err := await(reader.Call("read"))
		if err != nil {
			return nil, failed(err)
		}
		if chunk.Get("done").Bool() {
			done = true
			return b, nil
		}
		v := chunk.Get("value")
		n := v.Get("byteLength").Int()
		if len(b)+n > max {
			return nil, fmt.Errorf("%s: larger than %d bytes", u.Redacted(), max)
		}
		at := len(b)
		b = slices.Grow(b, n)[:at+n]
		js.CopyBytesToGo(b[at:], v)
	}
}

// await waits for a promise. It must not run inside a js.Func callback.
func await(p js.Value) (js.Value, error) {
	type result struct {
		v   js.Value
		err error
	}
	ch := make(chan result, 1)
	ok := js.FuncOf(func(_ js.Value, a []js.Value) any {
		ch <- result{v: a[0]}
		return nil
	})
	defer ok.Release()
	bad := js.FuncOf(func(_ js.Value, a []js.Value) any {
		ch <- result{err: errors.New("fetch() failed: " + js.Global().Call("String", a[0]).String())}
		return nil
	})
	defer bad.Release()
	p.Call("then", ok, bad)
	r := <-ch
	return r.v, r.err
}
