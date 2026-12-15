//go:build js

package gmcpkg

// The browser's fetch() and what is refused of its answers, with a fetch() of the test's own:
//
//	GOOS=js GOARCH=wasm go test -exec="$(go env GOROOT)/lib/wasm/go_js_wasm_exec" -run BrowserFetch .

import (
	"context"
	"errors"
	"io/fs"
	"syscall/js"
	"testing"
)

const fakeFetch = `(() => {
  const real = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname;
    if (path === '/down') throw new TypeError('Failed to fetch');
    if (path === '/missing') return new Response('no', { status: 404 });
    const res = new Response('hello');
    const to = { '/same': 'https://repo.example/x', '/cdn': 'https://cdn.example/x', '/plain': 'http://repo.example/x' }[path];
    if (to) {
      Object.defineProperty(res, 'redirected', { value: true });
      Object.defineProperty(res, 'url', { value: to });
    }
    return res;
  };
  return () => { globalThis.fetch = real; };
})()`

func TestBrowserFetch(t *testing.T) {
	restore := js.Global().Call("eval", fakeFetch)
	defer restore.Invoke()
	get := func(raw string, max int, hosts ...string) (string, error) {
		b, err := fetchURL(context.Background(), HTTPOptions{AllowHosts: hosts}, raw, max)
		return string(b), err
	}
	for _, path := range []string{"/ok", "/same"} {
		if b, err := get("https://repo.example"+path, 100); err != nil || b != "hello" {
			t.Errorf("%s: %q, %v", path, b, err)
		}
	}
	if b, err := get("https://repo.example/cdn", 100, "cdn.example"); err != nil || b != "hello" {
		t.Errorf("an allowed host: %q, %v", b, err)
	}
	for _, path := range []string{"/cdn", "/plain"} {
		if b, err := get("https://repo.example"+path, 100); err == nil || b != "" {
			t.Errorf("%s was followed: %q", path, b)
		}
	}
	if _, err := get("http://repo.example/ok", 100); err == nil {
		t.Error("plain http was fetched")
	}
	if _, err := get("https://repo.example/ok", 3); err == nil {
		t.Error("more than the limit was read")
	}
	if _, err := get("https://repo.example/missing", 100); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("404: %v", err)
	}
	if _, err := get("https://repo.example/down", 100); ErrorCode(err) != CodeUnreachable {
		t.Errorf("unreachable: %v", err)
	}
}
