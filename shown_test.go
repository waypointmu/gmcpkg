//go:build !js

package gmcpkg

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The query of a signed link is in no error.
func TestFetchErrorsHideTheQuery(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	o := HTTPOptions{Client: s.Client()}
	address := s.URL + "/blob/x.mudcpk?k=SECRET"
	_, missing := fetchURL(context.Background(), o, address, 10)
	s.Close()
	_, gone := fetchURL(context.Background(), o, address, 10)
	_, plain := checkHTTPS("http://h/p?k=SECRET")
	_, bad := checkHTTPS("https://h/%zz?k=SECRET")
	for _, err := range []error{missing, gone, plain, bad} {
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%v", err)
		}
	}
}
