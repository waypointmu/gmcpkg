//go:build js

package gmcpkg

import "context"

// FetchRevocationList reads the root's revocation list over https (no other scheme, no redirect to another host).
func FetchRevocationList(ctx context.Context, address string) ([]byte, error) {
	return fetchURL(ctx, HTTPOptions{}, address, 4<<20)
}
