// SPDX-License-Identifier: GPL-3.0-or-later

package mud3d

import "fmt"

// Hash is cairn's content hash, which load reports so that a script sees the same value whichever
// side reads the model. It is not collision resistant: the store keys models by SHA-256.
func Hash(s []byte) string {
	a, b, n := uint64(7), uint64(11), len(s)
	at := func(i int) uint64 {
		if i < n {
			return uint64(s[i])
		}
		return 0
	}
	for i := 0; i < n; i += 12 {
		for j := i; j < i+12; j += 3 {
			w := at(j)*65536 + at(j+1)*256 + at(j+2)
			a, b = (a*1000003+w)%2147483647, (b*65599+w)%2147483629
		}
	}
	return fmt.Sprintf("%08x%08x-%d", a, b, n)
}
