//go:build js

package gmcpkg

import "errors"

// A browser holds no source folders to work from: nothing there links a package to one. Leaving the
// reading out keeps the authoring code (Build, the model packer) out of the program.
func buildFolder(string) ([]byte, *Package, error) {
	return nil, nil, errors.New("a linked source folder cannot be read in a browser")
}
