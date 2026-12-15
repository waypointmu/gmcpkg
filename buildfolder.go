//go:build !js

package gmcpkg

// buildFolder reads a source folder as an unsigned release.
func buildFolder(dir string) ([]byte, *Package, error) {
	b, err := Build(dir, BuildOptions{})
	if err != nil {
		return nil, nil, err
	}
	pkg, err := Open(b)
	return b, pkg, err
}
