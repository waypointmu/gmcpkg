//go:build !unix && !windows

package gmcpkg

import "os"

// No file locks here: one process per data folder.
func lockFile(*os.File) error   { return nil }
func unlockFile(*os.File) error { return nil }
