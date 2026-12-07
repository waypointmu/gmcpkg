package gmcpkg

import "fmt"

// Limits are size limits tighter than the standard's outer ones (part I, section 4). A zero
// member sets no limit of its own.
type Limits struct {
	Archive  int `json:"archive,omitempty"`
	Unpacked int `json:"unpacked,omitempty"`
	Ratio    int `json:"ratio,omitempty"`
	Files    int `json:"files,omitempty"`
	Script   int `json:"script,omitempty"`
}

// maxMetadata bounds repository files and a package's key-value store. The standard sets no
// limit for either.
const maxMetadata = 16 << 20

// check applies the limits to a manifest. archive is the container's size, 0 if unknown.
func (l Limits) check(archive int, m Manifest) error {
	total := int64(0)
	for _, f := range m.Files {
		total += f.Size
		if l.Script > 0 && isScript(f.Path) && f.Size > int64(l.Script) {
			return fmt.Errorf("script %s is over %d bytes", f.Path, l.Script)
		}
	}
	switch {
	case l.Archive > 0 && archive > l.Archive:
		return fmt.Errorf("the archive is over %d bytes", l.Archive)
	case l.Unpacked > 0 && total > int64(l.Unpacked):
		return fmt.Errorf("unpacked it is over %d bytes", l.Unpacked)
	case l.Ratio > 0 && archive > 0 && total > int64(l.Ratio)*int64(archive):
		return fmt.Errorf("it unpacks to more than %d times its size", l.Ratio)
	case l.Files > 0 && len(m.Files) > l.Files:
		return fmt.Errorf("it holds more than %d files", l.Files)
	}
	return nil
}

func (l Limits) archive() int {
	if l.Archive > 0 && l.Archive < rules.Limits.Archive {
		return l.Archive
	}
	return rules.Limits.Archive
}
