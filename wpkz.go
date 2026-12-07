package gmcpkg

// The one alternate container of part I, section 10: a ustar or pax tar in one zstd stream.
// WaypointMU names its files .wpkz.

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// ContainerTarZstd is the container token in releases.json.
const ContainerTarZstd = "tar+zstd"

const zstdWindow = 8 << 20

var zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

// OpenTarZstd applies the same rules as Open to a tar+zstd rendition.
func OpenTarZstd(b []byte) (*Package, error) {
	if len(b) > rules.Limits.Archive {
		return nil, errors.New("archive too large")
	}
	d, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(zstdWindow), zstd.WithDecoderMaxMemory(2*uint64(rules.Limits.Unpacked)))
	if err != nil {
		return nil, fmt.Errorf("zstd: %w", err)
	}
	defer d.Close()
	// Headers and padding come on top of the unpacked total; twice the total bounds them.
	stream := &io.LimitedReader{R: d, N: 2 * int64(rules.Limits.Unpacked)}
	t := tar.NewReader(stream)
	seen, files, total := map[string]bool{}, map[string][]byte{}, 0
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar: %w", err)
		}
		dir := h.Typeflag == tar.TypeDir
		if (!dir && h.Typeflag != tar.TypeReg) || h.Format == tar.FormatGNU {
			return nil, errors.New("tar: only ustar or pax regular files and directories: " + h.Name)
		}
		for k := range h.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse") {
				return nil, errors.New("tar: sparse file: " + h.Name)
			}
		}
		name := h.Name
		if dir {
			name = strings.TrimSuffix(name, "/")
		}
		if !goodName(name) || seen[strings.ToLower(name)] {
			return nil, fmt.Errorf("bad or duplicate file name %q", h.Name)
		}
		seen[strings.ToLower(name)] = true
		if len(seen) > 2*rules.Limits.Files+64 {
			return nil, errors.New("too many entries")
		}
		if dir {
			continue
		}
		if h.Size > int64(rules.Limits.Unpacked) {
			return nil, errors.New("unpacked total too large")
		}
		data, err := io.ReadAll(io.LimitReader(t, h.Size+1))
		if err != nil || int64(len(data)) != h.Size {
			return nil, errors.New("tar: size mismatch: " + h.Name)
		}
		if total += len(data); total > rules.Limits.Unpacked || total > rules.Limits.Ratio*len(b) {
			return nil, errors.New("unpacked total or ratio too large")
		}
		files[name] = data
	}
	// Nothing but padding may follow the end of the archive.
	rest, err := io.ReadAll(stream)
	if err != nil || stream.N <= 0 || len(bytes.Trim(rest, "\x00")) != 0 {
		return nil, errors.New("tar: data after the end of the archive")
	}
	return assemble(files)
}

// openAny reads either container.
func openAny(b []byte) (*Package, error) {
	if bytes.HasPrefix(b, zstdMagic) {
		return OpenTarZstd(b)
	}
	return Open(b)
}

// ToTarZstd repacks a .mudcpk as tar+zstd: the same manifest, files and signature records. It
// fails if the result would break a limit (cross-file compression can exceed the ratio), in
// which case the release is offered as .mudcpk only.
func ToTarZstd(mudcpk []byte) ([]byte, error) {
	p, err := Open(mudcpk)
	if err != nil {
		return nil, err
	}
	man, err := Canonical(p.Raw)
	if err != nil {
		return nil, err
	}
	names, all, err := entryNames(man, p.Files, p.Records)
	if err != nil {
		return nil, err
	}
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	for _, n := range names {
		if err := w.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(all[n])), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := w.Write(all[n]); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(zstdWindow),
		zstd.WithEncoderLevel(zstd.SpeedBetterCompression))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	out := enc.EncodeAll(raw.Bytes(), nil)
	q, err := OpenTarZstd(out)
	if err != nil {
		return nil, err
	}
	if q.SHA != p.SHA {
		return nil, errors.New("tar+zstd rendition is not the same release")
	}
	return out, nil
}
