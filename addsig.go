package gmcpkg

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"time"
)

// AddSignature signs a package that was built without an author signature: it
// adds signatures/author.json and copies every other entry as it stands, without
// unpacking or compressing it again. cert and parents are the signer's
// certificate path, the signer's own first; cert is nil for a key with none.
//
// The converter's packages are built this way (document 19): one program builds,
// another, which holds the key, signs.
func AddSignature(archive []byte, signer Key, cert Object, parents []Object, now time.Time) ([]byte, error) {
	p, err := Open(archive) // every rule of the archive holds before anything is added
	if err != nil {
		return nil, err
	}
	if _, signed := p.Records["author"]; signed {
		return nil, errors.New("the package already has an author signature")
	}
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	rec := Object{"record": "author", "scheme": "ed25519", "key_id": signer.ID(), "public_key": signer.Public(),
		"signed_at": stamp(now), "manifest_sha256": p.SHA}
	if cert != nil {
		b, err := Canonical(p.Raw)
		if err != nil {
			return nil, err
		}
		if err := certificateNames(cert, b); err != nil {
			return nil, err
		}
		rec["path"] = pathOf(cert, parents)
	}
	if err := signer.signOne("author", rec); err != nil {
		return nil, err
	}
	b, err := Canonical(rec)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range z.File {
		if err := w.Copy(f); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	zw, err := w.Create("signatures/author.json")
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	// Never emit a package a host would refuse.
	if _, err := Open(out.Bytes()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// AddRecord puts a signed conversion record (name "conversion") or scan ("scan") into a built package, under
// signatures/, copying every other entry as it stands. A client checks either one before it shows what it says.
func AddRecord(archive []byte, name string, record Object) ([]byte, error) {
	if name != recordConversion && name != recordScan {
		return nil, fmt.Errorf("a package carries no record %q", name)
	}
	p, err := Open(archive)
	if err != nil {
		return nil, err
	}
	if _, has := p.Records[name]; has {
		return nil, fmt.Errorf("the package already has a %s record", name)
	}
	if record["manifest_sha256"] != p.SHA {
		return nil, errors.New("the record is of another package")
	}
	b, err := Canonical(record)
	if err != nil {
		return nil, err
	}
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range z.File {
		if err := w.Copy(f); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	zw, err := w.Create("signatures/" + name + ".json")
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if _, err := Open(out.Bytes()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
