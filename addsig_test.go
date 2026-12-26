package gmcpkg

import (
	"archive/zip"
	"bytes"
	"io"
	"testing"
	"time"
)

func TestAddSignature(t *testing.T) {
	key := must(NewKey())
	mb := must(Canonical(must(Parse([]byte(`{"format":1,"id":"dev/alice/thing","kind":"library","version":"1.0.0","title":"Thing",
		"targets":[{"platform":"mudlet","versions":">=4.17"}],
		"provides":[{"id":"thing","lang":"lua","version":"1.0.0","module":"thing.lua"}],
		"files":[{"path":"thing.lua","size":10,"sha256":"` + Hash([]byte("return {}\n")) + `"}]}`)))))
	unsigned := must(writeArchive(mb, map[string][]byte{"thing.lua": []byte("return {}\n")}, nil))

	signed, err := AddSignature(unsigned, key, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := must(Open(signed))
	if p.Records["author"]["key_id"] != key.ID() || p.Records["author"]["manifest_sha256"] != p.SHA {
		t.Fatal("the record does not name the key and the manifest", p.Records["author"])
	}
	// What was there is there still, byte for byte, as it was compressed.
	raw := func(b []byte) map[string]string {
		out := map[string]string{}
		for _, f := range must(zip.NewReader(bytes.NewReader(b), int64(len(b)))).File {
			out[f.Name] = string(must(io.ReadAll(must(f.OpenRaw()))))
		}
		return out
	}
	after := raw(signed)
	for name, body := range raw(unsigned) {
		if after[name] != body {
			t.Error("changed:", name)
		}
	}
	if len(after) != len(raw(unsigned))+1 {
		t.Error("more than the signature was added")
	}
	if _, err := AddSignature(signed, key, nil, nil, time.Now()); err == nil {
		t.Error("a second author signature was added")
	}
}
