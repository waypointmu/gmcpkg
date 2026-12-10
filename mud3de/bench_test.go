package mud3de

import (
	"os"
	"testing"
)

func benchDoc(b *testing.B) *Doc {
	raw, err := os.ReadFile("testdata/dderidex.mud3de")
	if err != nil {
		b.Fatal(err)
	}
	d, err := Parse(raw)
	if err != nil {
		b.Fatal(err)
	}
	return d
}

func BenchmarkTessellate(b *testing.B) {
	d := benchDoc(b)
	for lod := 0; lod < 4; lod++ {
		b.Run(string(rune('0'+lod)), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := d.Tessellate(lod); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
