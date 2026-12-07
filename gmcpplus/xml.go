package gmcpplus

// A strict, bounded reader of the XML an author writes (and of the transition's gmcp.xml).
// No DTD, no custom entities, one root.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Limits on one XML or compiled file.
const (
	MaxFile     = 4 << 20
	MaxDepth    = 64
	maxElements = 20000
)

type element struct {
	name     string
	attrs    []xml.Attr
	children []*element
}

func (e *element) attr(name string) string {
	for _, a := range e.attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (e *element) has(name string) bool {
	for _, a := range e.attrs {
		if a.Name.Local == name {
			return true
		}
	}
	return false
}

func parseXML(text []byte) (*element, error) {
	if len(text) > MaxFile {
		return nil, errors.New("the file is too large")
	}
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(text, []byte("\xef\xbb\xbf"))))
	var root *element
	var stack []*element
	n := 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("bad XML: %w", err)
		}
		switch t := t.(type) {
		case xml.Directive:
			return nil, errors.New("bad XML: a DOCTYPE or other declaration is not allowed")
		case xml.StartElement:
			if n++; n > maxElements || len(stack) >= MaxDepth {
				return nil, errors.New("bad XML: too many or too deeply nested elements")
			}
			e := &element{name: t.Name.Local}
			seen := map[string]bool{}
			for _, a := range t.Attr {
				if a.Name.Local == "xmlns" || a.Name.Space == "xmlns" {
					continue
				}
				if seen[a.Name.Local] {
					return nil, fmt.Errorf("bad XML: <%s> repeats the attribute %s", e.name, a.Name.Local)
				}
				seen[a.Name.Local] = true
				e.attrs = append(e.attrs, a)
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, errors.New("bad XML: more than one root element")
				}
				root = e
			} else {
				p := stack[len(stack)-1]
				p.children = append(p.children, e)
			}
			stack = append(stack, e)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 && strings.Trim(string(t), spaces) != "" {
				return nil, errors.New("bad XML: text outside the root element")
			}
		}
	}
	if root == nil || len(stack) > 0 {
		return nil, errors.New("bad XML: no complete root element")
	}
	return root, nil
}
