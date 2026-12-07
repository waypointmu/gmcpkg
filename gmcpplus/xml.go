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

// lineError is a fault at a line of the XML.
type lineError struct {
	line int
	err  error
}

func (e *lineError) Error() string { return fmt.Sprintf("%v (line %d)", e.err, e.line) }
func (e *lineError) Unwrap() error { return e.err }

// ErrorLine is the line a compile or decode error points at, or 0 when it names none.
func ErrorLine(err error) int {
	var l *lineError
	if errors.As(err, &l) {
		return l.line
	}
	var x *xml.SyntaxError
	if errors.As(err, &x) {
		return x.Line
	}
	return 0
}

// forget drops the lines, so that what the exported compile functions return compares equal to
// what is decoded from a compiled file.
func (e *element) forget() {
	e.line = 0
	for _, c := range e.children {
		c.forget()
	}
}

type element struct {
	line     int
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
		line, _ := d.InputPos() // where the next token starts
		at := func(msg string, a ...any) error { return &lineError{line, fmt.Errorf(msg, a...)} }
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("bad XML: %w", err)
		}
		switch t := t.(type) {
		case xml.Directive:
			return nil, at("bad XML: a DOCTYPE or other declaration is not allowed")
		case xml.StartElement:
			if n++; n > maxElements || len(stack) >= MaxDepth {
				return nil, at("bad XML: too many or too deeply nested elements")
			}
			e := &element{line: line, name: t.Name.Local}
			seen := map[string]bool{}
			for _, a := range t.Attr {
				if a.Name.Local == "xmlns" || a.Name.Space == "xmlns" {
					continue
				}
				if seen[a.Name.Local] {
					return nil, at("bad XML: <%s> repeats the attribute %s", e.name, a.Name.Local)
				}
				seen[a.Name.Local] = true
				e.attrs = append(e.attrs, a)
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, at("bad XML: more than one root element")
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
				return nil, at("bad XML: text outside the root element")
			}
		}
	}
	if root == nil || len(stack) > 0 {
		return nil, errors.New("bad XML: no complete root element")
	}
	return root, nil
}
