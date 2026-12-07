package gmcpkg

// Document packs (document 13): when a help, guide or reference source has Markdown pages and
// no docs.json, packing writes one from the pages' front matter.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"path"
	"slices"
	"strconv"
	"strings"
)

type docPage struct {
	Name     string   `json:"name"`
	Title    string   `json:"title,omitempty"`
	File     string   `json:"file"`
	Section  string   `json:"section,omitempty"`
	Order    *int     `json:"order,omitempty"`
	Keywords []string `json:"keywords,omitempty"`
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

// readPage takes title, topics, section and order from front matter, and failing a title
// there, from the first heading. Only "key: value" lines and simple lists are understood.
func readPage(file string, b []byte) docPage {
	p := docPage{File: file}
	lines := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))))
	lines.Buffer(nil, 1<<20)
	front, first, list := false, true, false
	for lines.Scan() {
		line := strings.TrimRight(lines.Text(), " \t\r")
		if first {
			first = false
			if line == "---" {
				front = true
				continue
			}
		}
		if front {
			if line == "---" {
				front = false
				continue
			}
			if item, ok := strings.CutPrefix(strings.TrimSpace(line), "- "); ok && list {
				p.Keywords = append(p.Keywords, unquote(item))
				continue
			}
			key, value, _ := strings.Cut(line, ":")
			value, list = strings.TrimSpace(value), false
			switch strings.TrimSpace(key) {
			case "title":
				p.Title = unquote(value)
			case "section":
				p.Section = unquote(value)
			case "order":
				if n, err := strconv.Atoi(value); err == nil {
					p.Order = &n
				}
			case "topics":
				list = value == ""
				for _, w := range strings.Split(strings.Trim(value, "[]"), ",") {
					if w = unquote(w); w != "" {
						p.Keywords = append(p.Keywords, w)
					}
				}
			}
			continue
		}
		if title, ok := strings.CutPrefix(line, "# "); ok {
			if p.Title == "" {
				p.Title = strings.TrimSpace(title)
			}
			break
		}
	}
	return p
}

// hasFrontMatter reports whether a Markdown file opens with a closed front matter block.
func hasFrontMatter(b []byte) bool {
	lines := strings.Split(string(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))), "\n")
	isFence := func(l string) bool { return strings.TrimRight(l, " \t\r") == "---" }
	return isFence(lines[0]) && slices.ContainsFunc(lines[1:], isFence)
}

// addDocsIndex writes docs.json for a document source that lacks one.
func addDocsIndex(man Object, payload map[string][]byte) error {
	kind, _ := man["kind"].(string)
	if !slices.Contains(rules.SideBySide, kind) || payload["docs.json"] != nil {
		return nil
	}
	var pages []docPage
	used := map[string]bool{}
	for _, f := range fileList(payload) {
		base := path.Base(f.Path)
		stem := strings.TrimSuffix(base, path.Ext(base))
		if !strings.EqualFold(path.Ext(base), ".md") {
			continue
		}
		// At the root these names are the source's own papers, unless written as a page.
		if f.Path == base && slices.Contains([]string{"README", "LICENSE", "NOTICE"}, strings.ToUpper(stem)) && !hasFrontMatter(payload[f.Path]) {
			continue
		}
		p := readPage(f.Path, payload[f.Path])
		if p.Name = stem; used[p.Name] {
			p.Name = strings.ReplaceAll(strings.TrimSuffix(f.Path, path.Ext(f.Path)), "/", "-")
		}
		used[p.Name] = true
		pages = append(pages, p)
	}
	if len(pages) == 0 {
		return nil
	}
	title, _ := man["title"].(string)
	b, err := json.MarshalIndent(struct {
		Format int       `json:"format"`
		Title  string    `json:"title"`
		Pages  []docPage `json:"pages"`
	}{1, title, pages}, "", "  ")
	payload["docs.json"] = b
	return err
}
