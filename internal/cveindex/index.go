package cveindex

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// CVE/YAML lookup inspired by Heimdall's heimdall-cve helper. It indexes
// official nuclei-templates http/cves without ever dumping the full tree.
var cveQueryRe = regexp.MustCompile(`(?i)^cve-\d{4}-\d+$`)

const (
	// DefaultNucleiRoot is the standard nuclei-templates installation prefix.
	DefaultNucleiRoot = "/root/nuclei-templates"
	// DefaultExtrasRoot holds optional hand-written nuclei extras.
	DefaultExtrasRoot = "/opt/witchtrial/cve-poc"
	// DefaultSearchLimit bounds product search output to keep context small.
	DefaultSearchLimit = 20
	// HeadLines is the number of YAML lines printed for a CVE match.
	HeadLines = 16
)

// Match is one product/keyword hit in a nuclei YAML file.
type Match struct {
	Path          string
	Snippet       string
	FilenameMatch bool
}

// SearchResult reports both returned matches and total matches found.
type SearchResult struct {
	Matches []Match
	Total   int
}

// IsCVE reports whether q is a CVE identifier such as CVE-2025-53770.
func IsCVE(q string) bool {
	return cveQueryRe.MatchString(strings.TrimSpace(q))
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func resolveRoot(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", false
	}
	if !isDir(abs) {
		return "", false
	}
	// Accept either the nuclei-templates prefix (containing http/cves) or the
	// cve-poc prefix (containing nuclei extras), as well as a direct directory.
	for _, sub := range []string{filepath.Join("http", "cves"), "nuclei"} {
		cand := filepath.Join(abs, sub)
		if isDir(cand) {
			return cand, true
		}
	}
	return abs, true
}

// ResolveRoots returns existing CVE/nuclei YAML directories in lookup order.
// getenv may be nil; os.Getenv is used then.
func ResolveRoots(getenv func(string) string) []string {
	if getenv == nil {
		getenv = os.Getenv
	}
	var out []string
	seen := map[string]bool{}
	add := func(raw string) {
		if root, ok := resolveRoot(raw); ok && !seen[root] {
			seen[root] = true
			out = append(out, root)
		}
	}
	for _, key := range []string{"WITCHTRIAL_CVE_LIB", "WITCHTRIAL_NUCLEI_TEMPLATES", "NUCLEI_TEMPLATES"} {
		add(getenv(key))
	}
	for _, base := range []string{
		DefaultNucleiRoot,
		"/opt/nuclei-templates",
		"/opt/witchtrial/nuclei-templates",
		"./nuclei-templates",
	} {
		add(base)
	}
	// Optional extras (hand-written YAML) come after the official tree.
	add(getenv("WITCHTRIAL_CVE_POC"))
	for _, base := range []string{DefaultExtrasRoot, "./cve-poc"} {
		add(base)
	}
	return out
}

func isYAML(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

func walkYAML(root string, fn func(path string)) {
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if isYAML(d.Name()) {
			fn(path)
		}
		return nil
	})
}

// FindCVE resolves a CVE id to matching YAML templates. It matches YAML
// filenames first and falls back to a case-insensitive "id:" content match.
func FindCVE(roots []string, cve string) []string {
	want := strings.ToLower(strings.TrimSpace(cve))
	if !IsCVE(want) {
		return nil
	}
	seen := map[string]bool{}
	var hits []string
	for _, root := range roots {
		walkYAML(root, func(path string) {
			if seen[path] {
				return
			}
			if strings.Contains(strings.ToLower(filepath.Base(path)), want) {
				seen[path] = true
				hits = append(hits, path)
			}
		})
	}
	if len(hits) == 0 {
		needle := "id: " + want
		needle2 := `id: "` + want + `"`
		for _, root := range roots {
			walkYAML(root, func(path string) {
				if seen[path] {
					return
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return
				}
				lower := strings.ToLower(string(data))
				if strings.Contains(lower, needle) || strings.Contains(lower, needle2) || strings.Contains(lower, `id: '`+want+`'`) {
					seen[path] = true
					hits = append(hits, path)
				}
			})
		}
	}
	sort.Strings(hits)
	return hits
}

// ReadHead returns the first n lines of a YAML file for compact inspection.
func ReadHead(path string, n int) []string {
	if n <= 0 {
		n = HeadLines
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return lines
}

func snippetFromLine(line string, needle string) string {
	line = strings.TrimSpace(line)
	if len(line) > 160 {
		line = line[:160] + "..."
	}
	if line != "" {
		return line
	}
	return needle
}

// Search finds YAML templates matching query in filename or content.
// Filename matches sort before content-only matches and results are capped.
func Search(roots []string, query string, limit int) SearchResult {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return SearchResult{}
	}
	if limit <= 0 {
		limit = DefaultSearchLimit
	}
	if limit > 100 {
		limit = 100
	}
	seen := map[string]bool{}
	var all []Match
	for _, root := range roots {
		walkYAML(root, func(path string) {
			if seen[path] {
				return
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return
			}
			seen[path] = true
			nameMatch := strings.Contains(strings.ToLower(filepath.Base(path)), q)
			content := strings.ToLower(string(data))
			contentMatch := strings.Contains(content, q)
			if !nameMatch && !contentMatch {
				return
			}
			snippet := ""
			var firstMatch, titleMatch string
			if contentMatch {
				for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
					if !strings.Contains(strings.ToLower(line), q) {
						continue
					}
					if firstMatch == "" {
						firstMatch = line
					}
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "name:") || strings.HasPrefix(trimmed, "id:") || strings.HasPrefix(trimmed, "tags:") {
						titleMatch = line
						break
					}
				}
				if titleMatch != "" {
					snippet = snippetFromLine(titleMatch, query)
				}
			}
			if snippet == "" {
				head := ReadHead(path, 16)
				for _, line := range head {
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "name:") || strings.HasPrefix(trimmed, "id:") {
						snippet = snippetFromLine(line, query)
						break
					}
				}
			}
			if snippet == "" && contentMatch && firstMatch != "" {
				snippet = snippetFromLine(firstMatch, query)
			}
			all = append(all, Match{Path: path, Snippet: snippet, FilenameMatch: nameMatch})
		})
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].FilenameMatch != all[j].FilenameMatch {
			return all[i].FilenameMatch
		}
		return all[i].Path < all[j].Path
	})
	res := SearchResult{Total: len(all)}
	if len(all) > limit {
		all = all[:limit]
	}
	res.Matches = all
	return res
}
