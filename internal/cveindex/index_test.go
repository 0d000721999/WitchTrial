package cveindex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestIsCVE(t *testing.T) {
	for _, q := range []string{"CVE-2025-53770", "cve-2024-1234"} {
		if !IsCVE(q) {
			t.Fatalf("expected %q to be a CVE", q)
		}
	}
	for _, q := range []string{"sharepoint", "CVE-25-1", "http://x", ""} {
		if IsCVE(q) {
			t.Fatalf("expected %q not to be a CVE", q)
		}
	}
}

func TestResolveRootsFromEnvAndDefaults(t *testing.T) {
	root := t.TempDir()
	cves := filepath.Join(root, "http", "cves")
	if err := os.MkdirAll(cves, 0o755); err != nil {
		t.Fatal(err)
	}
	extras := filepath.Join(t.TempDir(), "nuclei")
	if err := os.MkdirAll(extras, 0o755); err != nil {
		t.Fatal(err)
	}
	env := func(k string) string {
		switch k {
		case "WITCHTRIAL_CVE_LIB":
			return root // prefix should resolve to http/cves
		case "WITCHTRIAL_CVE_POC":
			return filepath.Dir(extras)
		default:
			return ""
		}
	}
	roots := ResolveRoots(env)
	if len(roots) < 2 {
		t.Fatalf("expected at least official and extras roots, got %v", roots)
	}
	absCVEs, _ := filepath.Abs(cves)
	if roots[0] != absCVEs {
		t.Fatalf("expected first root %q, got %q", absCVEs, roots[0])
	}
	absExtras, _ := filepath.Abs(extras)
	found := false
	for _, r := range roots {
		if r == absExtras {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected extras root %q in %v", absExtras, roots)
	}
}

func TestFindCVEByFilenameAndContent(t *testing.T) {
	root := t.TempDir()
	byName := filepath.Join(root, "2025", "CVE-2025-53770.yaml")
	writeFile(t, byName, "id: CVE-2025-53770\ninfo:\n  name: SharePoint ToolShell\n")
	byContent := filepath.Join(root, "2024", "sharepoint-rce.yaml")
	writeFile(t, byContent, "id: cve-2024-9999\ninfo:\n  name: test\n")

	hits := FindCVE([]string{root}, "CVE-2025-53770")
	if len(hits) != 1 || hits[0] != byName {
		t.Fatalf("unexpected filename hits: %v", hits)
	}
	hits = FindCVE([]string{root}, "cve-2024-9999")
	if len(hits) != 1 || hits[0] != byContent {
		t.Fatalf("unexpected content fallback hits: %v", hits)
	}
	if hits := FindCVE([]string{root}, "not-a-cve"); len(hits) != 0 {
		t.Fatalf("expected no hits for invalid CVE, got %v", hits)
	}
}

func TestSearchFilenamePrecedesContentAndLimit(t *testing.T) {
	root := t.TempDir()
	contentOnly := filepath.Join(root, "2024", "CVE-2024-1111.yaml")
	writeFile(t, contentOnly, "id: CVE-2024-1111\ninfo:\n  name: Acme SharePoint RCE\n")
	filenameHit := filepath.Join(root, "2025", "sharepoint-CVE-2025-2222.yaml")
	writeFile(t, filenameHit, "id: CVE-2025-2222\ninfo:\n  name: another\n")
	unrelated := filepath.Join(root, "misc", "other.yaml")
	writeFile(t, unrelated, "id: other\ninfo:\n  name: nope\n")

	res := Search([]string{root}, "sharepoint", 10)
	if res.Total != 2 || len(res.Matches) != 2 {
		t.Fatalf("unexpected search result: %+v", res)
	}
	if res.Matches[0].Path != filenameHit || !res.Matches[0].FilenameMatch {
		t.Fatalf("expected filename hit first, got %+v", res.Matches)
	}
	if !strings.Contains(strings.ToLower(res.Matches[1].Snippet), "sharepoint") {
		t.Fatalf("expected matching snippet, got %+v", res.Matches[1])
	}

	limited := Search([]string{root}, "sharepoint", 1)
	if limited.Total != 2 || len(limited.Matches) != 1 {
		t.Fatalf("expected total 2 with limit 1, got %+v", limited)
	}
}

func TestReadHead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.yaml")
	writeFile(t, path, "line1\nline2\nline3\n")
	got := ReadHead(path, 2)
	if len(got) != 2 || got[0] != "line1" || got[1] != "line2" {
		t.Fatalf("unexpected head: %v", got)
	}
}
