package skill

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkillIndexSearchAndTokenCap(t *testing.T) {
	dir := t.TempDir()
	webDir := filepath.Join(dir, "web", "http-sqli")
	pwnDir := filepath.Join(dir, "pwn", "heap-tcache")
	if err := os.MkdirAll(webDir, 0o755); err != nil {
		t.Fatalf("mkdir web: %v", err)
	}
	if err := os.MkdirAll(pwnDir, 0o755); err != nil {
		t.Fatalf("mkdir pwn: %v", err)
	}

	webSkill := `---
id: web/http-sqli
title: HTTP SQL Injection Triage
domain: web
tags: [sqli, http, sqlite, mysql]
triggers: [sql syntax error, union select]
summary: Fast differential probing for SQL injection over HTTP endpoints.
---
# HTTP SQL Injection Triage

1. Probe boolean differential payloads.
2. Confirm column count with ORDER BY.
`
	// Build an oversized pwn skill to verify token cap enforcement.
	var bigBody strings.Builder
	bigBody.WriteString("---\nid: pwn/heap-tcache\ntitle: Tcache Poisoning\ndomain: pwn\ntags: [heap, tcache, glibc]\nsummary: Tcache safe-linking bypass checklist.\n---\n# Tcache Poisoning\n")
	for range 400 {
		bigBody.WriteString("step verify chunk alignment fd pointer xor mask and free list integrity\n")
	}

	if err := os.WriteFile(filepath.Join(webDir, "SKILL.md"), []byte(webSkill), 0o644); err != nil {
		t.Fatalf("write web skill: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pwnDir, "SKILL.md"), []byte(bigBody.String()), 0o644); err != nil {
		t.Fatalf("write pwn skill: %v", err)
	}

	idx, err := BuildIndex(dir)
	if err != nil {
		t.Fatalf("BuildIndex: %v", err)
	}
	if len(idx.Skills) != 2 {
		t.Fatalf("expected 2 skills, got %d", len(idx.Skills))
	}

	idxPath := filepath.Join(dir, "index.json")
	if err := SaveIndex(idxPath, idx); err != nil {
		t.Fatalf("SaveIndex: %v", err)
	}
	loadedIdx, err := LoadIndex(idxPath)
	if err != nil {
		t.Fatalf("LoadIndex: %v", err)
	}

	res := Search(loadedIdx, "sql injection http", "web", 5)
	if len(res) != 1 || res[0].Entry.ID != "web/http-sqli" {
		t.Fatalf("unexpected search results: %+v", res)
	}

	loadedWeb, err := LoadSkill(dir, loadedIdx, "web/http-sqli", 1500)
	if err != nil || loadedWeb.Truncated {
		t.Fatalf("LoadSkill web failed: %+v err=%v", loadedWeb, err)
	}

	loadedPwn, err := LoadSkill(dir, loadedIdx, "pwn/heap-tcache", 200)
	if err != nil || !loadedPwn.Truncated {
		t.Fatalf("expected oversized pwn skill to be truncated, got truncated=%v err=%v", loadedPwn.Truncated, err)
	}
}
