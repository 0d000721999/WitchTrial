package skill

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	DefaultMaxSkillTokens = 1500
	DefaultSearchTopK     = 5
)

var ErrSkillNotFound = errors.New("skill: not found")

type SkillEntry struct {
	ID            string   `json:"id"`
	Domain        string   `json:"domain"`
	Title         string   `json:"title"`
	Tags          []string `json:"tags,omitempty"`
	Triggers      []string `json:"triggers,omitempty"`
	Summary       string   `json:"summary"`
	TokenEstimate int      `json:"token_estimate"`
	Path          string   `json:"path"`
}

type Index struct {
	Version     int          `json:"version"`
	GeneratedAt time.Time    `json:"generated_at"`
	Skills      []SkillEntry `json:"skills"`
}

type SearchResult struct {
	Entry SkillEntry `json:"entry"`
	Score float64    `json:"score"`
}

type LoadedSkill struct {
	Entry     SkillEntry `json:"entry"`
	Content   string     `json:"content"`
	Truncated bool       `json:"truncated"`
}

type frontmatter struct {
	ID       string   `yaml:"id"`
	Title    string   `yaml:"title"`
	Domain   string   `yaml:"domain"`
	Tags     []string `yaml:"tags"`
	Triggers []string `yaml:"triggers"`
	Summary  string   `yaml:"summary"`
}

// BuildIndex walks skillsDir for <domain>/<skill-id>/SKILL.md files and builds a local index.
func BuildIndex(skillsDir string) (Index, error) {
	var entries []SkillEntry
	err := filepath.WalkDir(skillsDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.EqualFold(d.Name(), "SKILL.md") {
			return nil
		}
		rel, err := filepath.Rel(skillsDir, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		parts := strings.Split(relSlash, "/")
		domain := "misc"
		skillID := strings.TrimSuffix(relSlash, "/SKILL.md")
		if len(parts) >= 3 {
			domain = parts[0]
			skillID = parts[0] + "/" + parts[1]
		} else if len(parts) == 2 {
			domain = parts[0]
			skillID = parts[0]
		}

		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		fm, body := parseFrontmatter(string(raw))
		if fm.Domain != "" {
			domain = strings.ToLower(strings.TrimSpace(fm.Domain))
		}
		if fm.ID != "" {
			skillID = strings.TrimSpace(fm.ID)
		}
		title := strings.TrimSpace(fm.Title)
		if title == "" {
			title = extractHeading(body)
		}
		if title == "" {
			title = skillID
		}
		summary := strings.TrimSpace(fm.Summary)
		if summary == "" {
			summary = extractSummary(body)
		}
		if len(summary) > 180 {
			summary = summary[:177] + "..."
		}

		entries = append(entries, SkillEntry{
			ID:            skillID,
			Domain:        domain,
			Title:         title,
			Tags:          fm.Tags,
			Triggers:      fm.Triggers,
			Summary:       summary,
			TokenEstimate: EstimateTokens(body),
			Path:          relSlash,
		})
		return nil
	})
	if err != nil {
		return Index{}, fmt.Errorf("skill: build index in %q: %w", skillsDir, err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ID < entries[j].ID
	})
	return Index{
		Version:     1,
		GeneratedAt: time.Now().UTC(),
		Skills:      entries,
	}, nil
}

func SaveIndex(indexPath string, idx Index) error {
	if err := os.MkdirAll(filepath.Dir(indexPath), 0o755); err != nil {
		return fmt.Errorf("skill: create index dir: %w", err)
	}
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return fmt.Errorf("skill: marshal index: %w", err)
	}
	return os.WriteFile(indexPath, b, 0o644)
}

func LoadIndex(indexPath string) (Index, error) {
	b, err := os.ReadFile(indexPath)
	if err != nil {
		return Index{}, fmt.Errorf("skill: read index %q: %w", indexPath, err)
	}
	var idx Index
	if err := json.Unmarshal(b, &idx); err != nil {
		return Index{}, fmt.Errorf("skill: parse index %q: %w", indexPath, err)
	}
	return idx, nil
}

// Search executes local BM25 ranking over indexed skills with optional domain filtering.
func Search(idx Index, query string, domain string, topK int) []SearchResult {
	if topK <= 0 {
		topK = DefaultSearchTopK
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	qTerms := tokenize(query)

	var candidates []SkillEntry
	for _, s := range idx.Skills {
		if domain != "" && strings.ToLower(s.Domain) != domain {
			continue
		}
		candidates = append(candidates, s)
	}
	if len(candidates) == 0 {
		return nil
	}

	// Empty query returns topK alphabetical entries in the filtered domain.
	if len(qTerms) == 0 {
		limit := min(topK, len(candidates))
		out := make([]SearchResult, 0, limit)
		for i := range limit {
			out = append(out, SearchResult{Entry: candidates[i], Score: 1.0})
		}
		return out
	}

	// Precompute document token frequencies and document frequencies for BM25.
	nDocs := float64(len(candidates))
	docTF := make([]map[string]int, len(candidates))
	docLen := make([]float64, len(candidates))
	df := make(map[string]int)
	totalLen := 0.0

	for i, c := range candidates {
		text := strings.Join([]string{
			c.ID,
			c.Title,
			c.Domain,
			strings.Join(c.Tags, " "),
			strings.Join(c.Triggers, " "),
			c.Summary,
		}, " ")
		toks := tokenize(text)
		tf := make(map[string]int, len(toks))
		for _, tok := range toks {
			tf[tok]++
		}
		for tok := range tf {
			df[tok]++
		}
		docTF[i] = tf
		docLen[i] = float64(len(toks))
		totalLen += docLen[i]
	}
	avgDL := totalLen / nDocs
	if avgDL == 0 {
		avgDL = 1
	}

	const k1 = 1.2
	const b = 0.75

	var results []SearchResult
	for i, c := range candidates {
		score := 0.0
		for _, qt := range qTerms {
			tf := float64(docTF[i][qt])
			if tf == 0 {
				continue
			}
			dFreq := float64(df[qt])
			idf := math.Log(1.0 + (nDocs-dFreq+0.5)/(dFreq+0.5))
			denom := tf + k1*(1.0-b+b*(docLen[i]/avgDL))
			score += idf * ((tf * (k1 + 1.0)) / denom)
		}
		if score > 0 {
			results = append(results, SearchResult{Entry: c, Score: score})
		}
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Score == results[j].Score {
			return results[i].Entry.ID < results[j].Entry.ID
		}
		return results[i].Score > results[j].Score
	})
	if len(results) > topK {
		results = results[:topK]
	}
	return results
}

// LoadSkill loads the SKILL.md body for skillID and enforces the hard token cap (default 1500 tokens).
func LoadSkill(skillsDir string, idx Index, skillID string, maxTokens int) (LoadedSkill, error) {
	if maxTokens <= 0 {
		maxTokens = DefaultMaxSkillTokens
	}
	var found *SkillEntry
	for i := range idx.Skills {
		if idx.Skills[i].ID == skillID {
			found = &idx.Skills[i]
			break
		}
	}
	if found == nil {
		return LoadedSkill{}, fmt.Errorf("%w: %s", ErrSkillNotFound, skillID)
	}
	absPath := filepath.Join(skillsDir, filepath.FromSlash(found.Path))
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return LoadedSkill{}, fmt.Errorf("skill: read %s: %w", absPath, err)
	}
	_, body := parseFrontmatter(string(raw))
	body = strings.TrimSpace(body)
	content, truncated := capToTokens(body, maxTokens)
	return LoadedSkill{
		Entry:     *found,
		Content:   content,
		Truncated: truncated,
	}, nil
}

// EstimateTokens returns a fast conservative token estimate for mixed ASCII/CJK markdown.
func EstimateTokens(text string) int {
	if text == "" {
		return 0
	}
	words := len(strings.Fields(text))
	runes := len([]rune(text))
	byWords := (words*4 + 2) / 3
	byRunes := (runes + 3) / 4
	if byWords > byRunes {
		return byWords
	}
	return byRunes
}

func capToTokens(text string, maxTokens int) (string, bool) {
	if EstimateTokens(text) <= maxTokens {
		return text, false
	}
	// Trim line-by-line until within budget.
	lines := strings.Split(text, "\n")
	var kept []string
	for _, ln := range lines {
		candidate := strings.Join(append(kept, ln), "\n")
		if EstimateTokens(candidate) > maxTokens {
			break
		}
		kept = append(kept, ln)
	}
	if len(kept) == 0 {
		runes := []rune(text)
		limit := min(len(runes), maxTokens*3)
		return string(runes[:limit]) + "\n[truncated to token cap]", true
	}
	return strings.Join(kept, "\n") + "\n[truncated to token cap]", true
}

func parseFrontmatter(raw string) (frontmatter, string) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	if !strings.HasPrefix(raw, "---\n") {
		return frontmatter{}, raw
	}
	rest := raw[4:]
	end := strings.Index(rest, "\n---\n")
	if end < 0 {
		return frontmatter{}, raw
	}
	var fm frontmatter
	_ = yaml.Unmarshal([]byte(rest[:end]), &fm)
	return fm, rest[end+5:]
}

func extractHeading(body string) string {
	for _, line := range strings.Split(body, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(l, "# "))
		}
	}
	return ""
}

func extractSummary(body string) string {
	for _, line := range strings.Split(body, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "```") {
			continue
		}
		return l
	}
	return ""
}

func tokenize(s string) []string {
	s = strings.ToLower(s)
	return strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}
