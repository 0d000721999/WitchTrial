package memory

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type NodeKind string

const (
	NodeFact    NodeKind = "fact"
	NodeIntent  NodeKind = "intent"
	NodeDeadEnd NodeKind = "dead_end"
)

type FactNode struct {
	ID          string    `json:"id"`
	Epoch       int       `json:"epoch"`
	Step        int       `json:"step"`
	Kind        NodeKind  `json:"kind"`
	Content     string    `json:"content"`
	EvidenceRef string    `json:"evidence_ref"`
	Supersedes  string    `json:"supersedes,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type EpisodeEntry struct {
	LineNo       int       `json:"line_no"`
	Epoch        int       `json:"epoch"`
	Step         int       `json:"step"`
	Command      string    `json:"command"`
	ExitCode     int       `json:"exit_code"`
	DurationMs   int64     `json:"duration_ms"`
	ArtifactPath string    `json:"artifact_path,omitempty"`
	Summary      string    `json:"summary"`
	Timestamp    time.Time `json:"timestamp"`
}

// Ledger manages the 3-layer immutable external memory for a single challenge:
//   - L3: episodes.log (100% append-only) + artifacts/
//   - L2: facts.jsonl (append-only Fact/Intent/DeadEnd graph with supersedes links)
//   - L1: handoff/HANDOFF_r<N>.md (immutable archive) + handoff/HANDOFF_latest.md
type Ledger struct {
	mu           sync.Mutex
	rootDir      string
	artifactsDir string
	handoffDir   string
	episodesPath string
	factsPath    string
	nextLineNo   int
	nextFactSeq  int
}

func OpenLedger(workspaceDir, challengeID string) (*Ledger, error) {
	if challengeID == "" {
		return nil, errors.New("memory: empty challengeID")
	}
	root := filepath.Join(workspaceDir, sanitizePathSegment(challengeID))
	artifactsDir := filepath.Join(root, "artifacts")
	handoffDir := filepath.Join(root, "handoff")
	for _, dir := range []string{root, artifactsDir, handoffDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("memory: create dir %q: %w", dir, err)
		}
	}

	l := &Ledger{
		rootDir:      root,
		artifactsDir: artifactsDir,
		handoffDir:   handoffDir,
		episodesPath: filepath.Join(root, "episodes.log"),
		factsPath:    filepath.Join(root, "facts.jsonl"),
	}
	if err := l.recoverCounters(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Ledger) RootDir() string      { return l.rootDir }
func (l *Ledger) ArtifactsDir() string { return l.artifactsDir }
func (l *Ledger) EpisodesPath() string { return l.episodesPath }
func (l *Ledger) FactsPath() string    { return l.factsPath }

func (l *Ledger) recoverCounters() error {
	epLines, err := countNonEmptyLines(l.episodesPath)
	if err != nil {
		return fmt.Errorf("memory: scan episodes.log: %w", err)
	}
	l.nextLineNo = epLines + 1

	factLines, err := countNonEmptyLines(l.factsPath)
	if err != nil {
		return fmt.Errorf("memory: scan facts.jsonl: %w", err)
	}
	l.nextFactSeq = factLines + 1
	return nil
}

// SaveArtifact atomically persists raw command output to artifacts/cmd_<epoch>_<step>.log
// and returns the relative path from the challenge root.
func (l *Ledger) SaveArtifact(epoch, step int, raw []byte) (string, error) {
	name := fmt.Sprintf("cmd_%d_%d.log", epoch, step)
	absPath := filepath.Join(l.artifactsDir, name)
	if err := writeFileAtomic(absPath, raw); err != nil {
		return "", fmt.Errorf("memory: save artifact %s: %w", name, err)
	}
	return filepath.ToSlash(filepath.Join("artifacts", name)), nil
}

// AppendEpisode appends a single immutable EpisodeEntry to episodes.log and assigns its LineNo.
func (l *Ledger) AppendEpisode(entry EpisodeEntry) (EpisodeEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry.LineNo = l.nextLineNo
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	if len(entry.Summary) > 240 {
		entry.Summary = entry.Summary[:240]
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return EpisodeEntry{}, fmt.Errorf("memory: marshal episode: %w", err)
	}
	if err := appendLine(l.episodesPath, b); err != nil {
		return EpisodeEntry{}, fmt.Errorf("memory: append episodes.log: %w", err)
	}
	l.nextLineNo++
	return entry, nil
}

// AppendFact appends a FactNode to facts.jsonl. If ID is empty, a monotonic ID (F-0001) is assigned.
func (l *Ledger) AppendFact(node FactNode) (FactNode, error) {
	if strings.TrimSpace(node.Content) == "" {
		return FactNode{}, errors.New("memory: fact content must not be empty")
	}
	if node.Kind == "" {
		node.Kind = NodeFact
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if node.ID == "" {
		node.ID = fmt.Sprintf("F-%04d", l.nextFactSeq)
	}
	if node.CreatedAt.IsZero() {
		node.CreatedAt = time.Now().UTC()
	}
	b, err := json.Marshal(node)
	if err != nil {
		return FactNode{}, fmt.Errorf("memory: marshal fact: %w", err)
	}
	if err := appendLine(l.factsPath, b); err != nil {
		return FactNode{}, fmt.Errorf("memory: append facts.jsonl: %w", err)
	}
	l.nextFactSeq++
	return node, nil
}

// ActiveFacts returns all non-superseded FactNodes in chronological order.
// If limit > 0, only the most recent `limit` active nodes are returned.
func (l *Ledger) ActiveFacts(limit int) ([]FactNode, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	all, err := readFactsFile(l.factsPath)
	if err != nil {
		return nil, err
	}
	superseded := make(map[string]struct{})
	for _, f := range all {
		if f.Supersedes != "" {
			superseded[f.Supersedes] = struct{}{}
		}
	}
	active := make([]FactNode, 0, len(all))
	for _, f := range all {
		if _, dead := superseded[f.ID]; dead {
			continue
		}
		active = append(active, f)
	}
	if limit > 0 && len(active) > limit {
		active = active[len(active)-limit:]
	}
	return active, nil
}

// SaveHandoff archives HANDOFF_r<epoch>.md (immutable) and atomically updates HANDOFF_latest.md.
func (l *Ledger) SaveHandoff(epoch int, content string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	archiveName := fmt.Sprintf("HANDOFF_r%d.md", epoch)
	archivePath := filepath.Join(l.handoffDir, archiveName)
	if err := writeFileAtomic(archivePath, []byte(content)); err != nil {
		return "", fmt.Errorf("memory: write %s: %w", archiveName, err)
	}
	latestPath := filepath.Join(l.handoffDir, "HANDOFF_latest.md")
	if err := writeFileAtomic(latestPath, []byte(content)); err != nil {
		return "", fmt.Errorf("memory: update HANDOFF_latest.md: %w", err)
	}
	return filepath.ToSlash(filepath.Join("handoff", archiveName)), nil
}

// LatestHandoff returns the contents of HANDOFF_latest.md, or empty string if none exists yet.
func (l *Ledger) LatestHandoff() (string, error) {
	latestPath := filepath.Join(l.handoffDir, "HANDOFF_latest.md")
	b, err := os.ReadFile(latestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("memory: read HANDOFF_latest.md: %w", err)
	}
	return string(b), nil
}

// ListArtifacts returns sorted relative paths of stored artifact logs.
func (l *Ledger) ListArtifacts() ([]string, error) {
	entries, err := os.ReadDir(l.artifactsDir)
	if err != nil {
		return nil, fmt.Errorf("memory: list artifacts: %w", err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		out = append(out, filepath.ToSlash(filepath.Join("artifacts", e.Name())))
	}
	sort.Strings(out)
	return out, nil
}

func (l *Ledger) ReadEpisodes() ([]EpisodeEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.episodesPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var out []EpisodeEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ep EpisodeEntry
		if err := json.Unmarshal([]byte(line), &ep); err != nil {
			return nil, fmt.Errorf("memory: parse episode line: %w", err)
		}
		out = append(out, ep)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func readFactsFile(path string) ([]FactNode, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("memory: open facts.jsonl: %w", err)
	}
	defer f.Close()

	var out []FactNode
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var n FactNode
		if err := json.Unmarshal([]byte(line), &n); err != nil {
			return nil, fmt.Errorf("memory: parse fact line: %w", err)
		}
		out = append(out, n)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func appendLine(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func countNonEmptyLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer f.Close()
	count := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			count++
		}
	}
	return count, sc.Err()
}

func sanitizePathSegment(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", "..", "_", ":", "_")
	return r.Replace(strings.TrimSpace(s))
}
