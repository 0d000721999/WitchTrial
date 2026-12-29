package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"witchtrial-go/internal/hotplug/skill"
)

const version = "witchtrial-skillctl v0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if os.Args[1] == "--version" || os.Args[1] == "-v" || os.Args[1] == "version" {
		fmt.Println(version)
		return
	}

	defaultSkillsDir := envOr("WITCHTRIAL_SKILLS_DIR", "./skills")
	defaultIndexPath := envOr("WITCHTRIAL_SKILLS_INDEX", filepath.Join(defaultSkillsDir, "index.json"))

	switch os.Args[1] {
	case "reindex":
		fs := flag.NewFlagSet("reindex", flag.ExitOnError)
		skillsDir := fs.String("skills-dir", defaultSkillsDir, "skills root directory")
		indexPath := fs.String("index", defaultIndexPath, "output index.json path")
		_ = fs.Parse(os.Args[2:])

		idx, err := skill.BuildIndex(*skillsDir)
		if err != nil {
			fatal(err)
		}
		if err := skill.SaveIndex(*indexPath, idx); err != nil {
			fatal(err)
		}
		fmt.Printf("indexed %d skills -> %s\n", len(idx.Skills), *indexPath)

	case "search":
		fs := flag.NewFlagSet("search", flag.ExitOnError)
		skillsDir := fs.String("skills-dir", defaultSkillsDir, "skills root directory")
		indexPath := fs.String("index", defaultIndexPath, "index.json path")
		domain := fs.String("domain", "", "optional domain filter")
		topK := fs.Int("top", skill.DefaultSearchTopK, "max results")
		// Allow positional query before or after flags.
		flagArgs, posArgs := splitFlagsAndPositional(os.Args[2:])
		_ = fs.Parse(flagArgs)
		posArgs = append(posArgs, fs.Args()...)
		query := strings.Join(posArgs, " ")

		idx, err := loadOrBuildIndex(*skillsDir, *indexPath)
		if err != nil {
			fatal(err)
		}
		results := skill.Search(idx, query, *domain, *topK)
		if len(results) == 0 {
			fmt.Println("no matching skills")
			return
		}
		for _, r := range results {
			fmt.Printf("%s\t[%s]\t%s — %s (~%d tok)\n",
				r.Entry.ID, r.Entry.Domain, r.Entry.Title, r.Entry.Summary, r.Entry.TokenEstimate)
		}

	case "load":
		fs := flag.NewFlagSet("load", flag.ExitOnError)
		skillsDir := fs.String("skills-dir", defaultSkillsDir, "skills root directory")
		indexPath := fs.String("index", defaultIndexPath, "index.json path")
		maxTokens := fs.Int("max-tokens", skill.DefaultMaxSkillTokens, "hard token cap")
		flagArgs, posArgs := splitFlagsAndPositional(os.Args[2:])
		_ = fs.Parse(flagArgs)
		posArgs = append(posArgs, fs.Args()...)
		if len(posArgs) == 0 {
			fatal(fmt.Errorf("load requires <skill-id>"))
		}

		idx, err := loadOrBuildIndex(*skillsDir, *indexPath)
		if err != nil {
			fatal(err)
		}
		loaded, err := skill.LoadSkill(*skillsDir, idx, posArgs[0], *maxTokens)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("# %s (%s)\n\n%s\n", loaded.Entry.Title, loaded.Entry.ID, loaded.Content)

	default:
		usage()
		os.Exit(2)
	}
}

func loadOrBuildIndex(skillsDir, indexPath string) (skill.Index, error) {
	idx, err := skill.LoadIndex(indexPath)
	if err == nil {
		return idx, nil
	}
	return skill.BuildIndex(skillsDir)
}

func splitFlagsAndPositional(args []string) ([]string, []string) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return flags, pos
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage:
  skillctl --version
  skillctl reindex [--skills-dir DIR] [--index FILE]
  skillctl search <query> [--domain DOMAIN] [--top N]
  skillctl load <skill-id> [--max-tokens N]`)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "skillctl: %v\n", err)
	os.Exit(1)
}
