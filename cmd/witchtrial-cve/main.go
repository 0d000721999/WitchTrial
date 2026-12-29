package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"witchtrial-go/internal/cveindex"
)

const version = "witchtrial-cve v1.0.0"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	dirsOnly := flag.Bool("dirs", false, "print CVE library directories and exit")
	limit := flag.Int("limit", cveindex.DefaultSearchLimit, "max product matches to print")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: witchtrial-cve [flags] [CVE-YYYY-NNNNN | product]\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	roots := cveindex.ResolveRoots(os.Getenv)
	if *dirsOnly {
		if len(roots) == 0 {
			fmt.Fprintln(os.Stderr, "no CVE yaml library found (expected /root/nuclei-templates/http/cves)")
			os.Exit(1)
		}
		for _, root := range roots {
			fmt.Println(root)
		}
		return
	}

	query := strings.TrimSpace(strings.Join(flag.Args(), " "))
	if query == "" {
		printUsage(roots)
		if len(roots) == 0 {
			os.Exit(1)
		}
		return
	}

	if cveindex.IsCVE(query) {
		hits := cveindex.FindCVE(roots, query)
		if len(hits) == 0 {
			fmt.Fprintf(os.Stderr, "not found: %s\n", query)
			for _, root := range roots {
				fmt.Fprintf(os.Stderr, "# %s\n", root)
			}
			os.Exit(1)
		}
		fmt.Printf("# %d  %s\n", len(hits), query)
		for _, path := range hits {
			fmt.Println(path)
			fmt.Println("  ---")
			for _, line := range cveindex.ReadHead(path, cveindex.HeadLines) {
				fmt.Printf("  %s\n", line)
			}
			fmt.Println()
		}
		return
	}

	if len(roots) == 0 {
		fmt.Fprintln(os.Stderr, "no CVE yaml library found (expected /root/nuclei-templates/http/cves)")
		os.Exit(1)
	}
	res := cveindex.Search(roots, query, *limit)
	if res.Total == 0 {
		fmt.Printf("# 0 matches for %q\n", query)
		printReplayHint(roots, query)
		os.Exit(1)
	}
	fmt.Printf("# %d matches for %q (showing %d)\n", res.Total, query, len(res.Matches))
	for _, m := range res.Matches {
		if m.Snippet != "" {
			fmt.Printf("%s\t| %s\n", m.Path, m.Snippet)
		} else {
			fmt.Println(m.Path)
		}
	}
	printReplayHint(roots, query)
}

func printUsage(roots []string) {
	if len(roots) == 0 {
		fmt.Fprintln(os.Stderr, "no CVE yaml library found (expected /root/nuclei-templates/http/cves)")
		fmt.Fprintln(os.Stderr, "set WITCHTRIAL_CVE_LIB to a nuclei-templates/http/cves directory")
		return
	}
	fmt.Println("# WitchTrial CVE / nuclei-templates index")
	fmt.Println("dirs:")
	for _, root := range roots {
		fmt.Println("  " + root)
	}
	fmt.Println("lookup CVE:    witchtrial-cve CVE-2025-53770")
	fmt.Println("lookup product: witchtrial-cve sharepoint")
	fmt.Printf("grep hint:     grep -Ril <product> %s\n", strings.Join(roots, " "))
	fmt.Println("replay:        nuclei -duc -u http://TARGET -t <yaml>   (or read the yaml and replay with curl)")
	fmt.Println("# do not ls the whole tree or run nuclei on the full library")
}

func printReplayHint(roots []string, query string) {
	fmt.Printf("# grep: grep -Ril '%s' %s\n", strings.ReplaceAll(query, "'", "'\\''"), strings.Join(roots, " "))
	fmt.Println("# replay: nuclei -duc -u http://TARGET -t <yaml>   (prefer reading the yaml and replaying with curl)")
}
