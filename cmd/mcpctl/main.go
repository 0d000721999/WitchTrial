package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"witchtrial-go/internal/hotplug/mcp"
)

const version = "witchtrial-mcpctl v0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if os.Args[1] == "--version" || os.Args[1] == "-v" || os.Args[1] == "version" {
		fmt.Println(version)
		return
	}

	socketDefault := envOr("WITCHTRIAL_MCP_SOCKET", "/run/witchtrial/mcpd.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	switch os.Args[1] {
	case "list":
		fs := flag.NewFlagSet("list", flag.ExitOnError)
		sock := fs.String("socket", socketDefault, "mcpd unix socket or tcp://host:port")
		_ = fs.Parse(os.Args[2:])
		cli := mcp.NewControlClient(*sock)
		statuses, err := cli.List(ctx)
		if err != nil {
			fatal(err)
		}
		for _, st := range statuses {
			fmt.Printf("%s\t%s\tttl=%ds\t%s\n", st.Name, st.State, st.IdleTTLSec, st.Description)
		}

	case "tools":
		fs := flag.NewFlagSet("tools", flag.ExitOnError)
		sock := fs.String("socket", socketDefault, "mcpd unix socket or tcp://host:port")
		flagArgs, posArgs := splitFlagsAndPositional(os.Args[2:])
		_ = fs.Parse(flagArgs)
		posArgs = append(posArgs, fs.Args()...)
		if len(posArgs) < 1 {
			fatal(fmt.Errorf("tools requires <server>"))
		}
		cli := mcp.NewControlClient(*sock)
		tools, err := cli.Tools(ctx, posArgs[0])
		if err != nil {
			fatal(err)
		}
		for _, t := range tools {
			fmt.Printf("%s\t%s\n", t.Name, t.Description)
		}

	case "call":
		fs := flag.NewFlagSet("call", flag.ExitOnError)
		sock := fs.String("socket", socketDefault, "mcpd unix socket or tcp://host:port")
		flagArgs, posArgs := splitFlagsAndPositional(os.Args[2:])
		_ = fs.Parse(flagArgs)
		posArgs = append(posArgs, fs.Args()...)
		if len(posArgs) < 2 {
			fatal(fmt.Errorf("call requires <server> <tool> [json_args]"))
		}
		var rawArgs json.RawMessage = json.RawMessage(`{}`)
		if len(posArgs) >= 3 && strings.TrimSpace(posArgs[2]) != "" {
			if !json.Valid([]byte(posArgs[2])) {
				fatal(fmt.Errorf("invalid JSON arguments: %s", posArgs[2]))
			}
			rawArgs = json.RawMessage(posArgs[2])
		}
		cli := mcp.NewControlClient(*sock)
		res, err := cli.Call(ctx, posArgs[0], posArgs[1], rawArgs)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(res))

	case "stop":
		fs := flag.NewFlagSet("stop", flag.ExitOnError)
		sock := fs.String("socket", socketDefault, "mcpd unix socket or tcp://host:port")
		flagArgs, posArgs := splitFlagsAndPositional(os.Args[2:])
		_ = fs.Parse(flagArgs)
		posArgs = append(posArgs, fs.Args()...)
		if len(posArgs) < 1 {
			fatal(fmt.Errorf("stop requires <server|all>"))
		}
		cli := mcp.NewControlClient(*sock)
		if err := cli.Stop(ctx, posArgs[0]); err != nil {
			fatal(err)
		}
		fmt.Printf("stopped %s\n", posArgs[0])

	default:
		usage()
		os.Exit(2)
	}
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
  mcpctl --version
  mcpctl list [--socket PATH]
  mcpctl tools <server> [--socket PATH]
  mcpctl call <server> <tool> ['<json_args>'] [--socket PATH]
  mcpctl stop <server|all> [--socket PATH]`)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "mcpctl: %v\n", err)
	os.Exit(1)
}
