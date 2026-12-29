package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"witchtrial-go/internal/hotplug/mcp"
)

const version = "witchtrial-mcpd v0.1.0"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	configPath := flag.String("config", envOr("WITCHTRIAL_MCP_REGISTRY", "./configs/mcp-registry.yaml"), "path to mcp-registry.yaml")
	validateConfig := flag.String("validate-config", "", "validate registry yaml and exit")
	reapInterval := flag.Duration("reap-interval", 10*time.Second, "idle reaper sweep interval")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}
	if *validateConfig != "" {
		reg, err := mcp.LoadRegistry(*validateConfig)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcpd: invalid config: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("mcpd config valid: %d servers registered (socket=%s)\n", len(reg.Servers), reg.SocketPath)
		return
	}

	reg, err := mcp.LoadRegistry(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcpd: load registry: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mgr := mcp.NewManager(reg, nil, nil)
	mgr.StartReaper(ctx, *reapInterval)

	ln, err := mcp.Listen(reg.SocketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcpd: listen %s: %v\n", reg.SocketPath, err)
		os.Exit(1)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler:           mgr.HTTPHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	fmt.Fprintf(os.Stderr, "mcpd listening on %s (%d servers, all COLD)\n", reg.SocketPath, len(reg.Servers))

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = mgr.StopAll(shutCtx)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "mcpd serve error: %v\n", err)
			os.Exit(1)
		}
	}
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
