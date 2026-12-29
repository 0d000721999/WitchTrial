package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *jsonRPCError) Error() string {
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

// StdioClient manages a single spawned MCP server speaking newline-delimited JSON-RPC 2.0 over stdio.
type StdioClient struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	writeMu sync.Mutex

	nextID  atomic.Int64
	pending sync.Map // int64 -> chan jsonRPCResponse

	doneCh  chan struct{}
	exitMu  sync.Mutex
	exitErr error
}

func StartStdioClient(ctx context.Context, command []string) (*StdioClient, error) {
	if len(command) == 0 {
		return nil, errors.New("mcp: empty server command")
	}
	cmd := exec.Command(command[0], command[1:]...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("mcp: stdout pipe: %w", err)
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("mcp: start %q: %w", command[0], err)
	}

	c := &StdioClient{
		cmd:    cmd,
		stdin:  stdin,
		doneCh: make(chan struct{}),
	}
	go c.readLoop(stdout)

	if err := c.initialize(ctx); err != nil {
		_ = c.Close(2 * time.Second)
		return nil, fmt.Errorf("mcp: initialize %q: %w", command[0], err)
	}
	return c, nil
}

func (c *StdioClient) readLoop(r io.Reader) {
	defer func() {
		err := c.cmd.Wait()
		c.exitMu.Lock()
		c.exitErr = err
		c.exitMu.Unlock()
		close(c.doneCh)
		c.pending.Range(func(key, val any) bool {
			if ch, ok := val.(chan jsonRPCResponse); ok {
				select {
				case ch <- jsonRPCResponse{Error: &jsonRPCError{Code: -32000, Message: "server process exited"}}:
				default:
				}
			}
			c.pending.Delete(key)
			return true
		})
	}()

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var resp jsonRPCResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			continue
		}
		if resp.ID == 0 {
			continue
		}
		if v, ok := c.pending.LoadAndDelete(resp.ID); ok {
			if ch, ok := v.(chan jsonRPCResponse); ok {
				ch <- resp
			}
		}
	}
}

func (c *StdioClient) Alive() bool {
	select {
	case <-c.doneCh:
		return false
	default:
		return true
	}
}

func (c *StdioClient) Done() <-chan struct{} {
	return c.doneCh
}

func (c *StdioClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if !c.Alive() {
		return nil, errors.New("mcp: server process is not alive")
	}
	id := c.nextID.Add(1)
	respCh := make(chan jsonRPCResponse, 1)
	c.pending.Store(id, respCh)
	defer c.pending.Delete(id)

	req := jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  method,
		Params:  params,
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	c.writeMu.Lock()
	_, wErr := c.stdin.Write(append(b, '\n'))
	c.writeMu.Unlock()
	if wErr != nil {
		return nil, fmt.Errorf("mcp: write %s: %w", method, wErr)
	}

	select {
	case resp := <-respCh:
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	case <-c.doneCh:
		return nil, errors.New("mcp: server exited before responding")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *StdioClient) notify(method string, params any) error {
	req := jsonRPCRequest{
		JSONRPC: "2.0",
		Method:  method,
		Params:  params,
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err = c.stdin.Write(append(b, '\n'))
	return err
}

func (c *StdioClient) initialize(ctx context.Context) error {
	_, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "witchtrial-mcpd",
			"version": "0.1.0",
		},
	})
	if err != nil {
		return err
	}
	_ = c.notify("notifications/initialized", map[string]any{})
	return nil
}

func (c *StdioClient) ListTools(ctx context.Context) ([]ToolSummary, error) {
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Tools []ToolSummary `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("mcp: decode tools/list: %w", err)
	}
	return parsed.Tools, nil
}

func (c *StdioClient) CallTool(ctx context.Context, toolName string, arguments json.RawMessage) (json.RawMessage, error) {
	var args any = map[string]any{}
	if len(strings.TrimSpace(string(arguments))) > 0 {
		args = arguments
	}
	return c.call(ctx, "tools/call", map[string]any{
		"name":      toolName,
		"arguments": args,
	})
}

func (c *StdioClient) Close(grace time.Duration) error {
	if grace <= 0 {
		grace = 5 * time.Second
	}
	c.writeMu.Lock()
	_ = c.stdin.Close()
	c.writeMu.Unlock()

	select {
	case <-c.doneCh:
		return nil
	case <-time.After(grace):
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		<-c.doneCh
		return nil
	}
}
