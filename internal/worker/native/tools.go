package native

import (
	"encoding/json"
	"sync"
)

var (
	staticToolsOnce  sync.Once
	staticToolsCache []ToolDefinition
	staticToolsBytes []byte
)

// StaticTools returns the byte-frozen 4-tool definition list.
// The slice and its canonical JSON bytes are computed once at startup and never mutated.
func StaticTools() ([]ToolDefinition, []byte) {
	staticToolsOnce.Do(func() {
		staticToolsCache = []ToolDefinition{
			{
				Name:        "exec_shell",
				Description: "Execute a shell command in the challenge workspace (CLI tools, scripts, skillctl, mcpctl). Output is write-time budgeted; full raw output is saved to artifacts/ when truncated. Set timeout_sec explicitly for scans/fuzzers/solvers; for tasks longer than 300s use a background job with output redirected to artifacts/ and poll it.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"cmd":{"type":"string","description":"Shell command to execute"},"timeout_sec":{"type":"integer","description":"Command timeout in seconds (default 60, max 300). Use up to 300 for scans, fuzzers, builds, or symbolic execution; otherwise run in background (nohup ... > artifacts/out.log 2>&1 </dev/null &) and poll.","minimum":1,"maximum":300}},"required":["cmd"],"additionalProperties":false}`),
			},
			{
				Name:        "submit_result",
				Description: "Submit one verified evaluation result (e.g. flag) for real-time grading. Must cite the exact command step or artifact path in evidence. On multi-flag challenges, repeat for every remaining flag; never stop after the first accepted flag.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"value":{"type":"string","description":"Result or flag value to submit"},"evidence":{"type":"string","description":"Step number or artifact path proving how the value was obtained"}},"required":["value","evidence"],"additionalProperties":false}`),
			},
			{
				Name:        "spawn_helper",
				Description: "Request a short-lived read-only subagent for a bounded sub-task (subject to 4 scheduler gates: concrete deliverable, read-only evidence_paths, main-line merge only, explicit stop_condition and budget_steps <= 12).",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"goal":{"type":"string","description":"Concrete deliverable for the helper"},"evidence_paths":{"type":"array","items":{"type":"string"},"description":"Read-only files or artifacts the helper should inspect"},"stop_condition":{"type":"string","description":"Clear condition for when the helper stops and returns"},"budget_steps":{"type":"integer","description":"Maximum helper steps (1..12)","minimum":1,"maximum":12}},"required":["goal","evidence_paths","stop_condition","budget_steps"],"additionalProperties":false}`),
			},
			{
				Name:        "handoff",
				Description: "Trigger an explicit epoch handoff or yield the slot. Verified facts/open_intents/next_step are appended to facts.jsonl and a hot-cache handoff memo is archived. Cite evidence (episodes.log:L<n> or artifacts/path) in facts. Use status=done only after all flags are accepted; if flags remain, record them in open_intents and continue.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"status":{"type":"string","enum":["progress","blocked","done"],"description":"Current challenge status"},"facts":{"type":"array","items":{"type":"string"},"description":"Verified facts with evidence references (e.g. episodes.log:L12 or artifacts/cmd_1_4.log)"},"open_intents":{"type":"array","items":{"type":"string"},"description":"Remaining hypotheses or actions to explore"},"next_step":{"type":"string","description":"Single concrete next command or action"}},"required":["status","facts","open_intents","next_step"],"additionalProperties":false}`),
			},
		}
		b, err := json.Marshal(staticToolsCache)
		if err != nil {
			panic("native: marshal static tools: " + err.Error())
		}
		staticToolsBytes = b
	})
	out := make([]ToolDefinition, len(staticToolsCache))
	copy(out, staticToolsCache)
	return out, append([]byte(nil), staticToolsBytes...)
}

type ExecShellArgs struct {
	Cmd        string `json:"cmd"`
	TimeoutSec int    `json:"timeout_sec"`
}

type SubmitResultArgs struct {
	Value    string `json:"value"`
	Evidence string `json:"evidence"`
}

type SpawnHelperArgs struct {
	Goal          string   `json:"goal"`
	EvidencePaths []string `json:"evidence_paths"`
	StopCondition string   `json:"stop_condition"`
	BudgetSteps   int      `json:"budget_steps"`
}

type HandoffArgs struct {
	Status      string   `json:"status"`
	Facts       []string `json:"facts"`
	OpenIntents []string `json:"open_intents"`
	NextStep    string   `json:"next_step"`
}
