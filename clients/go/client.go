// Package marshal is a client for the Marshal decision service
// (marshal-ai serve). It asks for decisions and obeys them; it holds no rules
// of its own.
//
// Most programs need only New and Guard. Every call returns a nil error only
// when Marshal said yes (or recorded a report).
package marshal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"
)

// Client talks to one Marshal service. It is safe for concurrent use; make one
// and share it, so that connections are reused.
type Client struct {
	transport     Transport
	timeout       time.Duration
	onReportError func(string, error)
}

// New returns a client for the service at address, such as
// "http://127.0.0.1:8787". Plain http is accepted only for this machine unless
// Options.AllowPlainHTTP is set. options may be nil.
func New(address, token string, options *Options) (*Client, error) {
	var o Options
	if options != nil {
		o = *options
	}
	if o.Timeout < 0 {
		return nil, errors.New("marshal: Timeout must not be negative")
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	switch {
	case o.Transport == nil:
		transport, err := newHTTPTransport(address, token, o)
		if err != nil {
			return nil, err
		}
		o.Transport = transport
	case address != "" || token != "":
		return nil, errors.New("marshal: with Options.Transport, pass an empty address and token")
	}
	return &Client{transport: o.Transport, timeout: o.Timeout, onReportError: o.OnReportError}, nil
}

// ToolCall says who wants to use which tool. Empty fields are not sent.
type ToolCall struct {
	Principal string
	Tool      string
	// OnBehalfOf lists who the call is made for, nearest first.
	OnBehalfOf []string
	Context    map[string]any
	RunID      string
}

// Outcome is how a tool or model call went.
type Outcome struct {
	Success bool
	Latency time.Duration
	// ErrorType names the kind of error. Never put a message here.
	ErrorType string
}

// ModelRequest asks which model to use for a logical name.
type ModelRequest struct {
	Principal   string
	LogicalName string
	OnBehalfOf  []string
	Context     map[string]any
	RunID       string
}

// Model is an allowed model and what to fall back to.
type Model struct {
	Name      string
	Fallbacks []string
	Reason    string
}

// Usage is what a model call consumed.
type Usage struct {
	Principal        string
	Model            string
	PromptTokens     int
	CompletionTokens int
	OnBehalfOf       []string
	RunID            string
}

// ModelOutcome is how a model call went.
type ModelOutcome struct {
	Principal string
	Model     string
	Outcome
	OnBehalfOf []string
	RunID      string
}

// wire is every request body; each call fills in its own fields.
type wire struct {
	Principal        string          `json:"principal"`
	OnBehalfOf       []string        `json:"on_behalf_of,omitempty"`
	RunID            string          `json:"run_id,omitempty"`
	Tool             string          `json:"tool,omitempty"`
	Arguments        json.RawMessage `json:"arguments,omitempty"`
	Context          json.RawMessage `json:"context,omitempty"`
	Result           json.RawMessage `json:"result,omitempty"`
	LogicalName      string          `json:"logical_name,omitempty"`
	Model            string          `json:"model,omitempty"`
	PromptTokens     *int            `json:"prompt_tokens,omitempty"`
	CompletionTokens *int            `json:"completion_tokens,omitempty"`
	Success          *bool           `json:"success,omitempty"`
	LatencyMS        float64         `json:"latency_ms,omitempty"`
	Error            string          `json:"error,omitempty"`
}

func (w *wire) setContext(values map[string]any) (err error) {
	if len(values) > 0 {
		w.Context, err = encode(values)
	}
	return err
}

func (w *wire) setOutcome(o Outcome) {
	w.Success = &o.Success
	w.LatencyMS = float64(o.Latency) / float64(time.Millisecond)
	w.Error = o.ErrorType
}

// toolWire encodes a call once, so that later changes to args or to
// call.Context don't reach what is sent.
func toolWire(call ToolCall, args any) (wire, error) {
	w := wire{
		Principal:  call.Principal,
		OnBehalfOf: append([]string(nil), call.OnBehalfOf...),
		RunID:      call.RunID,
		Tool:       call.Tool,
	}
	var err error
	if w.Arguments, err = object(args); err != nil {
		return w, err
	}
	return w, w.setContext(call.Context)
}

// Authorize returns nil only if the tool may run now.
func (c *Client) Authorize(ctx context.Context, call ToolCall, args any) error {
	w, err := toolWire(call, args)
	if err != nil {
		return err
	}
	_, err = c.decide(ctx, "/v1/tools/authorize", w)
	return err
}

// CheckResult returns what the agent may see of a tool's result, as JSON.
func (c *Client) CheckResult(ctx context.Context, call ToolCall, args, result any) (json.RawMessage, error) {
	w, err := toolWire(call, args)
	if err != nil {
		return nil, err
	}
	return c.checkResult(ctx, w, result)
}

func (c *Client) checkResult(ctx context.Context, w wire, result any) (json.RawMessage, error) {
	var err error
	if w.Result, err = encode(result); err != nil {
		return nil, err
	}
	reply, err := c.decide(ctx, "/v1/tools/result", w)
	if err != nil {
		return nil, err
	}
	checked, ok := reply["result"]
	if !ok {
		return nil, unreadable("the reply has no result")
	}
	return checked, nil
}

// ReportTool records how a tool call went.
func (c *Client) ReportTool(ctx context.Context, call ToolCall, args any, outcome Outcome) error {
	w, err := toolWire(call, args)
	if err != nil {
		return err
	}
	w.setOutcome(outcome)
	return c.report(ctx, "/v1/tools/outcome", w)
}

// ResolveModel returns the model Marshal allows for a logical name.
func (c *Client) ResolveModel(ctx context.Context, request ModelRequest) (Model, error) {
	w := wire{
		Principal:   request.Principal,
		OnBehalfOf:  request.OnBehalfOf,
		RunID:       request.RunID,
		LogicalName: request.LogicalName,
	}
	if err := w.setContext(request.Context); err != nil {
		return Model{}, err
	}
	reply, err := c.decide(ctx, "/v1/models/resolve", w)
	if err != nil {
		return Model{}, err
	}
	model := Model{Name: text(reply["model"]), Reason: text(reply["reason"])}
	if model.Name == "" {
		return Model{}, unreadable("the reply names no model")
	}
	if raw, ok := reply["fallbacks"]; ok {
		if err := json.Unmarshal(raw, &model.Fallbacks); err != nil {
			return Model{}, unreadable("the reply's fallbacks are not a list of names")
		}
	}
	return model, nil
}

// ReportUsage records the tokens a model call used.
func (c *Client) ReportUsage(ctx context.Context, usage Usage) error {
	return c.report(ctx, "/v1/models/usage", wire{
		Principal:        usage.Principal,
		OnBehalfOf:       usage.OnBehalfOf,
		RunID:            usage.RunID,
		Model:            usage.Model,
		PromptTokens:     &usage.PromptTokens,
		CompletionTokens: &usage.CompletionTokens,
	})
}

// ReportModel records how a model call went.
func (c *Client) ReportModel(ctx context.Context, outcome ModelOutcome) error {
	w := wire{
		Principal:  outcome.Principal,
		OnBehalfOf: outcome.OnBehalfOf,
		RunID:      outcome.RunID,
		Model:      outcome.Model,
	}
	w.setOutcome(outcome.Outcome)
	return c.report(ctx, "/v1/models/outcome", w)
}

// post makes one request. Only HTTP 200 with a JSON object is an answer.
func (c *Client) post(ctx context.Context, path string, w wire, retryStale bool) (map[string]json.RawMessage, error) {
	body, err := encode(w)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	status, data, err := c.transport.Post(ctx, path, body, retryStale)
	switch {
	case err != nil:
		return nil, &UnavailableError{Err: err}
	case status != http.StatusOK:
		return nil, &UnavailableError{Status: status, Err: fmt.Errorf("HTTP %d", status)}
	}
	// A map, not a struct: struct fields would also match "Decision".
	var reply map[string]json.RawMessage
	if !utf8.Valid(data) || json.Unmarshal(data, &reply) != nil || reply == nil {
		return nil, unreadable("the reply is not a JSON object")
	}
	return reply, nil
}

func (c *Client) report(ctx context.Context, path string, w wire) error {
	_, err := c.post(ctx, path, w, false)
	return err
}

// decide returns a nil error only for the exact string "allow".
func (c *Client) decide(ctx context.Context, path string, w wire) (map[string]json.RawMessage, error) {
	reply, err := c.post(ctx, path, w, true)
	if err != nil {
		return nil, err
	}
	switch decision := text(reply["decision"]); {
	case decision == "allow":
		return reply, nil
	case decision == "deny":
		return nil, &DeniedError{Reason: text(reply["reason"])}
	case decision == "pending" && text(reply["approval_id"]) != "":
		return nil, &PendingError{ApprovalID: text(reply["approval_id"]), Reason: text(reply["reason"])}
	}
	return nil, unreadable("the reply has no known decision")
}

// text is the JSON string in raw, or "" if it is anything else.
func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func unreadable(what string) error { return &UnavailableError{Err: errors.New(what)} }
