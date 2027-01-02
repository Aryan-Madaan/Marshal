package marshal_test

// Every case in ../conformance/cases.json, against ../conformance/server.py.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	marshal "github.com/Aryan-Madaan/marshal/clients/go"
)

var servers struct {
	URL      string `json:"url"`
	Token    string `json:"token"`
	FaultURL string `json:"fault_url"`
}

func TestMain(m *testing.M) {
	python := os.Getenv("MARSHAL_PYTHON")
	if python == "" {
		python = "python3"
	}
	command := exec.Command(python, "../conformance/server.py")
	command.Stderr = os.Stderr
	stdin, _ := command.StdinPipe()
	stdout, _ := command.StdoutPipe()
	if err := command.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "cannot start the conformance server:", err)
		os.Exit(1)
	}
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err == nil {
		err = json.Unmarshal(line, &servers)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "the conformance server did not start; set MARSHAL_PYTHON:", err)
		os.Exit(1)
	}
	code := m.Run()
	stdin.Close()
	_, _ = io.Copy(io.Discard, stdout)
	if err := command.Wait(); err != nil && code == 0 {
		fmt.Fprintln(os.Stderr, "conformance server:", err)
		code = 1
	}
	os.Exit(code)
}

type caseArgs struct {
	Principal        string          `json:"principal"`
	Tool             string          `json:"tool"`
	Arguments        json.RawMessage `json:"arguments"`
	OnBehalfOf       []string        `json:"on_behalf_of"`
	Context          map[string]any  `json:"context"`
	RunID            string          `json:"run_id"`
	Result           json.RawMessage `json:"result"`
	LogicalName      string          `json:"logical_name"`
	Model            string          `json:"model"`
	PromptTokens     int             `json:"prompt_tokens"`
	CompletionTokens int             `json:"completion_tokens"`
	Success          bool            `json:"success"`
	LatencyMS        float64         `json:"latency_ms"`
	Error            string          `json:"error"`
}

type suite struct {
	Calls []struct {
		Name, Call string
		Args       json.RawMessage
		Repeat     json.RawMessage
		Expect     struct {
			Outcome, Has, Same, Model string
			Result                    json.RawMessage
			Fallbacks                 []string
		}
	}
	Guard []struct {
		Name, Base      string
		Args            caseArgs
		FunctionReturns any  `json:"function_returns"`
		FunctionFails   bool `json:"function_fails"`
		Expect          struct {
			Runs    int
			Returns any
			Error   string
		}
	}
	Faults       struct{ Paths []string }
	Construction struct{ Refused, Accepted []string }
}

func loadCases(t *testing.T) suite {
	t.Helper()
	data, err := os.ReadFile("../conformance/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var s suite
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func newClient(t testing.TB, url string, options *marshal.Options) *marshal.Client {
	t.Helper()
	c, err := marshal.New(url, servers.Token, options)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func outcomeOf(t *testing.T, err error) string {
	t.Helper()
	switch {
	case err == nil:
		return "allow"
	case errors.Is(err, marshal.ErrDenied):
		return "deny"
	case errors.Is(err, marshal.ErrPending):
		return "pending"
	case errors.Is(err, marshal.ErrUnavailable):
		return "unavailable"
	}
	t.Fatalf("untyped error: %v", err)
	return ""
}

type answer struct {
	outcome, approvalID string
	result              json.RawMessage
	model               marshal.Model
}

func perform(t *testing.T, c *marshal.Client, call string, a caseArgs) answer {
	t.Helper()
	ctx := context.Background()
	tool := marshal.ToolCall{Principal: a.Principal, Tool: a.Tool, OnBehalfOf: a.OnBehalfOf, Context: a.Context, RunID: a.RunID}
	var got answer
	var err error
	recorded := false
	switch call {
	case "authorize":
		err = c.Authorize(ctx, tool, a.Arguments)
	case "checkResult":
		got.result, err = c.CheckResult(ctx, tool, a.Arguments, a.Result)
	case "resolveModel":
		got.model, err = c.ResolveModel(ctx, marshal.ModelRequest{Principal: a.Principal, LogicalName: a.LogicalName})
	case "reportUsage":
		recorded = true
		err = c.ReportUsage(ctx, marshal.Usage{Principal: a.Principal, Model: a.Model, PromptTokens: a.PromptTokens, CompletionTokens: a.CompletionTokens})
	case "reportModel":
		recorded = true
		err = c.ReportModel(ctx, marshal.ModelOutcome{Principal: a.Principal, Model: a.Model, Outcome: marshal.Outcome{
			Success: a.Success, Latency: time.Duration(a.LatencyMS * float64(time.Millisecond)), ErrorType: a.Error,
		}})
	default:
		t.Fatalf("unknown call %q", call)
	}
	got.outcome = outcomeOf(t, err)
	if recorded && err == nil {
		got.outcome = "recorded"
	}
	var pending *marshal.PendingError
	if errors.As(err, &pending) {
		got.approvalID = pending.ApprovalID
	}
	return got
}

func sameJSON(t *testing.T, got, want []byte) {
	t.Helper()
	var a, b any
	if err := errors.Join(json.Unmarshal(got, &a), json.Unmarshal(want, &b)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestConformanceCalls(t *testing.T) {
	c := newClient(t, servers.URL, nil)
	for _, tc := range loadCases(t).Calls {
		t.Run(tc.Name, func(t *testing.T) {
			var args caseArgs
			if err := json.Unmarshal(tc.Args, &args); err != nil {
				t.Fatal(err)
			}
			got := perform(t, c, tc.Call, args)
			if got.outcome != tc.Expect.Outcome {
				t.Fatalf("outcome %s, want %s", got.outcome, tc.Expect.Outcome)
			}
			if tc.Expect.Has == "approval_id" && got.approvalID == "" {
				t.Error("no approval id")
			}
			if tc.Repeat != nil {
				if err := json.Unmarshal(tc.Repeat, &args); err != nil {
					t.Fatal(err)
				}
				again := perform(t, c, tc.Call, args)
				if again.outcome != tc.Expect.Outcome || again.approvalID != got.approvalID {
					t.Errorf("repeat: %s %s, want %s %s", again.outcome, again.approvalID, tc.Expect.Outcome, got.approvalID)
				}
			}
			if tc.Expect.Result != nil {
				sameJSON(t, got.result, tc.Expect.Result)
			}
			if got.model.Name != tc.Expect.Model {
				t.Errorf("model %q, want %q", got.model.Name, tc.Expect.Model)
			}
			if tc.Expect.Fallbacks != nil && !reflect.DeepEqual(got.model.Fallbacks, tc.Expect.Fallbacks) {
				t.Errorf("fallbacks %v", got.model.Fallbacks)
			}
		})
	}
}

type toolError struct{}

func (*toolError) Error() string { return "the tool broke" }

func TestConformanceGuard(t *testing.T) {
	wanted := map[string]error{"refused": marshal.ErrDenied, "pending": marshal.ErrPending, "unavailable": marshal.ErrUnavailable}
	for _, tc := range loadCases(t).Guard {
		t.Run(tc.Name, func(t *testing.T) {
			url := servers.URL
			if tc.Base != "" {
				url = tc.Base
			}
			c := newClient(t, url, &marshal.Options{OnReportError: func(_ string, err error) { t.Error(err) }})
			own, runs := &toolError{}, 0
			call := marshal.ToolCall{Principal: tc.Args.Principal, Tool: tc.Args.Tool}
			got, err := marshal.Guard(context.Background(), c, call, tc.Args.Arguments,
				func(context.Context, json.RawMessage) (any, error) {
					runs++
					if tc.FunctionFails {
						return "unchecked", own
					}
					return tc.FunctionReturns, nil
				})
			if runs != tc.Expect.Runs {
				t.Errorf("ran %d times, want %d", runs, tc.Expect.Runs)
			}
			switch {
			case tc.FunctionFails:
				if err != error(own) || got != nil {
					t.Errorf("got %v, %v", got, err)
				}
			case tc.Expect.Error != "":
				if !errors.Is(err, wanted[tc.Expect.Error]) {
					t.Errorf("error %v, want %s", err, tc.Expect.Error)
				}
			default:
				encoded, _ := json.Marshal(got)
				want, _ := json.Marshal(tc.Expect.Returns)
				if err != nil {
					t.Fatal(err)
				}
				sameJSON(t, encoded, want)
			}
		})
	}
}

// noToken fails if any way of printing value shows the token.
func noToken(t *testing.T, value any) {
	t.Helper()
	printed := []string{fmt.Sprintf("%v %+v %#v %s", value, value, value, value)}
	if v := reflect.ValueOf(value); v.Kind() == reflect.Pointer {
		printed = append(printed, fmt.Sprintf("%+v %#v", v.Elem(), v.Elem()))
	}
	if err, ok := value.(error); ok {
		for ; err != nil; err = errors.Unwrap(err) {
			printed = append(printed, err.Error(), fmt.Sprintf("%#v", err))
		}
	}
	data, _ := json.Marshal(value)
	for _, s := range append(printed, string(data)) {
		if strings.Contains(s, servers.Token) {
			t.Errorf("the token shows: %s", s)
		}
	}
}

func TestConformanceFaults(t *testing.T) {
	var wait sync.WaitGroup
	defer wait.Wait()
	for _, path := range loadCases(t).Faults.Paths {
		t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
			t.Parallel()
			c := newClient(t, servers.FaultURL+path, &marshal.Options{Timeout: 2 * time.Second})
			noToken(t, c)
			ctx := context.Background()
			tool := marshal.ToolCall{Principal: "test/a", Tool: "search"}
			_, resultErr := c.CheckResult(ctx, tool, nil, 1)
			_, modelErr := c.ResolveModel(ctx, marshal.ModelRequest{Principal: "test/a", LogicalName: "chat"})
			runs := 0
			_, guardErr := marshal.Guard(ctx, c, tool, map[string]any{}, func(context.Context, map[string]any) (int, error) {
				runs++
				return 1, nil
			})
			for _, err := range []error{c.Authorize(ctx, tool, nil), resultErr, modelErr, guardErr} {
				if !errors.Is(err, marshal.ErrUnavailable) {
					t.Errorf("want unavailable, got %v", err)
				}
				noToken(t, err)
			}
			if runs != 0 {
				t.Error("the function ran")
			}
		})
	}
	t.Cleanup(func() {
		response, err := http.Get(servers.FaultURL + "/redirected")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if body, _ := io.ReadAll(response.Body); string(body) != "0" {
			t.Errorf("%s requests followed the redirect", body)
		}
	})
}

func TestConformanceConstruction(t *testing.T) {
	cases := loadCases(t).Construction
	const token = "not-a-real-token"
	for i, url := range cases.Refused {
		if _, err := marshal.New(url, token, nil); err == nil {
			t.Errorf("accepted %q", url)
		} else if strings.Contains(err.Error(), "user:pass") {
			t.Errorf("quotes the password: %v", err)
		}
		_, err := marshal.New(url, token, &marshal.Options{AllowPlainHTTP: true})
		if accepted := err == nil; accepted != (i < 2) {
			t.Errorf("with AllowPlainHTTP, %q: %v", url, err)
		}
	}
	for _, url := range cases.Accepted {
		if _, err := marshal.New(url, token, nil); err != nil {
			t.Errorf("refused %q: %v", url, err)
		}
	}
	for _, bad := range []string{"", "two words", "line\nbreak"} {
		_, err := marshal.New(cases.Accepted[0], bad, nil)
		if err == nil || (bad != "" && strings.Contains(err.Error(), bad)) {
			t.Errorf("token %q: %v", bad, err)
		}
	}
	if _, err := marshal.New(cases.Accepted[0], token, &marshal.Options{Timeout: -1}); err == nil {
		t.Error("accepted a negative timeout")
	}
}
