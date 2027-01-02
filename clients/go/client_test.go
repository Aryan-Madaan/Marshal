package marshal_test

// Behaviour the shared cases can't reach: cancellation, failed reports,
// connection reuse, concurrency and what exactly goes on the wire.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	marshal "github.com/Aryan-Madaan/marshal/clients/go"
)

var (
	bg   = context.Background()
	tool = marshal.ToolCall{Principal: "test/a", Tool: "search"}
	args = map[string]any{"q": "x"}
)

type sent struct {
	path  string
	body  map[string]any
	retry bool
}

// fake is a Transport that answers from reply and records every request.
type fake struct {
	mu    sync.Mutex
	sent  []sent
	reply func(ctx context.Context, path string, body map[string]any) (int, string, error)
}

func (f *fake) Post(ctx context.Context, path string, body []byte, retry bool) (int, []byte, error) {
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return 0, nil, err
	}
	endpoint := path[strings.LastIndex(path, "/")+1:]
	f.mu.Lock()
	f.sent = append(f.sent, sent{endpoint, decoded, retry})
	f.mu.Unlock()
	status, reply, err := f.reply(ctx, endpoint, decoded)
	return status, []byte(reply), err
}

func (f *fake) paths() (paths []string) {
	for _, s := range f.sent {
		paths = append(paths, s.path)
	}
	return paths
}

func allow(_ context.Context, _ string, body map[string]any) (int, string, error) {
	result, err := json.Marshal(body["result"])
	return 200, `{"decision":"allow","result":` + string(result) + `}`, err
}

func answering(status int, reply string) *fake {
	return &fake{reply: func(context.Context, string, map[string]any) (int, string, error) { return status, reply, nil }}
}

// except answers for one endpoint, and allows the rest.
func except(path string, status int, reply string, err error) *fake {
	return &fake{reply: func(ctx context.Context, got string, body map[string]any) (int, string, error) {
		if got == path {
			return status, reply, err
		}
		return allow(ctx, got, body)
	}}
}

func using(t testing.TB, options marshal.Options) *marshal.Client {
	t.Helper()
	c, err := marshal.New("", "", &options)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func over(t testing.TB, transport marshal.Transport) *marshal.Client {
	return using(t, marshal.Options{Transport: transport})
}

// returns is a tool that counts its runs.
func returns[T any](runs *int, value T, err error) func(context.Context, map[string]any) (T, error) {
	return func(context.Context, map[string]any) (T, error) {
		*runs++
		return value, err
	}
}

func TestFunctionRunsOnAllowAndNothingElse(t *testing.T) {
	replies := []string{
		`{}`, `{"decision":"deny"}`, `{"decision":"Allow"}`, `{"decision":"ALLOW"}`, `{"decision":"allow "}`,
		`{"decision":["allow"]}`, `{"decision":true}`, `{"decision":"pending"}`, `{"decision":"pending","approval_id":7}`,
		`{"decision":"pending","approval_id":"a1"}`, `{"Decision":"allow"}`, `{"DECISION":"allow"}`, `null`, `"allow"`,
		`[1]`, `{"decision":"allow"} x`, "{\"decision\":\"allow\",\"x\":\"\xff\"}",
	}
	runs := 0
	for _, reply := range replies {
		if _, err := marshal.Guard(bg, over(t, answering(200, reply)), tool, args, returns(&runs, 1, nil)); err == nil {
			t.Errorf("%q was taken as a yes", reply)
		}
	}
	for _, status := range []int{201, 204, 301, 429, 503} {
		err := over(t, answering(status, `{"decision":"allow"}`)).Authorize(bg, tool, args)
		var unavailable *marshal.UnavailableError
		if !errors.As(err, &unavailable) || unavailable.Status != status {
			t.Errorf("HTTP %d: %v", status, err)
		}
	}
	if runs != 0 {
		t.Errorf("ran %d times", runs)
	}
}

func TestRefusalsAreTyped(t *testing.T) {
	var denied *marshal.DeniedError
	err := over(t, answering(200, `{"decision":"deny","reason":"no"}`)).Authorize(bg, tool, args)
	if !errors.As(err, &denied) || denied.Reason != "no" || errors.Is(err, marshal.ErrUnavailable) {
		t.Errorf("deny: %v", err)
	}
	var pending *marshal.PendingError
	err = over(t, answering(200, `{"decision":"pending","approval_id":"a1"}`)).Authorize(bg, tool, args)
	if !errors.As(err, &pending) || pending.ApprovalID != "a1" || errors.Is(err, marshal.ErrDenied) {
		t.Errorf("pending: %v", err)
	}
}

func TestModelAndResultMustBeThere(t *testing.T) {
	for _, extra := range []string{``, `,"model":""`, `,"model":4`, `,"model":"m","fallbacks":"n"`} {
		c := over(t, answering(200, `{"decision":"allow"`+extra+`}`))
		if _, err := c.ResolveModel(bg, marshal.ModelRequest{}); !errors.Is(err, marshal.ErrUnavailable) {
			t.Errorf("%s: %v", extra, err)
		}
	}
	if _, err := over(t, answering(200, `{"decision":"allow"}`)).CheckResult(bg, tool, args, 1); !errors.Is(err, marshal.ErrUnavailable) {
		t.Errorf("no result: %v", err)
	}
}

func TestOnlyWhatWasSetIsSent(t *testing.T) {
	transport := &fake{reply: allow}
	runs := 0
	if _, err := marshal.Guard(bg, over(t, transport), tool, args, returns(&runs, 1, nil)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(transport.paths(), []string{"authorize", "outcome", "result"}) {
		t.Fatal(transport.paths())
	}
	keys := func(m map[string]any) (k []string) {
		for key := range m {
			k = append(k, key)
		}
		slices.Sort(k)
		return k
	}
	for i, want := range [][]string{
		{"arguments", "principal", "tool"},
		{"arguments", "latency_ms", "principal", "success", "tool"},
		{"arguments", "principal", "result", "tool"},
	} {
		got := keys(transport.sent[i].body)
		if !slices.Equal(got, want) {
			t.Errorf("request %d has %v, want %v", i, got, want)
		}
		if transport.sent[i].retry != (i != 1) {
			t.Errorf("request %d retry=%v", i, transport.sent[i].retry)
		}
	}
	full := marshal.ToolCall{Principal: "test/a", Tool: "s", OnBehalfOf: []string{"ann"}, Context: map[string]any{"c": "EU"}, RunID: "r1"}
	transport.sent = nil
	if _, err := marshal.Guard(bg, over(t, transport), full, args, returns(&runs, 1, nil)); err != nil {
		t.Fatal(err)
	}
	for _, s := range transport.sent {
		encoded, _ := json.Marshal([]any{s.body["on_behalf_of"], s.body["context"], s.body["run_id"]})
		if string(encoded) != `[["ann"],{"c":"EU"},"r1"]` {
			t.Errorf("%s: %s", s.path, encoded)
		}
	}
}

type order struct {
	ID    int64    `json:"id"`
	Items []string `json:"items"`
	note  string
}

func TestToolGetsWhatWasApproved(t *testing.T) {
	mine := order{ID: 1<<62 + 1, Items: []string{"a"}, note: "never sent"}
	var wire []string
	transport := &fake{reply: func(ctx context.Context, path string, body map[string]any) (int, string, error) {
		mine.Items[0] = "changed"
		return allow(ctx, path, body)
	}}
	record := transportFunc(func(ctx context.Context, path string, body []byte, retry bool) (int, []byte, error) {
		wire = append(wire, string(body))
		return transport.Post(ctx, path, body, retry)
	})
	_, err := marshal.Guard(bg, over(t, record), tool, mine, func(_ context.Context, got order) (bool, error) {
		if got.ID != 1<<62+1 || got.Items[0] != "a" || got.note != "" {
			t.Errorf("got %+v", got)
		}
		got.Items[0] = "tool's own change"
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range wire {
		if !strings.Contains(body, `"arguments":{"id":4611686018427387905,"items":["a"]}`) {
			t.Errorf("sent %s", body)
		}
	}
}

type transportFunc func(context.Context, string, []byte, bool) (int, []byte, error)

func (f transportFunc) Post(ctx context.Context, path string, body []byte, retry bool) (int, []byte, error) {
	return f(ctx, path, body, retry)
}

func TestValuesJSONWouldChangeAreRefused(t *testing.T) {
	transport := &fake{reply: allow}
	c := over(t, transport)
	for name, bad := range map[string]any{
		"bad utf-8":                            map[string]any{"s": "a\xffb"},
		"bad utf-8 key":                        map[string]any{"a\xff": 1},
		"nested struct":                        map[string]any{"o": []*order{{Items: []string{"\xc3"}}}},
		"next to a real replacement character": map[string]any{"a": "\ufffd", "b": "\xff"},
		"channel":                              map[string]any{"c": make(chan int)},
		"array":                                []int{1},
		"string":                               "x",
	} {
		if err := c.Authorize(bg, tool, bad); err == nil {
			t.Errorf("%s was sent", name)
		}
	}
	if len(transport.sent) != 0 {
		t.Fatal(transport.sent)
	}
	// A real replacement character and a literal backslash are fine.
	odd := "\ufffd \\ufffd \\\\ufffd"
	if err := c.Authorize(bg, tool, map[string]any{"s": odd}); err != nil {
		t.Fatal(err)
	}
	if got := transport.sent[0].body["arguments"].(map[string]any)["s"]; got != odd {
		t.Errorf("sent %q", got)
	}
}

func TestFailedReportNeitherHidesNorRepeats(t *testing.T) {
	down := errors.New("connection lost")
	var reported []error
	var name string
	c := using(t, marshal.Options{
		Transport:     except("outcome", 0, "", down),
		OnReportError: func(tool string, err error) { name, reported = tool, append(reported, err) },
	})
	runs := 0
	got, err := marshal.Guard(bg, c, tool, args, returns(&runs, 7, nil))
	if err != nil || got != 7 || runs != 1 {
		t.Fatal(got, err, runs)
	}
	if len(reported) != 1 || !errors.Is(reported[0], down) || !errors.Is(reported[0], marshal.ErrUnavailable) || name != "search" {
		t.Fatal(name, reported)
	}
	for _, callback := range []func(string, error){nil, func(string, error) { panic("bug") }} {
		c := using(t, marshal.Options{Transport: except("outcome", 500, "", nil), OnReportError: callback})
		if got, err := marshal.Guard(bg, c, tool, args, returns(&runs, 7, nil)); err != nil || got != 7 {
			t.Error(got, err)
		}
		own := &toolError{}
		if _, err := marshal.Guard(bg, c, tool, args, returns(&runs, 0, error(own))); err != error(own) {
			t.Error(err)
		}
	}
}

func TestToolFailuresAreReportedByType(t *testing.T) {
	transport := &fake{reply: allow}
	runs := 0
	_, err := marshal.Guard(bg, over(t, transport), tool, args, returns(&runs, 0, error(&toolError{})))
	if err == nil || transport.sent[1].body["error"] != "marshal_test.toolError" || transport.sent[1].body["success"] != false {
		t.Fatal(err, transport.sent)
	}
	transport.sent = nil
	func() {
		defer func() {
			if recover() != "boom" {
				t.Error("the panic was swallowed")
			}
		}()
		_, _ = marshal.Guard(bg, over(t, transport), tool, args, func(context.Context, map[string]any) (int, error) { panic("boom") })
	}()
	if !slices.Equal(transport.paths(), []string{"authorize", "outcome"}) || transport.sent[1].body["error"] != "panic" {
		t.Fatal(transport.sent)
	}
}

func TestFailedResultCheckWithholds(t *testing.T) {
	for name, transport := range map[string]*fake{
		"denied":    except("result", 200, `{"decision":"deny","reason":"secret"}`, nil),
		"no result": except("result", 200, `{"decision":"allow"}`, nil),
		"down":      except("result", 0, "", io.EOF),
		"too large": except("result", 413, `{}`, nil),
		"misfit":    except("result", 200, `{"decision":"allow","result":"[redacted]"}`, nil),
	} {
		runs := 0
		got, err := marshal.Guard(bg, over(t, transport), tool, args, returns(&runs, 5, nil))
		var withheld *marshal.ResultWithheldError
		if !errors.As(err, &withheld) || !errors.Is(err, marshal.ErrResultWithheld) || !strings.Contains(err.Error(), "already ran") {
			t.Errorf("%s: %v", name, err)
		}
		// Nothing that says "it is safe to try again".
		if errors.Is(err, marshal.ErrUnavailable) || errors.Is(err, marshal.ErrDenied) || got != 0 || runs != 1 {
			t.Errorf("%s: %v %d %d", name, err, got, runs)
		}
	}
	// A result that can't be sent as JSON is withheld too.
	runs := 0
	if _, err := marshal.Guard(bg, over(t, &fake{reply: allow}), tool, args, returns(&runs, "\xff", nil)); !errors.Is(err, marshal.ErrResultWithheld) {
		t.Error(err)
	}
}

func TestCheckedResultIsReturned(t *testing.T) {
	c := over(t, except("result", 200, `{"decision":"allow","result":"[redacted]"}`, nil))
	runs := 0
	if got, err := marshal.Guard(bg, c, tool, args, returns(&runs, "raw", nil)); got != "[redacted]" {
		t.Error(got, err)
	}
	big := int64(1<<62 + 1)
	got, err := marshal.Guard(bg, over(t, &fake{reply: allowRaw}), tool, args, returns[any](&runs, big, nil))
	if got != json.Number("4611686018427387905") {
		t.Errorf("%T %v %v", got, got, err)
	}
}

// allowRaw allows and answers with a large integer, which a float would round.
func allowRaw(context.Context, string, map[string]any) (int, string, error) {
	return 200, `{"decision":"allow","result":4611686018427387905}`, nil
}

// rawServer is a keep-alive server. behave says what to do with the n-th
// request on a connection: "reply", "close" or "ignore".
type rawServer struct {
	url      string
	mu       sync.Mutex
	requests int
	sockets  int
}

func newRawServer(t *testing.T, behave func(request, onSocket int) string) *rawServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rawServer{url: "http://" + listener.Addr().String()}
	var open []net.Conn
	t.Cleanup(func() {
		listener.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, conn := range open {
			conn.Close()
		}
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.sockets++
			open = append(open, conn)
			s.mu.Unlock()
			go func() {
				reader := bufio.NewReader(conn)
				for onSocket := 1; ; onSocket++ {
					request, err := http.ReadRequest(reader)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, request.Body)
					s.mu.Lock()
					s.requests++
					n := s.requests
					s.mu.Unlock()
					switch behave(n, onSocket) {
					case "close":
						conn.Close()
						return
					case "reply":
						body := `{"decision":"allow","result":1,"model":"m"}`
						_ = (&http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1,
							ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}).Write(conn)
					}
				}
			}()
		}
	}()
	return s
}

func (s *rawServer) counts() (requests, sockets int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests, s.sockets
}

func oncePerSocket(_, onSocket int) string {
	if onSocket == 1 {
		return "reply"
	}
	return "close"
}

func always(action string) func(int, int) string { return func(int, int) string { return action } }

func TestConnectionsAreReused(t *testing.T) {
	server := newRawServer(t, always("reply"))
	c := newClient(t, server.url, nil)
	for range 5 {
		if err := c.Authorize(bg, tool, args); err != nil {
			t.Fatal(err)
		}
	}
	if _, sockets := server.counts(); sockets != 1 {
		t.Errorf("%d connections", sockets)
	}
}

func TestStaleConnectionRetry(t *testing.T) {
	calls := map[string]func(*marshal.Client) error{
		"authorize":    func(c *marshal.Client) error { return c.Authorize(bg, tool, args) },
		"checkResult":  func(c *marshal.Client) error { _, err := c.CheckResult(bg, tool, args, 1); return err },
		"resolveModel": func(c *marshal.Client) error { _, err := c.ResolveModel(bg, marshal.ModelRequest{}); return err },
		"reportTool":   func(c *marshal.Client) error { return c.ReportTool(bg, tool, args, marshal.Outcome{}) },
		"reportUsage":  func(c *marshal.Client) error { return c.ReportUsage(bg, marshal.Usage{}) },
		"reportModel":  func(c *marshal.Client) error { return c.ReportModel(bg, marshal.ModelOutcome{}) },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			server := newRawServer(t, oncePerSocket)
			c := newClient(t, server.url, nil)
			if err := c.Authorize(bg, tool, args); err != nil {
				t.Fatal(err)
			}
			err := call(c)
			requests, _ := server.counts()
			if strings.HasPrefix(name, "report") {
				if !errors.Is(err, marshal.ErrUnavailable) || requests != 2 {
					t.Errorf("reports are never resent: %v, %d requests", err, requests)
				}
			} else if err != nil || requests != 3 {
				t.Errorf("want one retry: %v, %d requests", err, requests)
			}
		})
	}
}

func TestNeverASecondRetry(t *testing.T) {
	server := newRawServer(t, func(n, _ int) string {
		if n == 1 {
			return "reply"
		}
		return "close"
	})
	c := newClient(t, server.url, nil)
	if err := c.Authorize(bg, tool, args); err != nil {
		t.Fatal(err)
	}
	// The reused connection is retried once; a fresh one never is.
	for _, want := range []int{3, 4} {
		err := c.Authorize(bg, tool, args)
		if requests, _ := server.counts(); !errors.Is(err, marshal.ErrUnavailable) || requests != want {
			t.Errorf("%v, %d requests, want %d", err, requests, want)
		}
	}
}

func TestTimeoutAndCancellation(t *testing.T) {
	server := newRawServer(t, always("ignore"))
	started := time.Now()
	err := newClient(t, server.url, &marshal.Options{Timeout: 100 * time.Millisecond}).Authorize(bg, tool, args)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, marshal.ErrUnavailable) {
		t.Error(err)
	}

	runs := 0
	c := newClient(t, server.url, nil)
	cancelled, cancel := context.WithCancel(bg)
	cancel()
	if _, err := marshal.Guard(cancelled, c, tool, args, returns(&runs, 1, nil)); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	during, cancel := context.WithCancel(bg)
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := marshal.Guard(during, c, tool, args, returns(&runs, 1, nil)); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if time.Since(started) > 3*time.Second {
		t.Error("too slow to give up")
	}

	// Cancelled after "allow" arrived but before the function started.
	late, cancel := context.WithCancel(bg)
	transport := &fake{reply: func(ctx context.Context, path string, body map[string]any) (int, string, error) {
		cancel()
		return allow(ctx, path, body)
	}}
	if _, err := marshal.Guard(late, over(t, transport), tool, args, returns(&runs, 1, nil)); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if runs != 0 {
		t.Error("the function ran")
	}
}

func TestCancelWhileTheToolRunsStillReports(t *testing.T) {
	ctx, cancel := context.WithCancel(bg)
	transport := &fake{reply: func(ctx context.Context, path string, body map[string]any) (int, string, error) {
		if err := ctx.Err(); err != nil {
			return 0, "", err
		}
		return allow(ctx, path, body)
	}}
	c := using(t, marshal.Options{Transport: transport, OnReportError: func(_ string, err error) { t.Error(err) }})
	_, err := marshal.Guard(ctx, c, tool, args, func(context.Context, map[string]any) (int, error) {
		cancel()
		return 1, nil
	})
	if !errors.Is(err, marshal.ErrResultWithheld) {
		t.Error(err)
	}
	if !slices.Equal(transport.paths(), []string{"authorize", "outcome", "result"}) {
		t.Error(transport.paths())
	}
}

func TestConcurrentUse(t *testing.T) {
	c := newClient(t, servers.URL, &marshal.Options{OnReportError: func(_ string, err error) { t.Error(err) }})
	var wait sync.WaitGroup
	for i := range 200 {
		wait.Go(func() {
			in := map[string]int{"i": i}
			got, err := marshal.Guard(bg, c, tool, in, func(_ context.Context, in map[string]int) (int, error) {
				return in["i"], nil
			})
			if err != nil || got != i {
				t.Error(i, got, err)
			}
		})
	}
	wait.Wait()
}

func TestNoTokenWhenTheServerIsGone(t *testing.T) {
	c := newClient(t, "http://127.0.0.1:1", nil)
	err := c.Authorize(bg, tool, args)
	if !errors.Is(err, marshal.ErrUnavailable) {
		t.Fatal(err)
	}
	noToken(t, c)
	noToken(t, err)
	type holder struct{ Client marshal.Client }
	noToken(t, holder{*c})
}

func TestTransportExcludesAddress(t *testing.T) {
	if _, err := marshal.New("http://localhost:1", "t", &marshal.Options{Transport: &fake{}}); err == nil {
		t.Error("an address that would be ignored was accepted")
	}
}
