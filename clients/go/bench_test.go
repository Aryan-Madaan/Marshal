package marshal_test

// What the client adds over a bare request:
//	go test -run '^$' -bench . -benchmem
// "stub" keeps connections open and does no work; "service" is the real one.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	marshal "github.com/Aryan-Madaan/marshal/clients/go"
)

const benchAuthorize = `{"principal":"test/bench","tool":"search","arguments":{"limit":10,"q":"parcels"}}`

func BenchmarkOverhead(b *testing.B) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"decision":"allow","result":1}`)
	}))
	defer stub.Close()
	call := marshal.ToolCall{Principal: "test/bench", Tool: "search"}
	arguments := map[string]any{"q": "parcels", "limit": 10}
	for name, url := range map[string]string{"stub": stub.URL, "service": servers.URL} {
		client := &http.Client{Transport: &http.Transport{}}
		raw := func(b *testing.B, path, body string) {
			request, _ := http.NewRequest(http.MethodPost, url+path, bytes.NewReader([]byte(body)))
			request.Header.Set("Authorization", "Bearer "+servers.Token)
			request.Header.Set("Content-Type", "application/json")
			response, err := client.Do(request)
			if err != nil {
				b.Fatal(err)
			}
			defer response.Body.Close()
			var reply map[string]any
			if err := json.NewDecoder(response.Body).Decode(&reply); err != nil || response.StatusCode != 200 {
				b.Fatal(response.Status, err)
			}
		}
		c := newClient(b, url, nil)
		b.Run(name+"/raw-authorize", func(b *testing.B) {
			for b.Loop() {
				raw(b, "/v1/tools/authorize", benchAuthorize)
			}
		})
		b.Run(name+"/client-authorize", func(b *testing.B) {
			for b.Loop() {
				if err := c.Authorize(context.Background(), call, arguments); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(name+"/raw-x3", func(b *testing.B) {
			for b.Loop() {
				raw(b, "/v1/tools/authorize", benchAuthorize)
				raw(b, "/v1/tools/outcome", `{"principal":"test/bench","tool":"search","arguments":{"limit":10,"q":"parcels"},"success":true,"latency_ms":0.1}`)
				raw(b, "/v1/tools/result", `{"principal":"test/bench","tool":"search","arguments":{"limit":10,"q":"parcels"},"result":1}`)
			}
		})
		b.Run(name+"/client-guard", func(b *testing.B) {
			for b.Loop() {
				_, err := marshal.Guard(context.Background(), c, call, arguments,
					func(context.Context, map[string]any) (int, error) { return 1, nil })
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
