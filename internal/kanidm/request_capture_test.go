package kanidm

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type capturedRequest struct{ Method, Path, Bearer, Body string }
type requestCapture struct {
	mu    sync.Mutex
	calls []capturedRequest
}

func newRequestCapture(t *testing.T) (*Client, *requestCapture) {
	t.Helper()
	capture := &requestCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capture.mu.Lock()
		capture.calls = append(capture.calls, capturedRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(body)})
		capture.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/_api_token") && r.Method == http.MethodPost {
			json.NewEncoder(w).Encode("one-time-token")
		} else {
			io.WriteString(w, "null")
		}
	}))
	t.Cleanup(srv.Close)
	client, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	return client, capture
}
func (c *requestCapture) joined() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for _, call := range c.calls {
		b.WriteString(call.Method + " " + call.Path + " " + call.Bearer + " " + call.Body + "\n")
	}
	return b.String()
}
func requireCaptured(t *testing.T, joined string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}
}
