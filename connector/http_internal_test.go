package connector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
)

type deadlineTransport struct{ t *testing.T }

func (d deadlineTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	deadline, ok := r.Context().Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > DefaultHTTPTimeout {
		d.t.Errorf("default client did not bound request context: deadline=%v, exists=%v", deadline, ok)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func TestDefaultHTTPClientSuppliesDeadline(t *testing.T) {
	// Copy the configured default client so no shared state or global transport
	// is changed while exercising net/http's actual deadline propagation.
	client := *defaultHTTPClient
	client.Transport = deadlineTransport{t}
	command, _ := commands.CreateEchoCommand(nil)
	if _, err := requestHTTP(context.Background(), &client, "localhost", command); err != nil {
		t.Fatal(err)
	}
}
