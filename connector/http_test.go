package connector_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/internal/mockhsm"
	"github.com/tragicpixel/yubihsm-go/securechannel"
)

func TestHTTPConnectorWithMockHSM(t *testing.T) {
	device := mockhsm.New("password")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connector/status":
			_, _ = io.WriteString(w, "status=OK\nserial=mock\nversion=test\npid=0\naddress=127.0.0.1\nport=12345\n")
		case r.Method == http.MethodPost && r.URL.Path == "/connector/api":
			if got := r.Header.Get("Content-Type"); got != "application/octet-stream" {
				t.Errorf("unexpected request content type: %q", got)
			}
			packet, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			response, err := device.Exchange(packet)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(response)
		default:
			t.Errorf("unexpected mock request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	// HTTPConnector accepts host:port and adds the scheme itself.
	c := connector.NewHTTPConnector(strings.TrimPrefix(server.URL, "http://"))
	status, err := c.GetStatus()
	if err != nil {
		t.Fatal(err)
	}
	if status.Status != "OK" || status.Serial != "mock" || status.Version != "test" {
		t.Fatalf("unexpected connector status: %+v", status)
	}
	session, err := securechannel.NewSecureChannel(c, 1, "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Authenticate(); err != nil {
		t.Fatal(err)
	}
	payload := []byte("encrypted Echo over the real HTTP connector")
	command, err := commands.CreateEchoCommand(payload)
	if err != nil {
		t.Fatal(err)
	}
	response, err := session.SendEncryptedCommand(command)
	if err != nil {
		t.Fatal(err)
	}
	echo, ok := response.(*commands.EchoResponse)
	if !ok || !bytes.Equal(echo.Data, payload) {
		t.Fatalf("unexpected Echo response: %#v", response)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot := device.Snapshot()
	if len(snapshot.Authenticated) != 1 || len(snapshot.Closed) != 1 || len(snapshot.Active) != 0 {
		t.Fatalf("unexpected mock lifecycle: %+v", snapshot)
	}
}
