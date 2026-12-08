package connector_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trackedBody struct {
	io.Reader
	closed   bool
	closeErr error
	read     int
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}

func (b *trackedBody) Close() error { b.closed = true; return b.closeErr }

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

const validStatus = "status=OK\nserial=mock\nversion=test\npid=0\naddress=127.0.0.1\nport=12345\n"

var (
	_ connector.Connector        = (*connector.HTTPConnector)(nil)
	_ connector.ContextConnector = (*connector.HTTPConnector)(nil)
	_ connector.ContextConnector = (*connector.HTTPConnectorWithClient)(nil)
)

func TestHTTPConnectorURLsAndLegacyLiteral(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connector/status" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		_, _ = io.WriteString(w, validStatus)
	}))
	defer server.Close()
	for _, address := range []string{strings.TrimPrefix(server.URL, "http://"), server.URL, server.URL + "/"} {
		// Keep this unkeyed literal: adding a field to HTTPConnector would break
		// existing applications even if the constructor's signature stayed intact.
		c := &connector.HTTPConnector{address}
		status, err := c.GetStatus()
		if err != nil || status.Status != "OK" {
			t.Fatalf("GetStatus(%q): status=%+v, err=%v", address, status, err)
		}
	}
}

func TestHTTPConnectorCustomClientAndHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxy/connector/api" || r.Method != http.MethodPost {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/octet-stream" {
			t.Error("missing binary content type")
		}
		data, _ := io.ReadAll(r.Body)
		if !bytes.Equal(data, []byte{1, 0, 4, 'e', 'c', 'h', 'o'}) {
			t.Errorf("unexpected request bytes %x", data)
		}
		_, _ = w.Write([]byte{0x81, 0, 4, 'e', 'c', 'h', 'o'})
	}))
	defer server.Close()
	client := server.Client()
	c := connector.NewHTTPConnectorWithClient(server.URL+"/proxy/", client)
	command, _ := commands.CreateEchoCommand([]byte("echo"))
	data, err := c.Request(command)
	if err != nil || !bytes.Equal(data, []byte{0x81, 0, 4, 'e', 'c', 'h', 'o'}) {
		t.Fatalf("HTTPS request: data=%x, err=%v", data, err)
	}
	if c.Client != client || client.Timeout != 0 {
		t.Fatal("connector modified the caller's client")
	}
}

func TestHTTPStatusUsesFieldNames(t *testing.T) {
	body := &trackedBody{Reader: strings.NewReader("port=12345\r\nextra=a=b\r\naddress=127.0.0.1\r\nversion=test=build\r\npid=42\r\nserial=mock\r\nstatus=OK\r\n")}
	c := connector.NewHTTPConnectorWithClient("localhost:12345", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})})
	status, err := c.GetStatus()
	if err != nil {
		t.Fatal(err)
	}
	if *status != (connector.StatusResponse{Status: "OK", Serial: "mock", Version: "test=build", Pid: "42", Address: "127.0.0.1", Port: "12345"}) {
		t.Fatalf("unexpected status: %+v", status)
	}
	if !body.closed {
		t.Fatal("status body was not closed")
	}
}

func TestHTTPStatusRejectsMalformedFields(t *testing.T) {
	for name, text := range map[string]string{
		"empty": "", "missing": "status=OK\n", "malformed": validStatus + "extra\n",
		"duplicate": validStatus + "status=ERROR\n", "empty key": validStatus + "=value\n",
	} {
		t.Run(name, func(t *testing.T) {
			body := &trackedBody{Reader: strings.NewReader(text)}
			c := connector.NewHTTPConnectorWithClient("localhost", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
			})})
			// Preserve direct sentinel equality for applications written against
			// the original short-status response behavior.
			if _, err := c.GetStatus(); err != connector.ErrInvalidResponseValueLength {
				t.Fatalf("malformed status returned %v", err)
			}
			if !body.closed {
				t.Fatal("malformed status body was not closed")
			}
		})
	}
}

func TestHTTPResponseFailuresCloseBodyAndBoundReads(t *testing.T) {
	readErr := errors.New("read failed")
	closeErr := errors.New("close failed")
	for _, statusRequest := range []bool{false, true} {
		name := "command"
		limit := commands.MaxMessageLength
		if statusRequest {
			name, limit = "status", 64*1024
		}
		for _, test := range []struct {
			name          string
			code          int
			reader        io.Reader
			contentLength int64
			closeErr      error
			wantErr       error
		}{
			{"non-OK", http.StatusServiceUnavailable, strings.NewReader(validStatus), -1, nil, nil},
			{"read error", http.StatusOK, errorReader{readErr}, -1, nil, readErr},
			{"declared oversize", http.StatusOK, strings.NewReader(""), int64(limit + 1), nil, connector.ErrResponseTooLarge},
			{"streamed oversize", http.StatusOK, strings.NewReader(strings.Repeat("x", limit+100)), -1, nil, connector.ErrResponseTooLarge},
			{"close error", http.StatusOK, strings.NewReader(validStatus), -1, closeErr, closeErr},
		} {
			t.Run(name+"/"+test.name, func(t *testing.T) {
				body := &trackedBody{Reader: test.reader, closeErr: test.closeErr}
				c := connector.NewHTTPConnectorWithClient("localhost", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: test.code, Body: body, ContentLength: test.contentLength}, nil
				})})
				var err error
				if statusRequest {
					_, err = c.GetStatus()
				} else {
					command, _ := commands.CreateEchoCommand(nil)
					_, err = c.Request(command)
				}
				if err == nil || (test.wantErr != nil && !errors.Is(err, test.wantErr)) {
					t.Fatalf("unexpected error %v, want %v", err, test.wantErr)
				}
				if !body.closed {
					t.Fatal("response body was not closed")
				}
				if body.read > limit+1 {
					t.Fatalf("read %d bytes, limit is %d", body.read, limit)
				}
			})
		}
	}
}

func TestHTTPContextCancelsStalledBody(t *testing.T) {
	for _, statusRequest := range []bool{false, true} {
		name := "command"
		if statusRequest {
			name = "status"
		}
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				close(started)
				<-r.Context().Done()
			}))
			defer server.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := connector.NewHTTPConnector(server.URL)
			result := make(chan error, 1)
			go func() {
				var err error
				if statusRequest {
					_, err = c.GetStatusContext(ctx)
				} else {
					command, _ := commands.CreateEchoCommand(nil)
					_, err = c.RequestContext(ctx, command)
				}
				result <- err
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("request did not reach server")
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled body read returned %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("cancellation did not interrupt response body read")
			}
		})
	}
}

func TestHTTPClientTimeoutIncludesBodyRead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	c := connector.NewHTTPConnectorWithClient(server.URL, &http.Client{Timeout: 50 * time.Millisecond})
	command, _ := commands.CreateEchoCommand(nil)
	result := make(chan error, 1)
	go func() { _, err := c.Request(command); result <- err }()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("client deadline returned %v", err)
		}
	case <-time.After(5 * time.Second):
		server.CloseClientConnections()
		t.Fatal("client timeout did not interrupt response body read")
	}
}

func TestHTTPRejectsInvalidRequestsBeforeTransport(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid request reached transport")
		return nil, errors.New("unreachable")
	})}
	command, _ := commands.CreateEchoCommand(nil)
	for _, address := range []string{"", "ftp://localhost", "http://localhost?query=1", "http://localhost#fragment", "http://%"} {
		if _, err := connector.NewHTTPConnectorWithClient(address, client).Request(command); err == nil {
			t.Errorf("invalid URL %q accepted", address)
		}
	}
	c := connector.NewHTTPConnectorWithClient("localhost", client)
	if _, err := c.Request(nil); err == nil {
		t.Error("nil command accepted")
	}
	if _, err := c.Request(&commands.CommandMessage{Data: make([]byte, commands.MaxPayloadLength+1)}); err == nil {
		t.Error("oversized command accepted")
	}
}
