package connector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
)

var (
	ErrInvalidResponseValueLength = errors.New("invalid response value length")
	ErrResponseTooLarge           = errors.New("connector response exceeds size limit")

	defaultHTTPClient = &http.Client{Timeout: DefaultHTTPTimeout}
)

// DefaultHTTPTimeout bounds the complete request, including reading its body.
const DefaultHTTPTimeout = 30 * time.Second

const maxStatusResponseLength = 64 * 1024

// HTTPConnector implements the HTTP connection to a YubiHSM2 connector.
// URL accepts host:port or a complete HTTP(S) base URL. Configure it before use.
// Its single-field layout is retained for existing struct literals.
type HTTPConnector struct {
	URL string
}

// HTTPConnectorWithClient uses a caller-owned client. Configure the client and
// URL before concurrent use. A nil Client uses the default bounded client.
// The supplied client's timeout and transport are used without modification.
type HTTPConnectorWithClient struct {
	HTTPConnector
	Client *http.Client
}

// NewHTTPConnector creates a connector with a 30-second overall request timeout.
func NewHTTPConnector(url string) *HTTPConnector {
	return &HTTPConnector{URL: url}
}

// NewHTTPConnectorWithClient creates a connector using client. A client with no
// timeout relies on the caller's request context for cancellation and deadlines.
func NewHTTPConnectorWithClient(url string, client *http.Client) *HTTPConnectorWithClient {
	return &HTTPConnectorWithClient{HTTPConnector: HTTPConnector{URL: url}, Client: client}
}

// Request encodes and executes a command on the HSM.
func (c *HTTPConnector) Request(command *commands.CommandMessage) ([]byte, error) {
	return c.RequestContext(context.Background(), command)
}

// RequestContext executes a command with the caller's cancellation and deadline.
func (c *HTTPConnector) RequestContext(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
	return requestHTTP(ctx, defaultHTTPClient, c.URL, command)
}

// GetStatus requests the connector's /connector/status route.
func (c *HTTPConnector) GetStatus() (*StatusResponse, error) {
	return c.GetStatusContext(context.Background())
}

// GetStatusContext requests connector status with cancellation and a deadline.
func (c *HTTPConnector) GetStatusContext(ctx context.Context) (*StatusResponse, error) {
	return getHTTPStatus(ctx, defaultHTTPClient, c.URL)
}

func (c *HTTPConnectorWithClient) Request(command *commands.CommandMessage) ([]byte, error) {
	return c.RequestContext(context.Background(), command)
}

func (c *HTTPConnectorWithClient) RequestContext(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
	return requestHTTP(ctx, c.Client, c.URL, command)
}

func (c *HTTPConnectorWithClient) GetStatus() (*StatusResponse, error) {
	return c.GetStatusContext(context.Background())
}

func (c *HTTPConnectorWithClient) GetStatusContext(ctx context.Context) (*StatusResponse, error) {
	return getHTTPStatus(ctx, c.Client, c.URL)
}

func requestHTTP(ctx context.Context, client *http.Client, baseURL string, command *commands.CommandMessage) ([]byte, error) {
	requestData, err := command.Serialize()
	if err != nil {
		return nil, err
	}
	return doHTTP(ctx, client, baseURL, "/connector/api", http.MethodPost, requestData, commands.MaxMessageLength)
}

func getHTTPStatus(ctx context.Context, client *http.Client, baseURL string) (*StatusResponse, error) {
	data, err := doHTTP(ctx, client, baseURL, "/connector/status", http.MethodGet, nil, maxStatusResponseLength)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			return nil, ErrInvalidResponseValueLength
		}
		if _, exists := values[key]; exists {
			return nil, ErrInvalidResponseValueLength
		}
		values[key] = value
	}
	for _, key := range []string{"status", "serial", "version", "pid", "address", "port"} {
		if _, exists := values[key]; !exists {
			return nil, ErrInvalidResponseValueLength
		}
	}
	return &StatusResponse{
		Status: Status(values["status"]), Serial: values["serial"], Version: values["version"],
		Pid: values["pid"], Address: values["address"], Port: values["port"],
	}, nil
}

func connectorEndpoint(baseURL, path string) (string, error) {
	if !strings.Contains(baseURL, "://") {
		baseURL = "http://" + baseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("invalid connector URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("connector URL must be an HTTP(S) base URL without a query or fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawPath = ""
	return u.String(), nil
}

func doHTTP(ctx context.Context, client *http.Client, baseURL, path, method string, body []byte, limit int) (data []byte, err error) {
	endpoint, err := connectorEndpoint(baseURL, path)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/octet-stream")
	}
	if client == nil {
		client = defaultHTTPClient
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := response.Body.Close(); err == nil {
			err = closeErr
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned non OK status code %d", response.StatusCode)
	}
	if response.ContentLength > int64(limit) {
		return nil, ErrResponseTooLarge
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, ErrResponseTooLarge
	}
	return data, nil
}
