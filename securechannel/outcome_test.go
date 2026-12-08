package securechannel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/internal/mockhsm"
)

func requireUnknownOutcome(t *testing.T, err error) {
	t.Helper()
	var unknown *OutcomeUnknownError
	if !errors.Is(err, ErrOutcomeUnknown) || !errors.As(err, &unknown) || unknown.Err == nil {
		t.Fatalf("got %v, want typed outcome-unknown error retaining its cause", err)
	}
}

func requireRetiredChannel(t *testing.T, s *SecureChannel) {
	t.Helper()
	if s.IsUsable() {
		t.Fatal("retired channel reports usable")
	}
	command, _ := commands.CreateEchoCommand(nil)
	_, sendErr := s.SendEncryptedCommand(command)
	for _, err := range []error{sendErr, s.Authenticate(), s.Close()} {
		if !errors.Is(err, ErrSessionInvalidated) || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("follow-up got %v, want only ErrSessionInvalidated", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, sendErr = s.SendEncryptedCommandContext(ctx, command)
	for _, err := range []error{sendErr, s.AuthenticateContext(ctx), s.CloseContext(ctx)} {
		if !errors.Is(err, ErrSessionInvalidated) || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("retired channel with canceled context got %v, want ErrSessionInvalidated", err)
		}
	}
}

func TestDroppedResponseAfterExecutionRetiresChannel(t *testing.T) {
	d := mockhsm.New("password")
	c := requestConnector(func(command *commands.CommandMessage) ([]byte, error) {
		response, err := d.Request(command)
		if err == nil && command.CommandType == commands.CommandTypeSessionMessage {
			// The device has executed CloseSession; the caller never sees its reply.
			return nil, fmt.Errorf("reading response: %w", io.ErrUnexpectedEOF)
		}
		return response, err
	})
	s, err := NewSecureChannel(c, 1, "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(); err != nil {
		t.Fatal(err)
	}
	err = s.Close()
	requireUnknownOutcome(t, err)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("lost transport cause: %v", err)
	}
	before := d.Snapshot()
	if len(before.Closed) != 1 || len(before.Active) != 0 {
		t.Fatalf("command was not executed by device: %+v", before)
	}
	requireRetiredChannel(t, s)
	if after := d.Snapshot(); after.Requests != before.Requests {
		t.Fatal("retired channel sent another command")
	}
}

func TestUntrustedEncryptedResultsRetireChannel(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response func(*testing.T, *SecureChannel) []byte
	}{
		{"outer device error", func(*testing.T, *SecureChannel) []byte {
			return wireResponse(0x7f, []byte{byte(commands.ErrorCodeInvalidSession)})
		}},
		{"wrong outer command", func(*testing.T, *SecureChannel) []byte { return wireResponse(0x81, nil) }},
		{"truncated envelope", func(*testing.T, *SecureChannel) []byte { return wireResponse(0x85, nil) }},
		{"wrong session", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID+1, pad([]byte{0x81, 0, 0}))
		}},
		{"invalid MAC", func(t *testing.T, s *SecureChannel) []byte {
			packet := encryptedTestResponse(t, s, s.ID, pad([]byte{0x81, 0, 0}))
			packet[len(packet)-1] ^= 1
			return packet
		}},
		{"invalid padding", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID, make([]byte, 16))
		}},
		{"invalid inner length", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID, pad([]byte{0x81, 0, 1}))
		}},
		{"unknown inner response", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID, pad([]byte{0xfe, 0, 0}))
		}},
		{"wrong inner command", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID, pad([]byte{0xc0, 0, 0}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			s := testChannel(nil)
			s.connector = requestConnector(func(*commands.CommandMessage) ([]byte, error) {
				requests++
				return tc.response(t, s), nil
			})
			command, _ := commands.CreateEchoCommand(nil)
			_, err := s.SendEncryptedCommand(command)
			requireUnknownOutcome(t, err)
			if tc.name == "outer device error" {
				var deviceErr *commands.Error
				if !errors.As(err, &deviceErr) || deviceErr.Code != commands.ErrorCodeInvalidSession {
					t.Fatalf("lost outer error cause: %v", err)
				}
			}
			requireRetiredChannel(t, s)
			if requests != 1 {
				t.Fatalf("sent %d requests, want exactly the original request", requests)
			}
		})
	}
}

func TestAuthenticatedDeviceRejectionKeepsChannelUsable(t *testing.T) {
	requests := 0
	s := testChannel(nil)
	s.connector = requestConnector(func(*commands.CommandMessage) ([]byte, error) {
		requests++
		inner := wireResponse(0x81, []byte("ok"))
		if requests == 1 {
			inner = wireResponse(0x7f, []byte{byte(commands.ErrorCodeInvalidPermission)})
		}
		return encryptedTestResponse(t, s, s.ID, pad(inner)), nil
	})
	command, _ := commands.CreateEchoCommand(nil)
	_, err := s.SendEncryptedCommand(command)
	var deviceErr *commands.Error
	if errors.Is(err, ErrOutcomeUnknown) || !errors.As(err, &deviceErr) || deviceErr.Code != commands.ErrorCodeInvalidPermission {
		t.Fatalf("authenticated rejection lost its known result: %v", err)
	}
	if !s.IsUsable() || s.Counter != 2 {
		t.Fatal("authenticated rejection invalidated the channel or failed to advance counter")
	}
	response, err := s.SendEncryptedCommand(command)
	if err != nil {
		t.Fatal(err)
	}
	echo, ok := response.(*commands.EchoResponse)
	if !ok || !bytes.Equal(echo.Data, []byte("ok")) || requests != 2 || s.Counter != 3 {
		t.Fatal("channel did not accept the next command")
	}
}

func TestLocalCommandFailuresKeepChannelUsable(t *testing.T) {
	s := testChannel(requestConnector(func(*commands.CommandMessage) ([]byte, error) {
		t.Fatal("sent rejected local command")
		return nil, nil
	}))
	chain := append([]byte(nil), s.MACChainValue...)
	for _, command := range []*commands.CommandMessage{nil, {Data: make([]byte, commands.MaxPayloadLength+1)}} {
		_, err := s.SendEncryptedCommand(command)
		if err == nil || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("invalid local command: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	command, _ := commands.CreateEchoCommand(nil)
	_, err := s.SendEncryptedCommandContext(ctx, command)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("pre-send cancellation: %v", err)
	}
	if !s.IsUsable() || s.Counter != 1 || !bytes.Equal(s.MACChainValue, chain) {
		t.Fatal("local failure changed session state")
	}
}

// Cancel at the request boundary, after the MAC has been prepared. The wrapped
// context still implements normal cancellation; only its trigger is controlled.
type cancelOnSecondCheck struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *cancelOnSecondCheck) Err() error {
	c.checks++
	if c.checks == 2 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestCancellationBeforeDispatchDoesNotCommitMAC(t *testing.T) {
	s := testChannel(requestConnector(func(*commands.CommandMessage) ([]byte, error) { t.Fatal("sent canceled command"); return nil, nil }))
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &cancelOnSecondCheck{Context: base, cancel: cancel}
	chain := append([]byte(nil), s.MACChainValue...)
	s.channelLock.Lock()
	_, invoked, err := s.sendMACCommand(ctx, &commands.CommandMessage{CommandType: commands.CommandTypeSessionMessage, Data: make([]byte, 16)})
	s.channelLock.Unlock()
	if invoked || !errors.Is(err, context.Canceled) || !s.IsUsable() || !bytes.Equal(s.MACChainValue, chain) {
		t.Fatalf("cancellation committed state or invoked connector: invoked=%v, err=%v", invoked, err)
	}
}

func TestCancellationAfterInvocationRetiresChannel(t *testing.T) {
	entered := make(chan struct{})
	s := testChannel(contextRequestConnector{
		requestContext: func(ctx context.Context, _ *commands.CommandMessage) ([]byte, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		command, _ := commands.CreateEchoCommand(nil)
		_, err := s.SendEncryptedCommandContext(ctx, command)
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach connector")
	}
	cancel()
	select {
	case err := <-result:
		requireUnknownOutcome(t, err)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("lost cancellation cause: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled request did not return")
	}
	requireRetiredChannel(t, s)
}

func TestSuccessfulCloseRetiresLocalChannel(t *testing.T) {
	d := mockhsm.New("password")
	s, err := NewSecureChannel(d, 1, "password")
	if err != nil {
		t.Fatal(err)
	}
	if s.IsUsable() {
		t.Fatal("unauthenticated channel reports usable")
	}
	if err := s.Authenticate(); err != nil {
		t.Fatal(err)
	}
	if !s.IsUsable() {
		t.Fatal("authenticated channel reports unusable")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	before := d.Snapshot().Requests
	requireRetiredChannel(t, s)
	if d.Snapshot().Requests != before {
		t.Fatal("closed channel sent another request")
	}
}

func TestIsUsableConcurrentWithRetirement(t *testing.T) {
	s := testChannel(requestConnector(func(*commands.CommandMessage) ([]byte, error) { return nil, io.EOF }))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 50; j++ {
				s.IsUsable()
			}
		}()
	}
	close(start)
	command, _ := commands.CreateEchoCommand(nil)
	_, err := s.SendEncryptedCommand(command)
	requireUnknownOutcome(t, err)
	wg.Wait()
	if s.IsUsable() {
		t.Fatal("retired channel reports usable")
	}
}
