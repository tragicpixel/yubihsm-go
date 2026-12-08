package mockhsm_test

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/internal/mockhsm"
	"github.com/tragicpixel/yubihsm-go/securechannel"
)

func open(t *testing.T, c connector.Connector) *securechannel.SecureChannel {
	t.Helper()
	s, err := securechannel.NewSecureChannel(c, 1, "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAuthenticatedEchoAndClose(t *testing.T) {
	d := mockhsm.New("password")
	s := open(t, d)
	// Include payloads whose framed messages land on either side of AES block
	// boundaries, and values resembling padding, to exercise both directions.
	for _, length := range []int{0, 1, 12, 13, 14, 15, 16, 17, 40} {
		payload := bytes.Repeat([]byte{0x80, 0}, length)
		payload = payload[:length]
		command, err := commands.CreateEchoCommand(payload)
		if err != nil {
			t.Fatal(err)
		}
		response, err := s.SendEncryptedCommand(command)
		if err != nil {
			t.Fatalf("payload length %d: %v", length, err)
		}
		echo, ok := response.(*commands.EchoResponse)
		if !ok || !bytes.Equal(echo.Data, payload) {
			t.Fatalf("payload length %d: incorrect echo %#v", length, response)
		}
	}
	beforeClose := d.Snapshot()
	if !bytes.Equal(beforeClose.Active, []byte{s.ID}) || !bytes.Equal(beforeClose.Authenticated, []byte{s.ID}) {
		t.Fatalf("unexpected session state: %+v", beforeClose)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	afterClose := d.Snapshot()
	if len(afterClose.Active) != 0 || !bytes.Equal(afterClose.Closed, []byte{s.ID}) {
		t.Fatalf("unexpected close state: %+v", afterClose)
	}
	command, _ := commands.CreateEchoCommand([]byte("closed"))
	if _, err := s.SendEncryptedCommand(command); !errors.Is(err, securechannel.ErrSessionInvalidated) {
		t.Fatalf("closed session: got %v, want ErrSessionInvalidated", err)
	}
	if got := d.Snapshot(); got.Requests != afterClose.Requests {
		t.Fatal("closed session sent another request")
	}
}

type tamperingConnector struct{ *mockhsm.Device }

func (c tamperingConnector) Request(command *commands.CommandMessage) ([]byte, error) {
	if command.CommandType == commands.CommandTypeSessionMessage {
		copyCommand := *command
		copyCommand.MAC = append([]byte(nil), command.MAC...)
		copyCommand.MAC[0] ^= 1
		return c.Device.Request(&copyCommand)
	}
	return c.Device.Request(command)
}

func TestRejectsTamperedCommandMAC(t *testing.T) {
	d := mockhsm.New("password")
	s := open(t, tamperingConnector{d})
	command, _ := commands.CreateEchoCommand([]byte("tampered"))
	if _, err := s.SendEncryptedCommand(command); !errors.Is(err, mockhsm.ErrMAC) {
		t.Fatalf("got %v, want ErrMAC", err)
	}
	if got := d.Snapshot(); len(got.Active) != 1 || len(got.Closed) != 0 {
		t.Fatalf("rejected command changed lifecycle: %+v", got)
	}
}

func TestWrongPasswordFailsAuthentication(t *testing.T) {
	d := mockhsm.New("password")
	s, err := securechannel.NewSecureChannel(d, 1, "incorrect password")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(); !errors.Is(err, securechannel.ErrAuthCryptogram) {
		t.Fatalf("got %v, want ErrAuthCryptogram", err)
	}
	if got := d.Snapshot(); len(got.Authenticated) != 0 {
		t.Fatalf("wrong password authenticated: %+v", got)
	}
}

func TestCapacityReleasedByClose(t *testing.T) {
	d := mockhsm.NewWithLimit("password", 1)
	first := open(t, d)
	second, err := securechannel.NewSecureChannel(d, 1, "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Authenticate(); !errors.Is(err, mockhsm.ErrSessionLimit) {
		t.Fatalf("got %v, want ErrSessionLimit", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Authenticate(); err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID {
		t.Fatal("consecutive sessions unexpectedly reused ID")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsMalformedWirePackets(t *testing.T) {
	d := mockhsm.New("password")
	for _, packet := range [][]byte{nil, {1}, {1, 0}, {1, 0, 1}, {3, 0, 0}, {4, 0, 0}, {5, 0, 1, 1}} {
		if _, err := d.Exchange(packet); err == nil {
			t.Fatalf("accepted malformed packet %x", packet)
		}
	}
	if got := d.Snapshot(); len(got.Created) != 0 {
		t.Fatalf("invalid request created sessions: %+v", got)
	}
}

func TestConcurrentIndependentSessions(t *testing.T) {
	d := mockhsm.New("password")
	const workers = 8
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := securechannel.NewSecureChannel(d, 1, "password")
			if err != nil {
				results <- err
				return
			}
			if err := s.Authenticate(); err != nil {
				results <- err
				return
			}
			payload := []byte(fmt.Sprintf("session %d", i))
			command, _ := commands.CreateEchoCommand(payload)
			response, err := s.SendEncryptedCommand(command)
			if err != nil {
				results <- err
				return
			}
			echo, ok := response.(*commands.EchoResponse)
			if !ok || !bytes.Equal(echo.Data, payload) {
				results <- errors.New("incorrect concurrent echo")
				return
			}
			results <- s.Close()
		}(i)
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Error(err)
		}
	}
	state := d.Snapshot()
	if len(state.Created) != workers || len(state.Authenticated) != workers || len(state.Closed) != workers || len(state.Active) != 0 {
		t.Fatalf("unexpected final state: %+v", state)
	}
	state.Created[0] = 0
	if d.Snapshot().Created[0] == 0 {
		t.Fatal("snapshot exposed mutable device history")
	}
}
