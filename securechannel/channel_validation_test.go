package securechannel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/internal/mockhsm"
)

type requestConnector func(*commands.CommandMessage) ([]byte, error)

func (c requestConnector) Request(command *commands.CommandMessage) ([]byte, error) {
	return c(command)
}

func (c requestConnector) GetStatus() (*connector.StatusResponse, error) {
	return nil, nil
}

type contextRequestConnector struct {
	requestConnector
	requestContext func(context.Context, *commands.CommandMessage) ([]byte, error)
}

func (c contextRequestConnector) RequestContext(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
	return c.requestContext(ctx, command)
}

func testChannel(c connector.Connector) *SecureChannel {
	return &SecureChannel{
		connector:     c,
		ID:            1,
		Counter:       1,
		SecurityLevel: SecurityLevelAuthenticated,
		MACChainValue: make([]byte, 16),
		keyChain: &KeyChain{
			EncKey:  bytes.Repeat([]byte{1}, 16),
			MACKey:  bytes.Repeat([]byte{2}, 16),
			RMACKey: bytes.Repeat([]byte{3}, 16),
		},
	}
}

func wireResponse(command byte, payload []byte) []byte {
	packet := make([]byte, 3+len(payload))
	packet[0] = command
	binary.BigEndian.PutUint16(packet[1:3], uint16(len(payload)))
	copy(packet[3:], payload)
	return packet
}

// Sign even malformed plaintext so validation is exercised after a valid RMAC.
func encryptedTestResponse(t *testing.T, s *SecureChannel, id byte, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(s.keyChain.EncKey)
	if err != nil {
		t.Fatal(err)
	}
	counter, iv := make([]byte, 16), make([]byte, 16)
	binary.BigEndian.PutUint32(counter[12:], s.Counter)
	block.Encrypt(iv, counter)
	ciphertext := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, plaintext)
	response := &commands.CommandMessage{
		CommandType: commands.CommandTypeSessionMessage + commands.ResponseCommandOffset,
		SessionID:   &id,
		Data:        ciphertext,
	}
	mac, err := s.calculateMAC(response, MessageTypeResponse)
	if err != nil {
		t.Fatal(err)
	}
	response.MAC = mac[:MACLength]
	packet, err := response.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func TestEncryptedCommandRejectsMalformedResponses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response func(*testing.T, *SecureChannel) []byte
	}{
		{"empty session", func(_ *testing.T, _ *SecureChannel) []byte { return []byte{0x85, 0, 0} }},
		{"partial ciphertext", func(_ *testing.T, _ *SecureChannel) []byte { return wireResponse(0x85, make([]byte, 26)) }},
		{"wrong session ID", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID+1, pad([]byte{0x81, 0, 0}))
		}},
		{"invalid MAC", func(t *testing.T, s *SecureChannel) []byte {
			packet := encryptedTestResponse(t, s, s.ID, pad([]byte{0x81, 0, 0}))
			packet[len(packet)-1] ^= 1
			return packet
		}},
		{"missing padding", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID, make([]byte, 16))
		}},
		{"nonzero padding", func(t *testing.T, s *SecureChannel) []byte {
			plain := pad([]byte{0x81, 0, 0})
			plain[14] = 1
			return encryptedTestResponse(t, s, s.ID, plain)
		}},
		{"malformed inner length", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID, pad([]byte{0x81, 0, 1}))
		}},
		{"wrong inner command", func(t *testing.T, s *SecureChannel) []byte {
			return encryptedTestResponse(t, s, s.ID, pad([]byte{0xc0, 0, 0}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testChannel(nil)
			s.connector = requestConnector(func(*commands.CommandMessage) ([]byte, error) { return tc.response(t, s), nil })
			command, _ := commands.CreateEchoCommand(nil)
			if _, err := s.SendEncryptedCommand(command); err == nil {
				t.Fatal("accepted malformed encrypted response")
			}
		})
	}
}

func TestInvalidCommandsDoNotSendOrAdvanceState(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command *commands.CommandMessage
	}{
		{"nil", nil},
		{"overflow", &commands.CommandMessage{Data: make([]byte, commands.MaxPayloadLength+1)}},
		// The inner frame fits uint16, but CBC padding and the session envelope do not.
		{"encrypted envelope overflow", &commands.CommandMessage{Data: make([]byte, 65517)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			s := testChannel(requestConnector(func(*commands.CommandMessage) ([]byte, error) {
				requests++
				return nil, errors.New("unexpected request")
			}))
			chain := append([]byte(nil), s.MACChainValue...)
			if _, err := s.SendEncryptedCommand(tc.command); err == nil {
				t.Fatal("accepted invalid command")
			}
			if requests != 0 || s.Counter != 1 || !bytes.Equal(chain, s.MACChainValue) {
				t.Fatal("invalid command sent a request or changed secure-channel state")
			}
		})
	}

	requests := 0
	s := testChannel(requestConnector(func(*commands.CommandMessage) ([]byte, error) { requests++; return nil, nil }))
	for _, command := range []*commands.CommandMessage{nil, {Data: make([]byte, commands.MaxPayloadLength+1)}} {
		if _, err := s.SendCommand(command); err == nil {
			t.Fatal("accepted invalid bare command")
		}
	}
	if requests != 0 {
		t.Fatal("sent invalid bare command")
	}
}

func TestLargestEncryptedCommandRoundTrip(t *testing.T) {
	d := mockhsm.New("password")
	s, err := NewSecureChannel(d, 1, "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0x80}, 65516)
	command, _ := commands.CreateEchoCommand(data)
	response, err := s.SendEncryptedCommand(command)
	if err != nil {
		t.Fatal(err)
	}
	echo, ok := response.(*commands.EchoResponse)
	if !ok || !bytes.Equal(echo.Data, data) {
		t.Fatal("largest encrypted payload did not round trip")
	}
}

func TestContextCancellationReachesConnector(t *testing.T) {
	for _, operation := range []string{"authenticate", "send", "encrypted send", "close"} {
		t.Run(operation, func(t *testing.T) {
			entered := make(chan struct{})
			c := contextRequestConnector{
				requestConnector: func(*commands.CommandMessage) ([]byte, error) { panic("used legacy request") },
				requestContext: func(ctx context.Context, _ *commands.CommandMessage) ([]byte, error) {
					close(entered)
					<-ctx.Done()
					return nil, ctx.Err()
				},
			}
			s := testChannel(c)
			if operation == "authenticate" {
				var err error
				s, err = NewSecureChannel(c, 1, "password")
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				command, _ := commands.CreateEchoCommand(nil)
				var err error
				switch operation {
				case "authenticate":
					err = s.AuthenticateContext(ctx)
				case "send":
					_, err = s.SendCommandContext(ctx, command)
				case "encrypted send":
					_, err = s.SendEncryptedCommandContext(ctx, command)
				case "close":
					err = s.CloseContext(ctx)
				}
				result <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("request did not reach context connector")
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v, want context.Canceled", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("request did not honor cancellation")
			}
		})
	}
}

func TestCanceledContextDoesNotCallLegacyConnector(t *testing.T) {
	s := testChannel(requestConnector(func(*commands.CommandMessage) ([]byte, error) { t.Fatal("sent canceled request"); return nil, nil }))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	command, _ := commands.CreateEchoCommand(nil)
	_, bareErr := s.SendCommandContext(ctx, command)
	_, encryptedErr := s.SendEncryptedCommandContext(ctx, command)
	for _, err := range []error{bareErr, encryptedErr, s.AuthenticateContext(ctx), s.CloseContext(ctx)} {
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	}
	if s.Counter != 1 || !bytes.Equal(s.MACChainValue, make([]byte, 16)) {
		t.Fatal("cancellation changed session state")
	}
}

func TestConcurrentCommandsUseOneChannel(t *testing.T) {
	d := mockhsm.New("password")
	s, err := NewSecureChannel(d, 1, "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(); err != nil {
		t.Fatal(err)
	}
	const workers = 32
	var wg sync.WaitGroup
	errors := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			command, _ := commands.CreateEchoCommand([]byte{byte(i)})
			_, err := s.SendEncryptedCommand(command)
			errors <- err
		}(i)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if s.Counter != workers+1 {
		t.Fatalf("counter = %d, want %d", s.Counter, workers+1)
	}
}
