package commands

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func responseFrame(command byte, payload []byte) []byte {
	frame := make([]byte, 3+len(payload))
	frame[0] = command
	binary.BigEndian.PutUint16(frame[1:3], uint16(len(payload)))
	copy(frame[3:], payload)
	return frame
}

func TestSerializeLengthBounds(t *testing.T) {
	id := uint8(1)
	for _, tc := range []struct {
		name    string
		command *CommandMessage
	}{
		{"nil", nil},
		{"data overflow", &CommandMessage{Data: make([]byte, MaxPayloadLength+1)}},
		{"MAC overflow", &CommandMessage{Data: make([]byte, MaxPayloadLength), MAC: []byte{1}}},
		{"session ID overflow", &CommandMessage{Data: make([]byte, MaxPayloadLength), SessionID: &id}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if data, err := tc.command.Serialize(); err == nil || data != nil {
				t.Fatalf("Serialize() = %d bytes, %v; want error and no packet", len(data), err)
			}
		})
	}
	command := &CommandMessage{CommandType: CommandTypeEcho, Data: bytes.Repeat([]byte{1}, MaxPayloadLength)}
	packet, err := command.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) != MaxMessageLength || binary.BigEndian.Uint16(packet[1:3]) != MaxPayloadLength || !bytes.Equal(packet[3:], command.Data) {
		t.Fatal("maximum-size command was not serialized intact")
	}
}

func TestParseResponseRejectsMalformedPayloads(t *testing.T) {
	for _, tc := range []struct {
		name   string
		packet []byte
	}{
		{"missing header", []byte{0x85, 0}},
		{"declared length mismatch", []byte{0x81, 0, 1}},
		{"oversize wire", responseFrame(0x81, make([]byte, MaxPayloadLength+1))},
		{"session missing ID", responseFrame(0x85, nil)},
		{"session missing ciphertext", responseFrame(0x85, make([]byte, 9))},
		{"session partial block", responseFrame(0x85, make([]byte, 26))},
		{"device info empty", responseFrame(0x86, nil)},
		{"device info truncated", responseFrame(0x86, make([]byte, 8))},
		{"create session truncated", responseFrame(0x83, make([]byte, 16))},
		{"authentication trailing data", responseFrame(0x84, []byte{0})},
		{"close trailing data", responseFrame(0xc0, []byte{0})},
		{"delete trailing data", responseFrame(0xd8, []byte{0})},
		{"reset trailing data", responseFrame(0x88, []byte{0})},
		{"set log index trailing data", responseFrame(0xe7, []byte{0})},
		{"object info trailing data", responseFrame(0xce, make([]byte, 67))},
		{"object list partial item", responseFrame(0xc8, make([]byte, 3))},
		{"logs inconsistent count", responseFrame(0xcd, []byte{0, 0, 0, 0, 1})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseResponse(tc.packet); err == nil {
				t.Fatal("accepted malformed packet")
			}
		})
	}
}

func TestParseResponsePreservesValidFramesAndDeviceErrors(t *testing.T) {
	for _, packet := range [][]byte{
		responseFrame(0x81, nil),
		responseFrame(0x81, make([]byte, MaxPayloadLength)),
		responseFrame(0x85, make([]byte, 25)),
		responseFrame(0x86, make([]byte, 9)),
		responseFrame(0xce, make([]byte, 66)),
		responseFrame(0xc8, nil),
		responseFrame(0x84, nil),
		responseFrame(0xc0, nil),
	} {
		if _, err := ParseResponse(packet); err != nil {
			t.Fatalf("valid command %x, body length %d: %v", packet[0], len(packet)-3, err)
		}
	}
	_, err := ParseResponse(responseFrame(0x7f, []byte{byte(ErrorCodeInvalidSession)}))
	var deviceError *Error
	if !errors.As(err, &deviceError) || deviceError.Code != ErrorCodeInvalidSession {
		t.Fatalf("lost typed device error: %v", err)
	}
}

func FuzzParseResponse(f *testing.F) {
	for _, packet := range [][]byte{
		nil, {0x85, 0, 0}, {0x86, 0, 0}, {0x7f, 0, 1, 3},
		responseFrame(0x85, make([]byte, 25)),
		responseFrame(0xce, make([]byte, 66)),
		responseFrame(0xcd, make([]byte, 5)),
		responseFrame(0x81, []byte{0x80, 0, 0}),
	} {
		f.Add(packet)
	}
	f.Fuzz(func(t *testing.T, packet []byte) {
		_, _ = ParseResponse(packet)
		// Also exercise payload parsers when random input has a mismatched header.
		if len(packet) >= 3 && len(packet) <= MaxMessageLength {
			framed := append([]byte(nil), packet...)
			binary.BigEndian.PutUint16(framed[1:3], uint16(len(framed)-3))
			_, _ = ParseResponse(framed)
		}
	})
}
