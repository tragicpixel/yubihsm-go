package commands

import (
	"bytes"
	"encoding/binary"
	"errors"
)

const (
	// MaxPayloadLength is the largest body representable by the wire length field.
	MaxPayloadLength = 1<<16 - 1
	// MaxMessageLength includes the command byte and two-byte length header.
	MaxMessageLength = 3 + MaxPayloadLength
)

type (
	CommandMessage struct {
		UUID        uint8
		CommandType CommandType
		SessionID   *uint8
		Data        []byte
		MAC         []byte
	}
)

// BodyLength returns the wire body length, or zero for an invalid command.
// Serialize reports invalid commands as errors instead of truncating the length.
func (c *CommandMessage) BodyLength() uint16 {
	length, _ := c.bodyLength()
	return uint16(length)
}

func (c *CommandMessage) bodyLength() (int, error) {
	if c == nil {
		return 0, errors.New("nil command")
	}
	length := len(c.Data)
	if length > MaxPayloadLength || len(c.MAC) > MaxPayloadLength-length {
		return 0, errors.New("command payload exceeds wire length limit")
	}
	length += len(c.MAC)
	if c.SessionID != nil {
		length++
	}
	if length > MaxPayloadLength {
		return 0, errors.New("command payload exceeds wire length limit")
	}
	return length, nil
}

func (c *CommandMessage) Serialize() ([]byte, error) {
	length, err := c.bodyLength()
	if err != nil {
		return nil, err
	}
	buffer := new(bytes.Buffer)

	// Write command type
	binary.Write(buffer, binary.BigEndian, c.CommandType)

	// Write length
	binary.Write(buffer, binary.BigEndian, uint16(length))

	// Write sessionID
	if c.SessionID != nil {
		binary.Write(buffer, binary.BigEndian, *c.SessionID)
	}

	// Write data
	buffer.Write(c.Data)

	// Write MAC
	buffer.Write(c.MAC)

	return buffer.Bytes(), nil
}
