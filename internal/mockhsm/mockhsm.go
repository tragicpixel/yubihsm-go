// Package mockhsm provides a small, in-memory test device for session lifecycle
// tests. It implements password authentication, encrypted Echo, and CloseSession;
// it is not a complete YubiHSM emulator or a cryptographic conformance oracle.
package mockhsm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/internal/cmac"
)

var (
	ErrSessionLimit = errors.New("mockhsm: session limit reached")
	ErrNoSession    = errors.New("mockhsm: session does not exist")
	ErrMAC          = errors.New("mockhsm: invalid command MAC")
)

// Snapshot contains copies of lifecycle observations in completion order.
// Active includes both pending and authenticated sessions, sorted by ID.
type Snapshot struct {
	Created       []uint8
	Authenticated []uint8
	Closed        []uint8
	Active        []uint8
	Requests      int
}

// Device is a concurrent-safe Connector with authentication key 1. Each session
// has device-owned keys, counter, and MAC state, separate from the client.
type Device struct {
	mu       sync.Mutex
	key      []byte
	limit    int
	nextID   uint8
	sessions map[uint8]*session
	history  Snapshot
}

type session struct {
	encKey, macKey, rmacKey []byte
	hostCryptogram          []byte
	chain                   []byte
	counter                 uint32
	authenticated           bool
}

var _ connector.Connector = (*Device)(nil)

// New creates a test device with the YubiHSM's usual 16-session capacity.
func New(password string) *Device { return NewWithLimit(password, 16) }

// NewWithLimit creates a device with a smaller capacity for exhaustion tests.
// maxSessions must be between 1 and 256.
func NewWithLimit(password string, maxSessions int) *Device {
	if maxSessions < 1 || maxSessions > 256 {
		panic("mockhsm: session capacity must be between 1 and 256")
	}
	key, err := pbkdf2.Key(sha256.New, password, []byte("Yubico"), 10000, 32)
	if err != nil {
		panic(fmt.Errorf("mockhsm: derive authentication key: %w", err))
	}
	return &Device{
		key:      key,
		limit:    maxSessions,
		nextID:   1,
		sessions: make(map[uint8]*session),
	}
}

// Snapshot returns observations without exposing mutable device state.
func (d *Device) Snapshot() Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	result := Snapshot{
		Created:       append([]uint8(nil), d.history.Created...),
		Authenticated: append([]uint8(nil), d.history.Authenticated...),
		Closed:        append([]uint8(nil), d.history.Closed...),
		Requests:      d.history.Requests,
	}
	for id := range d.sessions {
		result.Active = append(result.Active, id)
	}
	sort.Slice(result.Active, func(i, j int) bool { return result.Active[i] < result.Active[j] })
	return result
}

// Request serializes a command and feeds the bytes through the device parser.
func (d *Device) Request(command *commands.CommandMessage) ([]byte, error) {
	if command == nil {
		return nil, errors.New("mockhsm: nil command")
	}
	packet, err := command.Serialize()
	if err != nil {
		return nil, err
	}
	return d.Exchange(packet)
}

// Exchange accepts one complete wire packet. It can also back a local HTTP
// connector test server. Unsupported commands and rejected packets return errors.
func (d *Device) Exchange(packet []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.history.Requests++
	command, payload, err := decode(packet)
	if err != nil {
		return nil, err
	}
	switch command {
	case byte(commands.CommandTypeCreateSession):
		return d.create(payload)
	case byte(commands.CommandTypeAuthenticateSession), byte(commands.CommandTypeSessionMessage):
		if len(payload) < 9 {
			return nil, errors.New("mockhsm: missing session ID or MAC")
		}
		id := payload[0]
		s, ok := d.sessions[id]
		if !ok {
			return nil, ErrNoSession
		}
		mac := sum(s.macKey, appendCopy(s.chain, packet[:len(packet)-8]))
		if subtle.ConstantTimeCompare(mac[:8], payload[len(payload)-8:]) != 1 {
			return nil, ErrMAC
		}
		data := payload[1 : len(payload)-8]
		if command == byte(commands.CommandTypeAuthenticateSession) {
			if s.authenticated || subtle.ConstantTimeCompare(data, s.hostCryptogram) != 1 {
				return nil, errors.New("mockhsm: invalid authentication")
			}
			s.chain = mac
			s.authenticated = true
			s.counter = 1
			d.history.Authenticated = append(d.history.Authenticated, id)
			return frame(command|0x80, nil), nil
		}
		if !s.authenticated {
			return nil, errors.New("mockhsm: unauthenticated session")
		}
		return d.encrypted(id, s, mac, data)
	case byte(commands.CommandTypeEcho):
		return frame(command|0x80, payload), nil
	default:
		return nil, fmt.Errorf("mockhsm: unsupported command 0x%02x", command)
	}
}

func (d *Device) GetStatus() (*connector.StatusResponse, error) {
	return &connector.StatusResponse{Status: "OK", Serial: "mock", Version: "test", Address: "in-memory"}, nil
}

func (d *Device) create(payload []byte) ([]byte, error) {
	if len(payload) != 10 || binary.BigEndian.Uint16(payload[:2]) != 1 {
		return nil, errors.New("mockhsm: expected authentication key 1 and eight-byte challenge")
	}
	if len(d.sessions) >= d.limit {
		return nil, ErrSessionLimit
	}
	for d.sessions[d.nextID] != nil {
		d.nextID++
	}
	id := d.nextID
	d.nextID++
	challenge := make([]byte, 8)
	if _, err := rand.Read(challenge); err != nil {
		return nil, err
	}
	context := appendCopy(payload[2:], challenge)
	s := &session{
		encKey:  derive(d.key[:16], 4, 16, context),
		macKey:  derive(d.key[16:], 6, 16, context),
		rmacKey: derive(d.key[16:], 7, 16, context),
		chain:   make([]byte, 16),
	}
	s.hostCryptogram = derive(s.macKey, 1, 8, context)
	deviceCryptogram := derive(s.macKey, 0, 8, context)
	d.sessions[id] = s
	d.history.Created = append(d.history.Created, id)
	response := append([]byte{id}, challenge...)
	response = append(response, deviceCryptogram...)
	return frame(byte(commands.CommandTypeCreateSession)|0x80, response), nil
}

func (d *Device) encrypted(id uint8, s *session, commandMAC, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("mockhsm: invalid ciphertext length")
	}
	block, _ := aes.NewCipher(s.encKey)
	iv := make([]byte, aes.BlockSize)
	binary.BigEndian.PutUint32(iv[12:], s.counter)
	block.Encrypt(iv, iv)
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)
	plaintext, err := unpad(plaintext)
	if err != nil {
		return nil, err
	}
	command, payload, err := decode(plaintext)
	if err != nil {
		return nil, err
	}
	var response []byte
	switch command {
	case byte(commands.CommandTypeEcho):
		response = frame(command|0x80, payload)
	case byte(commands.CommandTypeCloseSession):
		if len(payload) != 0 {
			return nil, errors.New("mockhsm: close session has a payload")
		}
		response = frame(command|0x80, nil)
	default:
		return nil, fmt.Errorf("mockhsm: unsupported encrypted command 0x%02x", command)
	}
	response = pad(response)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(response, response)
	body := append([]byte{id}, response...)
	body = append(body, make([]byte, 8)...)
	packet := frame(byte(commands.CommandTypeSessionMessage)|0x80, body)
	mac := sum(s.rmacKey, appendCopy(commandMAC, packet[:len(packet)-8]))
	copy(packet[len(packet)-8:], mac[:8])
	s.chain = commandMAC
	s.counter++
	if command == byte(commands.CommandTypeCloseSession) {
		delete(d.sessions, id)
		d.history.Closed = append(d.history.Closed, id)
	}
	return packet, nil
}

func frame(command byte, payload []byte) []byte {
	result := make([]byte, 3+len(payload))
	result[0] = command
	binary.BigEndian.PutUint16(result[1:3], uint16(len(payload)))
	copy(result[3:], payload)
	return result
}

func decode(packet []byte) (byte, []byte, error) {
	if len(packet) < 3 || int(binary.BigEndian.Uint16(packet[1:3])) != len(packet)-3 {
		return 0, nil, errors.New("mockhsm: invalid packet length")
	}
	return packet[0], packet[3:], nil
}

func derive(key []byte, constant byte, length int, context []byte) []byte {
	input := make([]byte, 16, 16+len(context))
	input[11] = constant
	binary.BigEndian.PutUint16(input[13:15], uint16(length*8))
	input[15] = 1
	result, err := cmac.PRF(key, append(input, context...), uint32(length))
	if err != nil {
		panic(err) // Mock session keys and derivation lengths are fixed by the protocol.
	}
	return result
}

func sum(key, input []byte) []byte {
	result, err := cmac.Sum(key, input)
	if err != nil {
		panic(err) // Mock session keys are fixed by the protocol.
	}
	return result
}

func appendCopy(a, b []byte) []byte {
	result := make([]byte, 0, len(a)+len(b))
	result = append(result, a...)
	return append(result, b...)
}

func pad(data []byte) []byte {
	result := make([]byte, (len(data)/aes.BlockSize+1)*aes.BlockSize)
	copy(result, data)
	result[len(data)] = 0x80
	return result
}

func unpad(data []byte) ([]byte, error) {
	i := len(data) - 1
	for i >= 0 && data[i] == 0 {
		i--
	}
	if i < 0 || data[i] != 0x80 {
		return nil, errors.New("mockhsm: invalid padding")
	}
	return data[:i], nil
}
