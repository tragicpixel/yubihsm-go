package yubihsm

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/securechannel"
)

type (
	// SessionManager manages a pool of authenticated secure sessions with a YubiHSM2
	SessionManager struct {
		session   *securechannel.SecureChannel
		lock      sync.Mutex
		connector connector.Connector
		authKeyID uint16
		password  string

		creationWait sync.WaitGroup
		destroyed    bool
		keepAlive    *time.Timer
		swapping     atomic.Bool

		logger Logger
	}
)

var (
	echoPayload = []byte("keepalive")
)

const (
	pingInterval = 15 * time.Second

	LogLevel_None  = 0
	LogLevel_Error = 1
	LogLevel_Warn  = 2
	LogLevel_Info  = 3
	LogLevel_Debug = 4
	LogLevel_Trace = 5
)

// NewSessionManager creates an authenticated session manager using log.Default.
// logLevel is the maximum verbosity, as specified by the LogLevel_* constants.
// Use NewSessionManagerWithLogger to supply a different logger.
func NewSessionManager(connector connector.Connector, authKeyID uint16, password string, logLevel int) (*SessionManager, error) {
	return NewSessionManagerWithLogger(connector, authKeyID, password, NewStdLogger(log.Default(), Level(logLevel)))
}

// NewSessionManagerWithLogger creates an authenticated session manager and starts
// its keepalive routine. A nil logger disables logging. The logger is installed
// before authentication and must support concurrent calls without reentering the
// manager, since some events are emitted while the manager's lock is held.
func NewSessionManagerWithLogger(connector connector.Connector, authKeyID uint16, password string, logger Logger) (*SessionManager, error) {
	manager := &SessionManager{
		connector: connector,
		authKeyID: authKeyID,
		password:  password,
		destroyed: false,
		logger:    logger,
	}
	manager.swapping.Store(false) // false is the zero value, but let's set it explicitly

	err := manager.swapSession()
	if err != nil {
		return nil, err
	}

	manager.keepAlive = time.NewTimer(pingInterval)
	go manager.pingRoutine()

	return manager, err
}

func (s *SessionManager) pingRoutine() {
	for range s.keepAlive.C {
		fields := s.sessionLogFields()
		s.log(LevelTrace, "Keepalive timer tripped; sending echo command", fields...)
		command, _ := commands.CreateEchoCommand(echoPayload)

		resp, err := s.SendEncryptedCommand(command)
		if err == nil {
			parsedResp, matched := resp.(*commands.EchoResponse)
			if !matched {
				err = errors.New("invalid response type")
				s.log(LevelError, "Keepalive echo failed", Field{"error", err})
			}
			if !bytes.Equal(parsedResp.Data, echoPayload) {
				err = errors.New("echoed data is invalid")
				s.log(LevelError, "Keepalive echo failed", Field{"error", err})
			}
		} else {
			// Session seems to be dead - reconnect and swap
			s.log(LevelError, "Keepalive command failed", Field{"error", err})
			s.log(LevelInfo, "Keepalive session appears dead; attempting replacement", fields...)
			err = s.swapSession()
			if err != nil {
				s.log(LevelError, "Replacing dead session failed", Field{"error", err})
			} else {
				s.log(LevelInfo, "Keepalive session recovery completed", s.sessionLogFields()...)
			}
		}

		s.keepAlive.Reset(pingInterval)
	}
}

func (s *SessionManager) swapSession() error {
	s.log(LevelDebug, "Trying to swap session")

	// Lock swapping process
	unlocked := s.swapping.CompareAndSwap(false, true)
	if !unlocked {
		return errors.New("failed to start swap: session locked: already swapping")
	}
	defer func() {
		s.swapping.Store(false)
		s.log(LevelInfo, "Session swap guard released")
	}()
	s.log(LevelInfo, "Session swap started")

	s.log(LevelDebug, "Opening secure channel")
	newSession, err := securechannel.NewSecureChannel(s.connector, s.authKeyID, s.password)
	if err != nil {
		s.log(LevelError, "Opening secure channel failed", Field{"error", err})
		return err
	}
	s.log(LevelDebug, "Secure channel opened")

	s.log(LevelDebug, "Authenticating session")
	err = newSession.Authenticate()
	if err != nil {
		s.log(LevelError, "Session authentication failed", Field{"error", err})
		return fmt.Errorf("failed to authenticate new session: %w", err)
	}
	s.log(LevelDebug, "Session authenticated", Field{"session_id", newSession.ID})

	s.lock.Lock()
	defer s.lock.Unlock()
	s.log(LevelDebug, "Session lock acquired")
	fields := []Field{{"session_id", newSession.ID}}

	// Close old session (must be unlocked first)
	if s.session != nil {
		originalSession := s.session
		originalID := originalSession.ID
		fields = append(fields, Field{"previous_session_id", originalID})
		s.log(LevelDebug, "Scheduling old session closure", Field{"session_id", originalID})
		go func() {
			s.log(LevelDebug, "Closing old session", Field{"session_id", originalID})
			err := originalSession.Close()
			if err != nil {
				// Not a big deal if this fails; they close after 30 seconds of inactivity anyway.
				// But if it is failing to close the session, this could indicate other problems.
				s.log(LevelWarn, "Closing old session failed", Field{"session_id", originalID}, Field{"error", err})
			} else {
				s.log(LevelDebug, "Old session closed", Field{"session_id", originalID})
			}
		}()
	}

	// Replace primary session
	s.session = newSession
	s.log(LevelInfo, "Session swap completed", fields...)

	return nil
}

func (s *SessionManager) checkSessionHealth() {
	fields := []Field{
		{"session_id", s.session.ID},
		{"message_count", s.session.Counter},
		{"message_limit", securechannel.MaxMessagesPerSession},
	}
	s.log(LevelTrace, "Session health check", fields...)
	if s.session.Counter >= securechannel.MaxMessagesPerSession*0.9 && !s.swapping.Load() {
		s.log(LevelDebug, "Session nearing message limit; scheduling replacement", fields...)
		go func() {
			err := s.swapSession()
			if err != nil {
				s.log(LevelError, "Replacing session failed", Field{"error", err})
			}
		}()
	}
}

func (s *SessionManager) log(level Level, message string, fields ...Field) {
	if s.logger != nil {
		s.logger.Log(level, message, fields...)
	}
}

// sessionLogFields snapshots scalar fields for keepalive logs, whose caller does
// not hold lock. Logging itself runs after unlocking so adapters cannot extend
// this critical section. Callers already holding lock must read their own fields.
func (s *SessionManager) sessionLogFields() []Field {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.session == nil {
		return nil
	}
	return []Field{{"session_id", s.session.ID}}
}

// SendEncryptedCommand sends an encrypted & authenticated command to the HSM
// and returns the decrypted and parsed response.
func (s *SessionManager) SendEncryptedCommand(c *commands.CommandMessage) (commands.Response, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	// Check session health after executing the command
	defer s.checkSessionHealth()

	if s.destroyed {
		return nil, errors.New("sessionmanager has already been destroyed")
	}
	if s.session == nil {
		return nil, errors.New("no session available")
	}

	return s.session.SendEncryptedCommand(c)
}

// SendCommand sends an unauthenticated command to the HSM and returns the parsed response
func (s *SessionManager) SendCommand(c *commands.CommandMessage) (commands.Response, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.destroyed {
		return nil, errors.New("sessionmanager has already been destroyed")
	}
	if s.session == nil {
		return nil, errors.New("no session available")
	}

	return s.session.SendCommand(c)
}

// Destroy closes all connections in the pool.
// SessionManager instances can't be reused.
func (s *SessionManager) Destroy() {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.keepAlive.Stop()
	s.session.Close()
	s.destroyed = true
}

// Returns the session ID. Will return 0 as the ID if there is an error.
func (s *SessionManager) GetSessionID() (uint8, error) {
	if s.session != nil {
		return s.session.ID, nil
	}
	return 0, errors.New("couldn't retrieve session id: no session is open")
}
