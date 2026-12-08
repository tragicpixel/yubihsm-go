package yubihsm

import (
	"bytes"
	"context"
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
	// SessionManager manages an authenticated YubiHSM2 session and its replacements.
	SessionManager struct {
		session   *securechannel.SecureChannel
		lock      contextMutex
		connector connector.Connector
		authKeyID uint16
		password  string

		// lifecycle protects worker registration and shutdown. It is never held
		// during I/O or while waiting for the command lock.
		lifecycle  sync.Mutex
		workers    sync.WaitGroup
		lifetime   context.Context
		cancel     context.CancelFunc
		destroyed  bool
		closeDone  chan struct{}
		closeErr   error
		keepAlive  *time.Timer
		swapping   atomic.Bool
		swapFlight *sessionSwap

		logger Logger
	}
)

// sessionSwap publishes its result before closing done. lifecycle protects the
// current flight pointer; waiters release the command lock before waiting.
type sessionSwap struct {
	done chan struct{}
	err  error
}

var (
	echoPayload        = []byte("keepalive")
	errSessionSwapping = errors.New("failed to start swap: session locked: already swapping")
)

const (
	pingInterval   = 15 * time.Second
	cleanupTimeout = 5 * time.Second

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
	return NewSessionManagerContext(context.Background(), connector, authKeyID, password, logLevel)
}

// NewSessionManagerContext is NewSessionManager with cancellation for initial
// authentication. The context does not control the manager after construction.
func NewSessionManagerContext(ctx context.Context, connector connector.Connector, authKeyID uint16, password string, logLevel int) (*SessionManager, error) {
	return NewSessionManagerWithLoggerContext(ctx, connector, authKeyID, password, NewStdLogger(log.Default(), Level(logLevel)))
}

// NewSessionManagerWithLogger creates an authenticated session manager and starts
// its keepalive routine. A nil logger disables logging. The logger is installed
// before authentication and must support concurrent calls without reentering the
// manager, since some events are emitted while the manager's lock is held.
func NewSessionManagerWithLogger(connector connector.Connector, authKeyID uint16, password string, logger Logger) (*SessionManager, error) {
	return NewSessionManagerWithLoggerContext(context.Background(), connector, authKeyID, password, logger)
}

// NewSessionManagerWithLoggerContext accepts a logger and a context for initial
// authentication. Call Close to stop the manager after construction.
func NewSessionManagerWithLoggerContext(ctx context.Context, connector connector.Connector, authKeyID uint16, password string, logger Logger) (*SessionManager, error) {
	manager := &SessionManager{
		connector: connector,
		authKeyID: authKeyID,
		password:  password,
		destroyed: false,
		logger:    logger,
	}
	manager.swapping.Store(false) // false is the zero value, but let's set it explicitly

	err := manager.swapSessionContext(ctx)
	if err != nil {
		manager.lifecycle.Lock()
		manager.initLifecycleLocked()
		manager.cancel()
		manager.lifecycle.Unlock()
		return nil, err
	}

	manager.keepAlive = time.NewTimer(pingInterval)
	manager.startWorker(manager.pingRoutine)

	return manager, err
}

func (s *SessionManager) pingRoutine(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.keepAlive.C:
		}
		fields := s.sessionLogFields()
		s.log(LevelTrace, "Keepalive timer tripped; sending echo command", fields...)
		command, _ := commands.CreateEchoCommand(echoPayload)

		resp, err := s.SendEncryptedCommandContext(ctx, command)
		if err == nil {
			parsedResp, matched := resp.(*commands.EchoResponse)
			if !matched || parsedResp == nil {
				err = errors.New("invalid response type")
				s.log(LevelError, "Keepalive echo failed", Field{"error", err})
			} else if !bytes.Equal(parsedResp.Data, echoPayload) {
				err = errors.New("echoed data is invalid")
				s.log(LevelError, "Keepalive echo failed", Field{"error", err})
			}
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			// Session seems to be dead - reconnect and swap
			s.log(LevelError, "Keepalive command failed", Field{"error", err})
			if errors.Is(err, securechannel.ErrOutcomeUnknown) || errors.Is(err, securechannel.ErrSessionInvalidated) {
				s.log(LevelInfo, "Keepalive session appears dead; attempting replacement", fields...)
				if err := s.lockUsableSession(ctx); err != nil {
					s.log(LevelError, "Replacing dead session failed", Field{"error", err})
				} else {
					s.lock.Unlock()
					s.log(LevelInfo, "Keepalive session recovery completed", s.sessionLogFields()...)
				}
			}
		}

		// Coordinate Reset with Close so shutdown cannot rearm the timer.
		s.lifecycle.Lock()
		if s.destroyed {
			s.lifecycle.Unlock()
			return
		}
		s.keepAlive.Reset(pingInterval)
		s.lifecycle.Unlock()
	}
}

func (s *SessionManager) swapSession() error {
	return s.swapSessionContext(context.Background())
}

func (s *SessionManager) swapSessionContext(ctx context.Context) error {
	return s.replaceSessionContext(ctx, nil, false)
}

// A conditional swap belongs to the session observed by its caller. If another
// swap already replaced that session, a delayed background worker is a no-op.
func (s *SessionManager) replaceSessionContext(ctx context.Context, expected *securechannel.SecureChannel, conditional bool) (err error) {
	ctx, finish, err := s.beginWork(ctx)
	if err != nil {
		return err
	}
	defer finish()
	s.log(LevelDebug, "Trying to swap session")

	// Register the flight and claim the guard together so waiters always have a
	// completion signal, including when authentication or publication fails.
	s.lifecycle.Lock()
	unlocked := s.swapping.CompareAndSwap(false, true)
	if !unlocked {
		s.lifecycle.Unlock()
		return errSessionSwapping
	}
	flight := &sessionSwap{done: make(chan struct{})}
	s.swapFlight = flight
	s.lifecycle.Unlock()
	defer func() {
		s.lifecycle.Lock()
		flight.err = err
		s.swapping.Store(false)
		close(flight.done)
		s.lifecycle.Unlock()
		s.log(LevelInfo, "Session swap guard released")
	}()
	if conditional {
		if err := s.lock.LockContext(ctx); err != nil {
			return err
		}
		changed := s.session != expected
		s.lock.Unlock()
		if changed {
			return nil
		}
	}
	s.log(LevelInfo, "Session swap started")

	s.log(LevelDebug, "Opening secure channel")
	newSession, err := securechannel.NewSecureChannel(s.connector, s.authKeyID, s.password)
	if err != nil {
		s.log(LevelError, "Opening secure channel failed", Field{"error", err})
		return err
	}
	s.log(LevelDebug, "Secure channel opened")

	s.log(LevelDebug, "Authenticating session")
	err = newSession.AuthenticateContext(ctx)
	if err != nil {
		s.log(LevelError, "Session authentication failed", Field{"error", err})
		return fmt.Errorf("failed to authenticate new session: %w", err)
	}
	s.log(LevelDebug, "Session authenticated", Field{"session_id", newSession.ID})

	if err := s.lock.LockContext(ctx); err != nil {
		_ = closeSession(newSession)
		return err
	}
	defer s.lock.Unlock()
	s.log(LevelDebug, "Session lock acquired")
	fields := []Field{{"session_id", newSession.ID}}
	if s.session != nil {
		s.log(LevelDebug, "Scheduling old session closure", Field{"session_id", s.session.ID})
	}

	// Publishing and registering cleanup are atomic with shutdown. Close waits
	// for this swap before closing whichever session was published.
	s.lifecycle.Lock()
	if s.destroyed || ctx.Err() != nil {
		s.lifecycle.Unlock()
		_ = closeSession(newSession)
		if err := ctx.Err(); err != nil {
			return err
		}
		return context.Canceled
	}

	// Close old session (must be unlocked first)
	if s.session != nil {
		originalSession := s.session
		originalID := originalSession.ID
		fields = append(fields, Field{"previous_session_id", originalID})
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.log(LevelDebug, "Closing old session", Field{"session_id", originalID})
			ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
			defer cancel()
			err := originalSession.CloseContext(ctx)
			if errors.Is(err, securechannel.ErrSessionInvalidated) {
				s.log(LevelDebug, "Retired session discarded locally", Field{"session_id", originalID})
			} else if err != nil {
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
	s.lifecycle.Unlock()
	s.log(LevelInfo, "Session swap completed", fields...)

	return nil
}

func (s *SessionManager) checkSessionHealth() {
	if s.session == nil || !s.session.IsUsable() {
		return
	}
	fields := []Field{
		{"session_id", s.session.ID},
		{"message_count", s.session.Counter},
		{"message_limit", securechannel.MaxMessagesPerSession},
	}
	s.log(LevelTrace, "Session health check", fields...)
	if s.session.Counter >= securechannel.MaxMessagesPerSession*0.9 && !s.swapping.Load() {
		expected := s.session
		s.log(LevelDebug, "Session nearing message limit; scheduling replacement", fields...)
		s.startWorker(func(ctx context.Context) {
			err := s.replaceSessionContext(ctx, expected, true)
			if err != nil {
				s.log(LevelError, "Replacing session failed", Field{"error", err})
			}
		})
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
	return s.SendEncryptedCommandContext(context.Background(), c)
}

// SendEncryptedCommandContext sends a command with cancellation while waiting
// for the manager and during I/O when the connector supports contexts. It replaces
// an unusable session before sending, but never replays a command whose outcome
// is unknown. Recovery errors occur before this command is sent.
func (s *SessionManager) SendEncryptedCommandContext(ctx context.Context, c *commands.CommandMessage) (commands.Response, error) {
	ctx, finish, err := s.beginWork(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	if err := s.lockUsableSession(ctx); err != nil {
		return nil, err
	}
	defer s.lock.Unlock()
	if s.session == nil {
		return nil, errors.New("no session available")
	}
	defer s.checkSessionHealth()
	return s.session.SendEncryptedCommandContext(ctx, c)
}

// lockUsableSession returns with the command lock held only on success. Failed
// authentication is returned once; a later call can make another recovery attempt.
func (s *SessionManager) lockUsableSession(ctx context.Context) error {
	var recoveryErr error
	for {
		if err := s.lock.LockContext(ctx); err != nil {
			return err
		}
		if s.session == nil {
			s.lock.Unlock()
			return errors.New("no session available")
		}
		if s.session.IsUsable() {
			return nil
		}
		expected := s.session
		s.lock.Unlock()
		if recoveryErr != nil {
			return fmt.Errorf("replacing unusable session: %w", recoveryErr)
		}
		recoveryErr = s.replaceSessionContext(ctx, expected, true)
		if errors.Is(recoveryErr, errSessionSwapping) {
			s.lifecycle.Lock()
			flight := s.swapFlight
			s.lifecycle.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-flight.done:
				recoveryErr = flight.err
			}
		}
	}
}

// SendCommand sends an unauthenticated command to the HSM and returns the parsed response
func (s *SessionManager) SendCommand(c *commands.CommandMessage) (commands.Response, error) {
	return s.SendCommandContext(context.Background(), c)
}

// SendCommandContext is SendCommand with request cancellation.
func (s *SessionManager) SendCommandContext(ctx context.Context, c *commands.CommandMessage) (commands.Response, error) {
	ctx, finish, err := s.beginWork(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	if err := s.lock.LockContext(ctx); err != nil {
		return nil, err
	}
	defer s.lock.Unlock()
	if s.session == nil {
		return nil, errors.New("no session available")
	}

	return s.session.SendCommandContext(ctx, c)
}

// Destroy closes the manager and discards any cleanup error for compatibility.
// Use Close when the cleanup error is needed. Instances cannot be reused.
func (s *SessionManager) Destroy() {
	_ = s.Close()
}

// Close stops keepalive and session replacement, cancels active context-aware
// requests, joins workers, and closes the remaining session. It is safe to call
// concurrently or repeatedly; all callers receive the same cleanup result.
// Legacy connectors must return from Request themselves before Close can finish.
func (s *SessionManager) Close() error {
	s.lifecycle.Lock()
	s.initLifecycleLocked()
	if s.destroyed {
		done := s.closeDone
		s.lifecycle.Unlock()
		<-done
		return s.closeErr
	}
	s.destroyed = true
	s.cancel()
	if s.keepAlive != nil {
		s.keepAlive.Stop()
	}
	s.lifecycle.Unlock()

	s.workers.Wait()
	s.lock.Lock()
	session := s.session
	s.session = nil
	s.password = ""
	s.lock.Unlock()
	if session != nil {
		s.closeErr = closeSession(session)
	}
	close(s.closeDone)
	return s.closeErr
}

// Returns the session ID. Will return 0 as the ID if there is an error.
func (s *SessionManager) GetSessionID() (uint8, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.session != nil {
		return s.session.ID, nil
	}
	return 0, errors.New("couldn't retrieve session id: no session is open")
}

func closeSession(session *securechannel.SecureChannel) error {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	return session.CloseContext(ctx)
}

// initLifecycleLocked also supports internal fixtures that construct a manager
// directly. Workers must be registered under lifecycle before shutdown can wait.
func (s *SessionManager) initLifecycleLocked() {
	if s.lifetime == nil {
		s.lifetime, s.cancel = context.WithCancel(context.Background())
		s.closeDone = make(chan struct{})
	}
}

func (s *SessionManager) beginWork(ctx context.Context) (context.Context, func(), error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	s.initLifecycleLocked()
	if s.destroyed {
		return nil, nil, errors.New("sessionmanager has already been destroyed")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	requestCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.lifetime, cancel)
	s.workers.Add(1)
	return requestCtx, func() {
		stop()
		cancel()
		s.workers.Done()
	}, nil
}

func (s *SessionManager) startWorker(run func(context.Context)) {
	ctx, finish, err := s.beginWork(context.Background())
	if err != nil {
		return
	}
	go func() {
		defer finish()
		run(ctx)
	}()
}

// contextMutex lets queued commands honor their own cancellation without
// allocating a goroutine that could outlive the request while waiting on a mutex.
type contextMutex struct {
	once sync.Once
	gate chan struct{}
}

func (m *contextMutex) LockContext(ctx context.Context) error {
	m.once.Do(func() { m.gate = make(chan struct{}, 1) })
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			m.Unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *contextMutex) Lock()   { _ = m.LockContext(context.Background()) }
func (m *contextMutex) Unlock() { <-m.gate }
