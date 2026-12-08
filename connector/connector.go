package connector

import (
	"context"

	"github.com/tragicpixel/yubihsm-go/commands"
)

type (
	// Connector implements a simple request interface with a YubiHSM2
	Connector interface {
		// Request executes a command on the HSM and returns the binary response
		Request(command *commands.CommandMessage) ([]byte, error)
		// GetStatus requests the status of the HSM connector (not working for direct USB)
		GetStatus() (*StatusResponse, error)
	}

	// ContextConnector optionally supports cancellation of an in-flight request.
	// Existing Connector implementations remain valid; callers can detect this
	// interface to propagate a request context without changing Connector.
	ContextConnector interface {
		Connector
		RequestContext(context.Context, *commands.CommandMessage) ([]byte, error)
	}

	// Status represents a status state of the HSM
	Status string

	// StatusResponse is the response to the GetStatus command containing information about the connector and HSM
	StatusResponse struct {
		Status  Status
		Serial  string
		Version string
		Pid     string
		Address string
		Port    string
	}
)
