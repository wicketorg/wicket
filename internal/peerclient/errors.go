package peerclient

import (
	"context"
	"errors"

	"connectrpc.com/connect/v2"
)

// ErrInvalidResponse is returned when a remote peer's response fails local
// verification (for example, mismatched key, audience, request hash, or ack ID).
var ErrInvalidResponse = errors.New("peer returned an invalid response")

// IsPermanentPeerError reports whether an outbound peer RPC error is permanent
// and should not be retried by outbox or control_outbox workers.
func IsPermanentPeerError(err error) bool {
	if errors.Is(err, ErrInsecureScheme) ||
		errors.Is(err, ErrInvalidPeerURL) ||
		errors.Is(err, ErrBlockedAddress) ||
		errors.Is(err, ErrServerKeyVerification) ||
		errors.Is(err, ErrServerKeyMismatch) ||
		errors.Is(err, ErrInvalidResponse) {
		return true
	}

	if cErr, ok := errors.AsType[*connect.Error](err); ok {
		switch cErr.Code() {
		case connect.CodeUnauthenticated,
			connect.CodePermissionDenied,
			connect.CodeInvalidArgument,
			connect.CodeUnimplemented,
			connect.CodeFailedPrecondition:
			return true
		case connect.CodeCanceled,
			connect.CodeUnknown,
			connect.CodeDeadlineExceeded,
			connect.CodeNotFound,
			connect.CodeAlreadyExists,
			connect.CodeResourceExhausted,
			connect.CodeAborted,
			connect.CodeOutOfRange,
			connect.CodeInternal,
			connect.CodeUnavailable,
			connect.CodeDataLoss:
			return false
		}
	}
	return false
}

// LocalErrorMessage maps an outbound peer transport or RPC error to a fixed
// local English description so raw remote error text is never persisted or
// emitted to clients.
func LocalErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, ErrInsecureScheme):
		return "Peer URL must use HTTPS."
	case errors.Is(err, ErrInvalidPeerURL):
		return "Peer URL is invalid."
	case errors.Is(err, ErrBlockedAddress):
		return "Peer address is blocked by network policy."
	case errors.Is(err, ErrRedirectBlocked):
		return "Peer returned an unexpected redirect."
	case errors.Is(err, ErrResponseTooLarge):
		return "Peer response exceeded the maximum size limit."
	case errors.Is(err, ErrServerKeyMismatch):
		return "Peer signing key did not match the expected key."
	case errors.Is(err, ErrServerKeyVerification):
		return "Peer signing key verification failed."
	case errors.Is(err, ErrServerKeyCached):
		return "Peer signing key could not be verified recently."
	case errors.Is(err, ErrInvalidResponse):
		return "Peer response failed verification."
	}

	if cErr, ok := errors.AsType[*connect.Error](err); ok {
		switch cErr.Code() {
		case connect.CodeCanceled:
			return "Delivery was canceled."
		case connect.CodeDeadlineExceeded:
			return "Delivery timed out waiting for the peer server."
		case connect.CodeInvalidArgument:
			return "Peer rejected the request as invalid."
		case connect.CodeNotFound:
			return "Peer could not find the requested resource."
		case connect.CodeAlreadyExists:
			return "Peer reported a conflicting record."
		case connect.CodePermissionDenied:
			return "Peer denied permission for this request."
		case connect.CodeResourceExhausted:
			return "Peer rate-limited the request."
		case connect.CodeFailedPrecondition:
			return "Peer rejected the request due to group or account state."
		case connect.CodeAborted:
			return "Peer aborted the request."
		case connect.CodeOutOfRange:
			return "Peer rejected a value as out of range."
		case connect.CodeUnimplemented:
			return "Peer server does not support this feature."
		case connect.CodeInternal:
			return "Peer server encountered an internal error."
		case connect.CodeUnavailable:
			return "Peer server is currently unavailable."
		case connect.CodeDataLoss:
			return "Peer server reported a data error."
		case connect.CodeUnauthenticated:
			return "Peer could not authenticate this server."
		case connect.CodeUnknown:
			return "Peer server returned an unknown error."
		}
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return "Delivery timed out waiting for the peer server."
	}
	if errors.Is(err, context.Canceled) {
		return "Delivery was canceled."
	}
	return "Could not reach the peer server."
}
