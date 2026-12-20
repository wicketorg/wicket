package peerclient

import (
	"errors"

	"connectrpc.com/connect"
)

// IsPermanentPeerError reports whether an outbound peer RPC error is permanent
// and should not be retried by outbox or control_outbox workers.
func IsPermanentPeerError(err error) bool {
	if errors.Is(err, ErrInsecureScheme) ||
		errors.Is(err, ErrInvalidPeerURL) ||
		errors.Is(err, ErrBlockedAddress) ||
		errors.Is(err, ErrServerKeyVerification) ||
		errors.Is(err, ErrServerKeyMismatch) {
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
