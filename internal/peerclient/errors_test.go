package peerclient_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/wicketchat/wicket/internal/peerclient"
)

func TestIsPermanentPeerError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "insecure_scheme", err: fmt.Errorf("wrap: %w", peerclient.ErrInsecureScheme), want: true},
		{name: "invalid_peer_url", err: peerclient.ErrInvalidPeerURL, want: true},
		{name: "blocked_address", err: peerclient.ErrBlockedAddress, want: true},
		{name: "invalid_response", err: peerclient.ErrInvalidResponse, want: true},
		{name: "unauthenticated", err: connect.NewError(connect.CodeUnauthenticated, errors.New("bad sig")), want: true},
		{name: "permission_denied", err: connect.NewError(connect.CodePermissionDenied, errors.New("denied")), want: true},
		{name: "invalid_argument", err: connect.NewError(connect.CodeInvalidArgument, errors.New("bad arg")), want: true},
		{name: "unimplemented", err: connect.NewError(connect.CodeUnimplemented, errors.New("old server")), want: true},
		{name: "failed_precondition", err: connect.NewError(connect.CodeFailedPrecondition, errors.New("rejected")), want: true},
		{name: "unavailable", err: connect.NewError(connect.CodeUnavailable, errors.New("down")), want: false},
		{name: "deadline_exceeded", err: connect.NewError(connect.CodeDeadlineExceeded, errors.New("timeout")), want: false},
		{name: "internal", err: connect.NewError(connect.CodeInternal, errors.New("boom")), want: false},
		{name: "network_error", err: &net.OpError{Op: "dial", Err: errors.New("refused")}, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := peerclient.IsPermanentPeerError(tc.err); got != tc.want {
				t.Fatalf("IsPermanentPeerError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestLocalErrorMessage(t *testing.T) {
	t.Parallel()

	const secret = "SECRET_REMOTE_TEXT_98765"
	if got := peerclient.LocalErrorMessage(nil); got != "" {
		t.Fatalf("LocalErrorMessage(nil) = %q, want empty", got)
	}

	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "insecure", err: fmt.Errorf("%w: %s", peerclient.ErrInsecureScheme, secret), want: "Peer URL must use HTTPS."},
		{name: "invalid_url", err: fmt.Errorf("%w: %s", peerclient.ErrInvalidPeerURL, secret), want: "Peer URL is invalid."},
		{name: "blocked", err: fmt.Errorf("%w: %s", peerclient.ErrBlockedAddress, secret), want: "Peer address is blocked by network policy."},
		{name: "redirect", err: fmt.Errorf("%w: %s", peerclient.ErrRedirectBlocked, secret), want: "Peer returned an unexpected redirect."},
		{name: "too_large", err: fmt.Errorf("%w: %s", peerclient.ErrResponseTooLarge, secret), want: "Peer response exceeded the maximum size limit."},
		{name: "key_mismatch", err: fmt.Errorf("%w: %s", peerclient.ErrServerKeyMismatch, secret), want: "Peer signing key did not match the expected key."},
		{name: "key_verify", err: fmt.Errorf("%w: %s", peerclient.ErrServerKeyVerification, secret), want: "Peer signing key verification failed."},
		{name: "key_cached", err: fmt.Errorf("%w: %s", peerclient.ErrServerKeyCached, secret), want: "Peer signing key could not be verified recently."},
		{name: "invalid_resp", err: fmt.Errorf("%w: %s", peerclient.ErrInvalidResponse, secret), want: "Peer response failed verification."},
		{name: "canceled_code", err: connect.NewError(connect.CodeCanceled, errors.New(secret)), want: "Delivery was canceled."},
		{name: "deadline_code", err: connect.NewError(connect.CodeDeadlineExceeded, errors.New(secret)), want: "Delivery timed out waiting for the peer server."},
		{name: "invalid_arg", err: connect.NewError(connect.CodeInvalidArgument, errors.New(secret)), want: "Peer rejected the request as invalid."},
		{name: "not_found", err: connect.NewError(connect.CodeNotFound, errors.New(secret)), want: "Peer could not find the requested resource."},
		{name: "already_exists", err: connect.NewError(connect.CodeAlreadyExists, errors.New(secret)), want: "Peer reported a conflicting record."},
		{name: "permission_denied", err: connect.NewError(connect.CodePermissionDenied, errors.New(secret)), want: "Peer denied permission for this request."},
		{name: "resource_exhausted", err: connect.NewError(connect.CodeResourceExhausted, errors.New(secret)), want: "Peer rate-limited the request."},
		{name: "failed_precondition", err: connect.NewError(connect.CodeFailedPrecondition, errors.New(secret)), want: "Peer rejected the request due to group or account state."},
		{name: "aborted", err: connect.NewError(connect.CodeAborted, errors.New(secret)), want: "Peer aborted the request."},
		{name: "out_of_range", err: connect.NewError(connect.CodeOutOfRange, errors.New(secret)), want: "Peer rejected a value as out of range."},
		{name: "unimplemented", err: connect.NewError(connect.CodeUnimplemented, errors.New(secret)), want: "Peer server does not support this feature."},
		{name: "internal", err: connect.NewError(connect.CodeInternal, errors.New(secret)), want: "Peer server encountered an internal error."},
		{name: "unavailable", err: connect.NewError(connect.CodeUnavailable, errors.New(secret)), want: "Peer server is currently unavailable."},
		{name: "data_loss", err: connect.NewError(connect.CodeDataLoss, errors.New(secret)), want: "Peer server reported a data error."},
		{name: "unauthenticated", err: connect.NewError(connect.CodeUnauthenticated, errors.New(secret)), want: "Peer could not authenticate this server."},
		{name: "unknown", err: connect.NewError(connect.CodeUnknown, errors.New(secret)), want: "Peer server returned an unknown error."},
		{name: "ctx_deadline", err: fmt.Errorf("%w: %s", context.DeadlineExceeded, secret), want: "Delivery timed out waiting for the peer server."},
		{name: "ctx_canceled", err: fmt.Errorf("%w: %s", context.Canceled, secret), want: "Delivery was canceled."},
		{name: "generic", err: errors.New(secret), want: "Could not reach the peer server."},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := peerclient.LocalErrorMessage(tc.err)
			if got != tc.want {
				t.Fatalf("LocalErrorMessage(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if strings.Contains(got, secret) {
				t.Fatalf("LocalErrorMessage leaked remote text: %q", got)
			}
		})
	}
}
