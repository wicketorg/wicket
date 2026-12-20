package peerclient_test

import (
	"errors"
	"fmt"
	"net"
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
