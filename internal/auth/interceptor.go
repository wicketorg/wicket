package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"connectrpc.com/connect"

	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/events"
)

// SessionInterceptor returns a Connect interceptor that enforces a valid owner
// session cookie on unary and server-streaming RPCs (for ClientService).
func (s *Service) SessionInterceptor() connect.Interceptor {
	return &sessionInterceptor{svc: s}
}

type sessionInterceptor struct {
	svc *Service
}

func (i *sessionInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if req.Spec().IsClient {
			return next(ctx, req)
		}
		if err := i.requireSession(ctx, req.Header()); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (i *sessionInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i *sessionInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		headers := conn.RequestHeader()
		if err := i.requireSession(ctx, headers); err != nil {
			return err
		}
		return next(events.WithSessionCheck(ctx, func(ctx context.Context) error {
			return i.requireSession(ctx, headers)
		}), conn)
	}
}

func (i *sessionInterceptor) requireSession(ctx context.Context, headers http.Header) error {
	valid, err := i.svc.validateSession(ctx, headers)
	if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("validate session: %w", err))
	}
	if !valid {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
	}
	return nil
}

// CSRFMiddleware wraps next with Go stdlib http.CrossOriginProtection to reject
// cross-origin browser requests on cookie-authenticated routes (such as
// ClientService and AuthService/Logout).
func CSRFMiddleware(next http.Handler) http.Handler {
	return http.NewCrossOriginProtection().Handler(next)
}

// ProtectAuthHandler wraps an AuthService http.Handler so that cookie-
// authenticated AuthService RPCs (Logout) are guarded by
// http.CrossOriginProtection.
func ProtectAuthHandler(next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wicketv1connect.AuthServiceLogoutProcedure {
			if err := cop.Check(r); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
