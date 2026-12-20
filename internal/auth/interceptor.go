package auth

import (
	"context"
	"net/http"

	"connectrpc.com/connect/v2"

	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/events"
)

// SessionInterceptor returns a Connect server interceptor that enforces a valid
// owner session cookie on unary and server-streaming RPCs (for ClientService).
func (s *Service) SessionInterceptor() connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			headers := requestHeader(ctx)
			if err := s.requireSession(ctx, headers); err != nil {
				return err
			}
			if spec.StreamType != connect.StreamTypeUnary {
				ctx = events.WithSessionCheck(ctx, func(ctx context.Context) error {
					return s.requireSession(ctx, headers)
				})
			}
			return next(ctx, spec, stream)
		}
	}
}

func (s *Service) requireSession(ctx context.Context, headers *connect.Header) error {
	valid, err := s.validateSession(ctx, headers)
	if err != nil {
		return connect.Errorf(connect.CodeInternal, "validate session: %v", err).WithCause(err)
	}
	if !valid {
		return connect.NewError(connect.CodeUnauthenticated, "authentication required")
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
