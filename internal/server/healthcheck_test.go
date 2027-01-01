package server

import (
	"strings"
	"testing"
)

func TestResolveListenerConfig(t *testing.T) {
	t.Parallel()

	t.Run("valid combinations", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name    string
			listen  string
			domain  string
			tlsCert string
			tlsKey  string
			want    ListenerConfig
		}{
			{
				name:   "plain HTTP when domain and TLS unset",
				listen: ":8080",
				want:   PlainHTTPListener{Addr: ":8080"},
			},
			{
				name:    "plain HTTP trims whitespace-only domain and TLS",
				listen:  "  127.0.0.1:9090  ",
				domain:  "  ",
				tlsCert: "\t",
				tlsKey:  " ",
				want:    PlainHTTPListener{Addr: "127.0.0.1:9090"},
			},
			{
				name:    "manual TLS when cert and key set",
				listen:  " :8443 ",
				tlsCert: " /etc/wicket/cert.pem ",
				tlsKey:  " /etc/wicket/key.pem ",
				want: ManualTLSListener{
					Addr:     ":8443",
					CertFile: "/etc/wicket/cert.pem",
					KeyFile:  "/etc/wicket/key.pem",
				},
			},
			{
				name:   "ACME when bare domain set",
				listen: ":8080",
				domain: " Chat.Example.COM ",
				want:   ACMEListener{Domain: "chat.example.com"},
			},
			{
				name:   "ACME allows empty listen",
				domain: "chat.example.com",
				want:   ACMEListener{Domain: "chat.example.com"},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				got, err := ResolveListenerConfig(tt.listen, tt.domain, tt.tlsCert, tt.tlsKey)
				if err != nil {
					t.Fatalf("ResolveListenerConfig(%q, %q, %q, %q): %v", tt.listen, tt.domain, tt.tlsCert, tt.tlsKey, err)
				}
				if got != tt.want {
					t.Fatalf("got %#v, want %#v", got, tt.want)
				}
			})
		}
	})

	t.Run("invalid combinations", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name       string
			listen     string
			domain     string
			tlsCert    string
			tlsKey     string
			wantErrSub string
		}{
			{
				name:       "empty listen for plain HTTP",
				wantErrSub: "--listen must not be empty",
			},
			{
				name:       "whitespace listen for plain HTTP",
				listen:     "  \t ",
				wantErrSub: "--listen must not be empty",
			},
			{
				name:       "empty listen for manual TLS",
				tlsCert:    "cert.pem",
				tlsKey:     "key.pem",
				wantErrSub: "--listen must not be empty",
			},
			{
				name:       "tls-cert without tls-key",
				listen:     ":8080",
				tlsCert:    "cert.pem",
				wantErrSub: "--tls-cert and --tls-key must both be provided",
			},
			{
				name:       "tls-key without tls-cert",
				listen:     ":8080",
				tlsKey:     "key.pem",
				wantErrSub: "--tls-cert and --tls-key must both be provided",
			},
			{
				name:       "domain combined with tls-cert and tls-key",
				listen:     ":8080",
				domain:     "chat.example.com",
				tlsCert:    "cert.pem",
				tlsKey:     "key.pem",
				wantErrSub: "--domain cannot be combined with --tls-cert or --tls-key",
			},
			{
				name:       "domain combined with tls-cert only",
				listen:     ":8080",
				domain:     "chat.example.com",
				tlsCert:    "cert.pem",
				wantErrSub: "--tls-cert and --tls-key must both be provided",
			},
			{
				name:       "domain combined with tls-key only",
				listen:     ":8080",
				domain:     "chat.example.com",
				tlsKey:     "key.pem",
				wantErrSub: "--tls-cert and --tls-key must both be provided",
			},
			{
				name:       "domain with scheme",
				domain:     "https://chat.example.com",
				wantErrSub: "--domain must be a bare hostname",
			},
			{
				name:       "domain with port",
				domain:     "chat.example.com:443",
				wantErrSub: "--domain must be a bare hostname",
			},
			{
				name:       "domain with path",
				domain:     "chat.example.com/chat",
				wantErrSub: "--domain must be a bare hostname",
			},
			{
				name:       "domain with internal whitespace",
				domain:     "chat example.com",
				wantErrSub: "--domain must be a bare hostname",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				_, err := ResolveListenerConfig(tt.listen, tt.domain, tt.tlsCert, tt.tlsKey)
				if err == nil {
					t.Fatalf("ResolveListenerConfig(%q, %q, %q, %q): want error containing %q, got nil", tt.listen, tt.domain, tt.tlsCert, tt.tlsKey, tt.wantErrSub)
				}
				if !strings.Contains(err.Error(), tt.wantErrSub) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tt.wantErrSub)
				}
			})
		}
	})
}

func TestHealthcheckTarget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		cfg            ListenerConfig
		wantURL        string
		wantServerName string
	}{
		{"plain empty host", PlainHTTPListener{Addr: ":8080"}, "http://127.0.0.1:8080/healthz", ""},
		{"plain IPv4 unspecified", PlainHTTPListener{Addr: "0.0.0.0:8080"}, "http://127.0.0.1:8080/healthz", ""},
		{"plain IPv6 unspecified", PlainHTTPListener{Addr: "[::]:8080"}, "http://127.0.0.1:8080/healthz", ""},
		{"plain explicit host", PlainHTTPListener{Addr: "192.0.2.1:9000"}, "http://192.0.2.1:9000/healthz", ""},
		{"manual TLS", ManualTLSListener{Addr: ":8443", CertFile: "cert.pem", KeyFile: "key.pem"}, "https://127.0.0.1:8443/healthz", ""},
		{"ACME", ACMEListener{Domain: "chat.example"}, "https://127.0.0.1:443/healthz", "chat.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			url, serverName, err := healthcheckTarget(tt.cfg)
			if err != nil {
				t.Fatalf("healthcheckTarget: %v", err)
			}
			if url != tt.wantURL || serverName != tt.wantServerName {
				t.Fatalf("got (%q, %q), want (%q, %q)", url, serverName, tt.wantURL, tt.wantServerName)
			}
		})
	}

	errCases := []struct {
		name       string
		cfg        ListenerConfig
		wantErrSub string
	}{
		{"plain without port", PlainHTTPListener{Addr: "no-port"}, "invalid listen address"},
		{"plain empty listen", PlainHTTPListener{}, "--listen must not be empty"},
		{"manual TLS empty listen", ManualTLSListener{CertFile: "cert.pem", KeyFile: "key.pem"}, "--listen must not be empty"},
		{"ACME empty domain", ACMEListener{}, "ACME listener requires non-empty domain"},
		{"nil listener config", nil, "unsupported listener config"},
	}
	for _, tt := range errCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := healthcheckTarget(tt.cfg)
			if err == nil {
				t.Fatalf("healthcheckTarget(%#v): want error containing %q, got nil", tt.cfg, tt.wantErrSub)
			}
			if !strings.Contains(err.Error(), tt.wantErrSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.wantErrSub)
			}
		})
	}
}
