package server

import "testing"

func TestHealthcheckTarget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, listen, domain    string
		useTLS                  bool
		wantURL, wantServerName string
	}{
		{"plain empty host", ":8080", "", false, "http://127.0.0.1:8080/healthz", ""},
		{"plain IPv4 unspecified", "0.0.0.0:8080", "", false, "http://127.0.0.1:8080/healthz", ""},
		{"plain IPv6 unspecified", "[::]:8080", "", false, "http://127.0.0.1:8080/healthz", ""},
		{"plain explicit host", "192.0.2.1:9000", "", false, "http://192.0.2.1:9000/healthz", ""},
		{"TLS", ":8443", "", true, "https://127.0.0.1:8443/healthz", ""},
		{"ACME ignores listen", ":8080", "chat.example", false, "https://127.0.0.1:443/healthz", "chat.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			url, serverName, err := healthcheckTarget(tt.listen, tt.domain, tt.useTLS)
			if err != nil {
				t.Fatalf("healthcheckTarget: %v", err)
			}
			if url != tt.wantURL || serverName != tt.wantServerName {
				t.Fatalf("got (%q, %q), want (%q, %q)", url, serverName, tt.wantURL, tt.wantServerName)
			}
		})
	}

	if _, _, err := healthcheckTarget("no-port", "", false); err == nil {
		t.Fatal("listen without port: want error")
	}
}
