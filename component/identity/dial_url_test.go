package identity

import (
	"strings"
	"testing"
)

// TestTheDiscoveryDocumentPublishesABareDialAddress: memql#3399's published
// form, a bare `host[:port]`, holds for every spelling an operator may write.
// The emission contract test covers this from the fixture; this states it as a
// direct property of the normalizer.
func TestTheDiscoveryDocumentPublishesABareDialAddress(t *testing.T) {
	inputs := []string{
		"", "://", "api.local.example.com:443", "https://bff.local.example.com",
		"https://api.example.com:8443", "http://localhost:50050",
		"https://api.example.com/", "api.example.com", "localhost",
		"grpc://api.example.com:443", "user@api.example.com",
		"[::1]:443", "::1", "https://[::1]:8443",
	}
	for _, in := range inputs {
		got := normalizeDialEndpoint(in)
		if strings.Contains(got, "://") {
			t.Errorf("normalizeDialEndpoint(%q) = %q -- the discovery document publishes a bare dial address", in, got)
		}
	}
}
