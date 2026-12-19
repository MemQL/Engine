package http

import (
	"github.com/MemQL/Engine/component/identity"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmailDiscoveryFailClosed(t *testing.T) {
	s := Server{Cfg: identity.Config{CORSAllowedOrigins: []string{"https://example.org"}}}
	m := http.NewServeMux()
	s.Mount(m)
	for _, path := range []string{"methods", "request", "complete", "cancel", "generate", "redeem"} {
		req := httptest.NewRequest("POST", "https://identity.example.org/auth/email/"+path, strings.NewReader("{}"))
		req.Header.Set("Origin", "https://example.org")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		m.ServeHTTP(w, req)
		if path == "methods" {
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"email":false`) {
				t.Fatalf("discovery %d", w.Code)
			}
		} else if w.Code < 400 {
			t.Fatal("disabled endpoint accepted")
		}
	}
}
