package http

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// StartInstaller only listens on a Unix socket inside a private directory.
// The installer has to authorize the recipient before delivering the URL.
// Never forward this socket through an ingress or ordinary node listener.
func (s *Server) StartInstaller(path string) (func(), error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !filepath.IsAbs(path) || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 || s.FirstOwner == nil {
		return nil, errSetup
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, errSetup
	}
	if err = os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, errSetup
	}
	mux := http.NewServeMux()
	for _, op := range []string{"issue", "revoke", "resume"} {
		mux.HandleFunc("POST /"+op, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if r.ContentLength != 0 || r.URL.RawQuery != "" || r.Header.Get("Origin") != "" {
				http.Error(w, "invalid", 400)
				return
			}
			if op == "resume" {
				if err := s.resumeAsInstaller(r.Context()); err != nil {
					http.Error(w, "unavailable", 409)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			address, err := s.rotateInvitation(r.Context(), op == "revoke")
			if err != nil {
				http.Error(w, "unavailable", 409)
				return
			}
			if op == "revoke" {
				w.WriteHeader(204)
				return
			}
			writeJSON(w, 200, map[string]string{"invitation": address})
		})
	}
	srv := &http.Server{Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(listener) }()
	return func() { _ = srv.Close(); _ = listener.Close() }, nil
}

func (s *Server) resumeAsInstaller(ctx context.Context) error {
	ctx = identity.ContextWithSystemActor(ctx)
	release, err := s.Store.AcquireBootstrapGate(ctx)
	if err != nil {
		return err
	}
	defer release()
	st, err := s.ownership(ctx)
	if err != nil || st != "finishing" || s.resumeOwnerLocked(ctx) != nil {
		return errSetup
	}
	s.firstOwnerDone(ctx, nil)
	return nil
}
