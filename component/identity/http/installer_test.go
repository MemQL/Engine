package http

import (
	"os"
	"testing"
)

func TestInstallerRefusesPublicSocketDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	s := &Server{FirstOwner: &FirstOwner{Origin: "https://os.test"}}
	stop, err := s.StartInstaller(dir + "/claim.sock")
	if err == nil {
		stop()
		t.Fatal("accepted a shared installer directory")
	}
}
