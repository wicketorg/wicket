package web_test

import (
	"io/fs"
	"testing"

	"github.com/wicketchat/wicket/web"
)

func TestDistFSEmbedded(t *testing.T) {
	entries, err := fs.ReadDir(web.DistFS, "dist")
	if err != nil {
		t.Fatalf("read embedded dist dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected embedded dist directory to be non-empty")
	}
}
