package web_test

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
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

// The CSP has script-src 'self', so pages must not hold inline scripts.
func TestIndexHasNoInlineScript(t *testing.T) {
	src, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	checkNoInlineScript(t, "index.html", src)

	dist, err := fs.ReadFile(web.DistFS, "dist/index.html")
	if err != nil {
		t.Skip("dist/index.html not built")
	}
	checkNoInlineScript(t, "dist/index.html", dist)
}

func checkNoInlineScript(t *testing.T, name string, html []byte) {
	t.Helper()
	for _, tag := range regexp.MustCompile(`<script\b[^>]*>`).FindAll(html, -1) {
		if !strings.Contains(string(tag), " src=") {
			t.Fatalf("inline script in %s: %s", name, tag)
		}
	}
}
