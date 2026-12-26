package version

import (
	"runtime/debug"
	"testing"
)

func TestResolveInfo(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		rawVersion string
		rawCommit  string
		rawDate    string
		buildInfo  *debug.BuildInfo
		buildOK    bool
		wantVer    string
		wantCommit string
		wantDate   string
	}{
		{
			name:       "explicit ldflags values",
			rawVersion: "v0.1.0",
			rawCommit:  "abc1234",
			rawDate:    "2026-12-26T00:00:00Z",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "ffffffffffff"},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			buildOK:    true,
			wantVer:    "v0.1.0",
			wantCommit: "abc1234",
			wantDate:   "2026-12-26T00:00:00Z",
		},
		{
			name:       "empty commit falls back to clean vcs revision",
			rawVersion: "",
			rawCommit:  "",
			rawDate:    "",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "1234567890abcdef"},
					{Key: "vcs.modified", Value: "false"},
				},
			},
			buildOK:    true,
			wantVer:    "dev",
			wantCommit: "1234567",
			wantDate:   "unknown",
		},
		{
			name:       "empty commit falls back to dirty vcs revision",
			rawVersion: "dev",
			rawCommit:  "",
			rawDate:    "unknown",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "abcdef0123456789"},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			buildOK:    true,
			wantVer:    "dev",
			wantCommit: "abcdef0-dirty",
			wantDate:   "unknown",
		},
		{
			name:       "short vcs revision preserved",
			rawVersion: "dev",
			rawCommit:  "",
			rawDate:    "unknown",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "abc12"},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			buildOK:    true,
			wantVer:    "dev",
			wantCommit: "abc12-dirty",
			wantDate:   "unknown",
		},
		{
			name:       "missing build info falls back to unknown",
			rawVersion: "dev",
			rawCommit:  "",
			rawDate:    "unknown",
			buildInfo:  nil,
			buildOK:    false,
			wantVer:    "dev",
			wantCommit: "unknown",
			wantDate:   "unknown",
		},
		{
			name:       "build info without vcs revision falls back to unknown",
			rawVersion: "dev",
			rawCommit:  "",
			rawDate:    "unknown",
			buildInfo: &debug.BuildInfo{
				Settings: []debug.BuildSetting{
					{Key: "vcs.modified", Value: "true"},
				},
			},
			buildOK:    true,
			wantVer:    "dev",
			wantCommit: "unknown",
			wantDate:   "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotVer, gotCommit, gotDate := resolveInfo(
				tt.rawVersion,
				tt.rawCommit,
				tt.rawDate,
				func() (*debug.BuildInfo, bool) { return tt.buildInfo, tt.buildOK },
			)
			if gotVer != tt.wantVer || gotCommit != tt.wantCommit || gotDate != tt.wantDate {
				t.Fatalf("got (%q, %q, %q), want (%q, %q, %q)", gotVer, gotCommit, gotDate, tt.wantVer, tt.wantCommit, tt.wantDate)
			}
		})
	}
}

func TestStringFormat(t *testing.T) {
	t.Parallel()

	v, c, d := Info()
	want := "wicket " + v + " (commit " + c + ", built " + d + ")"
	if got := String(); got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
