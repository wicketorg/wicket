package version

import (
	"cmp"
	"fmt"
	"runtime/debug"
)

var (
	Version = "dev"
	Commit  = ""
	Date    = "unknown"
)

const shortCommitLen = 7

// Info returns the resolved version, commit, and build date.
// When Commit is empty, Info falls back to runtime/debug.ReadBuildInfo() VCS metadata.
func Info() (version, commit, date string) {
	return resolveInfo(Version, Commit, Date, debug.ReadBuildInfo)
}

// String formats version metadata for CLI output.
func String() string {
	v, c, d := Info()
	return fmt.Sprintf("wicket %s (commit %s, built %s)", v, c, d)
}

func resolveInfo(
	rawVersion, rawCommit, rawDate string,
	readBuildInfo func() (*debug.BuildInfo, bool),
) (version, commit, date string) {
	version = cmp.Or(rawVersion, "dev")
	date = cmp.Or(rawDate, "unknown")
	commit = rawCommit
	if commit == "" {
		commit = commitFromBuildInfo(readBuildInfo)
	}
	return version, commit, date
}

func commitFromBuildInfo(readBuildInfo func() (*debug.BuildInfo, bool)) string {
	if readBuildInfo == nil {
		return "unknown"
	}
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return "unknown"
	}
	var rev string
	var modified bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if rev == "" {
		return "unknown"
	}
	if len(rev) > shortCommitLen {
		rev = rev[:shortCommitLen]
	}
	if modified {
		return rev + "-dirty"
	}
	return rev
}
