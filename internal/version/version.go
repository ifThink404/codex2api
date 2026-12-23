package version

// Version is injected by release builds. Development builds keep "dev".
// Blue-green hosts inject a human label (YYYYMMDD-Vn) via BUILD_VERSION.
var Version = "dev"

// CommitSHA is the short git SHA injected at build time (optional).
// Kept separate from Version so the UI can show the date-V label while
// rollback tooling still has the commit identity.
var CommitSHA = ""

func Current() string {
	return Version
}

func Commit() string {
	return CommitSHA
}
