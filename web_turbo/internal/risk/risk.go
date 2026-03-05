package risk

import "strings"

func Score(path string) (string, string) {
	switch {
	case strings.Contains(path, ".git"):
		return "CRITICAL", "Source Code Leak"
	case strings.Contains(path, "admin"):
		return "HIGH", "Privilege Interface"
	case strings.Contains(path, "backup"):
		return "HIGH", "Sensitive Backup"
	case strings.HasSuffix(path, ".php"):
		return "MEDIUM", "Dynamic Page"
	default:
		return "LOW", "Informational"
	}
}
