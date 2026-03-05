package output

const (
	Reset  = "\033[0m"
	Red    = "\033[31m"
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Cyan   = "\033[36m"
	Bold   = "\033[1m"
)

func ColorByRisk(risk string) string {
	switch risk {
	case "HIGH":
		return Red
	case "MEDIUM":
		return Yellow
	case "LOW":
		return Cyan
	default:
		return Reset
	}
}
