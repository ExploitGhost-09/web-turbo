package stats

import (
	"fmt"
	"sync"
	"time"
)

type Stats struct {
	Total int
	Done  int
	Found int
	Start time.Time
	mu    sync.Mutex
}

func New(total int) *Stats {
	return &Stats{
		Total: total,
		Start: time.Now(),
	}
}

func (s *Stats) IncDone() {
	s.mu.Lock()
	s.Done++
	s.mu.Unlock()
}

func (s *Stats) IncFound() {
	s.mu.Lock()
	s.Found++
	s.mu.Unlock()
}

func (s *Stats) Render() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Total == 0 {
		return
	}

	percent := float64(s.Done) / float64(s.Total)
	barWidth := 30
	filled := int(percent * float64(barWidth))

	bar := ""
	for i := 0; i < barWidth; i++ {
		if i < filled {
			bar += "█"
		} else {
			bar += "░"
		}
	}

	elapsed := time.Since(s.Start).Seconds()
	speed := float64(s.Done)
	if elapsed > 0 {
		speed = speed / elapsed
	}

	fmt.Printf(
		"\r%s\n[SCAN] %d/%d (%.0f%%)\nSpeed : %.1f req/s\nFound : %d\n\n",
		bar,
		s.Done,
		s.Total,
		percent*100,
		speed,
		s.Found,
	)
}
func (s *Stats) Snapshot() (total int, done int, found int, rps float64) {
        s.mu.Lock()
        defer s.mu.Unlock()

        elapsed := time.Since(s.Start).Seconds()
        if elapsed > 0 {
                rps = float64(s.Done) / elapsed
        }

        return s.Total, s.Done, s.Found, rps
}
