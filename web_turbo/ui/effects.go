package ui

import (
	"fmt"
	"time"

	"web_turbo/internal/stats"
)

func LiveProgress(st *stats.Stats, done <-chan struct{}) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			fmt.Print("\n")
			return
		case <-ticker.C:
			total, doneCount, found, rps := st.Snapshot()

			if total == 0 {
				continue
			}

			percent := float64(doneCount) / float64(total)
			barWidth := 25
			filled := int(percent * float64(barWidth))

			bar := ""
			for i := 0; i < barWidth; i++ {
				if i < filled {
					bar += "█"
				} else {
					bar += "░"
				}
			}

			fmt.Printf(
				"\r[%s] %3.0f%% | Requests: %d | Hits: %d | RPS: %.1f",
				bar,
				percent*100,
				doneCount,
				found,
				rps,
			)
		}
	}
}
