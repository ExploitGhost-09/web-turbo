package engine

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"web_turbo/internal/stats"
	"web_turbo/internal/wildcard"
)

type DirOptions struct {
	URL      string
	Wordlist string
	Threads  int
	Timeout  time.Duration
}

type Result struct {
	URL      string
	Status   int
	Length   int
	Hash     string
	Risk     string
	Severity string
	Action   string
}

type job struct {
	Method string
	URL    string
	Body   string
}

func RunDirScan(
	ctx context.Context,
	opts DirOptions,
	results chan<- Result,
	st *stats.Stats,
) error {

	file, err := os.Open(opts.Wordlist)
	if err != nil {
		return err
	}
	defer file.Close()

	wildProfile, _ := wildcard.Detect(opts.URL)
	client := &http.Client{Timeout: opts.Timeout}

	jobs := make(chan job)
	var wg sync.WaitGroup

	// workers
	for i := 0; i < opts.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			for j := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}

				var req *http.Request
				var err error

				if j.Method == http.MethodPost {
					req, err = http.NewRequestWithContext(
						ctx,
						j.Method,
						j.URL,
						strings.NewReader(j.Body),
					)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				} else {
					req, err = http.NewRequestWithContext(ctx, j.Method, j.URL, nil)
				}

				if err != nil {
					st.IncDone()
					continue
				}

				resp, err := client.Do(req)
				if err != nil {
					st.IncDone()
					continue
				}

				length := 0
				h := sha256.New()
				buf := make([]byte, 4096)

				for {
					n, err := resp.Body.Read(buf)
					if n > 0 {
						length += n
						h.Write(buf[:n])
					}
					if err != nil {
						break
					}
				}
				resp.Body.Close()

				status := resp.StatusCode
				bodyHash := fmt.Sprintf("%x", h.Sum(nil))

				risk := "LOW"
				severity := "Informational"
				action := "Manual Review Required"

				if strings.Contains(j.URL, "admin") {
					risk = "HIGH"
					severity = "High"
					action = "Immediate Investigation"
				} else if strings.Contains(j.URL, "login") {
					risk = "MEDIUM"
					severity = "Medium"
				}

				res := Result{
					URL:      j.URL,
					Status:   status,
					Length:   length,
					Hash:     bodyHash,
					Risk:     risk,
					Severity: severity,
					Action:   action,
				}

				// Wildcard filter
				if wildProfile != nil {
					if res.Status == wildProfile.Status &&
						res.Length >= wildProfile.MinLen &&
						res.Length <= wildProfile.MaxLen {
						st.IncDone()
						continue
					}
				}

				st.IncDone()
				st.IncFound()
				results <- res
			}
		}()
	}

	// producer
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		word := strings.TrimSpace(scanner.Text())
		if word == "" {
			continue
		}

		base := strings.TrimRight(opts.URL, "/")

		// directory fuzz
		jobs <- job{
			Method: http.MethodGet,
			URL:    base + "/" + word,
		}

		// GET parameter fuzzing
		jobs <- job{
			Method: http.MethodGet,
			URL:    base + "/?" + word + "=FUZZ",
		}

		jobs <- job{
			Method: http.MethodGet,
			URL:    base + "/?id=" + word,
		}

		// POST fuzzing
		jobs <- job{
			Method: http.MethodPost,
			URL:    base + "/",
			Body:   word + "=FUZZ",
		}
	}

	close(jobs)
	wg.Wait()
	return nil
}

func PrintResults(
	ctx context.Context,
	results <-chan Result,
) {
	for {
		select {
		case <-ctx.Done():
			return
		case res, ok := <-results:
			if !ok {
				return
			}

			fmt.Print("\r\033[K")
			fmt.Printf(
				`[+] FOUND :: %s
 ├─ Status   : %d
 ├─ Length   : %d bytes
 ├─ Hash     : %s
 ├─ Risk     : %s
 ├─ Severity : %s
 └─ Action   : %s

`,
				res.URL,
				res.Status,
				res.Length,
				res.Hash,
				res.Risk,
				res.Severity,
				res.Action,
			)
		}
	}
}
