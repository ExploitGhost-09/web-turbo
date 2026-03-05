package main

import (
    "crypto/sha256"
    "flag"
    "fmt"
    "io/ioutil"
    "net/http"
    "net/url"
    "os"
    "sync"
    "time"
    "strings"

    "github.com/schollz/progressbar/v3"
    "web_turbo/ui/banner"
)

// Response details
type Response struct {
    StatusCode    int
    ContentLength int64
    Hash          string
    Risk          string
    Severity      string
    Action        string
}
var burp = flag.Bool("burp", false, "Send traffic via Burp Proxy")
var targetURL = flag.String("u", "", "Target URL")
var wordlist = flag.String("w", "", "Wordlist file")
// Baseline for wildcard detection
type Baseline struct {
    Hash string
}

// Do HTTP GET request
func doRequest(url string) Response {
    client := newHTTPClient(*burp)
resp, err := client.Get(url)

    if err != nil {
        return Response{StatusCode: 0, ContentLength: 0, Hash: "", Risk: "LOW", Severity: "Informational", Action: "Request Failed"}
    }
    defer resp.Body.Close()
    body, _ := ioutil.ReadAll(resp.Body)
    hash := fmt.Sprintf("%x", sha256.Sum256(body))
    return Response{
        StatusCode:    resp.StatusCode,
        ContentLength: int64(len(body)),
        Hash:          hash,
        Risk:          "LOW",
        Severity:      "Informational",
        Action:        "Manual Review Required",
    }
}

// Check for wildcard
func isWildcard(resp Response, baseline Baseline) bool {
    return resp.Hash == baseline.Hash
}

// Scan a single word
func scan(word, baseURL string, baseline Baseline, bar *progressbar.ProgressBar) {
    fullURL := baseURL + "/" + word
    resp := doRequest(fullURL)

    if isWildcard(resp, baseline) {
        bar.Add(1)
        return
    }

    // Print FOUND result with spacing
    fmt.Fprintf(os.Stderr, "\n\033[1;32m[+] FOUND :: %s\033[0m\n", fullURL)
    fmt.Fprintf(os.Stderr, " ├─ Status   : %d\n", resp.StatusCode)
    fmt.Fprintf(os.Stderr, " ├─ Length   : %d bytes\n", resp.ContentLength)
    fmt.Fprintf(os.Stderr, " ├─ Hash     : %s\n", resp.Hash)
    fmt.Fprintf(os.Stderr, " ├─ Risk     : %s\n", resp.Risk)
    fmt.Fprintf(os.Stderr, " ├─ Severity : %s\n", resp.Severity)
    fmt.Fprintf(os.Stderr, " └─ Action   : %s\n\n", resp.Action)

    bar.Add(1)
}

// Helper to split lines
func splitLines(s string) []string {
    lines := []string{}
    start := 0
    for i, c := range s {
        if c == '\n' || c == '\r' {
            lines = append(lines, s[start:i])
            start = i + 1
        }
    }
    if start < len(s) {
        lines = append(lines, s[start:])
    }
    return lines
}
//main 

func main() {
    if len(os.Args) < 2 {
        fmt.Println("Usage: ./web-turbo dir -u <url> -w <wordlist> [--burp]")
        return
    }

    switch os.Args[1] {

    case "dir":
        dirCmd := flag.NewFlagSet("dir", flag.ExitOnError)

        targetURL := dirCmd.String("u", "", "Target URL")
        wordlist := dirCmd.String("w", "", "Wordlist file")
        dirCmd.BoolVar(burp, "burp", false, "Send traffic via Burp Proxy")

        dirCmd.Parse(os.Args[2:])

        if *targetURL == "" || *wordlist == "" {
            fmt.Println("Usage: ./web-turbo dir -u <url> -w <wordlist> [--burp]")
            return
        }

        runDirScan(*targetURL, *wordlist)

    default:
        fmt.Println("Unknown command:", os.Args[1])
        fmt.Println("Usage: ./web-turbo dir -u <url> -w <wordlist> [--burp]")
case "fuzz":
    fuzzCmd := flag.NewFlagSet("fuzz", flag.ExitOnError)

    target := fuzzCmd.String("u", "", "Target URL with FUZZ keyword")
    payloads := fuzzCmd.String("w", "", "Payload wordlist")
    fuzzCmd.BoolVar(burp, "burp", false, "Send traffic via Burp Proxy")

    fuzzCmd.Parse(os.Args[2:])

    if *target == "" || *payloads == "" {
        fmt.Println("Usage: ./web-turbo fuzz -u <url_with_FUZZ> -w <wordlist> [--burp]")
        return
    }

    runFuzz(*target, *payloads)
    }

}

func runFuzz(urlTemplate, wordlistFile string) {
    banner.PrintBanner()

    data, err := ioutil.ReadFile(wordlistFile)
    if err != nil {
        fmt.Println("Error reading payloads:", err)
        return
    }

    payloads := []string{}
    for _, line := range splitLines(string(data)) {
        if line != "" {
            payloads = append(payloads, line)
        }
    }

    fmt.Println("\033[1;36m[*] Starting parameter fuzzing...\033[0m")

    total := len(payloads)
    bar := progressbar.NewOptions(
        total,
        progressbar.OptionSetWriter(os.Stderr),
        progressbar.OptionSetWidth(40),
        progressbar.OptionSetDescription("\033[1;36m[*] Fuzzing parameters...\033[0m"),
        progressbar.OptionShowCount(),
        progressbar.OptionShowIts(),
        progressbar.OptionSpinnerType(14),
        progressbar.OptionFullWidth(),
        progressbar.OptionEnableColorCodes(true),
    )

    var wg sync.WaitGroup
    for _, p := range payloads {
        wg.Add(1)
        go func(payload string) {
            defer wg.Done()

            fuzzURL := strings.Replace(urlTemplate, "FUZZ", payload, -1)
            resp := doRequest(fuzzURL)

            if resp.StatusCode == 0 {
                bar.Add(1)
                return
            }

            fmt.Fprintf(os.Stderr, "\n\033[1;32m[+] FOUND :: %s\033[0m\n", fuzzURL)
            fmt.Fprintf(os.Stderr, " ├─ Status   : %d\n", resp.StatusCode)
            fmt.Fprintf(os.Stderr, " ├─ Length   : %d bytes\n", resp.ContentLength)
            fmt.Fprintf(os.Stderr, " ├─ Hash     : %s\n", resp.Hash)
            fmt.Fprintf(os.Stderr, " ├─ Risk     : %s\n", resp.Risk)
            fmt.Fprintf(os.Stderr, " ├─ Severity : %s\n", resp.Severity)
            fmt.Fprintf(os.Stderr, " └─ Action   : %s\n\n", resp.Action)

            bar.Add(1)
        }(p)
    }

    wg.Wait()
    fmt.Println("\n\n\033[1;32m[✓] Parameter fuzzing completed!\033[0m")
}

    // Print ASCII banner
func runDirScan(baseURL, wordlistFile string) {
    banner.PrintBanner()

    words, err := ioutil.ReadFile(wordlistFile)
    if err != nil {
        fmt.Println("Error reading wordlist:", err)
        return
    }

    wordlist := []string{}
    for _, line := range splitLines(string(words)) {
        if line != "" {
            wordlist = append(wordlist, line)
        }
    }

    fmt.Println("\033[1;36m[*] Generating baseline (wildcard detection)...\033[0m")
    baselineResp := doRequest(baseURL + "/nonexistent12345")
    baseline := Baseline{Hash: baselineResp.Hash}

    total := len(wordlist)
    bar := progressbar.NewOptions(
        total,
        progressbar.OptionSetWriter(os.Stderr),
        progressbar.OptionSetWidth(40),
        progressbar.OptionSetDescription("\033[1;36m[*] Scanning directories...\033[0m"),
        progressbar.OptionShowCount(),
        progressbar.OptionShowIts(),
        progressbar.OptionSpinnerType(14),
        progressbar.OptionFullWidth(),
        progressbar.OptionEnableColorCodes(true),
    )

    fmt.Println()

    var wg sync.WaitGroup
    for _, word := range wordlist {
        wg.Add(1)
        go func(w string) {
            defer wg.Done()
            scan(w, baseURL, baseline, bar)
        }(word)
    }
    wg.Wait()

    fmt.Println("\n\n\033[1;32m[✓] Scan completed!\033[0m")
}

func newHTTPClient(useBurp bool) *http.Client {
    transport := &http.Transport{}

    if useBurp {
        proxyURL, err := url.Parse("http://127.0.0.1:8080")
        if err == nil {
            transport.Proxy = http.ProxyURL(proxyURL)
        }
    }

    return &http.Client{
        Transport: transport,
        Timeout:   10 * time.Second,
    }
}
