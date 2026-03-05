package wildcard

import (
        "math/rand"
        "net/http"
        "time"
)

// Profile stores wildcard detection info
type Profile struct {
        Status int
        MinLen int
        MaxLen int
}

// Detect performs wildcard detection on baseURL
func Detect(client *http.Client, baseURL string) (*Profile, error) {
        rand.Seed(time.Now().UnixNano())
        const samples = 3
        var status int
        minLen := int(^uint(0) >> 1)
        maxLen := 0

        for i := 0; i < samples; i++ {
                path := randomString(14)
                url := baseURL + "/" + path
                resp, err := client.Get(url)
                if err != nil {
                        return nil, err
                }
                length := int(resp.ContentLength)
                if i == 0 {
                        status = resp.StatusCode
                }
                resp.Body.Close()
                if resp.StatusCode != status {
                        return nil, nil
                }
                if length < minLen {
                        minLen = length
                }
                if length > maxLen {
                        maxLen = length
                }
        }

        if maxLen-minLen <= 20 {
                return &Profile{
                        Status: status,
                        MinLen: minLen,
                        MaxLen: maxLen,
                }, nil
        }
        return nil, nil
}

// randomString generates a random string of length n
func randomString(n int) string {
        const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
        b := make([]byte, n)
        for i := range b {
                b[i] = chars[rand.Intn(len(chars))]
        }
        return string(b)
}
