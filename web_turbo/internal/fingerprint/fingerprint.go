// File: internal/fingerprint/fingerprint.go
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
)

type Fingerprint struct {
	Status int
	Length int64
	Hash   string
}

const maxBodySample = int64(4096)

func Compute(resp *http.Response) (Fingerprint, error) {
	fp := Fingerprint{Status: resp.StatusCode}

	var sampleLen int64
	if resp.ContentLength >= 0 {
		fp.Length = resp.ContentLength
		sampleLen = maxBodySample
	} else {
		limited := &limitedCounterReader{r: resp.Body, limit: maxBodySample}
		h := sha256.New()
		n, err := io.Copy(h, limited)
		if err != nil && err != io.EOF {
			return fp, err
		}
		fp.Length = n
		fp.Hash = hex.EncodeToString(h.Sum(nil))
		return fp, nil
	}

	limited := io.LimitReader(resp.Body, sampleLen)
	h := sha256.New()
	n, err := io.Copy(h, limited)
	if err != nil && err != io.EOF {
		return fp, err
	}
	if fp.Length == 0 {
		fp.Length = n
	}
	fp.Hash = hex.EncodeToString(h.Sum(nil))
	return fp, nil
}

type limitedCounterReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (l *limitedCounterReader) Read(p []byte) (int, error) {
	if l.read >= l.limit {
		return 0, io.EOF
	}
	if int64(len(p)) > l.limit-l.read {
		p = p[:l.limit-l.read]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	return n, err
}

func Key(fp Fingerprint) string {
	return fp.Hash
}
