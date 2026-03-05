// File: internal/httpclient/client.go
package httpclient

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"time"
)

type Options struct {
	Timeout  time.Duration
	Proxy    string
	Burp     bool
	Insecure bool
}

func New(opts Options) (*http.Client, error) {
	var proxyFunc func(*http.Request) (*url.URL, error)

	if opts.Burp {
		u, err := url.Parse("http://127.0.0.1:8080")
		if err != nil {
			return nil, err
		}
		proxyFunc = http.ProxyURL(u)
		opts.Insecure = true
	} else if opts.Proxy != "" {
		u, err := url.Parse(opts.Proxy)
		if err != nil {
			return nil, err
		}
		proxyFunc = http.ProxyURL(u)
	}

	transport := &http.Transport{
		Proxy: proxyFunc,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: opts.Timeout,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.Insecure, //nolint:gosec
		},
		DisableCompression: false,
	}

	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: transport,
	}

	return client, nil
}
