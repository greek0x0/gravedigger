package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"
)

// Everything gravedigger pulls is a plain static file (no API endpoints), fetched with a
// conditional request so an unchanged file costs a single 304 and nothing more.

const userAgent = "gravedigger (offline exploit index)"

var httpClient = &http.Client{Timeout: 15 * time.Minute}

var retryStatus = map[int]bool{429: true, 500: true, 502: true, 503: true, 504: true}

// download fetches url into dest. status is "ok", "unchanged" or "missing".
func download(url, dest, etag string) (status, newEtag string, err error) {
	const tries = 5
	for attempt := 0; attempt < tries; attempt++ {
		var delay time.Duration
		req, rerr := http.NewRequest("GET", url, nil)
		if rerr != nil {
			return "", "", rerr
		}
		req.Header.Set("User-Agent", userAgent)
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		resp, derr := httpClient.Do(req)
		if derr != nil {
			// No route / DNS / reset: retry briefly, but do not make an offline run crawl.
			if attempt >= 2 {
				return "", "", derr
			}
			delay = time.Duration(attempt+1) * time.Second
		} else {
			switch {
			case resp.StatusCode == 304:
				resp.Body.Close()
				return "unchanged", etag, nil
			case resp.StatusCode == 404:
				resp.Body.Close()
				return "missing", "", nil
			case resp.StatusCode == 200:
				werr := saveBody(resp.Body, dest)
				resp.Body.Close()
				if werr == nil {
					tag := resp.Header.Get("ETag")
					if tag == "" {
						tag = resp.Header.Get("Last-Modified")
					}
					return "ok", tag, nil
				}
				if attempt >= 2 {
					return "", "", werr
				}
				delay = time.Duration(attempt+1) * time.Second
			default:
				resp.Body.Close()
				if !retryStatus[resp.StatusCode] || attempt == tries-1 {
					return "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
				}
				delay = time.Duration(1<<(attempt+1)) * time.Second
				if secs, perr := strconv.Atoi(resp.Header.Get("Retry-After")); perr == nil {
					delay = time.Duration(secs) * time.Second
				}
			}
		}
		if delay > time.Minute {
			delay = time.Minute
		}
		time.Sleep(delay)
	}
	return "", "", errors.New("download failed")
}

func saveBody(body io.Reader, dest string) error {
	tmp := dest + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, body)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}
