package virtualpatch

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Corpus is the normal-traffic replay set the shadow gate runs against. Its
// quality decides the quality of the gate: a corpus that does not cover the
// application's real traffic cannot prove a rule is safe.
type Corpus struct {
	Requests []Request
	Source   string
}

// LoadCorpus reads a corpus from disk, dispatching on the file extension:
// .har is read as HAR 1.2, anything else as JSONL (one Request per line).
func LoadCorpus(path string) (*Corpus, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var c *Corpus
	if strings.EqualFold(filepath.Ext(path), ".har") {
		c, err = LoadCorpusHAR(f)
	} else {
		c, err = LoadCorpusJSONL(f)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Source = path
	return c, nil
}

// LoadCorpusJSONL reads one Request per line. A malformed line fails the whole
// load: a silently truncated corpus would let a false-positive rule through.
func LoadCorpusJSONL(r io.Reader) (*Corpus, error) {
	c := &Corpus{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
	line := 0
	for sc.Scan() {
		line++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		var req Request
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		c.Requests = append(c.Requests, req)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadCorpusHAR reads the request side of a HAR 1.2 document. Response data is
// ignored: the gate only needs to know whether a normal request would be
// blocked.
func LoadCorpusHAR(r io.Reader) (*Corpus, error) {
	var doc struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method  string `json:"method"`
					URL     string `json:"url"`
					Headers []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"headers"`
					PostData struct {
						Text string `json:"text"`
					} `json:"postData"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("har: %w", err)
	}
	c := &Corpus{}
	for _, e := range doc.Log.Entries {
		req := Request{
			Method: e.Request.Method,
			URL:    e.Request.URL,
			Body:   e.Request.PostData.Text,
		}
		if len(e.Request.Headers) > 0 {
			req.Headers = make(map[string]string, len(e.Request.Headers))
			for _, h := range e.Request.Headers {
				req.Headers[h.Name] = h.Value
			}
		}
		c.Requests = append(c.Requests, req)
	}
	return c, nil
}
