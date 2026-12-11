package virtualpatch

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
)

// Matches reports whether every condition of the rule holds for the request.
// An invalid condition is an error, never a silent miss: a rule that cannot be
// evaluated must not be treated as "did not match".
func (r Rule) Matches(req Request) (bool, error) {
	if err := r.Validate(); err != nil {
		return false, err
	}
	for i, c := range r.Conditions {
		ok, err := matchCondition(c, req)
		if err != nil {
			return false, fmt.Errorf("conditions[%d]: %w", i, err)
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

func matchCondition(c Condition, req Request) (bool, error) {
	values, present := fieldValues(req, c.Field)
	if c.Op == OpExists {
		return present, nil
	}
	if !present {
		return false, nil
	}
	var re *regexp.Regexp
	if c.Op == OpRegex {
		compiled, err := compileRegex(c.Value, c.CaseSensitive)
		if err != nil {
			return false, err
		}
		re = compiled
	}
	for _, v := range values {
		v = applyTransforms(v, c.Transforms)
		if compare(c, v, re) {
			return true, nil
		}
	}
	return false, nil
}

func applyTransforms(v string, transforms []string) string {
	for _, tr := range transforms {
		switch tr {
		case TransformURLDecode:
			if decoded, err := url.QueryUnescape(v); err == nil {
				v = decoded
			} else if decoded, err := url.PathUnescape(v); err == nil {
				v = decoded
			}
		case TransformNormalizePath:
			v = normalizePath(v)
		}
	}
	return v
}

// normalizePath cleans duplicate slashes and dot-segments (e.g. /a//./b -> /a/b)
// while preserving a trailing slash when present.
func normalizePath(p string) string {
	if p == "" {
		return ""
	}
	hadTrailing := len(p) > 1 && strings.HasSuffix(p, "/")
	cleaned := path.Clean(p)
	if hadTrailing && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned
}

func compare(c Condition, value string, re *regexp.Regexp) bool {
	want := c.Value
	got := value
	if !c.CaseSensitive {
		want = strings.ToLower(want)
		got = strings.ToLower(got)
	}
	switch c.Op {
	case OpEquals:
		return got == want
	case OpPrefix:
		return strings.HasPrefix(got, want)
	case OpSuffix:
		return strings.HasSuffix(got, want)
	case OpContains:
		return strings.Contains(got, want)
	case OpRegex:
		return re.MatchString(value)
	}
	return false
}

// fieldValues returns the candidate strings for a field and whether the field
// is present at all. Presence drives OpExists and short-circuits every other
// operator: an absent argument never matches a value comparison.
func fieldValues(req Request, field string) ([]string, bool) {
	switch field {
	case FieldMethod:
		v := strings.TrimSpace(req.Method)
		return []string{v}, v != ""
	case FieldPath:
		p := req.Path()
		return []string{p}, p != ""
	case FieldQuery:
		q := req.Query()
		return []string{q}, q != ""
	case FieldURI:
		u := req.Path()
		if q := req.Query(); q != "" {
			u += "?" + q
		}
		return []string{u}, u != ""
	case FieldBody:
		return []string{req.Body}, req.Body != ""
	}
	if name, ok := strings.CutPrefix(field, ArgPrefix); ok {
		return argValues(req, name)
	}
	if name, ok := strings.CutPrefix(field, HeaderPrefix); ok {
		return headerValues(req, name)
	}
	if name, ok := strings.CutPrefix(field, CookiePrefix); ok {
		return cookieValues(req, name)
	}
	return nil, false
}

// argValues collects the values an argument carries in the query string, in a
// urlencoded body, in a multipart/form-data body, or in a JSON body (supporting
// both top-level keys and dotted nested paths such as "variables.input").
func argValues(req Request, name string) ([]string, bool) {
	var out []string
	found := false
	if q := req.Query(); q != "" {
		if vals, err := url.ParseQuery(q); err == nil {
			if vs, ok := vals[name]; ok {
				found = true
				out = append(out, vs...)
			}
		}
	}
	if req.Body == "" {
		return out, found
	}
	ct := strings.ToLower(req.Header("Content-Type"))
	switch {
	case strings.Contains(ct, "application/x-www-form-urlencoded"):
		if vals, err := url.ParseQuery(req.Body); err == nil {
			if vs, ok := vals[name]; ok {
				found = true
				out = append(out, vs...)
			}
		}
	case strings.Contains(ct, "multipart/form-data"):
		if fields, ok := parseMultipartFields(req.Header("Content-Type"), req.Body); ok {
			if vs, exists := fields[name]; exists {
				found = true
				out = append(out, vs...)
			}
		}
	case strings.Contains(ct, "json"):
		var obj map[string]any
		if json.Unmarshal([]byte(req.Body), &obj) == nil {
			if v, ok := lookupJSONPath(obj, name); ok {
				found = true
				out = append(out, jsonScalars(v)...)
			}
		}
	}
	return out, found
}

func lookupJSONPath(obj map[string]any, dotted string) (any, bool) {
	if v, ok := obj[dotted]; ok {
		return v, true
	}
	if !strings.Contains(dotted, ".") {
		return nil, false
	}
	var cur any = obj
	for _, seg := range strings.Split(dotted, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func parseMultipartFields(contentType, body string) (map[string][]string, bool) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "multipart/form-data") {
		return nil, false
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, false
	}
	mr := multipart.NewReader(strings.NewReader(body), boundary)
	fields := make(map[string][]string)
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		name := p.FormName()
		if name != "" {
			data, _ := io.ReadAll(io.LimitReader(p, 64<<10))
			fields[name] = append(fields[name], string(data))
		}
		_ = p.Close()
	}
	return fields, len(fields) > 0
}

func jsonScalars(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case float64, bool:
		return []string{fmt.Sprint(t)}
	case []any:
		var out []string
		for _, item := range t {
			out = append(out, jsonScalars(item)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, item := range t {
			out = append(out, jsonScalars(item)...)
		}
		return out
	}
	return nil
}

func headerValues(req Request, name string) ([]string, bool) {
	var out []string
	found := false
	lower := strings.ToLower(name)
	if req.HeaderValues != nil {
		for k, vs := range req.HeaderValues {
			if strings.ToLower(k) == lower && len(vs) > 0 {
				found = true
				out = append(out, vs...)
			}
		}
		if found {
			return out, true
		}
	}
	if req.Headers == nil {
		return nil, false
	}
	for k, v := range req.Headers {
		if strings.ToLower(k) == lower {
			found = true
			out = append(out, v)
		}
	}
	return out, found
}

func cookieValues(req Request, name string) ([]string, bool) {
	rawHeaders, ok := headerValues(req, "Cookie")
	if !ok {
		return nil, false
	}
	var out []string
	found := false
	for _, hdr := range rawHeaders {
		for _, part := range strings.Split(hdr, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, hasEq := strings.Cut(part, "=")
			if !hasEq {
				continue
			}
			if strings.TrimSpace(k) == name {
				found = true
				out = append(out, strings.TrimSpace(v))
			}
		}
	}
	return out, found
}

var regexCache sync.Map // cacheKey -> *regexp.Regexp or error

func compileRegex(pattern string, caseSensitive bool) (*regexp.Regexp, error) {
	effective := pattern
	if !caseSensitive {
		effective = "(?i)" + pattern
	}
	if cached, ok := regexCache.Load(effective); ok {
		switch t := cached.(type) {
		case *regexp.Regexp:
			return t, nil
		case error:
			return nil, t
		}
	}
	re, err := regexp.Compile(effective)
	if err != nil {
		regexCache.Store(effective, err)
		return nil, err
	}
	regexCache.Store(effective, re)
	return re, nil
}
