package main

// Minimal YAML reader — just enough for Clash/Mihomo subscriptions (the "proxies:" list):
// block mappings and sequences by indentation, flow maps {a: b} and lists [a, b], quoted scalars,
// comments. No anchors, tags or multi-line scalars (Clash proxy lists don't use them).

import (
	"fmt"
	"strings"
)

type yline struct {
	indent int
	text   string
}

func yamlParse(src string) (any, error) {
	var lines []yline
	for _, raw := range strings.Split(strings.ReplaceAll(src, "\r", ""), "\n") {
		t := stripYAMLComment(raw)
		if strings.TrimSpace(t) == "" || strings.TrimSpace(t) == "---" {
			continue
		}
		ind := len(t) - len(strings.TrimLeft(t, " "))
		lines = append(lines, yline{ind, strings.TrimSpace(t)})
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty yaml")
	}
	p := &yparser{lines: lines}
	return p.block(lines[0].indent)
}

func stripYAMLComment(s string) string {
	inS, inD := false, false
	for i, r := range s {
		switch {
		case r == '\'' && !inD:
			inS = !inS
		case r == '"' && !inS:
			inD = !inD
		case r == '#' && !inS && !inD && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return s[:i]
		}
	}
	return s
}

type yparser struct {
	lines []yline
	pos   int
	depth int
}

const maxYAMLDepth = 32

// block parses a mapping or a sequence whose items are at exactly `indent`.
func (p *yparser) block(indent int) (any, error) {
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	if p.depth++; p.depth > maxYAMLDepth {
		return nil, fmt.Errorf("yaml: too deeply nested")
	}
	defer func() { p.depth-- }()
	if strings.HasPrefix(p.lines[p.pos].text, "- ") || p.lines[p.pos].text == "-" {
		var seq []any
		for p.pos < len(p.lines) && p.lines[p.pos].indent == indent &&
			(strings.HasPrefix(p.lines[p.pos].text, "- ") || p.lines[p.pos].text == "-") {
			l := p.lines[p.pos]
			rest := strings.TrimSpace(strings.TrimPrefix(l.text, "-"))
			p.pos++
			switch {
			case rest == "":
				if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
					v, err := p.block(p.lines[p.pos].indent)
					if err != nil {
						return nil, err
					}
					seq = append(seq, v)
				} else {
					seq = append(seq, nil)
				}
			case isFlow(rest) || !looksLikeKey(rest):
				v, err := yamlScalarOrFlow(rest)
				if err != nil {
					return nil, err
				}
				seq = append(seq, v)
			default:
				// "- key: value" starts a mapping whose keys sit at indent+2 (the dash column + 2)
				itemIndent := l.indent + (len(l.text) - len(rest))
				p.pos--
				p.lines[p.pos] = yline{itemIndent, rest}
				v, err := p.mapping(itemIndent)
				if err != nil {
					return nil, err
				}
				seq = append(seq, v)
			}
		}
		return seq, nil
	}
	return p.mapping(indent)
}

func (p *yparser) mapping(indent int) (map[string]any, error) {
	m := map[string]any{}
	for p.pos < len(p.lines) && p.lines[p.pos].indent == indent {
		l := p.lines[p.pos]
		if strings.HasPrefix(l.text, "- ") {
			break
		}
		k, v, ok := splitKey(l.text)
		if !ok {
			return nil, fmt.Errorf("yaml: expected key on a line without a colon")
		}
		p.pos++
		if v == "" {
			if p.pos < len(p.lines) && (p.lines[p.pos].indent > indent ||
				(p.lines[p.pos].indent == indent && strings.HasPrefix(p.lines[p.pos].text, "- "))) {
				child, err := p.block(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				m[k] = child
			} else {
				m[k] = nil
			}
			continue
		}
		val, err := yamlScalarOrFlow(v)
		if err != nil {
			return nil, err
		}
		m[k] = val
	}
	return m, nil
}

func isFlow(s string) bool { return strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") }

func looksLikeKey(s string) bool { _, _, ok := splitKey(s); return ok }

// splitKey splits "key: value" (key may be quoted); ok=false if there is no key.
func splitKey(s string) (string, string, bool) {
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		end := strings.IndexByte(s[1:], q)
		if end < 0 {
			return "", "", false
		}
		key := s[1 : end+1]
		rest := strings.TrimSpace(s[end+2:])
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		return key, strings.TrimSpace(rest[1:]), true
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ':' && (i == len(s)-1 || s[i+1] == ' ') {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
		}
		if s[i] == '{' || s[i] == '[' || s[i] == '"' || s[i] == '\'' {
			return "", "", false
		}
	}
	return "", "", false
}

func yamlScalarOrFlow(s string) (any, error) {
	if isFlow(s) {
		fp := &flowParser{s: s}
		v, err := fp.value()
		if err != nil {
			return nil, err
		}
		return v, nil
	}
	return yamlScalar(s), nil
}

func yamlScalar(s string) any {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		inner := s[1 : len(s)-1]
		if s[0] == '"' {
			inner = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n", `\t`, "\t").Replace(inner)
		} else {
			inner = strings.ReplaceAll(inner, "''", "'")
		}
		return inner
	}
	switch strings.ToLower(s) {
	case "true", "yes":
		return true
	case "false", "no":
		return false
	case "null", "~", "":
		return nil
	}
	return s // numbers stay strings; callers convert
}

// flowParser reads {a: b, c: [d, e]} style values.
type flowParser struct {
	s     string
	i     int
	depth int
}

func (f *flowParser) ws() {
	for f.i < len(f.s) && (f.s[f.i] == ' ' || f.s[f.i] == '\t') {
		f.i++
	}
}

func (f *flowParser) value() (any, error) {
	f.ws()
	if f.i >= len(f.s) {
		return nil, nil
	}
	if f.depth++; f.depth > maxYAMLDepth {
		return nil, fmt.Errorf("yaml flow: too deeply nested")
	}
	defer func() { f.depth-- }()
	switch f.s[f.i] {
	case '{':
		f.i++
		m := map[string]any{}
		for {
			f.ws()
			if f.i < len(f.s) && f.s[f.i] == '}' {
				f.i++
				return m, nil
			}
			start := f.i
			k := f.token(":")
			if f.i >= len(f.s) || f.s[f.i] != ':' {
				return nil, fmt.Errorf("yaml flow: expected ':' at position %d", f.i)
			}
			f.i++
			v, err := f.value()
			if err != nil {
				return nil, err
			}
			ks, _ := yamlScalar(k).(string)
			if ks == "" {
				ks = fmt.Sprint(yamlScalar(k))
			}
			m[ks] = v
			f.ws()
			if f.i < len(f.s) && f.s[f.i] == ',' {
				f.i++
			}
			if f.i <= start {
				return nil, fmt.Errorf("yaml flow: no progress at position %d", f.i)
			}
			if f.i >= len(f.s) {
				return nil, fmt.Errorf("yaml flow: unterminated map")
			}
		}
	case '[':
		f.i++
		var l []any
		for {
			f.ws()
			if f.i < len(f.s) && f.s[f.i] == ']' {
				f.i++
				return l, nil
			}
			start := f.i
			v, err := f.value()
			if err != nil {
				return nil, err
			}
			l = append(l, v)
			f.ws()
			if f.i < len(f.s) && f.s[f.i] == ',' {
				f.i++
			}
			if f.i <= start || len(l) > 100000 {
				return nil, fmt.Errorf("yaml flow: bad list at position %d", f.i)
			}
			if f.i >= len(f.s) {
				return nil, fmt.Errorf("yaml flow: unterminated list")
			}
		}
	}
	return yamlScalar(f.token(",}]")), nil
}

// token reads a scalar up to one of the stop characters (quotes respected).
func (f *flowParser) token(stops string) string {
	f.ws()
	start := f.i
	if f.i < len(f.s) && (f.s[f.i] == '"' || f.s[f.i] == '\'') {
		q := f.s[f.i]
		f.i++
		for f.i < len(f.s) && f.s[f.i] != q {
			if f.s[f.i] == '\\' && q == '"' {
				f.i++
			}
			f.i++
		}
		f.i++
		return f.s[start:min(f.i, len(f.s))]
	}
	for f.i < len(f.s) {
		c := f.s[f.i]
		if strings.IndexByte(stops, c) >= 0 {
			// ':' ends a key only when followed by a space (URLs like http://x keep their colons)
			if c != ':' || f.i+1 >= len(f.s) || f.s[f.i+1] == ' ' {
				break
			}
		}
		f.i++
	}
	return strings.TrimSpace(f.s[start:f.i])
}
