package core

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ApplyJQLite evaluates a lightweight, pure-Go subset of jq commonly used
// in Surge/Stash [Body Rewrite] http-response-jq rules without CGO or external
// binaries. Supported idioms:
//   - Pipe chaining: expr1 | expr2
//   - Array filtering: .path |= map(select(<cond>))  (and . |= map(select(...)))
//   - Deletion: del(.a, .b.c) and delpaths([["a"], ["b", "c"]])
//   - Conditions: ==, !=, and, or, not, contains("..."), test("..."), has("..."),
//     parentheses (...), and truthy field checks (.flag, .flag | not).
//
// On invalid JSON or unsupported syntax, it returns (body, false, err) so callers
// can log and pass the original HTTP response through untouched.
func ApplyJQLite(body []byte, expr string) ([]byte, bool, error) {
	if len(body) == 0 {
		return body, false, nil
	}
	if len(body) > mitmMaxBufferedBody {
		return body, false, fmt.Errorf("jq: body %d exceeds cap %d", len(body), mitmMaxBufferedBody)
	}
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return body, false, nil
	}
	if !json.Valid(body) {
		return body, false, fmt.Errorf("jq: invalid json")
	}
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		return body, false, fmt.Errorf("jq: unmarshal: %w", err)
	}

	stages := splitTopLevelPipe(expr)
	changed := false
	for _, stage := range stages {
		stage = strings.TrimSpace(stage)
		if stage == "" {
			continue
		}
		c, err := evalJQStage(&root, stage)
		if err != nil {
			return body, false, err
		}
		if c {
			changed = true
		}
	}
	if !changed {
		return body, false, nil
	}
	out, err := json.Marshal(root)
	if err != nil {
		return body, false, fmt.Errorf("jq: marshal: %w", err)
	}
	return out, true, nil
}

func evalJQStage(root *any, stage string) (bool, error) {
	// delpaths([["a"], ["b", "c"]])
	if strings.HasPrefix(stage, "delpaths(") && strings.HasSuffix(stage, ")") {
		inner := strings.TrimSpace(stage[len("delpaths(") : len(stage)-1])
		var paths [][]any
		if err := json.Unmarshal([]byte(inner), &paths); err != nil {
			return false, fmt.Errorf("jq: delpaths syntax: %w", err)
		}
		changed := false
		for _, p := range paths {
			if len(p) == 0 {
				continue
			}
			keys := make([]string, 0, len(p))
			ok := true
			for _, seg := range p {
				s, isStr := seg.(string)
				if !isStr {
					ok = false
					break
				}
				keys = append(keys, s)
			}
			if ok && deletePath(*root, keys) {
				changed = true
			}
		}
		return changed, nil
	}

	// del(.a, .b.c)
	if strings.HasPrefix(stage, "del(") && strings.HasSuffix(stage, ")") {
		inner := strings.TrimSpace(stage[len("del(") : len(stage)-1])
		args := splitTopLevelComma(inner)
		changed := false
		for _, arg := range args {
			arg = strings.TrimSpace(arg)
			if !strings.HasPrefix(arg, ".") {
				return false, fmt.Errorf("jq: del expects path, got %q", arg)
			}
			segs := parseDotPath(arg)
			if len(segs) == 0 {
				return false, fmt.Errorf("jq: del empty path %q", arg)
			}
			if deletePath(*root, segs) {
				changed = true
			}
		}
		return changed, nil
	}

	// .path |= map(select(<cond>))
	if idx := strings.Index(stage, "|="); idx >= 0 {
		lhs := strings.TrimSpace(stage[:idx])
		rhs := strings.TrimSpace(stage[idx+2:])
		if !strings.HasPrefix(lhs, ".") {
			return false, fmt.Errorf("jq: unsupported lhs %q", lhs)
		}
		if !strings.HasPrefix(rhs, "map(") || !strings.HasSuffix(rhs, ")") {
			return false, fmt.Errorf("jq: unsupported rhs %q", rhs)
		}
		mapBody := strings.TrimSpace(rhs[len("map(") : len(rhs)-1])
		if !strings.HasPrefix(mapBody, "select(") || !strings.HasSuffix(mapBody, ")") {
			return false, fmt.Errorf("jq: unsupported map body %q", mapBody)
		}
		condStr := strings.TrimSpace(mapBody[len("select(") : len(mapBody)-1])
		cond, err := parseJQCond(condStr)
		if err != nil {
			return false, err
		}
		segs := parseDotPath(lhs)
		return applyMapSelect(root, segs, cond)
	}

	return false, fmt.Errorf("jq: unsupported expression %q", stage)
}

func parseDotPath(p string) []string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, ".")
	if p == "" {
		return nil
	}
	parts := strings.Split(p, ".")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		part = strings.TrimSuffix(part, "?")
		part = strings.Trim(part, `"`)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func deletePath(node any, segs []string) bool {
	if node == nil || len(segs) == 0 {
		return false
	}
	m, ok := node.(map[string]any)
	if !ok {
		return false
	}
	if len(segs) == 1 {
		if _, exists := m[segs[0]]; exists {
			delete(m, segs[0])
			return true
		}
		return false
	}
	next, exists := m[segs[0]]
	if !exists {
		return false
	}
	return deletePath(next, segs[1:])
}

func applyMapSelect(root *any, segs []string, cond jqExpr) (bool, error) {
	if len(segs) == 0 {
		arr, ok := (*root).([]any)
		if !ok {
			return false, nil
		}
		filtered, changed := filterJQArray(arr, cond)
		if changed {
			*root = filtered
		}
		return changed, nil
	}
	cur := *root
	for i := 0; i < len(segs)-1; i++ {
		m, ok := cur.(map[string]any)
		if !ok {
			return false, nil
		}
		next, exists := m[segs[i]]
		if !exists {
			return false, nil
		}
		cur = next
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return false, nil
	}
	last := segs[len(segs)-1]
	raw, exists := m[last]
	if !exists {
		return false, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return false, nil
	}
	filtered, changed := filterJQArray(arr, cond)
	if changed {
		m[last] = filtered
	}
	return changed, nil
}

func filterJQArray(arr []any, cond jqExpr) ([]any, bool) {
	out := make([]any, 0, len(arr))
	changed := false
	for _, item := range arr {
		if jqTruthy(cond(item)) {
			out = append(out, item)
		} else {
			changed = true
		}
	}
	return out, changed
}

// --- Condition parser & evaluator ---

type jqExpr func(item any) any

type jqTokKind int

const (
	jqTokEOF jqTokKind = iota
	jqTokLParen
	jqTokRParen
	jqTokComma
	jqTokPipe
	jqTokEq
	jqTokNeq
	jqTokIdent
	jqTokPath
	jqTokString
	jqTokNumber
)

type jqTok struct {
	kind jqTokKind
	val  string
}

func tokenizeJQCond(s string) ([]jqTok, error) {
	var toks []jqTok
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		switch c {
		case '(':
			toks = append(toks, jqTok{jqTokLParen, "("})
			i++
		case ')':
			toks = append(toks, jqTok{jqTokRParen, ")"})
			i++
		case ',':
			toks = append(toks, jqTok{jqTokComma, ","})
			i++
		case '|':
			toks = append(toks, jqTok{jqTokPipe, "|"})
			i++
		case '=':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, jqTok{jqTokEq, "=="})
				i += 2
			} else {
				return nil, fmt.Errorf("jq: unexpected '='")
			}
		case '!':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, jqTok{jqTokNeq, "!="})
				i += 2
			} else {
				return nil, fmt.Errorf("jq: unexpected '!'")
			}
		case '"', '\'':
			quote := c
			i++
			var sb strings.Builder
			closed := false
			for i < len(s) {
				ch := s[i]
				if ch == '\\' && i+1 < len(s) {
					next := s[i+1]
					switch next {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					case '\\', '"', '\'':
						sb.WriteByte(next)
					default:
						sb.WriteByte('\\')
						sb.WriteByte(next)
					}
					i += 2
					continue
				}
				if ch == quote {
					i++
					closed = true
					break
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("jq: unterminated string")
			}
			toks = append(toks, jqTok{jqTokString, sb.String()})
		case '.':
			start := i
			i++
			for i < len(s) && (isJQIdentChar(s[i]) || s[i] == '.' || s[i] == '?') {
				i++
			}
			toks = append(toks, jqTok{jqTokPath, s[start:i]})
		default:
			if (c >= '0' && c <= '9') || (c == '-' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9') {
				start := i
				i++
				for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
					i++
				}
				toks = append(toks, jqTok{jqTokNumber, s[start:i]})
			} else if isJQIdentStart(c) {
				start := i
				i++
				for i < len(s) && isJQIdentChar(s[i]) {
					i++
				}
				toks = append(toks, jqTok{jqTokIdent, s[start:i]})
			} else {
				return nil, fmt.Errorf("jq: unexpected character %q", c)
			}
		}
	}
	toks = append(toks, jqTok{jqTokEOF, ""})
	return toks, nil
}

func isJQIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isJQIdentChar(c byte) bool {
	return isJQIdentStart(c) || (c >= '0' && c <= '9')
}

type jqParser struct {
	toks []jqTok
	pos  int
}

func parseJQCond(s string) (jqExpr, error) {
	toks, err := tokenizeJQCond(s)
	if err != nil {
		return nil, err
	}
	p := &jqParser{toks: toks}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != jqTokEOF {
		return nil, fmt.Errorf("jq: unexpected token %q", p.cur().val)
	}
	return expr, nil
}

func (p *jqParser) cur() jqTok {
	if p.pos >= len(p.toks) {
		return jqTok{jqTokEOF, ""}
	}
	return p.toks[p.pos]
}

func (p *jqParser) next() jqTok {
	t := p.cur()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *jqParser) parseOr() (jqExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == jqTokIdent && p.cur().val == "or" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(item any) any { return jqTruthy(l(item)) || jqTruthy(r(item)) }
	}
	return left, nil
}

func (p *jqParser) parseAnd() (jqExpr, error) {
	left, err := p.parsePipe()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == jqTokIdent && p.cur().val == "and" {
		p.next()
		right, err := p.parsePipe()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(item any) any { return jqTruthy(l(item)) && jqTruthy(r(item)) }
	}
	return left, nil
}

// Supports .field | contains("..."), .field | test("..."), .field | not
func (p *jqParser) parsePipe() (jqExpr, error) {
	left, err := p.parseCmp()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == jqTokPipe {
		p.next()
		tok := p.cur()
		if tok.kind != jqTokIdent {
			return nil, fmt.Errorf("jq: expected filter after '|', got %q", tok.val)
		}
		switch tok.val {
		case "not":
			p.next()
			l := left
			left = func(item any) any { return !jqTruthy(l(item)) }
		case "contains", "test", "has":
			fn, err := p.parseCallWithInput(left)
			if err != nil {
				return nil, err
			}
			left = fn
		default:
			return nil, fmt.Errorf("jq: unsupported pipe filter %q", tok.val)
		}
	}
	return left, nil
}

func (p *jqParser) parseCmp() (jqExpr, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	if p.cur().kind == jqTokEq || p.cur().kind == jqTokNeq {
		op := p.next().kind
		right, err := p.parsePrimary()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		if op == jqTokEq {
			return func(item any) any { return jqEqual(l(item), r(item)) }, nil
		}
		return func(item any) any { return !jqEqual(l(item), r(item)) }, nil
	}
	return left, nil
}

func (p *jqParser) parsePrimary() (jqExpr, error) {
	t := p.cur()
	switch t.kind {
	case jqTokLParen:
		p.next()
		e, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.cur().kind != jqTokRParen {
			return nil, fmt.Errorf("jq: missing ')'")
		}
		p.next()
		return e, nil
	case jqTokPath:
		p.next()
		segs := parseDotPath(t.val)
		return func(item any) any { return jqGetPath(item, segs) }, nil
	case jqTokString:
		p.next()
		s := t.val
		return func(any) any { return s }, nil
	case jqTokNumber:
		p.next()
		n, err := strconv.ParseFloat(t.val, 64)
		if err != nil {
			return nil, err
		}
		return func(any) any { return n }, nil
	case jqTokIdent:
		switch t.val {
		case "true":
			p.next()
			return func(any) any { return true }, nil
		case "false":
			p.next()
			return func(any) any { return false }, nil
		case "null":
			p.next()
			return func(any) any { return nil }, nil
		case "not":
			p.next()
			return func(item any) any { return !jqTruthy(item) }, nil
		case "contains", "test", "has":
			return p.parseCallWithInput(func(item any) any { return item })
		default:
			return nil, fmt.Errorf("jq: unsupported identifier %q", t.val)
		}
	default:
		return nil, fmt.Errorf("jq: unexpected token %q", t.val)
	}
}

func (p *jqParser) parseCallWithInput(input jqExpr) (jqExpr, error) {
	name := p.next().val
	if p.cur().kind != jqTokLParen {
		return nil, fmt.Errorf("jq: expected '(' after %s", name)
	}
	p.next()
	arg, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != jqTokRParen {
		return nil, fmt.Errorf("jq: expected ')' after %s argument", name)
	}
	p.next()

	switch name {
	case "has":
		return func(item any) any {
			m, ok := input(item).(map[string]any)
			if !ok {
				return false
			}
			key, ok := arg(item).(string)
			if !ok {
				return false
			}
			_, exists := m[key]
			return exists
		}, nil
	case "contains":
		return func(item any) any {
			hay := input(item)
			needle := arg(item)
			if hs, ok := hay.(string); ok {
				if ns, ok := needle.(string); ok {
					return strings.Contains(hs, ns)
				}
			}
			if ha, ok := hay.([]any); ok {
				for _, el := range ha {
					if jqEqual(el, needle) {
						return true
					}
				}
			}
			return false
		}, nil
	case "test":
		return func(item any) any {
			hs, ok := input(item).(string)
			if !ok {
				return false
			}
			pat, ok := arg(item).(string)
			if !ok {
				return false
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				return false
			}
			return re.MatchString(hs)
		}, nil
	default:
		return nil, fmt.Errorf("jq: unknown function %q", name)
	}
}

func jqGetPath(node any, segs []string) any {
	cur := node
	for _, seg := range segs {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		next, exists := m[seg]
		if !exists {
			return nil
		}
		cur = next
	}
	return cur
}

func jqTruthy(v any) bool {
	if v == nil {
		return false
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return true
}

func jqEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	switch av := a.(type) {
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case string:
		bv, ok := b.(string)
		return ok && av == bv
	case float64:
		bv, ok := b.(float64)
		return ok && av == bv
	default:
		return false
	}
}

func splitTopLevelPipe(s string) []string {
	return splitTopLevel(s, '|', true)
}

func splitTopLevelComma(s string) []string {
	return splitTopLevel(s, ',', false)
}

func splitTopLevel(s string, sep byte, skipPipeEq bool) []string {
	var out []string
	var cur strings.Builder
	depth := 0
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if quote != 0 {
			if c == '\\' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == '(' || c == '[' || c == '{' {
			depth++
			cur.WriteByte(c)
			continue
		}
		if c == ')' || c == ']' || c == '}' {
			if depth > 0 {
				depth--
			}
			cur.WriteByte(c)
			continue
		}
		if c == sep && depth == 0 {
			if skipPipeEq && i+1 < len(s) && s[i+1] == '=' {
				cur.WriteByte(c)
				cur.WriteByte('=')
				i++
				continue
			}
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	out = append(out, cur.String())
	return out
}
