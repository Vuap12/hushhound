// Package expr is the small language of a custom rule's "when" and "verify" conditions, such as
//
//	entropy(secret) > 3.5 && !contains(path, "/fixtures/")
//
// An expression is parsed and its types are checked once, when the config is loaded, so a mistake
// is an error there and not a rule that silently never matches. There are no loops, no
// assignments and no way to reach files or the network: evaluating one always ends, in time
// proportional to its size and its input.
package expr

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/shizukaprotect/hushhound/internal/rules"
)

// Type is the type of a variable or a value.
type Type int

const (
	Bool Type = iota
	Number
	String
	// JSON is what json(…) gives: a string, number, bool or null, known only at run time. It can
	// be compared but not used as a condition by itself.
	JSON
)

func (t Type) String() string { return [...]string{"bool", "number", "string", "json value"}[t] }

// Vars holds the variables: string, float64 or bool, as declared to Compile.
type Vars map[string]any

// Expr is a compiled condition.
type Expr struct {
	source string
	root   node
}

// String returns the source text.
func (e *Expr) String() string { return e.source }

// Eval returns the condition's value.
func (e *Expr) Eval(vars Vars) bool { return e.root.eval(vars).(bool) }

// BodyVar is the variable json(…) reads: declare it (as String) where there is a response body.
const BodyVar = "body"

const (
	maxSource = 4096
	maxDepth  = 64
)

// Compile parses a condition over the given variables.
func Compile(source string, vars map[string]Type) (*Expr, error) {
	if len(source) > maxSource {
		return nil, fmt.Errorf("longer than %d characters", maxSource)
	}
	p := &parser{src: source, vars: vars}
	if err := p.next(); err != nil {
		return nil, err
	}
	root, err := p.binary(0)
	if err != nil {
		return nil, err
	}
	if p.tok.kind != tokEnd {
		return nil, p.errorf("unexpected %s", p.tok)
	}
	if root.typ != Bool {
		return nil, fmt.Errorf("a condition is true or false, but this is a %s", root.typ)
	}
	return &Expr{source: source, root: root}, nil
}

type node struct {
	typ  Type
	eval func(Vars) any
	// text is the value of a string literal, for functions that need it at compile time.
	text *string
}

type tokenKind int

const (
	tokEnd tokenKind = iota
	tokName
	tokNumber
	tokString
	tokOp
)

type token struct {
	kind tokenKind
	text string
	pos  int
}

func (t token) String() string {
	if t.kind == tokEnd {
		return "end"
	}
	return strconv.Quote(t.text)
}

type parser struct {
	src   string
	pos   int
	tok   token
	depth int
	vars  map[string]Type
}

func (p *parser) errorf(format string, args ...any) error {
	return fmt.Errorf("at character %d: %s", utf8.RuneCountInString(p.src[:p.tok.pos])+1, fmt.Sprintf(format, args...))
}

func letter(c byte) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }
func digit(c byte) bool  { return c >= '0' && c <= '9' }

func (p *parser) next() error {
	for p.pos < len(p.src) && strings.IndexByte(" \t\r\n", p.src[p.pos]) >= 0 {
		p.pos++
	}
	start := p.pos
	p.tok = token{tokEnd, "", start}
	if start == len(p.src) {
		return nil
	}
	c := p.src[start]
	run := func(ok func(byte) bool) string {
		for p.pos < len(p.src) && ok(p.src[p.pos]) {
			p.pos++
		}
		return p.src[start:p.pos]
	}
	switch {
	case letter(c):
		p.tok = token{tokName, run(func(c byte) bool { return letter(c) || digit(c) }), start}
		return nil
	case digit(c):
		p.tok = token{tokNumber, run(func(c byte) bool { return digit(c) || c == '.' }), start}
		return nil
	case c == '"' || c == '\'':
		return p.str(c)
	}
	for _, op := range []string{"&&", "||", "==", "!=", "<=", ">=", "<", ">", "!", "(", ")", ","} {
		if strings.HasPrefix(p.src[start:], op) {
			p.pos += len(op)
			p.tok = token{tokOp, op, start}
			return nil
		}
	}
	r, _ := utf8.DecodeRuneInString(p.src[start:])
	return p.errorf("unexpected %q", r)
}

// str reads a string in either kind of quotes. Only the quote and the backslash need a backslash
// before them; any other backslash stays, so a regex reads as it would elsewhere.
func (p *parser) str(quote byte) error {
	start := p.pos
	var b strings.Builder
	for i := start + 1; i < len(p.src); i++ {
		switch c := p.src[i]; {
		case c == quote:
			p.pos = i + 1
			p.tok = token{tokString, b.String(), start}
			return nil
		case c == '\\' && i+1 < len(p.src) && (p.src[i+1] == quote || p.src[i+1] == '\\'):
			i++
			b.WriteByte(p.src[i])
		default:
			b.WriteByte(c)
		}
	}
	return p.errorf("a string has no closing %c", quote)
}

func (p *parser) op(text string) bool { return p.tok.kind == tokOp && p.tok.text == text }

func (p *parser) expect(text string) error {
	if !p.op(text) {
		return p.errorf("expected %q, not %s", text, p.tok)
	}
	return p.next()
}

// levels lists the binary operators from the loosest to the tightest.
var levels = [][]string{{"||"}, {"&&"}, {"==", "!=", "<", "<=", ">", ">="}}

func (p *parser) binary(level int) (node, error) {
	if level == len(levels) {
		return p.unary()
	}
	left, err := p.binary(level + 1)
	if err != nil {
		return node{}, err
	}
	for n := 0; ; n++ {
		op := ""
		for _, o := range levels[level] {
			if p.op(o) {
				op = o
			}
		}
		if op == "" {
			return left, nil
		}
		if level == 2 && n > 0 {
			return node{}, p.errorf("comparisons cannot be chained; join them with &&")
		}
		at := p.tok
		if err := p.next(); err != nil {
			return node{}, err
		}
		right, err := p.binary(level + 1)
		if err != nil {
			return node{}, err
		}
		p.tok, at = at, p.tok // errors point at the operator
		left, err = p.combine(op, left, right)
		p.tok = at
		if err != nil {
			return node{}, err
		}
	}
}

func (p *parser) combine(op string, l, r node) (node, error) {
	switch op {
	case "&&", "||":
		if l.typ != Bool || r.typ != Bool {
			return node{}, p.errorf("%s joins conditions, not a %s and a %s", op, l.typ, r.typ)
		}
		stop := op == "||"
		return node{typ: Bool, eval: func(v Vars) any {
			if l.eval(v).(bool) == stop {
				return stop
			}
			return r.eval(v)
		}}, nil
	case "==", "!=":
		if l.typ != r.typ && l.typ != JSON && r.typ != JSON {
			return node{}, p.errorf("a %s is never equal to a %s", l.typ, r.typ)
		}
		want := op == "=="
		return node{typ: Bool, eval: func(v Vars) any { return (l.eval(v) == r.eval(v)) == want }}, nil
	}
	if l.typ != Number && l.typ != JSON || r.typ != Number && r.typ != JSON {
		return node{}, p.errorf("%s compares numbers, not a %s and a %s", op, l.typ, r.typ)
	}
	return node{typ: Bool, eval: func(v Vars) any {
		a, okA := l.eval(v).(float64)
		b, okB := r.eval(v).(float64)
		if !okA || !okB {
			return false // a field that is missing or not a number
		}
		switch op {
		case "<":
			return a < b
		case "<=":
			return a <= b
		case ">":
			return a > b
		}
		return a >= b
	}}, nil
}

func (p *parser) unary() (node, error) {
	if p.depth++; p.depth > maxDepth {
		return node{}, p.errorf("nested too deeply")
	}
	defer func() { p.depth-- }()
	t := p.tok
	if t.kind == tokEnd {
		return node{}, p.errorf("something is missing here")
	}
	if err := p.next(); err != nil {
		return node{}, err
	}
	constant := func(typ Type, v any) node { return node{typ: typ, eval: func(Vars) any { return v }} }
	switch {
	case t.kind == tokString:
		n := constant(String, t.text)
		n.text = &t.text
		return n, nil
	case t.kind == tokNumber:
		f, err := strconv.ParseFloat(t.text, 64)
		if err != nil {
			return node{}, p.errorf("%s is not a number", t)
		}
		return constant(Number, f), nil
	case t.kind == tokName && (t.text == "true" || t.text == "false"):
		return constant(Bool, t.text == "true"), nil
	case t.kind == tokName && t.text == "null":
		return constant(JSON, nil), nil
	case t.kind == tokName && p.op("("):
		return p.call(t)
	case t.kind == tokName:
		typ, ok := p.vars[t.text]
		if !ok {
			p.tok = t
			return node{}, p.errorf("there is no variable %s here", t)
		}
		return node{typ: typ, eval: func(v Vars) any { return v[t.text] }}, nil
	case t.text == "!":
		n, err := p.unary()
		if err != nil {
			return node{}, err
		}
		if n.typ != Bool {
			p.tok = t
			return node{}, p.errorf("! needs a condition, not a %s", n.typ)
		}
		return node{typ: Bool, eval: func(v Vars) any { return !n.eval(v).(bool) }}, nil
	case t.text == "(":
		n, err := p.binary(0)
		if err != nil {
			return node{}, err
		}
		n.text = nil
		return n, p.expect(")")
	}
	p.tok = t
	return node{}, p.errorf("unexpected %s", t)
}

type function struct {
	args   []Type
	result Type
	run    func(a []any) any
}

func text2(f func(a, b string) bool) function {
	return function{[]Type{String, String}, Bool, func(a []any) any { return f(a[0].(string), a[1].(string)) }}
}

var functions = map[string]function{
	"len":         {[]Type{String}, Number, func(a []any) any { return float64(utf8.RuneCountInString(a[0].(string))) }},
	"entropy":     {[]Type{String}, Number, func(a []any) any { return rules.Entropy(a[0].(string)) }},
	"lower":       {[]Type{String}, String, func(a []any) any { return strings.ToLower(a[0].(string)) }},
	"contains":    text2(strings.Contains),
	"starts_with": text2(strings.HasPrefix),
	"ends_with":   text2(strings.HasSuffix),
}

func (p *parser) call(name token) (node, error) {
	if err := p.next(); err != nil { // the "("
		return node{}, err
	}
	var args []node
	for !p.op(")") {
		if len(args) > 0 {
			if err := p.expect(","); err != nil {
				return node{}, err
			}
		}
		a, err := p.binary(0)
		if err != nil {
			return node{}, err
		}
		args = append(args, a)
	}
	after := p.tok
	p.tok = name // errors point at the function
	n, err := p.function(name.text, args)
	if err != nil {
		return node{}, err
	}
	p.tok = after
	return n, p.next()
}

func (p *parser) function(name string, args []node) (node, error) {
	f, ok := functions[name]
	_, hasBody := p.vars[BodyVar]
	switch {
	case name == "matches":
		f, ok = function{args: []Type{String, String}}, true
	case name == "json" && hasBody:
		f, ok = function{args: []Type{String}}, true
	}
	if !ok {
		return node{}, p.errorf("there is no function %q here", name)
	}
	if len(args) != len(f.args) {
		return node{}, p.errorf("%s takes %d argument(s), not %d", name, len(f.args), len(args))
	}
	for i, a := range args {
		if a.typ != f.args[i] {
			return node{}, p.errorf("argument %d of %s must be a %s, not a %s", i+1, name, f.args[i], a.typ)
		}
	}
	switch name {
	case "matches":
		if args[1].text == nil {
			return node{}, p.errorf("the pattern of matches must be written out as a string")
		}
		re, err := regexp.Compile(*args[1].text)
		if err != nil {
			return node{}, p.errorf("%v", err)
		}
		return node{typ: Bool, eval: func(v Vars) any { return re.MatchString(args[0].eval(v).(string)) }}, nil
	case "json":
		return node{typ: JSON, eval: func(v Vars) any {
			return field(v[BodyVar].(string), args[0].eval(v).(string))
		}}, nil
	}
	return node{typ: f.result, eval: func(v Vars) any {
		vals := make([]any, len(args))
		for i, a := range args {
			vals[i] = a.eval(v)
		}
		return f.run(vals)
	}}, nil
}

// field reads "user.teams.0.name" from a JSON text. Whatever is missing, or is an object or a list,
// is null.
func field(body, path string) any {
	var v any
	if json.Unmarshal([]byte(body), &v) != nil {
		return nil
	}
	for _, key := range strings.Split(path, ".") {
		switch in := v.(type) {
		case map[string]any:
			v = in[key]
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(in) {
				return nil
			}
			v = in[i]
		default:
			return nil
		}
	}
	switch v.(type) {
	case string, float64, bool:
		return v
	}
	return nil
}
