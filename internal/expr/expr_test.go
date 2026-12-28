package expr

import (
	"strings"
	"testing"
)

var types = map[string]Type{"secret": String, "path": String, "status": Number, BodyVar: String}

var vars = Vars{
	"secret": "acme_Ab12", "path": "src/fixtures/şifre.go", "status": 200.0,
	BodyVar: `{"ok": true, "n": 3, "who": {"name": "x", "teams": [{"id": 7}]}, "none": null}`,
}

func TestEval(t *testing.T) {
	for source, want := range map[string]bool{
		`true`: true, `!true`: false, `!!true`: true,
		`false && true || true`:             true, // && binds tighter
		`false && (true || true)`:           false,
		`!false && false`:                   false, // ! binds tightest
		`status == 200`:                     true,
		`status >= 200 && status < 300`:     true,
		`status != 200.0`:                   false,
		`len(path) == 21`:                   true, // letters, not bytes
		`starts_with(secret, "acme_")`:      true,
		`ends_with(lower(secret), 'ab12')`:  true,
		`contains(path, "/fixtures/")`:      true,
		`matches(secret, "^acme_\w+$")`:     true,
		`matches(secret, "\\d{3}")`:         false,
		`"it's" == 'it\'s'`:                 true,
		`entropy(secret) > 3`:               true,
		`entropy("aaaa") == 0`:              true,
		`json("ok") == true`:                true,
		`json("n") > 2`:                     true,
		`json("who.name") == "x"`:           true,
		`json("who.teams.0.id") == 7`:       true,
		`json("who.teams.1.id") == null`:    true,
		`json("who") == null`:               true, // an object is no value
		`json("none") == null`:              true,
		`json("ok") > 0`:                    false,
		`json("n") == "3"`:                  false,
		`json("ok.deeper") == json("nope")`: true,
	} {
		e, err := Compile(source, types)
		if err != nil {
			t.Errorf("%s: %v", source, err)
			continue
		}
		if got := e.Eval(vars); got != want {
			t.Errorf("%s = %v, want %v", source, got, want)
		}
	}
}

func TestMistakesAreFoundWhenCompiling(t *testing.T) {
	for source, want := range map[string]string{
		``:                                "missing",
		`secret`:                          "true or false",
		`len(secret)`:                     "true or false",
		`json("ok")`:                      "true or false",
		`json("ok") && true`:              "joins conditions",
		`secret == 5`:                     "never equal",
		`secret > "a"`:                    "compares numbers",
		`1 < status < 3`:                  "chained",
		`!status`:                         "needs a condition",
		`secrt == "a"`:                    `no variable "secrt"`,
		`size(secret) > 3`:                `no function "size"`,
		`len(secret, path) > 3`:           "takes 1 argument",
		`contains(secret, 5)`:             "argument 2",
		`matches(secret, path)`:           "written out",
		`matches(secret, "(")`:            "error parsing regexp",
		`(true`:                           `expected ")"`,
		`true)`:                           "unexpected",
		`true true`:                       "unexpected",
		`true && `:                        "missing",
		`contains(secret "a")`:            `expected ","`,
		`secret == "a`:                    "closing",
		`1.2.3 == 1`:                      "not a number",
		`secret = "a"`:                    "unexpected",
		`şifre == "a"`:                    "unexpected",
		strings.Repeat("(", 500):          "deeply",
		strings.Repeat("!", 500) + "true": "deeply",
		strings.Repeat(" ", 5000):         "longer than",
	} {
		_, err := Compile(source, types)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: error %v, want one with %q", source, err, want)
		}
	}
	if _, err := Compile(`json("ok") == true`, map[string]Type{"secret": String}); err == nil {
		t.Error("json works where there is no body")
	}
}

func FuzzCompile(f *testing.F) {
	for _, s := range []string{`entropy(secret) > 3.5 && !contains(path, "x")`, `json("a.0") == null || status < 5`, `'\'' == "\\"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if e, err := Compile(source, types); err == nil {
			e.Eval(vars)
		}
	})
}
