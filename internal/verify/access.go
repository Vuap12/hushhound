package verify

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Access says whose a live key is and what it may do, as far as the answer to the check tells.
// Nothing more is asked for it. E-mail addresses are masked: reports end up in public logs.
type Access struct {
	Account     string
	Permissions []string
	Expires     string
}

const (
	maxAccessText  = 100 // runes of one value
	maxPermissions = 100
)

// email also matches inside an ARN: a company sign-in puts the address into the session name.
var email = regexp.MustCompile(`[^\s/:,;<>()]+@[^\s/:,;<>()@]+\.[^\s/:,;<>()@]+`)

// answer is what a provider sent back. Its values are untrusted and any may be missing.
type answer struct {
	header http.Header
	body   any
}

// at follows object keys; nil if there is nothing.
func (a answer) at(keys ...string) any {
	v := a.body
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

func (a answer) text(keys ...string) string { return text(a.at(keys...)) }

func (a answer) list(keys ...string) []any {
	l, _ := a.at(keys...).([]any)
	return l
}

func text(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		return fmt.Sprintf("%.10g", v)
	}
	return ""
}

func texts(list []any) (out []string) {
	for _, v := range list {
		if s := text(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func first(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// scopes reads GitHub's and Slack's X-OAuth-Scopes: "repo, user". It is absent for kinds of
// tokens that have none, and empty for a token that was given none.
func (a answer) scopes() []string {
	values := a.header.Values("X-Oauth-Scopes")
	if len(values) == 0 {
		return nil
	}
	var out []string
	for _, s := range strings.Split(strings.Join(values, ","), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	if out == nil {
		return []string{"no scopes: public data only"}
	}
	return out
}

func githubAccess(a answer) Access {
	return Access{Account: a.text("login"), Permissions: a.scopes(), Expires: a.header.Get("Github-Authentication-Token-Expiration")}
}

// readers maps rule IDs to what their provider's answer tells. Groq, xAI and Linear tell nothing.
var readers = map[string]func(answer) Access{
	"github-pat":              githubAccess,
	"github-fine-grained-pat": githubAccess,
	"github-token":            githubAccess,
	"gitlab-pat": func(a answer) Access {
		r := Access{Account: a.text("username")}
		if a.at("is_admin") == true {
			r.Permissions = []string{"owner is an administrator"}
		}
		return r
	},
	"slack-token": func(a answer) Access {
		r := Access{Account: a.text("user"), Permissions: a.scopes()}
		if team := a.text("team"); team != "" {
			r.Account = strings.TrimSpace(r.Account + " in workspace " + team)
		}
		return r
	},
	"discord-webhook": func(a answer) Access {
		r := Access{Account: a.text("name")}
		if guild := a.text("guild_id"); guild != "" {
			r.Account = strings.TrimSpace(r.Account + " in server " + guild)
		}
		if channel := a.text("channel_id"); channel != "" {
			r.Permissions = []string{"post to channel " + channel}
		}
		return r
	},
	"stripe-secret-key": func(a answer) Access {
		switch a.at("livemode") {
		case true:
			return Access{Permissions: []string{"live mode: real payments"}}
		case false:
			return Access{Permissions: []string{"test mode only"}}
		}
		return Access{}
	},
	"openai-api-key":    func(a answer) Access { return Access{Account: a.header.Get("Openai-Organization")} },
	"anthropic-api-key": func(a answer) Access { return Access{Account: a.header.Get("Anthropic-Organization-Id")} },
	"npm-token":         func(a answer) Access { return Access{Account: a.text("username")} },
	"sendgrid-api-key":  func(a answer) Access { return Access{Permissions: texts(a.list("scopes"))} },
	"telegram-bot-token": func(a answer) Access {
		if name := a.text("result", "username"); name != "" {
			return Access{Account: "@" + name}
		}
		return Access{}
	},
	"digitalocean-pat": func(a answer) Access {
		return Access{Account: first(a.text("account", "team", "name"), a.text("account", "name"), a.text("account", "uuid"))}
	},
	"huggingface-token": huggingFaceAccess,
	"openrouter-api-key": func(a answer) Access { // its label shows part of the key
		limit, limited := a.at("data", "limit").(float64)
		left, known := a.at("data", "limit_remaining").(float64)
		switch {
		case limited && known:
			return Access{Permissions: []string{fmt.Sprintf("spend %.10g of %.10g credits", left, limit)}}
		case a.at("data") != nil && !limited:
			return Access{Permissions: []string{"spend without a limit of its own"}}
		}
		return Access{}
	},
	"replicate-token": func(a answer) Access { return Access{Account: a.text("username")} },
	"notion-token": func(a answer) Access {
		r := Access{Account: a.text("name")}
		if workspace := a.text("bot", "workspace_name"); workspace != "" {
			r.Account = strings.TrimSpace(r.Account + " in workspace " + workspace)
		}
		return r
	},
	"postman-api-key": func(a answer) Access { return Access{Account: first(a.text("user", "username"), a.text("user", "id"))} },
	"mailgun-api-key": func(a answer) (r Access) {
		for _, item := range a.list("items") {
			if name := (answer{body: item}).text("name"); name != "" {
				r.Permissions = append(r.Permissions, "domain "+name)
			}
		}
		return r
	},
}

func huggingFaceAccess(a answer) Access {
	r := Access{Account: a.text("name")}
	token := []string{"auth", "accessToken"}
	if role := a.text(append(token, "role")...); role != "" && role != "fineGrained" {
		r.Permissions = append(r.Permissions, role)
	}
	r.Permissions = append(r.Permissions, texts(a.list(append(token, "fineGrained", "global")...))...)
	for _, scope := range a.list(append(token, "fineGrained", "scoped")...) {
		s := answer{body: scope}
		on := strings.TrimSpace(s.text("entity", "type") + " " + s.text("entity", "name"))
		for _, p := range texts(s.list("permissions")) {
			if on != "" {
				p += " on " + on
			}
			r.Permissions = append(r.Permissions, p)
		}
	}
	return r
}

// awsAccess reads the ARN that STS names: arn:aws:iam::123456789012:user/deploy.
func awsAccess(arn string) Access {
	r := Access{Account: arn}
	if strings.HasSuffix(arn, ":root") {
		r.Permissions = []string{"root user: everything in the account"}
	}
	return r
}

// readAccess returns what an accepting answer tells, or nil if that is nothing.
func readAccess(ruleID, key string, header http.Header, body []byte) *Access {
	read := readers[ruleID]
	if read == nil {
		return nil
	}
	a := answer{header: header}
	_ = json.Unmarshal(body, &a.body) // the headers may still tell something
	return read(a).tidy(key)
}

// tidy bounds the values and drops those that repeat a part of the key.
func (a Access) tidy(key string) *Access {
	value := func(s string) string {
		s = email.ReplaceAllString(strings.TrimSpace(s), "(e-mail)")
		if repeatsKey(s, key) {
			return ""
		}
		if utf8.RuneCountInString(s) > maxAccessText {
			s = string([]rune(s)[:maxAccessText]) + "…"
		}
		return s
	}
	a.Account, a.Expires = value(a.Account), value(a.Expires)
	more := max(len(a.Permissions)-maxPermissions, 0)
	kept := make([]string, 0, min(len(a.Permissions), maxPermissions)+1)
	for _, p := range a.Permissions[:len(a.Permissions)-more] {
		if p = value(p); p != "" && !slices.Contains(kept, p) {
			kept = append(kept, p)
		}
	}
	if more > 0 {
		kept = append(kept, fmt.Sprintf("and %d more", more))
	}
	a.Permissions = kept
	if a.Account == "" && a.Expires == "" && len(kept) == 0 {
		return nil
	}
	return &a
}

// repeatsKey reports whether s holds eight characters of the key in a row.
func repeatsKey(s, key string) bool {
	const run = 8
	for i := 0; i+run <= len(key); i++ {
		if strings.Contains(s, key[i:i+run]) {
			return true
		}
	}
	return len(key) > 0 && len(key) < run && strings.Contains(s, key)
}
