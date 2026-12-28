package verify

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

const testKey = "not-a-real-key"

func accessOf(t *testing.T, rule, body string, header http.Header) (*Access, *fake) {
	t.Helper()
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		for k, vs := range header {
			w.Header()[k] = vs
		}
		w.Write([]byte(body))
	})
	v.Access = true
	key := testKey
	if rule == "discord-webhook" {
		key = "https://discord.com/api/webhooks/1/x"
	}
	r := v.Check(context.Background(), rule, key)
	if r.Status != Live {
		t.Fatalf("%s: %+v", rule, r)
	}
	return r.Access, f
}

func TestAccess(t *testing.T) {
	for _, tc := range []struct {
		rule, body string
		header     http.Header
		want       *Access
	}{
		{"github-pat", `{"login":"octo-bot","email":"octo@example.com"}`,
			http.Header{"X-Oauth-Scopes": {"repo, admin:org"}, "Github-Authentication-Token-Expiration": {"2027-03-01 09:00:00 UTC"}},
			&Access{"octo-bot", []string{"repo", "admin:org"}, "2027-03-01 09:00:00 UTC"}},
		{"github-pat", `{"login":"octo-bot"}`, http.Header{"X-Oauth-Scopes": {""}}, &Access{Account: "octo-bot", Permissions: []string{"no scopes: public data only"}}},
		{"github-fine-grained-pat", `{"login":"octo-bot"}`, nil, &Access{Account: "octo-bot", Permissions: []string{}}},
		{"gitlab-pat", `{"username":"ada","is_admin":true}`, nil, &Access{Account: "ada", Permissions: []string{"owner is an administrator"}}},
		{"slack-token", `{"ok":true,"team":"Acme","user":"bot"}`, http.Header{"X-Oauth-Scopes": {"chat:write,files:read"}},
			&Access{Account: "bot in workspace Acme", Permissions: []string{"chat:write", "files:read"}}},
		{"discord-webhook", `{"name":"alerts","guild_id":"11","channel_id":"22"}`, nil, &Access{Account: "alerts in server 11", Permissions: []string{"post to channel 22"}}},
		{"stripe-secret-key", `{"livemode":true}`, nil, &Access{Permissions: []string{"live mode: real payments"}}},
		{"stripe-secret-key", `{"livemode":false}`, nil, &Access{Permissions: []string{"test mode only"}}},
		{"openai-api-key", `{"data":[]}`, http.Header{"Openai-Organization": {"acme"}}, &Access{Account: "acme", Permissions: []string{}}},
		{"anthropic-api-key", `{"data":[]}`, http.Header{"Anthropic-Organization-Id": {"org-1"}}, &Access{Account: "org-1", Permissions: []string{}}},
		{"npm-token", `{"username":"ada"}`, nil, &Access{Account: "ada", Permissions: []string{}}},
		{"sendgrid-api-key", `{"scopes":["mail.send","alerts.read"]}`, nil, &Access{Permissions: []string{"mail.send", "alerts.read"}}},
		{"telegram-bot-token", `{"ok":true,"result":{"username":"acme_bot"}}`, nil, &Access{Account: "@acme_bot", Permissions: []string{}}},
		{"digitalocean-pat", `{"account":{"email":"ada@example.com","uuid":"u-1","team":{"name":"Acme"}}}`, nil, &Access{Account: "Acme", Permissions: []string{}}},
		{"digitalocean-pat", `{"account":{"email":"ada@example.com","uuid":"u-1"}}`, nil, &Access{Account: "u-1", Permissions: []string{}}},
		{"huggingface-token", `{"name":"ada","auth":{"accessToken":{"role":"write"}}}`, nil, &Access{Account: "ada", Permissions: []string{"write"}}},
		{"huggingface-token", `{"name":"ada","auth":{"accessToken":{"role":"fineGrained","fineGrained":{"global":["discussion.write"],
			"scoped":[{"entity":{"type":"model","name":"ada/m"},"permissions":["repo.write"]}]}}}}`, nil,
			&Access{Account: "ada", Permissions: []string{"discussion.write", "repo.write on model ada/m"}}},
		{"openrouter-api-key", `{"data":{"label":"not-a-real...","limit":10,"limit_remaining":2.5}}`, nil, &Access{Permissions: []string{"spend 2.5 of 10 credits"}}},
		{"openrouter-api-key", `{"data":{"limit":null}}`, nil, &Access{Permissions: []string{"spend without a limit of its own"}}},
		{"replicate-token", `{"username":"acme"}`, nil, &Access{Account: "acme", Permissions: []string{}}},
		{"notion-token", `{"name":"Sync","bot":{"workspace_name":"Acme"}}`, nil, &Access{Account: "Sync in workspace Acme", Permissions: []string{}}},
		{"postman-api-key", `{"user":{"id":7,"email":"ada@example.com"}}`, nil, &Access{Account: "7", Permissions: []string{}}},
		{"mailgun-api-key", `{"items":[{"name":"mg.example.com"}]}`, nil, &Access{Permissions: []string{"domain mg.example.com"}}},
		{"groq-api-key", `{"data":[]}`, nil, nil},
	} {
		got, f := accessOf(t, tc.rule, tc.body, tc.header)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s %s:\ngot  %+v\nwant %+v", tc.rule, tc.body, got, tc.want)
		}
		if len(f.seen) != 1 {
			t.Errorf("%s: %d requests, want the one of the check", tc.rule, len(f.seen))
		}
	}
}

// Answers of another shape than expected must neither crash nor change the verdict.
func TestAccessOfUnexpectedAnswers(t *testing.T) {
	for rule := range readers {
		for _, body := range []string{`{}`, `[]`, `[1]`, `{"data":5,"user":[],"account":"x","items":[3,null],"scopes":{},"auth":[],"result":null,"bot":1,"ok":true}`, `{"ok":true,`} {
			if rule == "slack-token" && !strings.Contains(body, `"ok":true}`) {
				continue // Slack's verdict is in the body
			}
			accessOf(t, rule, body, nil)
		}
	}
}

func TestAccessIsOffByDefault(t *testing.T) {
	v, _ := newFake(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"login":"octo-bot"}`)) })
	if r := v.Check(context.Background(), "github-pat", testKey); r.Status != Live || r.Access != nil {
		t.Errorf("%+v", r)
	}
}

func TestRejectedKeysHaveNoAccess(t *testing.T) {
	v, _ := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Oauth-Scopes", "repo")
		w.WriteHeader(401)
		w.Write([]byte(`{"login":"octo-bot"}`))
	})
	v.Access = true
	if r := v.Check(context.Background(), "github-pat", testKey); r.Status != Rejected || r.Access != nil {
		t.Errorf("%+v", r)
	}
}

func TestAWSAccess(t *testing.T) {
	arn := ""
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<R><GetCallerIdentityResult><Arn>%s</Arn></GetCallerIdentityResult></R>`, arn)
	})
	v.Access = true
	for in, want := range map[string]Access{
		"arn:aws:iam::123456789012:user/ci":                                   {Account: "arn:aws:iam::123456789012:user/ci", Permissions: []string{}},
		"arn:aws:iam::123456789012:root":                                      {Account: "arn:aws:iam::123456789012:root", Permissions: []string{"root user: everything in the account"}},
		"arn:aws:sts::123456789012:assumed-role/Admin/ada.l@mail.example.com": {Account: "arn:aws:sts::123456789012:assumed-role/Admin/(e-mail)", Permissions: []string{}},
	} {
		arn = in
		if r := v.Check(context.Background(), AWSPair, "AKIAGOODKEY:secret"); r.Access == nil || !reflect.DeepEqual(*r.Access, want) {
			t.Errorf("%s: %+v", in, r.Access)
		}
	}
	if len(f.seen) != 3 {
		t.Errorf("%d requests", len(f.seen))
	}
}

func TestTidy(t *testing.T) {
	many := make([]string, 250)
	for i := range many {
		many[i] = fmt.Sprint("p", i)
	}
	a := Access{Account: strings.Repeat("ş", 500), Permissions: many, Expires: "until " + testKey[3:12]}.tidy(testKey)
	if n := len([]rune(a.Account)); n != maxAccessText+1 {
		t.Errorf("account has %d characters", n)
	}
	if n := len(a.Permissions); n != maxPermissions+1 || a.Permissions[n-1] != "and 150 more" {
		t.Errorf("%d permissions, last %q", n, a.Permissions[n-1])
	}
	if a.Expires != "" {
		t.Errorf("part of the key came through: %q", a.Expires)
	}
	if got := (Access{Permissions: []string{"x", "x", " "}}).tidy(testKey); !reflect.DeepEqual(got.Permissions, []string{"x"}) {
		t.Errorf("%q", got.Permissions)
	}
}
