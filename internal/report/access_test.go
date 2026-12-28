package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
)

func TestAccessInReports(t *testing.T) {
	many := make([]string, 14)
	for i := range many {
		many[i] = "scope" + string(rune('a'+i))
	}
	f := scan.Finding{RuleID: "slack-token", Description: "Slack token", Severity: rules.High, File: "a.env", Line: 1, Secret: "x***",
		Verification: "live", VerifiedBy: "slack.com",
		Access: &scan.Access{Account: "bot in workspace \x1b[2J\n::error::[x](https://evil.example)|", Permissions: many, Expires: "2027"}}
	write := func(name string, fn func(*bytes.Buffer) error) string {
		var b bytes.Buffer
		if err := fn(&b); err != nil {
			t.Fatal(name, err)
		}
		return b.String()
	}
	fs := []scan.Finding{f}
	text := write("text", func(b *bytes.Buffer) error { return Text(b, fs, Options{}) })
	for _, want := range []string{"    account:     bot in workspace \\x1b[2J\\x0a::error::", "    access:      scopea, ", "scopel and 2 more\n", "    expires:     2027\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	gh := write("github", func(b *bytes.Buffer) error { return GitHub(b, fs) })
	if strings.Count(gh, "\n") != 1 || !strings.Contains(gh, "; expires: 2027") {
		t.Errorf("GitHub: %s", gh)
	}
	md := write("markdown", func(b *bytes.Buffer) error { return Markdown(b, fs) })
	if strings.Contains(md, "[x](") || strings.Contains(md, "://evil") || !strings.Contains(md, "\\|") {
		t.Errorf("Markdown: %s", md)
	}
	if js := write("json", func(b *bytes.Buffer) error { return JSON(b, fs) }); !strings.Contains(js, `"permissions": [`) || !strings.Contains(js, `"scopen"`) {
		t.Errorf("JSON: %s", js)
	}
	for name, out := range map[string]string{
		"csv":   write("csv", func(b *bytes.Buffer) error { return CSV(b, fs) }),
		"sarif": write("sarif", func(b *bytes.Buffer) error { return SARIF(b, fs, Options{}) }),
	} {
		if strings.Contains(out, "workspace") {
			t.Errorf("%s names the account", name)
		}
	}
}
