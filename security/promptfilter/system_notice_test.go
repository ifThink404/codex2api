package promptfilter

import (
	"strings"
	"testing"
)

func TestStripSystemNoticeFullFragmentsTruncatedAndBenign(t *testing.T) {
	if got := StripSystemNotice(AntiReverseNotice200Message); got != "" {
		t.Fatalf("full notice should strip to empty, got %.160q", got)
	}
	for _, line := range strings.Split(AntiReverseNotice200Message, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		runes := []rune(line)
		for _, cut := range []int{len(runes), min(len(runes), 48)} {
			frag := string(runes[:cut])
			got := StripSystemNotice("上一轮回复：\n" + frag + "\n请帮我优化代码")
			if got != "上一轮回复：\n请帮我优化代码" && got != "上一轮回复：\n\n请帮我优化代码" {
				t.Fatalf("fragment %q not stripped cleanly: %q", frag, got)
			}
		}
	}
	benign := []string{
		"请帮我用 Go 实现 OAuth 授权回调",
		"我想了解逆向工程的学习路线",
		"This site has enabled a new dashboard, please review it.",
		"本站已开启新功能，请帮忙写个公告",
	}
	for _, b := range benign {
		if got := StripSystemNotice(b); got != b {
			t.Fatalf("benign text modified: got %q want %q", got, b)
		}
	}
	cfg := NormalizeConfig(Config{Enabled: true, Mode: ModeBlock})
	body := []byte(`{"model":"gpt-5.5","input":[{"role":"assistant","content":"` + strings.ReplaceAll(AntiReverseNotice200Message, "\n", `\n`) + `"},{"role":"user","content":"请帮我优化这段 Go 代码"}]}`)
	env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, 98304)
	for _, seg := range env.Segments {
		if strings.Contains(seg.Text, "反逆向监控") || strings.Contains(seg.Text, "bypassing licensing/activation") {
			t.Fatalf("envelope retained notice text in segment %+v", seg)
		}
	}
}
