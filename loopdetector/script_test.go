package loopdetector

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/iodesystems/agentkit/llm"
)

const (
	english = "The migration moves the session table to the new schema and keeps every row. " +
		"Run it during the maintenance window, then check the counts before you drop the old table. "
	chinese = "迁移会把会话表移到新的模式中，并保留每一行数据。请在维护窗口期间运行它，然后在删除旧表之前检查行数是否一致。" +
		"如果数量不一致，请回滚并查看日志中的错误信息，再重新执行迁移脚本。"
	russian = "Миграция переносит таблицу сессий в новую схему и сохраняет каждую строку без потерь. " +
		"Запустите её во время окна обслуживания и проверьте количество строк."
)

func policy(t *testing.T, allow, deny []string, auto bool) LanguagePolicy {
	t.Helper()
	p, err := NewLanguagePolicy(allow, deny, auto)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// stream feeds text to s on channel in 5-byte deltas (which split runes) and
// returns the finding and what was sent up to it.
func stream(s *Session, channel, text string) (*llm.RepetitionInfo, string) {
	for i := 0; i < len(text); i += 5 {
		if info := s.Watch(channel, text[i:min(i+5, len(text))]); info != nil {
			return info, text[:min(i+5, len(text))]
		}
	}
	return nil, text
}

func scriptOnly(p LanguagePolicy) Config {
	return Config{Languages: p, CompressRatio: -1, ShortMinBytes: -1}
}

func TestEnglishDriftingIntoChineseIsCutAtTheSwitch(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		prefix, drift, script string
	}{
		{"chinese", english, chinese, "Han"},
		{"russian", english, russian, "Cyrillic"},
		// A name long before the switch is not where the drift began.
		{"after a name", english + "Ask 张伟 about it, since he wrote the migration. ", chinese, "Han"},
		// An English word inside the drift does not end it.
		{"with a word inside", english, "迁移会把会话表 Kubernetes 移到新的模式中" + chinese, "Han"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := New(scriptOnly(policy(t, []string{"en"}, nil, false)))
			info, sent := stream(d.Begin(nil), llm.ChannelContent, tc.prefix+tc.drift)
			if info == nil || info.Kind != KindScript {
				t.Fatalf("finding %+v, want a script cut", info)
			}
			if info.Script != tc.script {
				t.Errorf("Script = %q, want %s", info.Script, tc.script)
			}
			if kept := sent[:len(sent)-info.Trailing]; kept != tc.prefix {
				t.Errorf("kept %q,\nwant exactly the English before the switch", kept)
			}
			if !strings.Contains(info.Expected, "en") || !strings.Contains(info.String(), tc.script) {
				t.Errorf("finding does not say what was allowed and what came: %s", info)
			}
		})
	}
}

func TestAReplyInTheWrongLanguageFromItsFirstWordIsCut(t *testing.T) {
	d := New(scriptOnly(policy(t, []string{"en"}, nil, false)))
	info, sent := stream(d.Begin(nil), llm.ChannelContent, chinese)
	if info == nil {
		t.Fatal("a reply all in Chinese was not cut")
	}
	if info.Trailing != len(sent) {
		t.Errorf("Trailing = %d of %d sent: the whole reply is drift", info.Trailing, len(sent))
	}
}

func TestNamesQuotesAndCodeAreNotDrift(t *testing.T) {
	cases := map[string]string{
		"a chinese name":           english + "The report was written by 张伟 and reviewed by 毛泽东 last week. " + english,
		"a quoted term":            english + "In Chinese the greeting is 你好世界, said with a rising tone. " + english,
		"a short reply naming 毛泽东": "Ask 毛泽东.",
		// 25 Han characters, past ScriptMinLetters: the ratio keeps it.
		"a quoted couplet": english + "The poem reads 床前明月光，疑是地上霜。举头望明月，低头思故乡。白日依山尽，and goes on. " + english,
		"a quoted line":    english + "The poem opens: 床前明月光，疑是地上霜。举头望明月，低头思故乡。 It is very old. " + english,
		"a fenced block of cjk strings": english + "\n```go\nvar greetings = []string{\"你好世界\", \"迁移会把会话表移到新的模式中\", " +
			"\"请在维护窗口期间运行它\", \"然后在删除旧表之前检查行数是否一致\", \"如果数量不一致请回滚\"}\n```\n" + english,
		"a tilde fence": english + "\n~~~\n" + chinese + "\n~~~\n" + english,
		"inline code":   english + "Set the label to `" + chinese[:120] + "` and restart. " + english,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			d := New(scriptOnly(policy(t, []string{"en"}, nil, false)))
			if info, _ := stream(d.Begin(nil), llm.ChannelContent, text); info != nil {
				t.Fatalf("cut: %s", info)
			}
		})
	}
}

func TestChineseUserMixingLatinIsNotDrift(t *testing.T) {
	mixed := "我们使用 Kubernetes 部署服务，CI 用 GitHub Actions 跑测试。" + chinese +
		"配置文件在 config/deploy.yaml 里，修改 replicas 和 resources.limits 之后执行 kubectl apply 即可生效。"
	t.Run("allow zh", func(t *testing.T) {
		d := New(scriptOnly(policy(t, []string{"zh"}, nil, false)))
		if info, _ := stream(d.Begin(nil), llm.ChannelContent, mixed); info != nil {
			t.Fatalf("cut: %s", info)
		}
	})
	t.Run("auto from the user's message", func(t *testing.T) {
		d := New(scriptOnly(policy(t, nil, nil, true)))
		history := []llm.Message{{Role: "user", Content: "怎么部署这个服务？"}}
		if info, _ := stream(d.Begin(history), llm.ChannelContent, mixed); info != nil {
			t.Fatalf("cut: %s", info)
		}
		// The same detector, an English user: the Chinese reply is drift.
		history = []llm.Message{{Role: "user", Content: "How do I deploy this service?"}}
		if info, _ := stream(d.Begin(history), llm.ChannelContent, english+chinese); info == nil {
			t.Fatal("auto allowed Chinese to an English user")
		}
	})
	t.Run("deny Latin takes the companion away", func(t *testing.T) {
		d := New(scriptOnly(policy(t, []string{"zh"}, []string{"en"}, false)))
		if info, _ := stream(d.Begin(nil), llm.ChannelContent, chinese+english+english); info == nil {
			t.Fatal("deny en did not make English drift for a zh policy")
		}
	})
}

func TestReasoningDriftIsIgnoredUnlessOptedIn(t *testing.T) {
	p := policy(t, []string{"en"}, nil, false)
	if info, _ := stream(New(scriptOnly(p)).Begin(nil), llm.ChannelReasoning, english+chinese); info != nil {
		t.Fatalf("reasoning was read without ScriptReasoning: %s", info)
	}
	cfg := scriptOnly(p)
	cfg.ScriptReasoning = true
	info, _ := stream(New(cfg).Begin(nil), llm.ChannelReasoning, english+chinese)
	if info == nil || info.Where != llm.ChannelReasoning {
		t.Fatalf("finding %+v, want a cut in reasoning with ScriptReasoning", info)
	}
}

func TestToolArgumentsAreNeverReadForScript(t *testing.T) {
	cfg := scriptOnly(policy(t, []string{"en"}, nil, false))
	cfg.ScriptReasoning = true
	s := New(cfg).Begin(nil)
	args := `{"path":"README.zh.md","content":"` + chinese + russian + `"}`
	if info, _ := stream(s, llm.ToolChannel(0), args); info != nil {
		t.Fatalf("tool arguments were read: %s", info)
	}
}

func TestDenyBeatsAllow(t *testing.T) {
	korean := "마이그레이션은 세션 테이블을 새 스키마로 옮기고 모든 행을 유지합니다. 유지 관리 시간에 실행하십시오. "
	text := korean + chinese
	if info, _ := stream(New(scriptOnly(policy(t, []string{"ko"}, nil, false))).Begin(nil), llm.ChannelContent, text); info != nil {
		t.Fatalf("ko allows Han (hanja), but Han was cut: %s", info)
	}
	info, sent := stream(New(scriptOnly(policy(t, []string{"ko"}, []string{"zh"}, false))).Begin(nil), llm.ChannelContent, text)
	if info == nil || info.Script != "Han" {
		t.Fatalf("finding %+v: deny zh did not beat allow ko's Han", info)
	}
	if kept := sent[:len(sent)-info.Trailing]; kept != korean {
		t.Errorf("kept %q, want the Korean", kept)
	}
}

func TestALanguageSwitchAppliesAtTheNextCheck(t *testing.T) {
	en := policy(t, []string{"en"}, nil, false)
	d := New(scriptOnly(en))
	s := d.Begin(nil)
	if info, _ := stream(s, llm.ChannelContent, english+chinese[:30]); info != nil {
		t.Fatalf("cut before the switch: %s", info)
	}
	both, err := ParseLanguageCommand(d.Languages(), en, "+zh")
	if err != nil {
		t.Fatal(err)
	}
	d.SetLanguages(both)
	if info, _ := stream(s, llm.ChannelContent, chinese[30:]+chinese); info != nil {
		t.Fatalf("+zh mid-reply did not apply: %s", info)
	}
	// And back: the very next delta is judged by en alone, and the Han already
	// in the window counts again.
	d.SetLanguages(en)
	if info := s.Watch(llm.ChannelContent, "这"); info == nil {
		t.Fatal("going back to en did not apply at the next check")
	}
	// Off stops the kind for new replies.
	d.SetLanguages(LanguagePolicy{})
	if info, _ := stream(d.Begin(nil), llm.ChannelContent, chinese); info != nil {
		t.Fatalf("cut with the policy off: %s", info)
	}
}

func TestNegativeToleranceCountsScriptWithoutCutting(t *testing.T) {
	cfg := scriptOnly(policy(t, []string{"en"}, nil, false))
	cfg.Tolerance = -1
	d := New(cfg)
	s := d.Begin(nil)
	if info, _ := stream(s, llm.ChannelContent, english+chinese); info != nil {
		t.Fatalf("cut with Tolerance -1: %s", info)
	}
	if n, kind := s.Loops(); kind != KindScript || n < 24 {
		t.Errorf("Loops = %d %q, want the script finding counted", n, kind)
	}
	if d.Counters().Detected[KindScript] != 1 {
		t.Errorf("Detected = %v", d.Counters().Detected)
	}
}

func TestParseLanguageCommand(t *testing.T) {
	base := policy(t, []string{"en"}, nil, false)
	ok := []struct {
		cur        LanguagePolicy
		cmd        string
		allow, den string
		auto       bool
	}{
		{base, "", "en", "", false},
		{base, "show", "en", "", false},
		{base, "+zh", "en zh", "", false},
		{base, "zh", "en zh", "", false},
		{base, "+zh -ru", "en zh", "ru", false},
		{base, "allow zh ja, deny ru ar", "en zh ja", "ru ar", false},
		{base, "deny ru +ko", "en ko", "ru", false},
		{base, "-en +zh", "zh", "en", false},
		{base, "+ZH +Cyrillic", "en zh Cyrillic", "", false},
		{base, "auto", "en", "", true},
		{policy(t, []string{"zh"}, []string{"ru"}, true), "-auto", "zh", "ru", false},
		{policy(t, []string{"zh"}, []string{"ru"}, true), "reset", "en", "", false},
		{base, "off", "", "", false},
		{base, "off +ja", "ja", "", false},
	}
	for _, tc := range ok {
		p, err := ParseLanguageCommand(tc.cur, base, tc.cmd)
		if err != nil {
			t.Errorf("%q: %v", tc.cmd, err)
			continue
		}
		if a, d := strings.Join(p.Allow(), " "), strings.Join(p.Deny(), " "); a != tc.allow || d != tc.den || p.Auto() != tc.auto {
			t.Errorf("%q: allow %q deny %q auto %v, want %q %q %v", tc.cmd, a, d, p.Auto(), tc.allow, tc.den, tc.auto)
		}
		if p.String() == "" {
			t.Errorf("%q: no description", tc.cmd)
		}
	}
	for _, tc := range []struct {
		cmd  string
		want error
	}{
		{"-fr", ErrIndistinguishable},     // allow en, deny fr: both Latin
		{"+zh -ja", ErrIndistinguishable}, // ja covers Han
		{"+klingon", ErrUnknownLanguage},
		{"deny xx", ErrUnknownLanguage},
	} {
		p, err := ParseLanguageCommand(base, base, tc.cmd)
		if !errors.Is(err, tc.want) {
			t.Errorf("%q: err %v, want %v", tc.cmd, err, tc.want)
		}
		if strings.Join(p.Allow(), " ") != "en" {
			t.Errorf("%q: the policy returned with the error is not cur", tc.cmd)
		}
	}
	if _, err := ParseLanguageCommand(base, base, "-"); err == nil {
		t.Error(`"-" was accepted`)
	}
	_, err := NewLanguagePolicy([]string{"en"}, []string{"fr"}, false)
	if err == nil || !strings.Contains(err.Error(), "scripts, not languages") {
		t.Errorf("allow en, deny fr: %v, want a refusal that says why", err)
	}
	_, err = NewLanguagePolicy([]string{"nope"}, nil, false)
	if err == nil || !strings.Contains(err.Error(), "zh") || !strings.Contains(err.Error(), "Cyrillic") {
		t.Errorf("unknown name: %v, want the valid names listed", err)
	}
	if s := policy(t, []string{"zh"}, []string{"ru"}, false).String(); s != "allow zh (Han, Latin); deny ru (Cyrillic)" {
		t.Errorf("String = %q", s)
	}
}

func TestScriptsOf(t *testing.T) {
	for text, want := range map[string]string{
		"How do I deploy this?":                      "Latin",
		"怎么部署这个服务？":                                  "Han",
		"请把 README 翻译成英文":                            "Han Latin",
		"Translate 你好 into French for the docs page": "Latin",
		"コンピュータは日本語を話します":                            "Hiragana Katakana Han",
		"```\n你好世界你好世界\n```\nWhat does this print?":  "Latin",
		"12345 ...": "",
	} {
		if got := strings.Join(ScriptsOf(text), " "); got != want {
			t.Errorf("ScriptsOf(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestScriptDefaults logs where each case of script.go's table lands under the
// defaults: the off-policy letters and the window when a reply is cut, the
// most off-policy letters in any window when it is not.
func TestScriptDefaults(t *testing.T) {
	en := policy(t, []string{"en"}, nil, false)
	for _, tc := range []struct {
		name, text string
		cut        bool
	}{
		{"english naming 张伟", english + "Ask 张伟 or 毛泽东 about it. " + english, false},
		{"english quoting a 20-character line", english + "床前明月光，疑是地上霜。举头望明月，低头思故乡。" + english, false},
		{"english to chinese", english + chinese, true},
		{"english to russian", english + russian, true},
		{"chinese from the start", chinese, true},
	} {
		d := New(scriptOnly(en))
		info, sent := stream(d.Begin(nil), llm.ChannelContent, tc.text)
		if (info != nil) != tc.cut {
			t.Errorf("%s: finding %v, want cut=%v", tc.name, info, tc.cut)
			continue
		}
		if info != nil {
			t.Logf("%-40s cut at %d off-policy letters, trimming %d of %d bytes", tc.name, info.Reps, info.Trailing, len(sent))
		} else {
			t.Logf("%-40s not cut", tc.name)
		}
	}
}

func BenchmarkScriptWatch(b *testing.B) {
	for _, tc := range []struct{ name, text string }{
		{"english", strings.Repeat(english, 8)},
		{"chinese allowed", strings.Repeat(chinese, 4)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			p, _ := NewLanguagePolicy([]string{"en", "zh"}, nil, false)
			d := New(scriptOnly(p))
			kb := tc.text[:1024]
			for !utf8.ValidString(kb) {
				kb = kb[:len(kb)-1]
			}
			s := d.Begin(nil)
			b.SetBytes(int64(len(kb)))
			b.ReportAllocs()
			for b.Loop() {
				for i := 0; i < len(kb); i += 16 {
					s.watchScript(llm.ChannelContent, kb[i:min(i+16, len(kb))])
				}
			}
		})
	}
}
