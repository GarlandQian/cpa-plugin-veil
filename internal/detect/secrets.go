package detect

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	entropyMin      = 4.0 // 高熵兜底默认阈值（贴近 gitleaks 经验值）
	contextLookback = 30  // hasSecretContext 往前回溯字节数
)

// 上下文型口令：藏在句子里的密码/token，如「我的密码是 hunter2」「api_key: xxx」。
var reContextSecret = regexp.MustCompile(
	`((?i:密码|口令|密钥|password|passwd|pwd|secret|token|api[_\s-]?key))\s*(?:是|为|:|：|=)\s*['"]?([^\s'"，。；;]{4,})`)

// contextSecretKeywords 和 secretContextKeywords 用于单遍预筛，无任何
// 对应词出现时直接跳过 reContextSecret 和高熵兜底扫描。
var contextSecretKeywords = []string{"password", "passwd", "pwd", "secret", "token", "api", "密码", "口令", "密钥"}

var secretContextKeywords = []string{
	"password", "passwd", "pwd", "secret", "token", "key", "bearer",
	"authorization", "credential", "jwt", "密码", "口令", "密钥", "凭证", "令牌", "鉴权",
}

// entropyTokenChar matches [A-Za-z0-9+/=_-] for the direct high-entropy run
// scanner (replacing reEntropyToken without regex overhead).
var entropyTokenChar = func() [256]bool {
	var t [256]bool
	for _, b := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-") {
		t[b] = true
	}
	return t
}()

// 密钥语义关键词。命中表示候选串身处"明显在谈密钥"的上下文里，
// 高熵兜底只在这种上下文里生效。
// 目前覆盖英文 + 中文；日 / 韩 / 俄等其它语种关键词未覆盖（已知限制）。
var reSecretContext = regexp.MustCompile(
	`(?i)(?:password|passwd|pwd|secret|token|api[_\s-]?key|access[_\s-]?key|bearer|authorization|credential|jwt|密码|口令|密钥|凭证|令牌|鉴权)`)

// 路径/URL/哈希边界字符。实际遇到的误伤都是这一类：
//   - 候选串内部含 / \ :   → 整段就是路径
//   - 候选串左右贴上面+ . @ ? = → 路径分段 / sha256: / @host / query 参数
const (
	pathBoundaryChars = `/\:.@?=`
	pathInternalChars = `/\:`
)

// 协议/哈希前缀，候选串左侧短回溯命中即视作路径片段。
var urlPrefixes = []string{
	"http://", "https://", "ftp://", "ssh://",
	"s3://", "gs://", "oss://",
	"git@", "sha256:", "sha1:", "md5:",
}

// 强上下文判定时允许出现在"关键词"和"候选串"之间的字符。
// 例：Authorization: Bearer xxx  之间是 ":" + 空格 + 空格 + 空格 + ...
// 这些字符之外（如 . / 字母数字）出现一个就说明关键词与候选不是赋值关系。
const assignmentChars = " \t\r\n=:'\""

// Post validators —— 命中后再过一遍"明显不是密钥"的形态识别，命中即放过。
var (
	// 模板变量：{{ X }} / ${X} / %{X} / <X>。覆盖 helm/handlebars/sh/Go template/Jinja。
	reTemplateVar = regexp.MustCompile(`^(?:\{\{[^{}]+\}\}|\$\{[^{}]+\}|%\{[^{}]+\}|<[^<>]+>)$`)
	// 标准 UUID（带横线）。
	reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// 纯 hex（搭配长度判断 md5/sha1/sha256）。
	reHexOnly = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

// 业务标识符的常见变量名后缀。`order_id=xxxxx` 这类不应被当密钥。
var benignIDSuffixes = []string{"_id", "_uuid", "_uid", "_oid", "_no", "_seq"}

// HTTP Authorization header 的标准形态：Authorization: <scheme> <value>。
// 把这个结构作为强 context 的特例处理，避免把 "Basic" "Digest" 等加进通用
// 关键词导致普通英文（"basic understanding..."）误报。
var reAuthHeaderPrefix = regexp.MustCompile(
	`(?i)\bauthorization\s*:\s*(?:basic|bearer|digest|ntlm|hmac|token)\s+$`)

// 仅 Route 1（gitleaks）用：判断命中是否落在 URL/域名上下文里。
// 区分于 Route 3 的 isOnPathOrURLBoundary —— 后者把任何含 / \ : 的串都当路径，
// 这对 gitleaks 的具体规则（AWS Secret Access Key 含 base64 `/` 等）会误杀。
// 这里只挡两类：含 :// 的 URL，或者以 host.tld: 开头的命中（generic-api-key 把
// 域名+冒号+路径一起吃掉的情形）。
var reHostPortPrefix = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z0-9-]+:`)

func looksLikeURLMatch(s string) bool {
	if strings.Contains(s, "://") {
		return true
	}
	return reHostPortPrefix.MatchString(s)
}

// 常见占位符词。Route 1 / Route 2 命中的"value"含这些词时跳过 —— 占位符不是真值。
// 子串匹配理论上会误放含同名子串的真密钥（如 "...TODO..."），但概率极低。
var commonPlaceholders = []string{
	"REPLACE_ME", "REPLACE_THIS", "REPLACE_WITH",
	"YOUR_KEY", "YOUR_TOKEN", "YOUR_SECRET", "YOUR_API_KEY", "YOUR_PASSWORD",
	"INSERT_HERE", "INSERT_KEY", "INSERT_TOKEN",
	"PLACEHOLDER", "EXAMPLE_KEY", "EXAMPLE_TOKEN",
	"TODO", "FIXME", "XXXX",
}

// isLikelyPlaceholder 大小写不敏感地匹配常见占位符词。
func isLikelyPlaceholder(s string) bool {
	upper := strings.ToUpper(s)
	for _, p := range commonPlaceholders {
		if strings.Contains(upper, p) {
			return true
		}
	}
	return false
}

// hasJSONNoise 命中含 `,` —— 单 token 的真密钥不会有 `,`，gitleaks 宽规则
// 误吃多 token 时常见。`"` 不能加进来，否则会误杀 key="..." 这种引号包裹的真密钥。
func hasJSONNoise(s string) bool {
	return strings.IndexByte(s, ',') >= 0
}

type secretRule struct {
	id          string
	re          *regexp.Regexp
	keywords    []string // 已小写；空表示该规则总是参与
	entropy     float64
	secretGroup int
	kind        Kind
	allow       []allowlist // the rule's own gitleaks allowlists
}

type secretDetector struct {
	rules    []secretRule
	skipped  int // 因正则语法不兼容被跳过的规则数（Go RE2 下通常为 0）
	keywords *keywordIndex
	all      []string        // every rule ID loaded, disabled ones too
	gitleaks map[string]bool // built-in gitleaks rule IDs (excluded from wildcard allow)
	user     map[string]bool // the IDs of the rules the user added
	// allow are the gitleaks files' own allowlists, for all their rules.
	allow []allowlist
	// noContext and noEntropy turn the context-secret and high-entropy
	// rules off.
	noContext, noEntropy bool
}

// gitleaks.toml 的最小结构；未知字段会被忽略。
type tomlConfig struct {
	Allowlist  *tomlAllowlist  `toml:"allowlist"`
	Allowlists []tomlAllowlist `toml:"allowlists"`
	Rules      []struct {
		ID          string          `toml:"id"`
		Regex       string          `toml:"regex"`
		Keywords    []string        `toml:"keywords"`
		Entropy     float64         `toml:"entropy"`
		SecretGroup int             `toml:"secretGroup"`
		Kind        string          `toml:"kind"`
		Allowlist   *tomlAllowlist  `toml:"allowlist"`
		Allowlists  []tomlAllowlist `toml:"allowlists"`
	} `toml:"rules"`
}

// fixedRules are the rules of this file's own, not gitleaks', that
// disabled_rules can turn off.
var fixedRules = []string{"context-secret", "high-entropy"}

// newSecretDetector loads the built-in gitleaks rules, falling back to a
// small set when they are empty or none compiles, then the user's extra
// rules, leaving out the disabled ones.
func newSecretDetector(rules, extra []byte, disabled map[string]bool) (*secretDetector, error) {
	sd := &secretDetector{user: map[string]bool{}, gitleaks: map[string]bool{}, all: append([]string(nil), fixedRules...)}
	sd.noContext, sd.noEntropy = disabled["context-secret"], disabled["high-entropy"]
	if len(rules) > 0 {
		if err := sd.load(rules, disabled, false); err != nil {
			return nil, err
		}
	}
	if len(sd.rules) == 0 {
		sd.loadBuiltin(disabled)
	}
	if len(extra) > 0 {
		if err := sd.load(extra, disabled, true); err != nil {
			return nil, fmt.Errorf("rules_toml: %w", err)
		}
	}
	sd.keywords = newKeywordIndex(sd.rules)
	return sd, nil
}

func (sd *secretDetector) load(raw []byte, disabled map[string]bool, user bool) error {
	var cfg tomlConfig
	if _, err := toml.Decode(string(raw), &cfg); err != nil {
		return err
	}
	sd.allow = append(sd.allow, allowlists(cfg.Allowlist, cfg.Allowlists)...)
	for _, r := range cfg.Rules {
		if r.Regex == "" {
			continue
		}
		kind := KindSecret
		if r.ID == "private-key" {
			kind = KindPrivateKey
		}
		if r.Kind != "" {
			if !user || !customKind.MatchString(r.Kind) {
				return fmt.Errorf("rule %q: kind %q must be upper case, at most 24 characters", r.ID, r.Kind)
			}
			kind = Kind(r.Kind)
		}
		sd.all = append(sd.all, r.ID)
		if disabled[r.ID] {
			continue
		}
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			if user {
				return fmt.Errorf("rule %q: %w", r.ID, err)
			}
			sd.skipped++
			continue
		}
		kws := make([]string, len(r.Keywords))
		for i, k := range r.Keywords {
			kws[i] = strings.ToLower(k)
		}
		if user {
			sd.user[r.ID] = true
		} else {
			sd.gitleaks[r.ID] = true
		}
		sd.rules = append(sd.rules, secretRule{r.ID, re, kws, r.Entropy, r.SecretGroup, kind, allowlists(r.Allowlist, r.Allowlists)})
	}
	return nil
}

// loadBuiltin 在 gitleaks.toml 缺失时提供一组兜底规则。
func (sd *secretDetector) loadBuiltin(disabled map[string]bool) {
	builtin := []struct {
		id, pat string
		kws     []string
	}{
		{"openai-key", `sk-(?:proj-)?[A-Za-z0-9_-]{20,}`, []string{"sk-"}},
		{"aws-access-key", `AKIA[0-9A-Z]{16}`, []string{"akia"}},
		{"github-token", `gh[pousr]_[A-Za-z0-9]{36,}`, []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}},
		{"google-api-key", `AIza[0-9A-Za-z_-]{35}`, []string{"aiza"}},
		{"slack-token", `xox[baprs]-[0-9A-Za-z-]{10,}`, []string{"xox"}},
		{"jwt", `eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, []string{"eyj"}},
		{"private-key", `-----BEGIN[A-Z ]*PRIVATE KEY-----`, []string{"private key"}},
	}
	for _, b := range builtin {
		sd.all = append(sd.all, b.id)
		if disabled[b.id] {
			continue
		}
		kind := KindSecret
		if b.id == "private-key" {
			kind = KindPrivateKey
		}
		sd.rules = append(sd.rules, secretRule{b.id, regexp.MustCompile(b.pat), b.kws, 0, 0, kind, nil})
	}
}

// detect 返回密钥/凭证的命中区间。
func (sd *secretDetector) detect(text string, hasContextKeyword, hasEntropyKeyword bool) []span {
	var spans []span

	// gitleaks 规则：关键词预筛 —— 一遍扫描找出文本里出现了哪些规则的关键词，
	// 只对这些规则跑正则
	applies := sd.keywords.scan(text)
	for i := range sd.rules {
		r := &sd.rules[i]
		if !applies[i] {
			continue
		}
		for _, m := range r.re.FindAllStringSubmatchIndex(text, -1) {
			s, e := secretOf(m, r.secretGroup)
			if s < 0 || s >= e {
				continue
			}
			if r.entropy > 0 && shannonEntropy(text[s:e]) < r.entropy {
				continue // 复刻 gitleaks 的熵阈值，压低误报
			}
			if sd.allowed(r, text, s, e, m[0], m[1]) {
				continue
			}
			// 命中含 URL 或域名前缀（generic-api-key 把 api.x.com:path 一起吃的情形）
			// 或明显是模板/UUID/hash/业务 ID/占位符/JSON 噪声时跳过。
			// 注意：不能用 Route 3 的 isOnPathOrURLBoundary，那会误杀 AWS Secret Access Key
			// （含 base64 的 / 字符）这类合法但带斜杠的密钥。
			cand := text[s:e]
			if looksLikeURLMatch(cand) ||
				isTemplateVar(cand) || isHexHash(cand) || isUUID(cand) ||
				isBusinessIDAssignment(cand) ||
				isLikelyPlaceholder(cand) || hasJSONNoise(cand) {
				continue
			}
			spans = append(spans, span{s, e, r.kind, r.id})
		}
	}
	// 上下文口令：只脱掉 value（第 2 个分组）
	if !sd.noContext && hasContextKeyword {
		for _, m := range reContextSecret.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 6 && m[4] >= 0 {
				value := text[m[4]:m[5]]
				// 口令类关键词归 PASSWORD，其余（密钥、token 等）归 SECRET
				kind := KindSecret
				switch strings.ToLower(text[m[2]:m[3]]) {
				case "密码", "口令", "password", "passwd", "pwd":
					kind = KindPassword
				}
				// 模板变量（${TOKEN} / {{ X }} 等）不是真值，跳过；代码里给密钥起的名字、
				// 版本号、路径、文件行号、代码表达式也不是（见 fieldvalue.go）
				if isTemplateVar(value) || namesASecret(value) || versionValue(value) || pathValue(value) || lineRef(value) ||
					codeValue(value, kind == KindPassword) {
					continue
				}
				// 低熵短串（"REPLACE_ME" / "TODO" / "null" / "abc" 等占位符）跳过
				if len(value) <= 16 && shannonEntropy(value) < 3.0 {
					continue
				}
				spans = append(spans, span{m[4], m[5], kind, "context-secret"})
			}
		}
	}
	// 高熵兜底：直接扫描 [A-Za-z0-9+/=_-]{20,} 连续区间
	if !sd.noEntropy && hasEntropyKeyword {
		n := len(text)
		for pos := 0; pos < n; {
			if !entropyTokenChar[text[pos]] {
				pos++
				continue
			}
			s := pos
			pos++
			for pos < n && entropyTokenChar[text[pos]] {
				pos++
			}
			e := pos
			if e-s < 20 {
				continue
			}
			// NAME=value is one run of the token's characters; the value is
			// the candidate, its name never a part of it.
			if i := strings.IndexByte(text[s:e], '='); i > 0 && s+i+1 < e && text[s+i+1] != '=' && identRe.MatchString(text[s:s+i]) {
				s += i + 1
				if e-s < 16 {
					continue
				}
			}
			cand := text[s:e]

			strong := hasStrongSecretContext(text, s, e)
			// 强上下文（Bearer / token= 等）凌驾于路径检查：避免 Bearer abc/xyz== 被路径规则误放
			if !strong && isOnPathOrURLBoundary(text, s, e) {
				continue
			}
			// 形态识别：模板变量 / 标准 hash / UUID / 业务 ID 都不是密钥
			if isTemplateVar(cand) || isHexHash(cand) || isUUID(cand) || isBusinessIDAssignment(cand) {
				continue
			}
			// 只在附近有密钥语义关键词时才做熵判断：无语境的随机串（base64、
			// 随机 ID、压缩代码）不算密钥
			if !hasSecretContext(text, s, e) {
				continue
			}
			if shannonEntropy(cand) >= entropyMin {
				spans = append(spans, span{s, e, KindSecret, "high-entropy"})
			}
		}
	}
	return spans
}

// secretOf is where the secret of a gitleaks match m is: its secretGroup,
// or as gitleaks has it when that is unset, the first capture group that
// took something, or else the whole match.
func secretOf(m []int, group int) (int, int) {
	if group > 0 {
		if 2*group+1 < len(m) && m[2*group] >= 0 {
			return m[2*group], m[2*group+1]
		}
		return m[0], m[1]
	}
	for g := 1; 2*g+1 < len(m); g++ {
		if m[2*g] >= 0 && m[2*g] < m[2*g+1] {
			return m[2*g], m[2*g+1]
		}
	}
	return m[0], m[1]
}

// allowed says an allowlist of rule r, or of its file, lets the finding
// text[s:e] of the match text[ms:me] through.
func (sd *secretDetector) allowed(r *secretRule, text string, s, e, ms, me int) bool {
	for _, lists := range [][]allowlist{r.allow, sd.allow} {
		for _, a := range lists {
			if a.allows(text, s, e, ms, me) {
				return true
			}
		}
	}
	return false
}

// isOnPathOrURLBoundary 判断 [start,end) 是否处于路径 / URL / 哈希等"非密钥"上下文。
// 命中即跳过，避开 ls /a/AbCd...、s3://bucket/key、@sha256:hash 这类实际遇到的误伤。
func isOnPathOrURLBoundary(text string, start, end int) bool {
	if strings.ContainsAny(text[start:end], pathInternalChars) {
		return true
	}
	if start > 0 && strings.IndexByte(pathBoundaryChars, text[start-1]) >= 0 {
		return true
	}
	if end < len(text) && strings.IndexByte(pathBoundaryChars, text[end]) >= 0 {
		return true
	}
	lo := start - 8
	if lo < 0 {
		lo = 0
	}
	look := text[lo:start]
	for _, p := range urlPrefixes {
		if strings.Contains(look, p) {
			return true
		}
	}
	return false
}

// hasSecretContext 检查 [start-contextLookback, end) 区间是否出现密钥语义关键词，
// 不命中时高熵兜底不生效。
func hasSecretContext(text string, start, end int) bool {
	lo := start - contextLookback
	if lo < 0 {
		lo = 0
	}
	return reSecretContext.MatchString(text[lo:end])
}

// hasStrongSecretContext 比 hasSecretContext 更严：要求"关键词紧贴候选串"，
// 中间只能是空白 / = / : / 引号 这种"赋值分隔"字符。这是真正的赋值结构，能与
// 路径里碰巧含 api_key 的情况区分开（api_key.example.com/AbCd... 不是赋值）。
// 命中时高熵兜底会绕过 Step 1 路径检查，避免漏 Bearer xxx==/yyy 这类带 / 的真密钥。
func hasStrongSecretContext(text string, start, end int) bool {
	lo := start - contextLookback
	if lo < 0 {
		lo = 0
	}
	// HTTP Authorization 头标准形态特别处理：Authorization: <scheme> <candidate>
	if reAuthHeaderPrefix.MatchString(text[lo:start]) {
		return true
	}
	region := text[lo:end]
	candStartInRegion := start - lo
	// Only a keyword that starts before the candidate, or at its start as in
	// token=AbCd…, can name it; one inside it is a part of a longer name,
	// as docs/adr/0015-windows-credential-manager has one.
	var last []int
	for _, loc := range reSecretContext.FindAllStringIndex(region, -1) {
		if loc[0] <= candStartInRegion {
			last = loc
		}
	}
	if last == nil {
		return false
	}
	// 关键词结束 >= 候选起点 → 紧贴或跨过候选起点 → 强。
	// 也包含 api keyxxx 这种关键词跨过候选起点的情况，避免下面切片起点大于终点。
	if last[1] >= candStartInRegion {
		return true
	}
	// 关键词在 lookback 里：检查关键词结束 → 候选起点 之间是否只剩赋值字符
	between := region[last[1]:candStartInRegion]
	for i := 0; i < len(between); i++ {
		if strings.IndexByte(assignmentChars, between[i]) < 0 {
			return false
		}
	}
	return true
}

// isTemplateVar 识别模板占位符：{{...}} / ${...} / %{...} / <...>。
func isTemplateVar(s string) bool { return reTemplateVar.MatchString(s) }

// isHexHash 识别 md5(32) / sha1(40) / sha256(64) 长度的纯 hex 串。
func isHexHash(s string) bool {
	n := len(s)
	return (n == 32 || n == 40 || n == 64) && reHexOnly.MatchString(s)
}

// isUUID 识别标准 8-4-4-4-12 UUID。
func isUUID(s string) bool { return reUUID.MatchString(s) }

// isBusinessIDAssignment 看 = 左边的变量名是否以业务 ID 后缀结尾（_id / _uuid / _no ...）。
// 这类是业务标识符，不是凭证。但若变量名同时含凭证语义词（key/secret/token/auth/password
// /credential），仍按密钥处理 —— 应对 AWS_ACCESS_KEY_ID 这种官方约定的环境变量名。
func isBusinessIDAssignment(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	name := strings.ToLower(s[:eq])
	for _, k := range []string{"key", "secret", "token", "auth", "password", "credential"} {
		if strings.Contains(name, k) {
			return false
		}
	}
	for _, suf := range benignIDSuffixes {
		if strings.HasSuffix(name, suf) {
			return true
		}
	}
	return false
}

// shannonEntropy 按字节计算香农熵（bits/byte）。
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]float64
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	ent := 0.0
	for _, c := range freq {
		if c > 0 {
			p := c / n
			ent -= p * math.Log2(p)
		}
	}
	return ent
}
