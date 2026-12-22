package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// expected.json 由 Node.js 按 cap.js 官方算法生成（见仓库说明），
// 用于校验 Go 实现与浏览器端行为一致。
type expectedData struct {
	Token      string                `json:"token"`
	Challenge  struct{ C, S, D int } `json:"challenge"`
	Salts      []string              `json:"salts"`
	Targets    []string              `json:"targets"`
	Nonces     []uint64              `json:"nonces"`
	NonceInstr string                `json:"nonce_instr"`
	State      map[string]int64      `json:"state"`
	StateMixed map[string]int64      `json:"state_mixed"`
	GenSamples []string              `json:"gen_samples"`
}

func loadExpected(t *testing.T, prefix string) *expectedData {
	t.Helper()
	buf, err := os.ReadFile("testdata/expected" + prefix + ".json")
	if err != nil {
		t.Fatalf("读取期望数据失败: %v", err)
	}
	var e expectedData
	if err := json.Unmarshal(buf, &e); err != nil {
		t.Fatalf("解析期望数据失败: %v", err)
	}
	return &e
}

// TestCapGen 校验确定性字符串生成与 JS 实现一致
func TestCapGen(t *testing.T) {
	e := loadExpected(t, "")
	cases := []struct {
		seed string
		n    int
	}{
		{"abc", 8},
		{"abc", 32},
		{e.Token + "1", 16},
		{e.Token + "1d", 6},
	}
	for i, c := range cases {
		got := capGen(c.seed, c.n)
		if got != e.GenSamples[i] {
			t.Errorf("capGen(%q,%d) = %q, want %q", c.seed, c.n, got, e.GenSamples[i])
		}
	}
}

// TestCapSolve 校验 PoW 求解结果与浏览器端一致（最小 nonce）
func TestCapSolve(t *testing.T) {
	e := loadExpected(t, "")
	for i := range e.Salts {
		got := capSolve(e.Salts[i], e.Targets[i])
		if got != e.Nonces[i] {
			t.Errorf("capSolve(#%d) = %d, want %d", i+1, got, e.Nonces[i])
		}
	}
}

// TestSolveCapPowOrder 校验并发生成时题目顺序与盐值对应关系正确
func TestSolveCapPowOrder(t *testing.T) {
	e := loadExpected(t, "")
	got := solveCapPow(e.Token, len(e.Salts), e.Challenge.S, e.Challenge.D)
	for i := range got {
		if got[i] != e.Nonces[i] {
			t.Errorf("solveCapPow 第 %d 题 = %d, want %d", i+1, got[i], e.Nonces[i])
		}
	}
}

// TestEvalInstrState 校验 instrumentation 脚本 state 的离线复刻结果
// 覆盖两代脚本格式：v1（块尾有 &0x7FFFFFFF 归一化）与 v2（直接收集返回）
func TestEvalInstrState(t *testing.T) {
	for _, prefix := range []string{"", "_v2"} {
		e := loadExpected(t, prefix)
		js, err := os.ReadFile("testdata/instr" + prefix + ".js")
		if err != nil {
			t.Fatalf("读取脚本样本失败: %v", err)
		}
		got, err := evalInstrState(string(js))
		if err != nil {
			t.Fatalf("解析 state 失败（%s）: %v", prefix, err)
		}
		if len(got) != len(e.State) {
			t.Fatalf("state 字段数量 = %d, want %d", len(got), len(e.State))
		}
		for k, want := range e.State {
			v, ok := got[k].(int64)
			if !ok {
				t.Fatalf("state[%s] 类型异常: %T", k, got[k])
			}
			if v != want {
				t.Errorf("state[%s] = %d, want %d", k, v, want)
			}
		}
	}
}

// TestBuildInstr 校验完整 instr 构造（nonce、state、指纹、时间戳）
func TestBuildInstr(t *testing.T) {
	for _, prefix := range []string{"", "_v2"} {
		e := loadExpected(t, prefix)
		buf, err := os.ReadFile("testdata/challenge" + prefix + ".json")
		if err != nil {
			t.Fatalf("读取 challenge 样本失败: %v", err)
		}
		var ch capChallengeResp
		if err := json.Unmarshal(buf, &ch); err != nil {
			t.Fatalf("解析 challenge 样本失败: %v", err)
		}
		if _, err := base64.StdEncoding.DecodeString(ch.Instrumentation); err != nil {
			t.Fatalf("样本 instrumentation 不是合法 base64: %v", err)
		}
		instr, err := buildInstr(ch.Instrumentation)
		if err != nil {
			t.Fatalf("构造 instr 失败（%s）: %v", prefix, err)
		}
		if instr["i"] != e.NonceInstr {
			t.Errorf("instr.i = %v, want %s", instr["i"], e.NonceInstr)
		}
		state, ok := instr["state"].(map[string]any)
		if !ok {
			t.Fatalf("instr.state 类型异常: %T", instr["state"])
		}
		if prefix == "" {
			// 旧版：state 为原始值 + p 指纹 + ts
			for k, want := range e.State {
				if got, _ := state[k].(int64); got != want {
					t.Errorf("instr.state[%s] = %v, want %d", k, state[k], want)
				}
			}
			fp, ok := instr["p"].(map[string]any)
			if !ok || fp["ua"] != userAgent || fp["webdriver"] != false {
				t.Errorf("instr.p 指纹异常: %v", instr["p"])
			}
			if ts, _ := instr["ts"].(int64); ts <= 0 {
				t.Errorf("instr.ts 异常: %v", instr["ts"])
			}
			continue
		}
		// 新版：{i, state（混叠值）, d（指纹 JSON）}
		if _, has := instr["p"]; has {
			t.Error("新版 instr 不应包含 p 字段")
		}
		d, _ := instr["d"].(string)
		if len(d) < 1000 {
			t.Errorf("instr.d 异常: 长度 %d", len(d))
		}
		if len(state) != len(e.State) {
			t.Fatalf("state 字段数量 = %d, want %d", len(state), len(e.State))
		}
		for k, v := range state {
			n, ok := v.(int64)
			if !ok || n < 100000 || n > 999999 {
				t.Errorf("state[%s] = %v，应为 100000~999999 的混叠值", k, v)
			}
		}
	}
}

// TestMixCapState 用 Node 权威计算的对拍值校验混叠逻辑（固定 d 样本）
func TestMixCapState(t *testing.T) {
	e := loadExpected(t, "_v2")
	if e.StateMixed == nil {
		t.Fatal("expected_v2.json 缺少 state_mixed（请用 gen_expected.js 重新生成）")
	}
	dBytes, err := os.ReadFile("testdata/captured_d.txt")
	if err != nil {
		t.Fatalf("读取 captured_d.txt 失败: %v", err)
	}
	jsBytes, err := os.ReadFile("testdata/instr_v2.js")
	if err != nil {
		t.Fatalf("读取 instr_v2.js 失败: %v", err)
	}
	raw, err := evalInstrState(string(jsBytes))
	if err != nil {
		t.Fatalf("解析 state 失败: %v", err)
	}
	got, err := mixCapState(string(jsBytes), raw, string(dBytes))
	if err != nil {
		t.Fatalf("混叠计算失败: %v", err)
	}
	if len(got) != len(e.StateMixed) {
		t.Fatalf("混叠字段数量 = %d, want %d", len(got), len(e.StateMixed))
	}
	for k, want := range e.StateMixed {
		if v, _ := got[k].(int64); v != want {
			t.Errorf("mixed[%s] = %d, want %d", k, v, want)
		}
	}
}

// TestSerializeCapturedD 校验自定义序列化与真实浏览器产物逐字节一致
func TestSerializeCapturedD(t *testing.T) {
	raw, err := os.ReadFile("testdata/captured_d.txt")
	if err != nil {
		t.Fatalf("读取 captured_d.txt 失败: %v", err)
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("captured_d.txt 不是合法 JSON: %v", err)
	}
	if got := serializeJV(anyToJV(parsed)); got != string(raw) {
		t.Errorf("序列化结果与真实样本不一致:\n got  len=%d\n want len=%d", len(got), len(raw))
	}
}

// TestEvalJSExpr 校验表达式解释器的 32 位运算语义
func TestEvalJSExpr(t *testing.T) {
	vars := map[string]int64{"a": 255, "b": 16, "c": 7}
	fns := map[string]func([]int64) (int64, error){"gm": gmDOMCompute, "cs": csMix}
	cases := []struct {
		expr string
		want int64
	}{
		{"a", 255},
		{"~a", -256},
		{"a & b", 16},
		{"a | b", 255},
		{"a ^ b", 239},
		{"a >> 4", 15},
		{"b << 2", 64},
		{"((a^107065)&0x7FFFFFFF)%900000+100000", 207206},
		{"~0", -1},
		{"cs(a,b,c)", int64(int32(255^16) | int32(16^7))},
	}
	for _, c := range cases {
		got, err := evalJSExpr(c.expr, vars, fns)
		if err != nil {
			t.Errorf("evalJSExpr(%q) 报错: %v", c.expr, err)
			continue
		}
		if got != c.want {
			t.Errorf("evalJSExpr(%q) = %d, want %d", c.expr, got, c.want)
		}
	}
	if _, err := evalJSExpr("1/0", vars, fns); err == nil {
		t.Error("非法表达式应报错")
	}
	if _, err := evalJSExpr("a + ", vars, fns); err == nil {
		t.Error("截断表达式应报错")
	}
}

// TestCsMixAndGMDOM 校验两个运算函数与 JS 语义一致
func TestCsMixAndGMDOM(t *testing.T) {
	if got, _ := csMix([]int64{216, 211, 136}); got != int64(int32(216^211)|int32(211^136)) {
		t.Errorf("csMix 结果异常: %d", got)
	}
	if got, err := gmDOMCompute([]int64{140, 216, 216}); err != nil || got < 0 || got > 255 {
		t.Errorf("gmDOMCompute 结果异常: %d, %v", got, err)
	}
	if _, err := gmDOMCompute([]int64{1, 2}); err == nil {
		t.Error("参数数量错误应报错")
	}
}

// TestExtractCapEndpoint 校验验证码接口地址提取
func TestExtractCapEndpoint(t *testing.T) {
	if got := extractCapEndpoint(`<cap-widget data-cap-api-endpoint="https://capjs.net/abc/">`); got != "https://capjs.net/abc/" {
		t.Errorf("extractCapEndpoint = %q", got)
	}
	if got := extractCapEndpoint(`<cap-widget data-cap-api-endpoint="https://capjs.net/abc">`); got != "https://capjs.net/abc/" {
		t.Errorf("缺少结尾斜杠时应补全: %q", got)
	}
	if got := extractCapEndpoint(`<div>无验证码</div>`); got != "" {
		t.Errorf("无验证码时应返回空: %q", got)
	}
}

// TestExtractSiteError 校验错误页文案提取
func TestExtractSiteError(t *testing.T) {
	// 真实错误页结构：title 里也含「出错了」，正文才是提示文案
	html := `<html><head><title>出错了 - 烧饼论坛</title></head><body>` +
		`<div class="main"><h1>出错了</h1><p>人机验证未通过，请重新验证后再试</p>` +
		`<a href="/">回到首页</a></div><script>var x = "出错了 不应被提取";</script></body></html>`
	got := extractSiteError(html)
	want := "人机验证未通过，请重新验证后再试"
	if got != want {
		t.Errorf("extractSiteError = %q, want %q", got, want)
	}
	if got := extractSiteError(`<html><body>每日签到</body></html>`); got != "" {
		t.Errorf("非错误页应返回空: %q", got)
	}
}

// TestCapGenLength 校验生成长度边界
func TestCapGenLength(t *testing.T) {
	for _, n := range []int{1, 6, 7, 8, 9, 32, 33, 64} {
		if got := capGen("seed"+strconv.Itoa(n), n); len(got) != n {
			t.Errorf("capGen 长度 = %d, want %d", len(got), n)
		}
	}
}

// TestCapDTemplateMatchesSample 校验内联模板与真实浏览器采样样本一致（仅 el 可变）。
// 服务端会对 d 做跨字段一致性校验，模板被误改会直接导致人机验证被拒，
// 因此这里做逐字段比对，防止后续维护引入偏差。
func TestCapDTemplateMatchesSample(t *testing.T) {
	sample, err := os.ReadFile("testdata/captured_d_edge158.txt")
	if err != nil {
		t.Fatalf("读取样本失败: %v", err)
	}
	var want, got map[string]any
	if err := json.Unmarshal(sample, &want); err != nil {
		t.Fatalf("样本不是合法 JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(capDTemplate), &got); err != nil {
		t.Fatalf("模板不是合法 JSON: %v", err)
	}
	// el 为脚本运行耗时，允许随机化
	want["el"] = 0
	got["el"] = 0
	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(got)
	if string(wb) != string(gb) {
		t.Errorf("模板与真实样本不一致：\n got len=%d\n want len=%d", len(gb), len(wb))
	}

	// 载荷内各处 UA 必须与请求头 UA 一致（服务端会交叉比对）
	var full struct {
		UA string `json:"ua"`
		P  struct {
			UA      string `json:"ua"`
			MainNav struct {
				UA string `json:"ua"`
			} `json:"mainNav"`
			WorkerNav struct {
				UA string `json:"ua"`
			} `json:"workerNav"`
		} `json:"p"`
		HP struct {
			Nav struct {
				UA string `json:"ua"`
			} `json:"nav"`
		} `json:"hp"`
	}
	if err := json.Unmarshal([]byte(capDTemplate), &full); err != nil {
		t.Fatalf("模板解析失败: %v", err)
	}
	for name, ua := range map[string]string{
		"p.ua":           full.P.UA,
		"p.mainNav.ua":   full.P.MainNav.UA,
		"p.workerNav.ua": full.P.WorkerNav.UA,
		"hp.nav.ua":      full.HP.Nav.UA,
	} {
		if ua != userAgent {
			t.Errorf("%s = %q 与请求头 userAgent %q 不一致", name, ua, userAgent)
		}
	}
}

// TestEncodeInstrD 校验 d 的加密封装与脚本内实现逐字节一致
// （期望值由 Node.js 按 testdata/instr_v3.js 中的编码函数算出）
func TestEncodeInstrD(t *testing.T) {
	js := `var ssg2tf1f=function(s){var b=new TextEncoder().encode(s),x=1195901454|0,c=182,o=[];for(var i=0;i<b.length;i++){x^=x<<13;x^=x>>>17;x^=x<<5;c=b[i]^(x&255)^c;o.push(c)}`
	plain := `{"ag":[],"el":977,"v":1}`
	if got, want := encodeInstrD(js, plain), "B3kOi6io+UYpWSTi4qfvb6YRUvj0XVWS"; got != want {
		t.Errorf("encodeInstrD = %q, want %q", got, want)
	}
	// 脚本不带编码函数时原样返回明文（旧协议）
	if got := encodeInstrD("var x=1;", plain); got != plain {
		t.Errorf("旧协议应返回明文，got %q", got)
	}
}

// TestCapLayoutD 校验能从 2026-12 版样例脚本反推布局种子，
// 并生成服务端 closeLayout 可还原的别名 d。
func TestCapLayoutD(t *testing.T) {
	buf, err := os.ReadFile("testdata/instr_v3.js")
	if err != nil {
		t.Fatalf("读取 instr_v3.js 失败: %v", err)
	}
	js := string(buf)
	seed, ok := capLayoutSeed(js)
	if !ok {
		t.Fatal("布局种子反推失败")
	}

	d, err := buildCapD(js)
	if err != nil {
		t.Fatalf("生成 d 失败: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(d), &parsed); err != nil {
		t.Fatalf("d 不是合法 JSON: %v", err)
	}
	// 服务端要求 canonical（键排序）序列化
	if got := serializeJS(anyToJV(parsed)); got != d {
		t.Error("d 不是与 JSON.stringify 等价的 canonical 序列化")
	}

	// 顶层键必须能按种子还原为服务端认识的字段
	aliasToKey := make(map[string]string, len(capDATAKeys))
	for k := range capDATAKeys {
		aliasToKey[capLayoutAlias(seed, "t:", k)] = k
	}
	seen := make(map[string]bool, len(parsed))
	for k := range parsed {
		key, ok := aliasToKey[k]
		if !ok {
			t.Errorf("d 含无法还原的顶层字段 %q", k)
			continue
		}
		seen[key] = true
	}
	for _, k := range []string{"v", "el", "p", "ag", "hp", "vp", "ia", "bh", "ce"} {
		if !seen[k] {
			t.Errorf("d 缺少字段 %s", k)
		}
	}

	// 指纹字段（p 内部）也必须使用别名，且都能反查回真实字段名
	p, _ := parsed[capLayoutAlias(seed, "t:", "p")].(map[string]any)
	if len(p) < 20 {
		t.Fatalf("指纹字段数量异常: %d", len(p))
	}
	probeKeys := make(map[string]string, len(p))
	for k := range p {
		for _, real := range []string{"ua", "mainNav", "sg", "tamper", "glsh", "workerNav", "hev", "webglRenderer"} {
			if capLayoutAlias(seed, "p:", real) == k {
				probeKeys[k] = real
			}
		}
	}
	for _, real := range []string{"ua", "mainNav", "sg", "tamper"} {
		found := false
		for _, v := range probeKeys {
			if v == real {
				found = true
			}
		}
		if !found {
			t.Errorf("指纹缺少字段 %s 的别名", real)
		}
	}

	// el 为脚本运行耗时，必须在合理范围
	el, _ := parsed[capLayoutAlias(seed, "t:", "el")].(float64)
	if el < 100 || el > 5000 {
		t.Errorf("el = %v 超出合理范围", el)
	}
}
