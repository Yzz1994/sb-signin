package main

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strconv"
	"testing"
)

// TestCapV4TemplateConsistency 校验 v4 指纹模板中各处的 UA/品牌列表与请求头 UA 一致
// （服务端会跨字段比对，模板被误改会直接导致人机验证被拒）。
func TestCapV4TemplateConsistency(t *testing.T) {
	vals, err := capV4Load()
	if err != nil {
		t.Fatalf("加载 v4 模板失败: %v", err)
	}
	ua, _ := vals.P["ua"].(string)
	if ua != userAgent {
		t.Errorf("p.ua = %q 与请求头 userAgent %q 不一致", ua, userAgent)
	}
	for _, sem := range []string{"mainNav", "workerNav"} {
		if obj, ok := vals.P[sem].(map[string]any); ok {
			if u, _ := obj["ua"].(string); u != userAgent {
				t.Errorf("p.%s.ua = %q 与 userAgent 不一致", sem, u)
			}
		}
	}
	if hp, ok := vals.Top["hp"].(map[string]any); ok {
		if nav, ok := hp["nav"].(map[string]any); ok {
			if u, _ := nav["ua"].(string); u != userAgent {
				t.Errorf("hp.nav.ua = %q 与 userAgent 不一致", u)
			}
		}
	}
	if sg, ok := vals.SG["userAgent"].(map[string]any); ok {
		if u, _ := sg["v"].(string); u != userAgent {
			t.Errorf("sg.userAgent.v = %q 与 userAgent 不一致", u)
		}
	}
	// 模板中不得再出现旧版本 UA
	for sem, v := range vals.P {
		if s, ok := v.(string); ok && len(s) > 20 && bytes.Contains([]byte(s), []byte("Chrome/158.0.0.0")) {
			t.Errorf("p.%s 仍为旧版 UA: %q", sem, s)
		}
	}
}

// TestDecodeCapturedV4 校验 ChaCha20+zlib 解密实现与真实浏览器抓包样本一致。
func TestDecodeCapturedV4(t *testing.T) {
	jsb, err := os.ReadFile("testdata/instr_v4.js")
	if err != nil {
		t.Fatalf("读取脚本失败: %v", err)
	}
	encb, err := os.ReadFile("testdata/captured_d_v4_enc.txt")
	if err != nil {
		t.Fatalf("读取样本失败: %v", err)
	}
	want, err := os.ReadFile("testdata/captured_d_v4_plain.json")
	if err != nil {
		t.Fatalf("读取明文失败: %v", err)
	}
	js := string(jsb)
	m := reCapV4EncKey.FindStringSubmatch(js)
	if m == nil {
		t.Fatal("样本脚本缺少加密常量")
	}
	parts := bytes.Split([]byte(m[1]), []byte(","))
	w := make([]int32, 13)
	for i, p := range parts {
		v, err := strconv.ParseInt(string(p), 10, 64)
		if err != nil {
			t.Fatalf("常量解析失败: %v", err)
		}
		w[i] = int32(v)
	}
	d, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(encb)))
	if err != nil {
		t.Fatalf("base64 解码失败: %v", err)
	}
	if len(d) < 13 {
		t.Fatalf("样本长度异常: %d", len(d))
	}
	pt := chacha20V4(w, d[:12], d[12:])
	flag := pt[0]
	body := pt[1:]
	if flag == 1 {
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("zlib 解压失败: %v", err)
		}
		body, err = io.ReadAll(zr)
		if err != nil {
			t.Fatalf("zlib 读取失败: %v", err)
		}
	}
	if string(body) != string(want) {
		t.Fatalf("解密明文与样本不一致（got %d 字节, want %d 字节）", len(body), len(want))
	}
}

// TestBuildCapV4Sample 校验用当次脚本 + 静态模板重建的 d 明文与真实浏览器样本一致
// （el 运行耗时与探测日志数组除外）。
func TestBuildCapV4Sample(t *testing.T) {
	jsb, err := os.ReadFile("testdata/instr_v4.js")
	if err != nil {
		t.Fatalf("读取脚本失败: %v", err)
	}
	gotStr, err := buildCapV4(string(jsb))
	if err != nil {
		t.Fatalf("buildCapV4 失败: %v", err)
	}
	var got, want any
	if err := json.Unmarshal([]byte(gotStr), &got); err != nil {
		t.Fatalf("生成结果不是合法 JSON: %v", err)
	}
	wantB, err := os.ReadFile("testdata/captured_d_v4_plain.json")
	if err != nil {
		t.Fatalf("读取样本失败: %v", err)
	}
	if err := json.Unmarshal(wantB, &want); err != nil {
		t.Fatalf("样本解析失败: %v", err)
	}
	// 对齐已知可变项：顶层 el（脚本运行耗时）与探测日志（我们固定为空）
	if gTop, ok := got.([]any); ok {
		if wTop, ok := want.([]any); ok && len(gTop) == len(wTop) {
			for i := range gTop {
				// el 是随机耗时：把某个数值字段对齐；日志数组（样本中 17 条）固定空
				if ga, ok := gTop[i].([]any); ok {
					if wa, ok := wTop[i].([]any); ok && len(ga) == len(wa) {
						for j := range ga {
							if wArr, ok := wa[j].([]any); ok && len(wArr) > 10 {
								if gArr, ok := ga[j].([]any); ok && len(gArr) == 0 {
									ga[j] = wArr
								}
							}
						}
					}
				}
			}
		}
	}
	// el：顶层中处于 400~1000 的单个数值字段视为 el，与样本对齐
	if gTop, ok := got.([]any); ok {
		if wTop, ok := want.([]any); ok {
			for i := range gTop {
				if gf, ok := gTop[i].(float64); ok && gf >= 400 && gf < 1000 {
					if wf, ok := wTop[i].(float64); ok && wf >= 400 && wf < 1000 {
						gTop[i] = wf
					}
				}
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		gs, _ := json.Marshal(got)
		ws, _ := json.Marshal(want)
		t.Fatalf("重建明文与样本不一致：\n got=%s\n want=%s", truncateStr(string(gs), 800), truncateStr(string(ws), 800))
	}
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// TestEncodeInstrDV4Roundtrip 校验新协议上报编码可被自身解密还原。
func TestEncodeInstrDV4Roundtrip(t *testing.T) {
	jsb, err := os.ReadFile("testdata/instr_v4.js")
	if err != nil {
		t.Skip(err)
	}
	js := string(jsb)
	plain := `[{"a":1},[1,2,3],"中文😀"]`
	enc, err := encodeInstrDV4(js, plain)
	if err != nil {
		t.Fatalf("encodeInstrDV4 失败: %v", err)
	}
	m := reCapV4EncKey.FindStringSubmatch(js)
	parts := bytes.Split([]byte(m[1]), []byte(","))
	w := make([]int32, 13)
	for i, p := range parts {
		v, _ := strconv.ParseInt(string(p), 10, 64)
		w[i] = int32(v)
	}
	d, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("base64 失败: %v", err)
	}
	pt := chacha20V4(w, d[:12], d[12:])
	body := pt[1:]
	if pt[0] == 1 {
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("zlib 失败: %v", err)
		}
		body, _ = io.ReadAll(zr)
	}
	if string(body) != plain {
		t.Fatalf("解密不还原：got %q want %q", body, plain)
	}
}
