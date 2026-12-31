package main

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// 2026-12 底 cap.js instrumentation 协议再次升级，本文件适配新协议：
//
//  1. 布局表 T：脚本内嵌一张随机生成的嵌套数组 T（每个 challenge 随机），
//     描述 d 明文各层字段的排列/子结构；对象字段以 fnv(name, seed)>>>16 的
//     数字哈希匹配（seed 每个 challenge 随机，从脚本解析）。顶层与探测项为
//     数组，位置由脚本中的随机下标赋值决定。
//  2. 探测项：脚本把 49 个探测函数（navigator/UA/屏幕/画布/webgl/字体等）的
//     返回值写入数组的随机下标；sg 控制信号探测是 36 项对象数组，顺序由脚本
//     内收集器数组的顺序决定（对象字段固定为 s/v/e）。
//  3. d 明文 = b5(布局变换(顶层数组))（紧凑、键排序序列化），上报前再经
//     deflate(zlib) 压缩 + ChaCha20 加密 + 前置 12 字节随机 nonce + base64。
//     ChaCha20 的 4 常量 + 8 key 字（共 13 项，末项为计数器 0）每次生成随机，
//     从脚本 p3 等价函数中解析。
//
// 指纹取值来自真实 Edge 159 采样（见 testdata/cap_values_v4.json），字段名与
// 采样时一致；脚本每次仅随机化布局/常量/变量名/下标顺序，语义不变。

//go:embed testdata/cap_values_v4.json
var capValuesV4JSON []byte

type capV4Values struct {
	Top map[string]any `json:"top"`
	P   map[string]any `json:"p"`
	SG  map[string]any `json:"sg"`
}

var (
	capV4LoadOnce sync.Once
	capV4Vals     capV4Values
	capV4LoadErr  error
)

func capV4Load() (*capV4Values, error) {
	capV4LoadOnce.Do(func() {
		if err := json.Unmarshal(capValuesV4JSON, &capV4Vals); err != nil {
			capV4LoadErr = fmt.Errorf("人机验证模板解析失败: %w", err)
		}
	})
	if capV4LoadErr != nil {
		return nil, capV4LoadErr
	}
	return &capV4Vals, nil
}

// ---- 布局表 T 解析与变换 ----

type capLayoutV4 struct {
	tables []any
	seed   uint32
}

var (
	reCapV4LayoutStart = regexp.MustCompile(`\(function\(\)\{var [\w$]+=\[\[`)
	reCapV4Seed        = regexp.MustCompile(`\?\+[\w$]+\[[\w$]+\]:[\w$]+\([\w$]+\[[\w$]+\],(\d+)\)>>>16`)
	reCapV4EncKey      = regexp.MustCompile(`\[(1634760805(?:,-?\d+){12})\]`)
)

// jsSkipString 从 i 处的引号字符开始跳过整个字符串字面量，返回结束后的下标。
func jsSkipString(js string, i int) int {
	q := js[i]
	i++
	for i < len(js) {
		if js[i] == '\\' {
			i += 2
			continue
		}
		if js[i] == q {
			return i + 1
		}
		i++
	}
	return len(js)
}

func jsPrevNonSpace(js string, i int) int {
	for j := i - 1; j >= 0; j-- {
		switch js[j] {
		case ' ', '\t', '\n', '\r':
			continue
		}
		return j
	}
	return -1
}

// jsSkipRegex 从 i 处的 '/' 开始跳过正则字面量，返回结束后的下标。
func jsSkipRegex(js string, i int) int {
	j := i + 1
	inClass := false
	for j < len(js) {
		if js[j] == '\\' {
			j += 2
			continue
		}
		if js[j] == '[' {
			inClass = true
		} else if js[j] == ']' {
			inClass = false
		} else if js[j] == '/' && !inClass {
			return j + 1
		} else if js[j] == '\n' {
			return j
		}
		j++
	}
	return len(js)
}

// jsRegexAllowed 判断 i 处的 '/' 是否更可能是正则字面量起点（否则按除号跳过）。
func jsRegexAllowed(js string, i int) bool {
	prev := jsPrevNonSpace(js, i)
	if prev < 0 {
		return true
	}
	return strings.ContainsRune("(,=:[!&|?{};+-*%^<>~", rune(js[prev]))
}

// jsBlockEnd 返回 open 处 '{' 对应的 '}' 下标（含字符串/模板/正则跳过），失败返回 -1。
func jsBlockEnd(js string, open int) int {
	depth := 0
	for i := open; i < len(js); {
		c := js[i]
		switch c {
		case '\'', '"', '`':
			i = jsSkipString(js, i)
			continue
		case '/':
			if i+1 < len(js) && js[i+1] == '/' {
				if k := strings.IndexByte(js[i:], '\n'); k >= 0 {
					i += k + 1
					continue
				}
				return -1
			}
			if i+1 < len(js) && js[i+1] == '*' {
				if k := strings.Index(js[i+2:], "*/"); k >= 0 {
					i += 2 + k + 2
					continue
				}
				return -1
			}
			if jsRegexAllowed(js, i) {
				i = jsSkipRegex(js, i)
				continue
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

// jsMatchParen 返回 open 处 '(' 对应的 ')' 下标。
func jsMatchParen(js string, open int) int {
	depth := 0
	for i := open; i < len(js); {
		c := js[i]
		switch c {
		case '\'', '"', '`':
			i = jsSkipString(js, i)
			continue
		case '/':
			if jsRegexAllowed(js, i) {
				i = jsSkipRegex(js, i)
				continue
			}
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

// jsExtractBalanced 从 start 处的 open 字符提取平衡的一段（用于 JSON 数组字面量）。
func jsExtractBalanced(js string, start int, open, close byte) (string, bool) {
	if start < 0 || start >= len(js) || js[start] != open {
		return "", false
	}
	depth := 0
	for i := start; i < len(js); {
		c := js[i]
		switch c {
		case '\'', '"', '`':
			i = jsSkipString(js, i)
			continue
		case '/':
			if jsRegexAllowed(js, i) {
				i = jsSkipRegex(js, i)
				continue
			}
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return js[start : i+1], true
			}
		}
		i++
	}
	return "", false
}

// parseCapLayoutV4 解析脚本中的布局表 T 与字段哈希种子。
func parseCapLayoutV4(js string) (*capLayoutV4, bool) {
	loc := reCapV4LayoutStart.FindStringIndex(js)
	if loc == nil {
		return nil, false
	}
	start := loc[1] - 2 // "[[ " 的第一个 '['
	lit, ok := jsExtractBalanced(js, start, '[', ']')
	if !ok {
		return nil, false
	}
	var tables []any
	if err := json.Unmarshal([]byte(lit), &tables); err != nil || len(tables) == 0 {
		return nil, false
	}
	sm := reCapV4Seed.FindStringSubmatch(js)
	if len(sm) < 2 {
		return nil, false
	}
	seed64, err := strconv.ParseInt(sm[1], 10, 64)
	if err != nil {
		return nil, false
	}
	return &capLayoutV4{tables: tables, seed: uint32(seed64)}, true
}

// capLayerChild 复刻脚本 c(e)：数字项无子层（-1），数组项取 [1] 作子层下标。
func capLayerChild(t any) int {
	if arr, ok := t.([]any); ok && len(arr) >= 2 {
		if f, ok := arr[1].(float64); ok {
			return int(f)
		}
	}
	return -1
}

// capLayerHash 复刻脚本 (typeof t[i]==="number"? t[i] : t[i][0])。
func capLayerHash(t any) (uint32, bool) {
	switch x := t.(type) {
	case float64:
		return uint32(int32(x)), true
	case []any:
		if len(x) >= 1 {
			if f, ok := x[0].(float64); ok {
				return uint32(int32(f)), true
			}
		}
	}
	return 0, false
}

// transform 复刻脚本中的布局函数 f(v, layer)：
//   - 非对象/负层/ null 原样返回；
//   - 数组：逐位置按 T[layer][i] 的子层递归，缺失项视为 undefined → {}；
//   - 对象：字段名数字串取数值、否则哈希 fnv(name,seed)>>>16 后匹配
//     T[layer][i] 的首项，命中则放到位置 i 并递归；未命中的键收进末尾额外对象。
func (l *capLayoutV4) transform(v any, layer int) any {
	switch v.(type) {
	case nil:
		return nil
	case bool, float64, string:
		return v
	}
	if layer < 0 {
		return v
	}
	if layer >= len(l.tables) {
		return v
	}
	tbl, ok := l.tables[layer].([]any)
	if !ok {
		return v
	}
	switch vv := v.(type) {
	case []any:
		o := make([]any, len(tbl))
		for i, te := range tbl {
			child := capLayerChild(te)
			if i < len(vv) {
				o[i] = l.transform(vv[i], child)
			} else {
				o[i] = map[string]any{} // undefined → {}
			}
		}
		return o
	case map[string]any:
		o := make([]any, len(tbl))
		for i := range o {
			o[i] = map[string]any{}
		}
		extras := map[string]any{}
		hasExtras := false
		for k, val := range vv {
			var h uint32
			if n, err := strconv.Atoi(k); err == nil && n >= 0 {
				h = uint32(n)
			} else {
				h = fnv1a32(k, l.seed) >> 16
			}
			idx := -1
			for i, te := range tbl {
				th, ok := capLayerHash(te)
				if ok && th == h {
					idx = i
					break
				}
			}
			if idx >= 0 {
				o[idx] = l.transform(val, capLayerChild(tbl[idx]))
			} else {
				extras[k] = val
				hasExtras = true
			}
		}
		if hasExtras {
			o = append(o, extras)
		}
		return o
	}
	return v
}

// ---- 脚本函数体提取 ----

type capJSFuncs struct {
	bodies        map[string]string // function/箭头函数体（含花括号）
	promiseBodies map[string]string // var X=new Promise(function(r){...}) 的函数体
}

var (
	reJSFuncDecl = regexp.MustCompile(`function ([\w$]+)\(`)
	reJSVarAssign = regexp.MustCompile(`(?:var |let |const )([\w$]+)=`)
)

func jsSkipSpaces(js string, i int) int {
	for i < len(js) {
		switch js[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

// parseCapJSFuncs 扫描脚本内所有命名函数/箭头函数/Promise 构造体，建立变量名到函数体的索引。
func parseCapJSFuncs(js string) *capJSFuncs {
	f := &capJSFuncs{bodies: map[string]string{}, promiseBodies: map[string]string{}}
	for _, loc := range reJSFuncDecl.FindAllStringSubmatchIndex(js, -1) {
		name := js[loc[2]:loc[3]]
		open := jsMatchParen(js, loc[1]-1) // loc[1]-1 是 '('
		if open < 0 {
			continue
		}
		b := jsSkipSpaces(js, open+1)
		if b < len(js) && js[b] == '{' {
			if end := jsBlockEnd(js, b); end > b {
				if _, ok := f.bodies[name]; !ok {
					f.bodies[name] = js[b : end+1]
				}
			}
		}
	}
	for _, loc := range reJSVarAssign.FindAllStringSubmatchIndex(js, -1) {
		name := js[loc[2]:loc[3]]
		i := jsSkipSpaces(js, loc[1])
		if i >= len(js) {
			continue
		}
		if strings.HasPrefix(js[i:], "async") {
			i = jsSkipSpaces(js, i+5)
		}
		switch {
		case strings.HasPrefix(js[i:], "function"):
			p := strings.IndexByte(js[i:], '(')
			if p < 0 {
				continue
			}
			q := jsMatchParen(js, i+p)
			if q < 0 {
				continue
			}
			b := jsSkipSpaces(js, q+1)
			if b < len(js) && js[b] == '{' {
				if end := jsBlockEnd(js, b); end > b {
					if _, ok := f.bodies[name]; !ok {
						f.bodies[name] = js[b : end+1]
					}
				}
			}
		case strings.HasPrefix(js[i:], "new Promise("):
			p := strings.Index(js[i:], "function")
			if p < 0 {
				continue
			}
			brace := strings.IndexByte(js[i+p:], '{')
			if brace < 0 {
				continue
			}
			b := i + p + brace
			if end := jsBlockEnd(js, b); end > b {
				f.promiseBodies[name] = js[b : end+1]
			}
		case js[i] == '(':
			q := jsMatchParen(js, i)
			if q < 0 {
				continue
			}
			j := jsSkipSpaces(js, q+1)
			if strings.HasPrefix(js[j:], "=>") {
				j = jsSkipSpaces(js, j+2)
				if j < len(js) && js[j] == '{' {
					if end := jsBlockEnd(js, j); end > j {
						if _, ok := f.bodies[name]; !ok {
							f.bodies[name] = js[j : end+1]
						}
					}
				}
			}
		case js[i] == '[' || js[i] == '{' || js[i] == '"' || js[i] == '\'' || js[i] == '`':
			// 字面量赋值，忽略
		default:
			// 单参箭头函数：async e=>{...}
			if isIdentStart(js[i]) {
				j := i
				for j < len(js) && isIdentPart(js[j]) {
					j++
				}
				k := jsSkipSpaces(js, j)
				if strings.HasPrefix(js[k:], "=>") {
					k = jsSkipSpaces(js, k+2)
					if k < len(js) && js[k] == '{' {
						if end := jsBlockEnd(js, k); end > k {
							if _, ok := f.bodies[name]; !ok {
								f.bodies[name] = js[k : end+1]
							}
						}
					}
				}
			}
		}
	}
	return f
}

// fnBodyAfter 解析调用参数处（逗号之后）的函数：内联 function / 变量名。
func (f *capJSFuncs) fnBodyAfter(js string, pos int) string {
	pos = jsSkipSpaces(js, pos)
	if pos >= len(js) {
		return ""
	}
	if strings.HasPrefix(js[pos:], "async") {
		pos = jsSkipSpaces(js, pos+5)
	}
	if strings.HasPrefix(js[pos:], "function") {
		p := strings.IndexByte(js[pos:], '(')
		if p < 0 {
			return ""
		}
		q := jsMatchParen(js, pos+p)
		if q < 0 {
			return ""
		}
		b := jsSkipSpaces(js, q+1)
		if b < len(js) && js[b] == '{' {
			if end := jsBlockEnd(js, b); end > b {
				return js[b : end+1]
			}
		}
		return ""
	}
	m := regexp.MustCompile(`^[\w$]+`).FindString(js[pos:])
	if m != "" {
		if b, ok := f.bodies[m]; ok {
			return b
		}
		if b, ok := f.promiseBodies[m]; ok {
			return b
		}
	}
	return ""
}

// ---- 探测语义分类 ----

func classifyProbeV4(body string) string {
	if body == "" {
		return ""
	}
	has := func(s string) bool { return strings.Contains(body, s) }
	switch {
	case has(`"screen."+`):
		return "instanceOverrides"
	case has(`Object.values(await`):
		return "sg"
	case has(`return !!navigator.userAgentData`):
		return "uaDataPresent"
	case has(`navigator.productSub`):
		return "productSub"
	case has(`navigator.languages||[]`):
		return "langs"
	case has(`navigator.deviceMemory`):
		return "deviceMemory"
	case has(`return navigator.userAgent`):
		return "ua"
	case has(`call(eval).length`):
		return "evalLen"
	case has(`dpr:devicePixelRatio`):
		return "screen"
	case has(`[outerWidth,outerHeight]`):
		return "outerWH"
	case has(`zxqv cap missing`):
		return "fm"
	case has(`font-size:72px`) && has(`"sans-serif","serif"`):
		return "fontWidths"
	case has(`mediaCapabilities`):
		return "mediaCap"
	case has(`😀👍🏽`):
		return "em"
	case has(`new URL("Q:/")`):
		return "urlq"
	case has(`new Float32Array(1)`) && has(`u[3]`):
		return "na"
	case has(`OffscreenCanvas(1,1)`):
		if has(`createObjectURL`) {
			return "workerNav"
		}
		return "mainNav"
	case has(`endings:"native"`):
		return "blobEndings"
	case has(`speechSynthesis`):
		return "voices"
	case has(`color-scheme`):
		return "activeText"
	case has(`{return navigator.maxTouchPoints}`):
		return "maxTouchPoints"
	case has(`modelContextTesting`):
		return "mct"
	case has(`screen.isExtended`):
		return "isExtended"
	case has(`navigator.pdfViewerEnabled`):
		return "pdfViewerEnabled"
	case has(`btoa(`):
		return "canvasBase64"
	case has(`webkitResolveLocalFileSystemURL`):
		return "iframeGlobals"
	case has(`lastModified`):
		return "tzo"
	case has(`min-device-width:`):
		return "devWidth"
	case has(`navigator.plugins.length`):
		return "plugins"
	case has(`HTMLCanvasElement.prototype.toDataURL`):
		return "tamper"
	case has(`chrome://juggler/content`):
		return "juggler"
	case has(`WEBGL_debug_shaders`):
		return "glsh"
	case has(`u.mobile,brands:`):
		return "uaData"
	case has(`srcdoc="x"`):
		return "stealth"
	case has(`navigator.oscpu===undefined`):
		return "oscpu"
	case has(`Object.getOwnPropertyNames(Navigator.prototype)`):
		return "navigatorMethodNames"
	case has(`return navigator.webdriver`):
		return "webdriver"
	case has(`gl_FragColor`):
		return "webglCat"
	case has(`captureStream()`):
		return "lc"
	case has(`Object.create(f)`):
		return "tamperGetters"
	case has(`createLinearGradient(0,0,240,72)`):
		return "cv"
	case has(`getHighEntropyValues`):
		return "hev"
	case has(`parent===top&&parent.document`):
		return "parentScreenCoords"
	case has(`getLayoutMap`):
		return "kbd"
	case has(`s.modify("move","forward","word")`):
		return "selection"
	case has(`requestAdapter`):
		return "gpu"
	case has(`typeof window.chrome!=="undefined"`) && has(`typeof window.mozInnerScreenX!=="undefined"`):
		return "engine"
	}
	return ""
}

func classifySGV4(body string) string {
	if body == "" {
		return ""
	}
	has := func(s string) bool { return strings.Contains(body, s) }
	switch {
	case has(`getOwnPropertyDescriptor(document,"createElement")`):
		return "createElementOverride"
	case has(`monochrome`):
		return "monochromeDepth"
	case has(`window[e]!==null&&typeof window[e]=="object"`):
		return "vendorGlobals"
	case has(`.filter(e=>e in window)`):
		return "attackGlobals"
	case has(`getOwnPropertyNames(window)`) && has(`getOwnPropertyNames(document)`):
		return "automationMarkers"
	case has(`getContext("webgl2")`):
		return "webgl2Limits"
	case has(`[...t]:[e]`):
		return "languages"
	case has(`getOwnPropertyDescriptor(t.Navigator.prototype,"hardwareConcurrency")`):
		return "getterToStringTrap"
	case has(`maxTouchPoints:t}`):
		return "platform"
	case has(`sin(31415926535.8979`):
		return "cssTrigonometry"
	case has(`navigator.oscpu`):
		return "oscpu"
	case has(`hardwareConcurrency`):
		return "hardwareConcurrency"
	case has(`process`):
		return "nodeProcess"
	case has(`pdfViewerEnabled`):
		return "pdfViewerEnabled"
	case has(`new Request(`):
		return "requestInitReads"
	case has(`PluginArray.prototype`):
		return "pluginPrototypes"
	case has(`isFrozen`):
		return "languagesWritable"
	case has(`navigator.webdriver`):
		return "frameWebdriver"
	case has(`new Event("cap").isTrusted`):
		return "eventIsTrusted"
	case has(`MimeTypeArray.prototype`):
		return "mimeTypePrototypes"
	case has(`resolvedOptions().locale`):
		return "intlLocale"
	case has(`getContext("webgl")`):
		return "webglRenderer"
	case has(`["AudioBuffer"`):
		return "strippedBrowser"
	case has(`POSITIVE_INFINITY`):
		return "nanSignByte"
	case has(`type="radio"`):
		return "radioFontFamily"
	case has(`Math.random()*2**31`):
		return "mathRandom"
	case has(`structuredClone`):
		return "pluginIntegrity"
	case has(`TouchEvent`):
		return "touchSupport"
	case has(`navigator.vendor`):
		return "vendor"
	case has(`navigator.userAgent`):
		return "userAgent"
	case has(`getOwnPropertyNames(navigator)`):
		return "instanceOverrides"
	case has(`Object.getPrototypeOf(navigator)`):
		return "navigatorMethodNames"
	case has(`timeZone`):
		return "timezone"
	case has(`MAX_TEXTURE_SIZE`):
		return "webgl2Limits"
	case has(`Math.acos(.123456789)`):
		return "mathResults"
	case has(`navigator.deviceMemory`):
		return "deviceMemory"
	case has(`navigator.language`):
		return "languages"
	case has(`64px/normal serif`):
		return "fontList"
	}
	return ""
}

var (
	reCapV4Collector = regexp.MustCompile(`async function ([\w$]+)\(([\w$]+),([\w$]+)\)\{await [\w$]+\(\);var [\w$]+=0,[\w$]+=performance\.now\(\);try\{([\w$]+)\[`)
	reCapV4LogsVar   = regexp.MustCompile(`if\([^)]*\)([\w$]+)\.push\(\[\w+,\w+,\w+\]\)`)
	reCapV4Entries   = regexp.MustCompile(`Object\.entries\(([\w$]+)\)`)
)

// parseArrowBodyAt 解析 pos 处 RHS 的函数/箭头函数体（箭头可为无花括号表达式体）。
func parseArrowBodyAt(js string, pos int) string {
	pos = jsSkipSpaces(js, pos)
	if strings.HasPrefix(js[pos:], "async") {
		pos = jsSkipSpaces(js, pos+5)
	}
	if strings.HasPrefix(js[pos:], "function") {
		p := strings.IndexByte(js[pos:], '(')
		if p < 0 {
			return ""
		}
		q := jsMatchParen(js, pos+p)
		if q < 0 {
			return ""
		}
		b := jsSkipSpaces(js, q+1)
		if b < len(js) && js[b] == '{' {
			if end := jsBlockEnd(js, b); end > b {
				return js[b : end+1]
			}
		}
		return ""
	}
	// 箭头函数参数
	tail := -1
	if pos < len(js) && js[pos] == '(' {
		q := jsMatchParen(js, pos)
		if q < 0 {
			return ""
		}
		k := jsSkipSpaces(js, q+1)
		if !strings.HasPrefix(js[k:], "=>") {
			return ""
		}
		tail = k + 2
	} else if pos < len(js) && isIdentStart(js[pos]) {
		j := pos
		for j < len(js) && isIdentPart(js[j]) {
			j++
		}
		k := jsSkipSpaces(js, j)
		if !strings.HasPrefix(js[k:], "=>") {
			return ""
		}
		tail = k + 2
	} else {
		return ""
	}
	tail = jsSkipSpaces(js, tail)
	if tail < len(js) && js[tail] == '{' {
		if end := jsBlockEnd(js, tail); end > tail {
			return js[tail : end+1]
		}
		return ""
	}
	// 表达式体：截到顶层 ';'
	depth := 0
	for i := tail; i < len(js); {
		switch js[i] {
		case '\'', '"', '`':
			i = jsSkipString(js, i)
			continue
		case '(':
			depth++
		case ')':
			depth--
		case ';':
			if depth == 0 {
				return js[tail:i]
			}
		}
		i++
	}
	return js[tail:]
}

// findDefBodyIn 在 seg 中按名字查找函数/箭头函数体（覆盖 var/逗号链式声明）。
func findDefBodyIn(seg, name string) string {
	re := regexp.MustCompile(`(?:var |let |const |,|;|\{)\s*` + regexp.QuoteMeta(name) + `=`)
	for _, loc := range re.FindAllStringIndex(seg, -1) {
		body := parseArrowBodyAt(seg, loc[1])
		if body != "" {
			return body
		}
	}
	return ""
}

// buildSGV4 按脚本中收集器数组的顺序构造 36 项控制信号探测数组。
func buildSGV4(js string, fns *capJSFuncs, vals *capV4Values) []any {
	om := reCapV4Entries.FindStringSubmatch(js)
	if len(om) < 2 {
		return []any{}
	}
	meVar := om[1]
	// 找 var meVar=[...]
	reDecl := regexp.MustCompile(`(?:var |let |const )` + regexp.QuoteMeta(meVar) + `=\[`)
	loc := reDecl.FindStringIndex(js)
	if loc == nil {
		return []any{}
	}
	start := loc[1] - 1
	lit, ok := jsExtractBalanced(js, start, '[', ']')
	if !ok {
		return []any{}
	}
	// 限定在 sg 收集器函数体内查找各探测函数定义
	seg := js
	if m := regexp.MustCompile(`Object\.values\(await ([\w$]+)\(`).FindStringSubmatch(js); len(m) >= 2 {
		if b, ok := fns.bodies[m[1]]; ok {
			seg = b
		} else if b, ok := fns.promiseBodies[m[1]]; ok {
			seg = b
		}
	}
	names := strings.Split(lit[1:len(lit)-1], ",")
	out := make([]any, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		var item any = map[string]any{"s": float64(0), "v": []any{}}
		body := findDefBodyIn(seg, n)
		if body == "" {
			body = fns.bodies[n]
		}
		if body == "" {
			body = fns.promiseBodies[n]
		}
		if sem := classifySGV4(body); sem != "" {
			if v, ok := vals.SG[sem]; ok {
				item = v
			}
		}
		out = append(out, item)
	}
	return out
}

// buildCapPArrayV4 构造探测数组（49 项，按脚本随机下标放置对应语义值）。
func buildCapPArrayV4(js string, fns *capJSFuncs, vals *capV4Values, layout *capLayoutV4) ([]any, string, error) {
	m := reCapV4Collector.FindStringSubmatch(js)
	if len(m) < 5 {
		return nil, "", errors.New("人机验证脚本结构无法识别（探测收集器缺失）")
	}
	collectFn, pVar := m[1], m[4]
	n := 0
	if len(layout.tables) > 1 {
		if t1, ok := layout.tables[1].([]any); ok {
			n = len(t1)
		}
	}
	if n == 0 {
		return nil, "", errors.New("人机验证布局缺少探测层")
	}
	pv := make([]any, n)
	for i := range pv {
		pv[i] = map[string]any{} // 未赋值 → undefined → {}
	}
	// 日志数组名（探测超时/异常记录）
	logsVar := ""
	if body, ok := fns.bodies[collectFn]; ok {
		if lm := reCapV4LogsVar.FindStringSubmatch(body); len(lm) >= 2 {
			logsVar = lm[1]
		}
	}
	var sgArr []any
	getSG := func() []any {
		if sgArr == nil {
			sgArr = buildSGV4(js, fns, vals)
		}
		return sgArr
	}
	assign := func(idx int, sem string) {
		if idx < 0 || idx >= n {
			return
		}
		if sem == "logs" {
			pv[idx] = []any{}
			return
		}
		if sem == "sg" {
			pv[idx] = getSG()
			return
		}
		if v, ok := vals.P[sem]; ok {
			pv[idx] = v
		}
	}
	// n3(k, fn) 形式
	reCall := regexp.MustCompile(`\b` + regexp.QuoteMeta(collectFn) + `\((\d+),`)
	for _, loc := range reCall.FindAllStringSubmatchIndex(js, -1) {
		idx, _ := strconv.Atoi(js[loc[2]:loc[3]])
		body := fns.fnBodyAfter(js, loc[1])
		sem := classifyProbeV4(body)
		assign(idx, sem)
	}
	// pVar[k]=await X
	reAwait := regexp.MustCompile(regexp.QuoteMeta(pVar) + `\[(\d+)\]=await ([\w$]+)`)
	for _, sm := range reAwait.FindAllStringSubmatch(js, -1) {
		idx, _ := strconv.Atoi(sm[1])
		body := fns.bodies[sm[2]]
		if body == "" {
			body = fns.promiseBodies[sm[2]]
		}
		assign(idx, classifyProbeV4(body))
	}
	// pVar[k]=X（同步变量）
	rePlain := regexp.MustCompile(regexp.QuoteMeta(pVar) + `\[(\d+)\]=([\w$]+);`)
	for _, sm := range rePlain.FindAllStringSubmatch(js, -1) {
		idx, _ := strconv.Atoi(sm[1])
		v := sm[2]
		if logsVar != "" && v == logsVar {
			assign(idx, "logs")
			continue
		}
		body := fns.bodies[v]
		if body == "" {
			body = fns.promiseBodies[v]
		}
		assign(idx, classifyProbeV4(body))
	}
	return pv, pVar, nil
}

// buildCapTopV4 构造顶层数组（按脚本随机下标放置 ag/hp/vp/p/el/v/ce 等值）。
func buildCapTopV4(js string, vals *capV4Values, pv []any, pVar string, layout *capLayoutV4) ([]any, error) {
	reTop := regexp.MustCompile(`var ([\w$]+)=\[\];[\w$]+\[\d+\]=`)
	loc := reTop.FindStringSubmatchIndex(js)
	if loc == nil {
		return nil, errors.New("人机验证脚本结构无法识别（顶层数据缺失）")
	}
	topVar := js[loc[2]:loc[3]]
	// 取顶层构造块（到布局/序列化调用前）
	rest := js[loc[0]:]
	end := len(rest)
	if em := regexp.MustCompile(`var [\w$]+=[\w$]+\([\w$]+\d*\(` + regexp.QuoteMeta(topVar) + `\)`).FindStringIndex(rest); em != nil {
		end = em[0]
	}
	block := rest[:end]
	// 去掉条件赋值块（真实浏览器默认 false / 可选字段）
	reCond := regexp.MustCompile(`if\([\w$]+\)\{[^}]*\}`)
	block = reCond.ReplaceAllString(block, "")

	n := 0
	if len(layout.tables) > 0 {
		if t0, ok := layout.tables[0].([]any); ok {
			n = len(t0)
		}
	}
	if n == 0 {
		return nil, errors.New("人机验证布局缺少顶层")
	}
	top := make([]any, n)
	for i := range top {
		top[i] = map[string]any{} // 未赋值 → undefined → {}
	}
	reAssign := regexp.MustCompile(regexp.QuoteMeta(topVar) + `\[(\d+)\]=([^;]+);`)
	for _, sm := range reAssign.FindAllStringSubmatch(block, -1) {
		idx, _ := strconv.Atoi(sm[1])
		if idx < 0 || idx >= n {
			continue
		}
		expr := strings.TrimSpace(sm[2])
		var val any
		switch {
		case strings.Contains(expr, ".slice(0,32)"):
			val = vals.Top["ag"]
		case strings.Contains(expr, ".host()"):
			val = vals.Top["hp"]
		case strings.Contains(expr, ".vp()"):
			val = vals.Top["vp"]
		case strings.Contains(expr, "Math.max(0,Math.round("):
			val = float64(400 + capV4RandIntn(600))
		case expr == "null":
			val = nil
		case expr == pVar:
			val = pv
		default:
			val = resolveTopLiteralV4(js, expr)
		}
		top[idx] = val
	}
	return top, nil
}

// resolveTopLiteralV4 解析顶层赋值中的简单字面量/常量变量（如 c4=0）。
func resolveTopLiteralV4(js, expr string) any {
	if f, err := strconv.ParseFloat(expr, 64); err == nil {
		return f
	}
	if expr == "true" {
		return true
	}
	if expr == "false" {
		return false
	}
	if len(expr) > 0 && isIdentStart(expr[0]) {
		re := regexp.MustCompile(`(?:var |let |const |,)` + regexp.QuoteMeta(expr) + `=(\d+(?:\.\d+)?|true|false|null)[;,}]`)
		if m := re.FindStringSubmatch(js); len(m) >= 2 {
			switch m[1] {
			case "true":
				return true
			case "false":
				return false
			case "null":
				return nil
			default:
				if f, err := strconv.ParseFloat(m[1], 64); err == nil {
					return f
				}
			}
		}
	}
	return float64(0)
}

// capV4RandIntn 使用非安全随机（el 仅需合理范围）。
func capV4RandIntn(n int) int { return mrand.Intn(n) }

// buildCapV4 生成新协议 d 明文（布局变换后的序列化字符串）。
func buildCapV4(js string) (string, error) {
	layout, ok := parseCapLayoutV4(js)
	if !ok {
		return "", errors.New("人机验证布局解析失败")
	}
	vals, err := capV4Load()
	if err != nil {
		return "", err
	}
	fns := parseCapJSFuncs(js)
	pv, pVar, err := buildCapPArrayV4(js, fns, vals, layout)
	if err != nil {
		return "", err
	}
	top, err := buildCapTopV4(js, vals, pv, pVar, layout)
	if err != nil {
		return "", err
	}
	transformed := layout.transform(top, 0)
	return serializeJS(anyToJV(transformed)), nil
}

// ---- ChaCha20 + deflate 加密（复刻脚本 q9 等价函数） ----

func chacha20V4(w13 []int32, nonce []byte, in []byte) []byte {
	w := make([]int32, 16)
	copy(w, w13)
	for i := 0; i < 12; i += 4 {
		w[13+i/4] = int32(uint32(nonce[i]) | uint32(nonce[i+1])<<8 | uint32(nonce[i+2])<<16 | uint32(nonce[i+3])<<24)
	}
	x := make([]int32, 16)
	out := make([]byte, len(in))
	g := func(a, b, c, d int, u, v uint) {
		x[a] += x[b]
		t := x[d] ^ x[a]
		x[d] = int32(uint32(t)<<u | uint32(t)>>(32-u))
		x[c] += x[d]
		t = x[b] ^ x[c]
		x[b] = int32(uint32(t)<<v | uint32(t)>>(32-v))
	}
	q := func(a, b, c, d int) {
		g(a, b, c, d, 16, 12)
		g(a, b, c, d, 8, 7)
	}
	for off := 0; off < len(in); off += 64 {
		copy(x, w)
		for r := 0; r < 10; r++ {
			for i := 0; i < 4; i++ {
				q(i, i+4, i+8, i+12)
			}
			for i := 0; i < 4; i++ {
				q(i, ((i+1)&3)+4, ((i+2)&3)+8, ((i+3)&3)+12)
			}
		}
		for i := 0; i < 64 && off+i < len(in); i++ {
			ks := uint32(x[i>>2]+w[i>>2]) >> (uint(i&3) * 8)
			out[off+i] = in[off+i] ^ byte(ks&0xff)
		}
		w[12]++
	}
	return out
}

// encodeInstrDV4 把 d 明文按脚本的压缩+ChaCha20 流程编码为上报值。
func encodeInstrDV4(js, plain string) (string, error) {
	m := reCapV4EncKey.FindStringSubmatch(js)
	if m == nil {
		return "", errors.New("人机验证加密参数缺失")
	}
	parts := strings.Split(m[1], ",")
	if len(parts) != 13 {
		return "", errors.New("人机验证加密参数长度异常")
	}
	w := make([]int32, 13)
	for i, p := range parts {
		v, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return "", fmt.Errorf("人机验证加密参数解析失败: %w", err)
		}
		w[i] = int32(v)
	}
	raw := []byte(plain)
	payload := raw
	compFlag := byte(0)
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err == nil {
		if err := zw.Close(); err == nil && buf.Len() < len(raw) {
			payload = buf.Bytes()
			compFlag = 1
		}
	}
	_ = zw
	body := make([]byte, len(payload)+1)
	body[0] = compFlag
	copy(body[1:], payload)
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := chacha20V4(w, nonce, body)
	out := make([]byte, 0, 12+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return base64.StdEncoding.EncodeToString(out), nil
}
