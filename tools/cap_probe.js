// cap.js instrumentation 指纹（instr.d）采样工具
//
// 用途：论坛的人机验证协议升级后，capDTemplate 会被服务端判定为
// automated_browser_detected / failed_challenge。此时用真实浏览器重新采样
// 一份 d 载荷，替换 captcha.go 中的 capDTemplate（并把 signin.go 的 userAgent
// 同步为样本里的 UA）。
//
// 注意：2026-12 起服务端下发的 d 是加密后的 base64 串（字段名也按每个
// challenge 随机别名化），因此工具保存的是原始密文；需配合当次下发的脚本
// （testdata/instr_v3.js）里的编码常量解出明文，再用明文更新 capDTemplate。
//
// 用法：
//   node tools/cap_probe.js                      # 打开签到页并截图，交互式
//   CLICK_XY=700,403 node tools/cap_probe.js     # 自动点击「点击验证你不是机器人」
//   TARGET_URL=https://sb.sb/checkin/ node tools/cap_probe.js
//
// 注意：只启用 Network/Page/Input 域，绝不启用 Runtime 域 —— instrumentation
// 脚本会通过 console.debug + Error.prepareStackTrace 陷阱探测 CDP 调试器，
// 一旦探测到就会上报 blocked:true，采到的样本无法使用。
// 采样完成后检查明文里的 ag 为空、hp.cdp 为 false。
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const EDGE = process.env.EDGE_PATH || 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const PORT = Number(process.env.DEBUG_PORT || 9333);
const TARGET_URL = process.env.TARGET_URL || 'https://sb.sb/checkin/';
const userDir = path.join(os.tmpdir(), 'edge-cap-probe-' + Date.now());

const edge = spawn(EDGE, [
  `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${userDir}`,
  '--no-first-run', '--no-default-browser-check',
  '--disable-blink-features=AutomationControlled',
  '--window-size=1280,900',
  'about:blank',
], { detached: true, stdio: 'ignore' });
edge.unref();

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function main() {
  let ver;
  for (let i = 0; i < 60; i++) {
    try {
      ver = await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json();
      break;
    } catch { await sleep(500); }
  }
  if (!ver) throw new Error('无法连接浏览器调试端口');
  console.log('浏览器:', ver.Browser);

  const ws = new WebSocket(ver.webSocketDebuggerUrl);
  let id = 0; const pending = new Map(); const handlers = [];
  const send = (method, params = {}, sessionId) => new Promise((res) => {
    const mid = ++id; pending.set(mid, res);
    ws.send(JSON.stringify({ id: mid, method, params, ...(sessionId ? { sessionId } : {}) }));
  });
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result); pending.delete(m.id); return; }
    if (m.method) handlers.forEach(h => h(m));
  };
  await new Promise(r => ws.onopen = r);

  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const S = sessionId;
  const s = (m, p) => send(m, p, S);

  const reqUrl = new Map();
  handlers.push(m => {
    if (m.sessionId !== S) return;
    if (m.method === 'Network.responseReceived') {
      if (m.params.response.url.includes('/challenge')) reqUrl.set(m.params.requestId, m.params.response.url);
      return;
    }
    if (m.method === 'Network.loadingFinished' && reqUrl.has(m.params.requestId)) {
      reqUrl.delete(m.params.requestId);
      send('Network.getResponseBody', { requestId: m.params.requestId }, S).then(res => {
        if (!res || !res.body) return;
        const out = `captured_challenge_${Date.now()}.json`;
        fs.writeFileSync(out, res.body);
        console.log('已保存 challenge 响应:', out);
      });
      return;
    }
    if (m.method !== 'Network.requestWillBeSent') return;
    const r = m.params.request;
    if (!r.url.includes('/redeem') || !r.postData) return;
    try {
      const body = JSON.parse(r.postData);
      const d = body && body.instr && body.instr.d;
      if (!d) return;
      const stamp = Date.now();
      const out = `captured_d_${stamp}.txt`;
      fs.writeFileSync(out, d);
      fs.writeFileSync(`captured_redeem_${stamp}.json`, r.postData);
      console.log('已保存样本:', out, '(及 redeem 请求体)');
      if (/^[A-Za-z0-9+/]+={0,2}$/.test(d) && !d.startsWith('{')) {
        console.log('  样本为加密后的 base64（2026-12 起协议）：请用当次 instrumentation 脚本的');
        console.log('  TextEncoder/xorshift/ChaCha20 常量解出明文后再更新 capDTemplate，详见 README。');
        return;
      }
      const parsed = JSON.parse(d);
      console.log('  校验提示 -> ag:', JSON.stringify(parsed.ag), ' hp.cdp:', parsed.hp && parsed.hp.cdp);
    } catch (e) {
      console.error('解析 redeem 请求体失败:', e.message);
    }
  });

  await s('Network.enable');
  await s('Page.enable');
  await s('Page.navigate', { url: TARGET_URL });
  await sleep(8000);

  const shot = await s('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync('page_shot.png', Buffer.from(shot.data, 'base64'));
  console.log('截图已保存 page_shot.png（用 CLICK_XY=x,y 指定验证框坐标可自动点击）');

  if (process.env.CLICK_XY) {
    const [x, y] = process.env.CLICK_XY.split(',').map(Number);
    for (const type of ['mousePressed', 'mouseReleased']) {
      await s('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 });
      await sleep(60);
    }
    console.log('已点击', x, y, '，等待验证完成…');
    await sleep(12000);
    const shot2 = await s('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync('page_after.png', Buffer.from(shot2.data, 'base64'));
  } else {
    await sleep(Number(process.env.KEEP_MS || 5000));
  }

  ws.close();
  await send('Browser.close').catch(() => {});
  process.exit(0);
}

main().catch(e => { console.error('ERROR', e); process.exit(1); });
