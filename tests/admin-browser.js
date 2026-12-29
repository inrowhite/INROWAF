// 可选离线回归。安装 Playwright 并准备 Chrome 后运行 node tests/admin-browser.js。
// 设置 WAF_SCREENSHOT_DIR 可另存截图。所有页面与接口均由本地路由提供。
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const root = path.resolve(__dirname, '..');
const base = 'https://waf.test/waf-admin/';
const shots = process.env.WAF_SCREENSHOT_DIR;
const nginx = fs.readFileSync(path.join(root, 'nginx.conf'), 'utf8');
const csp = nginx.match(/add_header\s+Content-Security-Policy\s+"(default-src [^"]+)"/)[1];
const assets = new Map(['index.html', 'style.css', 'app.js', 'ui-utils.js', 'inrowaf.svg'].map(name =>
  [base + (name === 'index.html' ? '' : name), path.join(root, 'waf/admin', name)]));

const ips = ['203.0.113.42', '198.51.100.16', '192.0.2.87', '203.0.113.109', '2001:db8:1:2::17'];
const tags = ['urlCCDeny', 'scanner header', 'ipCCDeny', 'local blacklist 192.0.2.87', '[482be113535ab079] select'];
const urls = ['/api/v2/orders', '/auth/login', '/products/search', '/api/user/profile', '/reports/' + 'a'.repeat(100)];
const now = Math.floor(Date.now() / 1000);
const windows = { '1h': [12, 300, 'minute'], '24h': [24, 3600, 'hour'], '7d': [168, 3600, 'hour'], '30d': [30, 86400, 'day'] };

function dashboard(window) {
  const [count, step, unit] = windows[window];
  const from = Math.floor(now / step) * step - (count - 1) * step;
  const profile = [29, 34, 38, 28, 19, 16, 21, 36, 41, 49, 45, 55, 73, 68, 49, 54, 61, 57, 62, 87, 74, 53, 47, 55];
  const buckets = Array.from({ length: count }, (_, i) => {
    const t = from + i * step;
    const total = Math.round((profile[i % 24] * 1000 + (i * 859) % 997) * step / 3600);
    const blocked = Math.round(total * (i % 9 === 3 ? 0.026 : 0.006 + i % 4 * 0.002));
    return { t, total, blocked, n: blocked };
  });
  const sum = key => buckets.reduce((n, b) => n + b[key], 0);
  const requests = sum('total'), blocked = sum('blocked'), attacks = Math.min(29000, Math.round(blocked * 0.73));
  const rank = (key, items, ratios) => items.map((value, i) => ({ [key]: value, n: Math.round(attacks * ratios[i] / 100) }));
  const blacklist = Math.round(attacks * 0.11);
  const since = now - 40 * 86400;
  return {
    window, from, now, unit, step, buckets, rules_total: 67, banned: ips.length,
    banned_count_at: now - 3, banned_count_partial: false, banned_count_approximate: true,
    traffic: { available: true, requests, blocked, block_rate: blocked / requests, since, log_attacks: attacks },
    totals: { attacks, unique_ips: Math.round(attacks * 0.23), rule_hits: attacks - blacklist, blacklist_hits: blacklist },
    log: { available: true, scanned: attacks, bytes: attacks * 140, sampled_at: now, cache_seconds: 5,
      cached: false, truncated: false },
    coverage: { log_oldest: from, log_scanned: attacks, stats_since: since },
    waf: {
      enabled: true, ready: true, redirect: true, attacklog: true, degraded: false, failure_mode: 'open',
      redis_enabled: false, redis_last_success: 0, redis_sync_errors: 0, redis_sync_failed: false,
      rules: { url: 13, args: 30, ua: 1, cookie: 23 }, rule_exceptions: 1, local_entries: ips.length, rdb_entries: 0,
      failures: { total: 0, fail_closed: 0, fail_open: 0 }, regex: { runtime_errors: 0 },
      log: { disabled: false, buffered: 0, dropped: 0 },
      dicts: {
        urllimit: { capacity: 33554432, used: 12320768, free: 21233664 },
        iplimit: { capacity: 16777216, used: 3670016, free: 13107200 },
        waf_stats: { capacity: 8388608, used: 2949120, free: 5439488 },
      },
    },
    top_ips: rank('ip', ips, [19, 14, 9, 7, 4]), top_rules: rank('rule', tags, [34, 22, 16, 11, 6]),
    top_urls: rank('url', urls, [29, 24, 15, 12, 8]),
  };
}

const keyword = '/中文/A+B/%2F';
const lines = [4, 0, 1, 2, 3, 0, 0].map((index, i) => {
  const time = new Date((now + 8 * 3600 - (7 - i) * 23) * 1000).toISOString().slice(0, 19).replace('T', ' ');
  return [ips[index], '[' + time + ']', (i % 2 ? 'POST ' : 'GET ') + (i === 5 ? keyword : urls[index]),
    i === 6 ? 'Mozilla/5.0 ' + 'long-agent-'.repeat(18) : 'Mozilla/5.0', tags[index]].join('\t');
});
const fixtures = {
  token: { token: 'offline' },
  config: {
    schema: [
      { group: '开关', key: 'WafEnable', type: 'onoff', label: 'WAF 总开关' },
      { group: '开关', key: 'attacklog', type: 'onoff', label: '攻击日志' },
      { group: '响应', key: 'BlockStatus', type: 'int', label: '规则命中状态码', min: 400, max: 599 },
      { group: '响应', key: 'FailureMode', type: 'enum', label: '内部故障策略', values: ['open', 'closed'] },
    ],
    values: { WafEnable: 'on', attacklog: 'on', BlockStatus: 403, FailureMode: 'open' },
    readonly: { RulePath: '/etc/nginx/conf/waf/wafconf/', logdir: '/var/log/nginx/waf' },
  },
  rules: {
    files: { url: '# 受限的内部路径\n^/internal/\n^/private/\n^/archive/backup/\n^/reports/drafts/\n',
      args: '# 参数与正文\nselect\n', cookie: 'preview_session', 'user-agent': 'example-bot' },
    ids: { args: [{ line: 2, id: '482be113535ab079' }] },
  },
  lists: { files: { ipwhitelist: '192.0.2.5', hostwhitelist: '^demo\\.test$', ruleallowlist: '482be113535ab079|args|/reports/*' } },
  banned: { items: ips.map((ip, i) => ({ ip, source: i % 2 ? 'file' : 'memory',
    expire: i ? now + i * 3600 : null, reason: i === 4 ? 'review-'.repeat(20) : '请求频率超限' })) },
};

async function check(browser, width, height) {
  const page = await browser.newPage({ viewport: { width, height }, offline: true, serviceWorkers: 'block',
    timezoneId: 'Asia/Shanghai', locale: 'zh-CN', reducedMotion: 'reduce', colorScheme: 'light' });
  page.setDefaultTimeout(8000);
  const calls = [], errors = [], posts = [];
  let snapshot;
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
  await page.route('**/*', route => {
    const req = route.request();
    const { origin, pathname, searchParams } = new URL(req.url());
    const url = origin + pathname;
    if (url === 'https://waf.test/favicon.ico') return route.fulfill({ status: 204 });
    if (assets.has(url)) return route.fulfill({ path: assets.get(url), headers: { 'Content-Security-Policy': csp } });
    if (url === base + 'api' && req.method() === 'GET') {
      const action = searchParams.get('action');
      calls.push(action);
      let data = fixtures[action];
      if (action === 'dashboard') data = snapshot || dashboard(searchParams.get('window') || '24h');
      if (action === 'logs') {
        const q = (searchParams.get('q') || '').toLowerCase();
        const found = lines.filter(line => line.toLowerCase().includes(q));
        data = { lines: found, total: found.length, truncated: false };
      }
      if (data) return route.fulfill({ json: { ok: true, ...data } });
    }
    if (url === base + 'api' && req.method() === 'POST') {
      const body = req.postDataJSON();
      calls.push(body.action);
      posts.push(body);
      if (['ban', 'unban', 'settings'].includes(body.action)) return route.fulfill({ json: { ok: true } });
      if (body.action === 'simulate') {
        return route.fulfill({ json: { ok: true, field: 'args', total_rules: 30, hit: false, hits: [] } });
      }
    }
    errors.push('非预期请求 ' + req.method() + ' ' + req.url());
    return route.abort();
  });

  const $ = selector => page.locator(selector);
  const nav = tab => $('.nav-item[data-tab="' + tab + '"]').click();
  async function verifyBrand() {
    const label = $('.brand strong'), logo = $('.brand img');
    for (const item of [label, logo]) {
      await item.waitFor({ state: 'visible' });
      const box = await item.boundingBox();
      assert.ok(box && box.x >= 0 && box.y >= 0 && box.x + box.width <= width && box.y + box.height <= height,
        width + 'px 品牌名及图标应完整显示在首屏');
    }
    assert.equal((await label.innerText()).trim(), 'InroWAF');
    const image = await logo.evaluate(async img => {
      await img.decode();
      return { src: img.currentSrc, width: img.naturalWidth, height: img.naturalHeight };
    });
    assert.ok(image.width > 0 && image.height > 0, '品牌图标应有有效尺寸');
    const favicon = await $('link[rel~="icon"]').evaluate(link => link.href);
    for (const src of [image.src, favicon]) {
      const { origin, pathname } = new URL(src);
      assert.equal(origin + pathname, base + 'inrowaf.svg');
    }
  }

  async function verify(name, ready) {
    await $(ready).first().waitFor();
    assert.match(await page.title(), /\bInroWAF\b/, name + ' 页面标题应包含 InroWAF');
    if (name === 'dashboard' || name === 'dashboard-dark') await verifyBrand();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(overflow <= 0, width + 'px ' + name + ' 横向溢出 ' + overflow + 'px');
    assert.deepEqual(errors, []);
    if (shots && (width === 375 || width === 1440)) {
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: path.join(shots, name + '-' + width + '.png'), animations: 'disabled',
        fullPage: name === 'dashboard-redis' });
    }
  }

  await page.goto(base);
  await verify('dashboard', '#dash-content');
  assert.deepEqual(calls, ['dashboard']);
  assert.match(await $('#dash-health').innerText(), /约 5/);
  assert.match(await $('#dash-health').innerText(), /快照 \d\d:\d\d:\d\d/);
  const theme = $('#btn-theme');
  const label = await theme.getAttribute('aria-label');
  await theme.click();
  await verify('dashboard-dark', '#dash-content');
  assert.notEqual(await theme.getAttribute('aria-label'), label);
  await theme.click();
  if (width === 1440) {
    for (const view of ['blocked', 'rate', 'requests']) {
      await $('#chart-view [data-view="' + view + '"]').click();
      const plot = $('#dash-chart .chart-plot');
      await plot.press('Home');
      await plot.press('ArrowRight');
      assert.equal(await plot.getAttribute('aria-valuenow'), '2');
      assert.match(await plot.getAttribute('aria-valuetext'), /请求量.+拦截量.+拦截率/);
      await plot.press('Escape');
      assert.ok(await $('.chart-tooltip').isHidden());
    }
  }
  await $('.chart-data summary').click();
  for (const period of ['1h', '7d', '30d', '24h']) {
    await $('#dash-window [data-window="' + period + '"]').click();
    await page.waitForFunction(n => document.querySelectorAll('#dash-chart-table tbody tr').length === n, windows[period][0]);
  }
  await $('.chart-data summary').click();
  if (width === 1440 || width === 375) {
    // 分开模拟计数器缺失与日志不可读，确保两套数据能独立显示。
    async function refreshDashboard(next, ready) {
      snapshot = next;
      const before = calls.length;
      await $('#btn-refresh').click();
      await ready.waitFor();
      assert.deepEqual(calls.slice(before), ['dashboard']);
    }
    const partial = dashboard('24h');
    partial.banned_count_partial = true;
    Object.assign(partial.waf, { redis_enabled: true, redis_last_success: now - 33,
      redis_sync_errors: 2, redis_sync_failed: true, rdb_entries: 9428, rdb_entries_partial: true });
    Object.assign(partial.log, { sampled_at: now - 3, cached: true, truncated: true });
    await refreshDashboard(partial, $('#dash-alert').filter({ hasText: 'Redis 黑名单同步失败' }));
    await verify('dashboard-redis', '.sync-note');
    assert.match(await $('.sync-note').innerText(), /最近成功 .+累计失败 2 次/);
    assert.match(await $('#dash-health').innerText(), /5（部分）/);
    assert.match(await $('#dash-health').innerText(), /9,428（部分）/);
    assert.match(await $('#dash-chart-note').innerText(), /日志已截断.+采样于 .+复用 5 秒内的缓存/);

    const restored = dashboard('24h');
    restored.banned_count_at = 0;
    Object.assign(restored.waf, { redis_enabled: true, redis_last_success: now - 1, redis_sync_errors: 2 });
    await refreshDashboard(restored, $('#dash-health').filter({ hasText: '等待采样' }));
    assert.ok(await $('#dash-alert').isHidden());
    assert.match(await $('.sync-note').innerText(), /累计失败 2 次/);

    const incident = dashboard('24h');
    incident.waf.failures = { total: 3, fail_open: 2, fail_closed: 1 };
    incident.waf.regex.runtime_errors = 2;
    incident.waf.log.dropped = 5;
    await refreshDashboard(incident, $('#dash-alert').filter({ hasText: '新增故障放行 2 次' }));
    assert.match(await $('#dash-alert').innerText(), /新增故障拒绝 1 次.+新增正则运行错误 2 次.+新增攻击日志丢弃 5 条/);
    incident.waf.log.buffered = 1;
    await refreshDashboard(incident, $('#dash-health').filter({ hasText: '日志待落盘' }));
    assert.ok(await $('#dash-alert').isHidden());
    assert.match(await $('#dash-health').innerText(), /累计内部故障/);

    const observing = dashboard('24h');
    observing.waf.redirect = false;
    observing.waf.attacklog = false;
    await refreshDashboard(observing, $('#waf-mode').filter({ hasText: '观察模式' }));
    await $('#dash-alert').filter({ hasText: '未记录新的攻击日志' }).waitFor();

    const noStats = dashboard('24h');
    noStats.traffic = { available: false, requests: 0, blocked: 0, block_rate: 0, log_attacks: noStats.totals.attacks };
    noStats.buckets = noStats.buckets.map(({ t }) => ({ t, total: 0, blocked: 0, n: 0 }));
    delete noStats.waf.dicts.waf_stats;
    delete noStats.coverage.stats_since;
    await refreshDashboard(noStats, $('#dash-kpis .kpi-value').filter({ hasText: '—' }).first());
    assert.deepEqual(await $('#dash-kpis .kpi-value').allTextContents(), ['—', '—', '—']);
    assert.equal(await $('#dash-chart .series, #dash-kpis .spark, #dash-chart-table tbody tr').count(), 0);
    assert.equal(await $('#dash-ips .rank-row').count(), ips.length);

    const noLog = dashboard('24h');
    noLog.log = { available: false, scanned: 0, bytes: 0 };
    noLog.totals = { attacks: 0, unique_ips: 0, rule_hits: 0, blacklist_hits: 0 };
    noLog.traffic.log_attacks = 0;
    noLog.top_ips = noLog.top_rules = noLog.top_urls = [];
    await refreshDashboard(noLog, $('#dash-totals').filter({ hasText: '攻击日志不可用' }));
    for (const key of ['ips', 'rules', 'urls']) assert.match(await $('#dash-' + key).innerText(), /暂无可用日志/);
    assert.equal(await $('#dash-chart .series').count(), 1);
    await refreshDashboard(null, $('#dash-ips .rank-row').first());

    // 暂停 1h 请求，切回 24h 时让 API 报错，仍应看到原有 24h 快照。
    const cached = await $('#dash-kpis .kpi-value').allTextContents();
    const oneHour = url => url.searchParams.get('action') === 'dashboard' && url.searchParams.get('window') === '1h';
    let release;
    const blocked = new Promise(resolve => { release = resolve; });
    await page.route(oneHour, async route => { await blocked; await route.abort('aborted'); }, { times: 1 });
    try {
      await Promise.all([
        page.waitForRequest(req => oneHour(new URL(req.url()))),
        $('#dash-window [data-window="1h"]').click(),
      ]);
      await $('#dash-content').waitFor({ state: 'hidden' });
      snapshot = { ok: false, error: '模拟读取中断' };
      await $('#dash-window [data-window="24h"]').click();
      await $('#dash-message').filter({ hasText: /^刷新失败/ }).waitFor();
      assert.ok(await $('#dash-content').isVisible());
      assert.deepEqual(await $('#dash-kpis .kpi-value').allTextContents(), cached);
    } finally {
      release();
    }
    await refreshDashboard(null, $('#waf-mode').filter({ hasText: '拦截模式' }));
    assert.ok(await $('#dash-message').isHidden());
  }
  await $('#dash-ips .rank-row').first().click();
  await $('#log-view [aria-expanded="false"]').first().waitFor();
  assert.equal(await $('#log-filter').inputValue(), ips[0]);
  assert.equal(await $('.log-detail').count(), 0);
  await $('#log-view [aria-expanded="false"]').first().press('Enter');
  await verify('logs', '.log-detail');
  assert.equal(await $('.log-detail').count(), 1);
  assert.match(await $('.log-detail').innerText(), /请求路径/);
  if (width === 1440) {
    const before = calls.length;
    await $('#btn-refresh').click();
    await $('.log-detail').waitFor({ state: 'detached' });
    await $('#log-view [aria-expanded="false"]').first().waitFor();
    assert.deepEqual(calls.slice(before), ['logs']);
    assert.equal(await $('#log-filter').inputValue(), ips[0]);
  }
  await $('#log-filter').fill(keyword);
  await $('#btn-log-search').click();
  await page.waitForFunction(() => document.querySelectorAll('#log-view [aria-expanded]').length === 1);
  assert.equal(await $('#log-view').getByText(keyword, { exact: true }).count(), 1);
  await nav('lists');
  await verify('lists', '#form-lists textarea:visible');
  await nav('banned');
  await verify('banned', '#banned-table tbody tr');
  await nav('settings');
  await verify('settings', '#form-settings [data-key]');
  await nav('rules');
  await verify('rules', '#form-rules textarea:visible');
  await $('#rule-tabs [data-file="args"]').click();
  if (width === 1440) {
    const subject = 'category=books&page=2';
    await $('#sim-subject').fill(subject);
    await $('#btn-simulate').click();
    await $('#sim-result').filter({ hasText: '未命中' }).waitFor();
    assert.deepEqual(calls.slice(-2), ['token', 'simulate']);
    assert.deepEqual(posts, [{ action: 'simulate', token: fixtures.token.token, field: 'args', subject }]);
    assert.doesNotMatch(await $('#sim-result').innerText(), /放行|检测通过/);
  }
  const editor = $('#form-rules textarea[data-name="args"]');
  const draft = (await editor.inputValue()) + '\n# 未保存的草稿';
  await editor.fill(draft);
  await $('#dirty-rules').waitFor();
  await nav('lists');
  await $('[data-panel="lists"]').waitFor();
  await nav('rules');
  await $('#rule-tabs [data-file="args"]').click();
  assert.equal(await editor.inputValue(), draft);
  assert.equal(calls.filter(action => action === 'rules').length, 1);
  if (width === 1440) {
    // 保存不会令运行配置立即生效。再次读取旧值 403 会覆盖刚提交的 429。
    await nav('settings');
    const input = $('#cfg-BlockStatus'), save = $('#btn-save-settings');
    assert.ok(await save.isDisabled());
    await input.fill('429');
    await $('#dirty-settings').waitFor();
    const before = calls.length;
    await save.click();
    await $('#dirty-settings').waitFor({ state: 'hidden' });
    assert.deepEqual(calls.slice(before), ['settings']);
    assert.deepEqual(posts[1], { action: 'settings', token: fixtures.token.token,
      values: { ...fixtures.config.values, BlockStatus: 429 } });
    assert.equal(await input.inputValue(), '429');
    assert.ok(await save.isDisabled());
    await $('#settings-filter').fill('BlockStatus');
    assert.equal(await $('#form-settings .field:visible').count(), 1);

    // 取消确认时不提交。定时封禁写入后必须单独重读列表。
    await nav('banned');
    await $('[data-panel="banned"][aria-busy="false"]').waitFor();
    await $('#ban-ttl').selectOption('3600');
    await $('#banned-new').fill('192.0.2.18');
    page.once('dialog', dialog => dialog.dismiss());
    await $('#btn-add-ban').click();
    assert.equal(posts.length, 2);
    page.once('dialog', dialog => dialog.accept());
    const reread = () => page.waitForResponse(res => res.url().includes('action=banned'));
    await Promise.all([reread(), $('#btn-add-ban').click()]);
    assert.deepEqual(posts[2], { action: 'ban', token: fixtures.token.token, ip: '192.0.2.18',
      reason: '管理台手动封禁', ttl: 3600 });
    await $('[data-panel="banned"][aria-busy="false"]').waitFor();
    page.once('dialog', dialog => dialog.accept());
    await Promise.all([reread(), $('#banned-table button').first().click()]);
    assert.deepEqual(posts[3], { action: 'unban', token: fixtures.token.token, ip: ips[0] });
  }
  assert.deepEqual(errors, []);
  await page.close();
  console.log('OK  控制台六页 ' + width + '×' + height);
}

(async () => {
  if (shots) fs.mkdirSync(shots, { recursive: true });
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    for (const [w, h] of [[1440, 960], [375, 812], [768, 1024], [1024, 768]]) await check(browser, w, h);
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
