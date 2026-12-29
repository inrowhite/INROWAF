/* admin/app.js
 * 管理控制台前端。纯原生 JS，无外部依赖。
 * 所有来自服务端的数据一律用 textContent 渲染，绝不使用 innerHTML，避免 XSS。
 */
'use strict';

(function () {
  const API = 'api';

  const state = {
    token: null,
    schema: [],
    loaded: new Set(),
    pending: new Map(),
    banned: [],
    activeTab: 'dashboard',
    activeRuleFile: 'url',
    ruleIds: {},
    dashData: null,
    settingsSaved: false,
    dirty: { settings: false, rules: false, lists: false },
    dash: { window: '24h', chartView: 'requests' },
    dashTimer: null,
  };

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  // 服务端列表字段一律按数组消费。Lua 空表会被编码成 {}，
  // 直接用 v || [] 会让 {} 漏过去，后面 .forEach/.map 直接抛异常。
  const asArray = (v) => (Array.isArray(v) ? v : []);
  const UI = window.WafUI;

  // 内置线性图标。路径均为静态常量，控制台不依赖外部字体或图标服务。
  const ICONS = {
    grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
    log: 'M4 3h12v14a4 4 0 0 0 4 4H7a3 3 0 0 1-3-3zM16 12h5v7a2 2 0 0 1-2 2M8 8h4m-4 4h4m-4 4h2',
    shield: 'M12 2 3.5 5.5V11c0 5.5 4.5 9 8.5 11 4-2 8.5-5.5 8.5-11V5.5ZM8.5 11.5 11 14l5-5',
    ban: 'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM5.3 5.3l13.4 13.4',
    list: 'M9 5h12M9 12h12m-12 7h12M3 5h1M3 12h1M3 19h1',
    settings: 'M3 6h3m5 0h10M3 18h3m5 0h10M3 12h10m5 0h3M6 4v4h5V4zm7 6v4h5v-4zm-7 6v4h5v-4z',
    server: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h1m-1 10h1',
    refresh: 'M20.5 10A8.6 8.6 0 0 0 5 7L3 10m0-6v6h6m-5.5 4A8.6 8.6 0 0 0 19 17l2-3m0 6v-6h-6',
    moon: 'M21 14A9.4 9.4 0 0 1 10 3a9.4 9.4 0 1 0 11 11Z',
    sun: 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4 19 5',
    calendar: 'M4 5h16v16H4ZM4 10h16M8 3v4m8-4v4',
    requests: 'M2 12h5l3-9 4 18 3-9h5',
    blocked: 'M12 2 3.5 5.5V11c0 5.5 4.5 9 8.5 11 4-2 8.5-5.5 8.5-11V5.5ZM9 11.5h6',
    rate: 'M19 5 5 19M10 7a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM20 17a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z',
    table: 'M3 4h18v16H3zM3 9h18M3 14h18M10 9v11',
    down: 'm6 9 6 6 6-6',
    arrow: 'M4 12h16m-6-6 6 6-6 6',
    globe: 'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM2.5 12h19M12 2.5Q4 12 12 21.5Q20 12 12 2.5Z',
    link: 'M9 15l6-6m-5-2 3-3a5 5 0 0 1 7 7l-3 3m-3 3-3 3a5 5 0 0 1-7-7l3-3',
    save: 'M3 3h14l4 4v14H3ZM8 3v6h8V3M7 21v-8h10v8',
    search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6',
    play: 'M6 3v18l15-9Z',
  };

  function svgEl(tag, attrs) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.entries(attrs).forEach(([name, value]) => el.setAttribute(name, value));
    return el;
  }

  function icon(name) {
    const svg = svgEl('svg', { class: 'icon', viewBox: '0 0 24 24', 'aria-hidden': true });
    svg.appendChild(svgEl('path', { d: ICONS[name] }));
    return svg;
  }

  function setTheme(dark) {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    const button = $('#btn-theme');
    button.title = dark ? '切换浅色模式' : '切换深色模式';
    button.setAttribute('aria-label', button.title);
    button.replaceChildren(icon(dark ? 'sun' : 'moon'));
  }

  /* ---------------------------------------------------------------- 网络 */

  function qs(params) {
    return Object.keys(params)
      .filter((k) => params[k] !== undefined && params[k] !== null)
      .map((k) => encodeURIComponent(k) + '=' + encodeURIComponent(params[k]))
      .join('&');
  }

  async function apiGet(action, params, signal) {
    const url = API + '?' + qs(Object.assign({ action }, params || {}));
    const res = await fetch(url, {
      signal,
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
      cache: 'no-store',
    });
    let data;
    try {
      data = await res.json();
    } catch (e) {
      throw new Error('服务端返回的不是 JSON（HTTP ' + res.status + '）');
    }
    if (!res.ok || !data || !data.ok) {
      throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
    }
    return data;
  }

  async function apiPost(payload, retried) {
    if (!state.token) {
      await refreshToken();
    }
    const res = await fetch(API, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(Object.assign({}, payload, { token: state.token })),
    });
    let data;
    try {
      data = await res.json();
    } catch (e) {
      throw new Error('服务端返回的不是 JSON（HTTP ' + res.status + '）');
    }
    if (!res.ok || !data || !data.ok) {
      const msg = data && data.error ? data.error : 'HTTP ' + res.status;
      if (!retried && msg.indexOf('CSRF') >= 0) {
        state.token = null;
        return apiPost(payload, true);
      }
      throw new Error(msg);
    }
    return data;
  }

  async function refreshToken() {
    const data = await apiGet('token');
    state.token = data.token;
  }

  /* ---------------------------------------------------------------- 提示 */

  let toastTimer = null;

  function toast(message, isError) {
    const el = $('#toast');
    el.textContent = message;
    el.classList.toggle('is-err', !!isError);
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 4200);
  }

  function banner(message, kind) {
    const el = $('#banner');
    if (!message) {
      el.hidden = true;
      return;
    }
    el.textContent = message;
    el.className = 'banner is-' + (kind || 'warn');
    el.hidden = false;
    if (kind === 'err') requestAnimationFrame(() => el.focus());
  }

  function setStatus(text, kind) {
    const el = $('#conn-status');
    el.textContent = text;
    el.className = 'status' + (kind ? ' status-' + kind : ' status-idle');
  }

  function fail(err) {
    console.error(err);
    banner(err && err.message ? err.message : String(err), 'err');
    setStatus('连接异常', 'err');
  }

  function hasDirty() {
    return Object.keys(state.dirty).some((key) => state.dirty[key]);
  }

  function updateDirty(kind) {
    const indicator = $('#dirty-' + kind);
    if (indicator) indicator.hidden = !state.dirty[kind];
    $('.nav-item[data-tab="' + kind + '"]').classList.toggle('is-dirty', state.dirty[kind]);
    $('#btn-save-' + kind).disabled = !state.dirty[kind];
  }

  function markDirty(kind) {
    state.dirty[kind] = true;
    updateDirty(kind);
  }

  function clearDirty(kind) {
    state.dirty[kind] = false;
    updateDirty(kind);
  }

  function clearControlError(control) {
    if (!control) return;
    control.classList.remove('is-invalid');
    control.removeAttribute('aria-invalid');
    const field = control.closest('.field');
    const error = field && field.querySelector('.field-error');
    if (error) error.remove();
  }

  /* ---------------------------------------------------------------- 基础配置 */

  const GROUP_ORDER = [
    '开关', '响应', 'CC 限速', '自动封禁', '上传', '正文检测',
    '日志', 'Redis', '来源 IP',
  ];

  function groupOf(schema) {
    const map = new Map();
    schema.forEach((f) => {
      if (!map.has(f.group)) map.set(f.group, []);
      map.get(f.group).push(f);
    });
    const order = GROUP_ORDER.filter((g) => map.has(g));
    map.forEach((_, g) => { if (order.indexOf(g) < 0) order.push(g); });
    return order.map((g) => [g, map.get(g)]);
  }

  function fieldValueToInput(field, value) {
    if (field.type === 'extlist') {
      return Array.isArray(value) ? value.join(',') : (value || '');
    }
    if (value === null || value === undefined) return '';
    return String(value);
  }

  function buildControl(field, value) {
    let el;

    if (field.type === 'onoff') {
      // 用隐藏 checkbox + 自绘拨杆，保持 el.value 仍是 "on"/"off"，
      // 这样 collectSettings 无需改动。label 本身即开关，点整行可切换。
      el = document.createElement('label');
      el.className = 'switch';

      const input = document.createElement('input');
      input.type = 'checkbox';
      input.checked = value !== 'off';

      const track = document.createElement('span');
      track.className = 'switch-track';

      const text = document.createElement('span');
      text.className = 'switch-text';
      text.textContent = input.checked ? '开启' : '关闭';

      input.addEventListener('change', () => {
        text.textContent = input.checked ? '开启' : '关闭';
      });

      el.appendChild(input);
      el.appendChild(track);
      el.appendChild(text);
      el.value = input.checked ? 'on' : 'off';

    } else if (field.type === 'enum') {
      el = document.createElement('select');
      el.className = 'input';
      (field.values || []).forEach((option) => {
        const item = document.createElement('option');
        item.value = option;
        item.textContent = option;
        el.appendChild(item);
      });
      el.value = fieldValueToInput(field, value);

    } else if (field.type === 'int') {
      el = document.createElement('input');
      el.className = 'input';
      el.type = 'number';
      if (field.min !== undefined) el.min = String(field.min);
      if (field.max !== undefined) el.max = String(field.max);
      el.step = '1';
      el.value = fieldValueToInput(field, value);

    } else if (field.type === 'iplist') {
      el = document.createElement('textarea');
      el.className = 'input';
      el.rows = 2;
      el.placeholder = '例如 192.0.2.10/32,2001:db8::2/128';
      el.value = fieldValueToInput(field, value);

    } else {
      el = document.createElement('input');
      el.className = 'input';
      el.type = 'text';
      if (field.type === 'rate') el.placeholder = '例如 100/60';
      if (field.type === 'extlist') el.placeholder = 'php,jsp,hta';
      el.value = fieldValueToInput(field, value);
    }

    el.dataset.key = field.key;
    el.dataset.type = field.type;
    return el;
  }

  function renderSettings(data) {
    const form = $('#form-settings');
    form.textContent = '';
    state.schema = asArray(data.schema);

    groupOf(state.schema).forEach(([group, fields]) => {
      const section = document.createElement('div');
      section.className = 'field-group';

      const h = document.createElement('h2');
      h.textContent = group;
      section.appendChild(h);

      const grid = document.createElement('div');
      grid.className = 'grid';

      fields.forEach((field) => {
        const wrap = document.createElement('div');
        wrap.className = 'field';

        const label = document.createElement('label');
        const name = document.createElement('span');
        name.textContent = field.label;
        const key = document.createElement('span');
        key.className = 'key';
        key.textContent = field.key;
        label.appendChild(name);
        label.appendChild(key);

        const control = buildControl(field, data.values[field.key]);
        const id = 'cfg-' + field.key;
        label.setAttribute('for', id);

        // onoff 的 control 是 <label class="switch">，id 应给内部 checkbox，
        // 否则 for 指向非表单元素、点标题无法切换。
        if (field.type === 'onoff') {
          control.querySelector('input').id = id;
        } else {
          control.id = id;
        }

        wrap.appendChild(label);
        wrap.appendChild(control);

        if (field.hint) {
          const hint = document.createElement('div');
          hint.className = 'hint';
          hint.textContent = field.hint;
          hint.id = id + '-hint';
          (field.type === 'onoff' ? control.querySelector('input') : control).setAttribute('aria-describedby', hint.id);
          wrap.appendChild(hint);
        }

        grid.appendChild(wrap);
      });

      section.appendChild(grid);
      form.appendChild(section);
    });

    // 只读项
    const ro = data.readonly || {};
    const roKeys = Object.keys(ro);
    if (roKeys.length) {
      const section = document.createElement('div');
      section.className = 'field-group';

      const h = document.createElement('h2');
      h.textContent = '路径（只读，需修改 config.lua 并重启）';
      section.appendChild(h);

      const box = document.createElement('div');
      box.className = 'readonly-box';

      roKeys.forEach((k) => {
        const item = document.createElement('div');
        item.className = 'readonly-item';
        const label = document.createElement('span');
        label.textContent = k;
        const code = document.createElement('code');
        code.textContent = ro[k] || '(未设置)';
        item.appendChild(label);
        item.appendChild(code);
        box.appendChild(item);
      });

      const auth = document.createElement('div');
      auth.className = 'readonly-item';
      const alabel = document.createElement('span');
      alabel.textContent = 'redis_auth';
      const acode = document.createElement('code');
      acode.textContent = data.secrets && data.secrets.redis_auth
        ? '已通过环境变量配置（不显示明文）'
        : '未配置';
      auth.appendChild(alabel);
      auth.appendChild(acode);
      box.appendChild(auth);

      section.appendChild(box);
      form.appendChild(section);
    }
  }

  function filterSettings() {
    const needle = $('#settings-filter').value.trim().toLowerCase();
    let count = 0;
    $$('#form-settings .field-group').forEach((group) => {
      const title = $('h2', group).textContent;
      const fields = $$('.field, .readonly-item', group);
      fields.forEach((field) => {
        field.hidden = !(title + ' ' + field.textContent).toLowerCase().includes(needle);
        if (!field.hidden) count++;
      });
      group.hidden = fields.every((field) => field.hidden);
    });
    $('#settings-count').textContent = count ? '共 ' + count + ' 项' : '未找到匹配的配置';
  }

  function collectSettings() {
    const values = {};
    $$('#form-settings [data-key]').forEach((el) => {
      const key = el.dataset.key;
      const type = el.dataset.type;

      if (type === 'onoff') {
        const input = el.querySelector('input');
        values[key] = input && input.checked ? 'on' : 'off';
        return;
      }

      const raw = el.value;
      if (type === 'int') {
        values[key] = raw === '' ? '' : Number(raw);
      } else {
        values[key] = raw;
      }
    });
    return values;
  }

  function showSettingsError(error) {
    const message = error && error.message ? error.message : String(error);
    banner(message, 'err');
    $('#settings-filter').value = '';
    filterSettings();
    $$('#form-settings .is-invalid').forEach(clearControlError);
    for (const field of state.schema) {
      if (message.indexOf(field.key) < 0) continue;
      const control = $('#cfg-' + field.key);
      if (!control) continue;
      control.classList.add('is-invalid');
      control.setAttribute('aria-invalid', 'true');
      const wrap = control.closest('.field');
      const note = document.createElement('div');
      note.className = 'field-error';
      note.textContent = message;
      wrap.appendChild(note);
      requestAnimationFrame(() => control.focus());
      break;
    }
  }

  async function loadSettings() {
    const data = await apiGet('config');
    renderSettings(data);
    filterSettings();
    clearDirty('settings');
    state.settingsSaved = false;
  }

  /* ---------------------------------------------------------------- 规则 / 名单 */

  const RULE_META = {
    url: { label: 'URL 检测', file: 'url' },
    args: { label: '参数与请求正文检测', file: 'args' },
    cookie: { label: 'Cookie 检测', file: 'cookie' },
    'user-agent': { label: 'User-Agent 检测', file: 'user-agent' },
  };

  const LIST_META = {
    ipwhitelist: { label: 'IP 白名单', hint: '支持单 IP、a-b 区间、x/y 网段' },
    hostwhitelist: { label: '域名白名单', hint: '正则匹配 Nginx 的 server_name' },
    ruleallowlist: { label: '规则级例外', hint: '规则ID|字段|路径；路径支持末尾 * 前缀匹配，规则 ID 见模拟器' },
  };

  function renderTextFiles(container, files, meta, nameAttr) {
    container.textContent = '';

    Object.keys(meta).forEach((name) => {
      const block = document.createElement('div');
      block.className = 'file-block';
      block.dataset.fileBlock = name;
      if (nameAttr === 'rules') {
        block.hidden = name !== state.activeRuleFile;
        block.id = 'editor-' + name;
        block.setAttribute('role', 'tabpanel');
        block.setAttribute('aria-labelledby', 'tab-' + name);
      }

      const head = document.createElement('div');
      head.className = 'file-head';

      const label = document.createElement('span');
      label.className = 'name';
      label.textContent = meta[name].file || name;

      const info = document.createElement('span');
      info.className = 'meta';
      info.textContent = meta[name].label + (meta[name].hint ? ' · ' + meta[name].hint : '');

      head.appendChild(label);
      head.appendChild(info);

      const ta = document.createElement('textarea');
      ta.className = 'input tall';
      ta.spellcheck = false;
      ta.setAttribute('aria-label', meta[name].label);
      ta.dataset.name = name;
      ta.dataset.kind = nameAttr;
      ta.value = files[name] || '';

      // 行号栏：与 textarea 同字体同 line-height，随滚动同步滚动。
      const editor = document.createElement('div');
      editor.className = 'code-editor';
      const gutter = document.createElement('div');
      gutter.className = 'code-gutter';
      gutter.setAttribute('aria-hidden', 'true');

      const syncGutter = () => {
        const n = ta.value.split('\n').length;
        let s = '';
        for (let i = 1; i <= n; i++) s += i + '\n';
        gutter.textContent = s;
        gutter.scrollTop = ta.scrollTop;
      };
      ta.addEventListener('scroll', () => { gutter.scrollTop = ta.scrollTop; });

      editor.appendChild(gutter);
      editor.appendChild(ta);

      const counter = document.createElement('div');
      counter.className = 'hint';
      const update = () => {
        const lines = ta.value.split('\n').filter((l) => {
          const t = l.trim();
          return t !== '' && t.charAt(0) !== '#';
        });
        counter.textContent = '有效条目 ' + lines.length + ' 行';
        syncGutter();
      };
      ta.addEventListener('input', update);
      update();

      block.appendChild(head);
      block.appendChild(editor);
      block.appendChild(counter);
      container.appendChild(block);
    });
  }

  async function loadRules() {
    const data = await apiGet('rules');
    state.ruleIds = data.ids || {};
    renderTextFiles($('#form-rules'), data.files || {}, RULE_META, 'rules');
    $('#rule-search-status').textContent = '';
    selectRuleFile(state.activeRuleFile);
    clearDirty('rules');
  }

  function selectRuleFile(name) {
    if (!RULE_META[name]) return;
    state.activeRuleFile = name;
    $$('#rule-tabs button').forEach((btn) => {
      const active = btn.dataset.file === name;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.tabIndex = active ? 0 : -1;
    });
    $$('#form-rules [data-file-block]').forEach((block) => {
      block.hidden = block.dataset.fileBlock !== name;
    });
    $('#sim-field').value = name;
    $('#sim-result').textContent = '';
  }

  function findRule() {
    const query = $('#rule-search').value.trim();
    const status = $('#rule-search-status');
    if (!state.loaded.has('rules')) {
      status.textContent = '规则尚未加载，请刷新重试';
      return;
    }
    if (!query) {
      status.textContent = '请输入规则 ID 或关键字';
      return;
    }

    if (/^[0-9a-f]{16}$/i.test(query)) {
      if (state.dirty.rules) {
        status.textContent = '编辑期间请用关键字查找，保存后可按新行号定位 ID';
        return;
      }
      for (const name of Object.keys(state.ruleIds)) {
        const entries = asArray(state.ruleIds[name]);
        const found = entries.find((entry) => String(entry.id).toLowerCase() === query.toLowerCase());
        if (!found) continue;
        selectRuleFile(name);
        const ta = $('#form-rules textarea[data-name="' + name + '"]');
        const start = UI.lineOffset(ta.value, found.line);
        ta.focus();
        ta.setSelectionRange(start, start + ta.value.split('\n')[found.line - 1].length);
        status.textContent = '已定位到 ' + name + ' 第 ' + found.line + ' 行';
        return;
      }
    }

    const needle = query.toLowerCase();
    for (const name of Object.keys(RULE_META)) {
      const ta = $('#form-rules textarea[data-name="' + name + '"]');
      const start = ta.value.toLowerCase().indexOf(needle);
      if (start < 0) continue;
      selectRuleFile(name);
      ta.focus();
      ta.setSelectionRange(start, start + query.length);
      const line = ta.value.slice(0, start).split('\n').length;
      status.textContent = '已定位到 ' + name + ' 第 ' + line + ' 行';
      return;
    }
    status.textContent = '未找到匹配内容';
  }

  function showRuleError(error) {
    const message = error && error.message ? error.message : String(error);
    banner(message, 'err');
    const match = message.match(/^(url|args|cookie|user-agent):\s*第\s*(\d+)\s*行/);
    if (!match) return;
    const name = match[1];
    const line = Number(match[2]);
    selectRuleFile(name);
    const ta = $('#form-rules textarea[data-name="' + name + '"]');
    ta.closest('.code-editor').classList.add('is-invalid');
    const start = UI.lineOffset(ta.value, line);
    requestAnimationFrame(() => ta.focus());
    ta.setSelectionRange(start, start + (ta.value.split('\n')[line - 1] || '').length);
  }

  /* ---------------------------------------------------------------- 规则模拟器 */

  async function runSimulate() {
    const field = $('#sim-field').value;
    const subject = $('#sim-subject').value;
    const wrap = $('#sim-result');
    wrap.textContent = '';

    if (!subject) {
      toast('请输入待测内容', true);
      return;
    }

    const btn = $('#btn-simulate');
    btn.disabled = true;
    try {
      const data = await apiPost({ action: 'simulate', field, subject });
      if (field !== $('#sim-field').value || subject !== $('#sim-subject').value) return;

      const meta = dashEl('div', 'sim-meta',
        '字段 ' + field + ' · 规则 ' + data.total_rules + ' 条 · ' +
        (data.hit ? '命中 ' + data.hits.length + ' 条' : '全部未命中'));

      if (!data.hit) {
        wrap.appendChild(meta);
        return;
      }

      wrap.appendChild(meta);
      data.hits.forEach((h) => {
        const row = dashEl('div', 'sim-hit');
        row.appendChild(dashEl('span', 'sim-no', h.id || ('#' + h.index)));
        const rule = dashEl('span', 'sim-rule', h.rule);
        rule.title = h.rule;
        row.appendChild(rule);
        wrap.appendChild(row);
      });
    } catch (e) {
      fail(e);
    } finally {
      btn.disabled = false;
    }
  }

  async function loadLists() {
    const data = await apiGet('lists');
    renderTextFiles($('#form-lists'), data.files || {}, LIST_META, 'lists');
    clearDirty('lists');
  }

  async function saveTextFiles(kind) {
    const files = {};
    $$('#form-' + kind + ' textarea[data-kind]').forEach((ta) => {
      files[ta.dataset.name] = ta.value;
    });
    await apiPost({ action: kind + '_batch', files });
    clearDirty(kind);
    if (kind === 'rules') {
      state.ruleIds = {};
      try {
        await loadRules();
      } catch (e) {
        $('#rule-search-status').textContent = '已保存，规则 ID 读取失败，请刷新后再查找。';
      }
    }
  }

  /* ---------------------------------------------------------------- 封禁列表 */

  function fmtExpire(exp) {
    if (!exp) return '永久';
    const d = new Date(exp * 1000);
    if (isNaN(d.getTime())) return String(exp);
    const pad = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
      ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  function renderBanned(items) {
    const wrap = $('#banned-table');
    wrap.textContent = '';

    const filter = ($('#banned-filter').value || '').trim().toLowerCase();
    const rows = items.filter((it) => !filter ||
      String(it.ip + ' ' + (it.reason || '') + ' ' + (it.scenario || '')).toLowerCase().indexOf(filter) >= 0);

    $('#banned-count').textContent = '共 ' + rows.length + ' 条';

    if (rows.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty';
      empty.textContent = filter ? '没有匹配的条目' : '当前没有被封禁的 IP';
      wrap.appendChild(empty);
      return;
    }

    const table = document.createElement('table');
    table.className = 'data';

    const thead = document.createElement('thead');
    const htr = document.createElement('tr');
    ['IP / 网段', '来源', '封禁原因', '到期时间', '操作'].forEach((t) => {
      const th = document.createElement('th');
      th.textContent = t;
      htr.appendChild(th);
    });
    thead.appendChild(htr);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    rows.forEach((it) => {
      const tr = document.createElement('tr');

      const ipTd = document.createElement('td');
      ipTd.className = 'mono';
      ipTd.textContent = it.ip;
      tr.appendChild(ipTd);

      const srcTd = document.createElement('td');
      const tag = document.createElement('span');
      const cls = it.source === 'file' ? 'tag-file' : (it.source === 'memory' ? 'tag-memory' : 'tag-both');
      tag.className = 'tag ' + cls;
      tag.textContent = it.source === 'file' ? '文件' : (it.source === 'memory' ? '内存' : it.source);
      srcTd.appendChild(tag);
      tr.appendChild(srcTd);

      const reasonTd = document.createElement('td');
      reasonTd.className = 'ban-reason';
      reasonTd.textContent = it.reason || it.scenario || '—';
      reasonTd.title = [it.scenario, it.reason].filter(Boolean).join('：');
      tr.appendChild(reasonTd);

      const expTd = document.createElement('td');
      expTd.textContent = fmtExpire(it.expire);
      if (it.expire) {
        const remaining = dashEl('span', 'ban-remaining', UI.formatRemaining(it.expire, Date.now() / 1000));
        expTd.appendChild(remaining);
      }
      tr.appendChild(expTd);

      const opTd = document.createElement('td');
      const btn = document.createElement('button');
      btn.className = 'btn btn-danger btn-sm';
      btn.type = 'button';
      btn.textContent = '解封';
      btn.addEventListener('click', async () => {
        if (!it.expire || it.ip.includes('/') || it.ip.includes('-')) {
          const kind = !it.expire ? '永久封禁' : '网段/区间封禁';
          if (!window.confirm('这是' + kind + '，确认解封 ' + it.ip + '？')) return;
        }
        btn.disabled = true;
        try {
          const data = await apiPost({ action: 'unban', ip: it.ip });
          toast(data.message || ('已解封 ' + it.ip));
          if (state.activeTab === 'banned') await loadTab('banned', true);
        } catch (e) {
          btn.disabled = false;
          fail(e);
        }
      });
      opTd.appendChild(btn);
      tr.appendChild(opTd);
      Array.from(tr.cells).forEach((cell, i) => { cell.dataset.label = htr.cells[i].textContent; });

      tbody.appendChild(tr);
    });

    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  async function loadBanned(signal) {
    const data = await apiGet('banned', {}, signal);
    if (signal.aborted) return;
    state.banned = asArray(data.items);
    renderBanned(state.banned);
  }

  /* ---------------------------------------------------------------- 日志 */

  // 规则标签 → 分类（颜色 + 中文短名）。依据命中规则/标签文本做尽力归类。
  function categorizeTag(tag) {
    const t = String(tag || '').toLowerCase();
    if (t.indexOf('blacklist') >= 0) return { cls: 'cat-black', label: '黑名单' };
    if (t.indexOf('scanner header') >= 0 || /(nuclei|sqlmap|nmap|acunetix|x-scan|gobuster|ffuf|xray)/.test(t)) {
      return { cls: 'cat-scan', label: '扫描器' };
    }
    if (t.indexOf('ccdeny') >= 0) return { cls: 'cat-cc', label: 'CC 限速' };
    if (t.indexOf('header ') === 0) return { cls: 'cat-hdr', label: '头注入' };
    if (t.indexOf('upload-ext') >= 0) return { cls: 'cat-rce', label: '上传拦截' };
    if (/(alert|confirm|prompt|svg|math|onerror|onload|onclick|ontoggle|animationstart|iframe|script|<img)/.test(t)) {
      return { cls: 'cat-xss', label: 'XSS' };
    }
    if (/(union|select|sleep|having|group|waitfor|benchmark|pg_sleep|1\s*=\s*1|or\s+1)/.test(t)) {
      return { cls: 'cat-sqli', label: 'SQL 注入' };
    }
    // 命令执行：shell 操作符拼接命令、命令替换反引号、或 PHP/系统执行函数。
    // 规则文本里命令名常以 (cat|ls|...) 形式出现，所以也识别 "cat|ls" 这类分组。
    if (/(system|passthru|shell_exec|phpinfo|popen|chmod)/.test(t) ||
        /(;|\|\||&&|`)\s*(cat|ls|id|whoami|uname|pwd|wget|curl|nc|bash|sh|rm)\b/.test(t) ||
        /\b(whoami|uname|chmod)\b/.test(t) ||
        /\b(cat|ls|wget|curl|nc|bash)\b\s*\|/.test(t)) {
      return { cls: 'cat-rce', label: '命令执行' };
    }
    if (/(php|phar|expect|zip)(\))?\s*:\/\//.test(t) ||
        /(include|require|file_get_contents|passwd|win\.ini|boot\.ini)/.test(t)) {
      return { cls: 'cat-lfi', label: '文件包含' };
    }
    if (t.indexOf('..') >= 0) return { cls: 'cat-traversal', label: '路径穿越' };
    return { cls: 'cat-other', label: '规则命中' };
  }

  function goToLogs(keyword) {
    $('#log-filter').value = keyword;
    switchTab('logs');
  }

  async function banAddress(ip, reason, ttl) {
    const data = await apiPost({ action: 'ban', ip, reason, ttl });
    toast(data.message || ('已封禁 ' + ip));
    return data;
  }

  function logDetails(ip, stamp, method, url, ua, tag) {
    const detail = dashEl('div', 'log-detail');
    const fields = dashEl('dl', 'log-detail-grid');
    [['来源 IP', ip], ['时间', stamp], ['方法', method], ['请求路径', url],
     ['User-Agent', ua], ['命中规则', tag]].forEach(([name, value]) => {
      fields.append(dashEl('dt', '', name), dashEl('dd', '', value || '—'));
    });
    detail.appendChild(fields);
    const actions = dashEl('div', 'log-actions');
    const action = (name, fn, cls) => {
      const btn = dashEl('button', 'btn btn-sm ' + (cls || ''), name);
      btn.type = 'button';
      btn.addEventListener('click', fn);
      actions.appendChild(btn);
    };
    action('按 IP 过滤', () => goToLogs(ip));
    if (tag) action('按规则过滤', () => goToLogs(tag.slice(0, 120)));
    const ruleId = tag.match(/\[([a-f0-9]{16})\]/i);
    if (ruleId) {
      action('定位规则', async () => {
        $('#rule-search').value = ruleId[1];
        await switchTab('rules');
        if (state.activeTab === 'rules' && state.loaded.has('rules')) findRule();
      });
    }
    action('封禁此 IP', async (event) => {
      if (!window.confirm('确认永久封禁 ' + ip + '？如需设置期限，请使用封禁列表。')) return;
      const btn = event.currentTarget;
      btn.disabled = true;
      try {
        // 封禁原因不复制可能含查询参数的请求原文。
        await banAddress(ip, '攻击日志手动封禁 · ' + (ruleId ? ruleId[1] : categorizeTag(tag).label));
      } catch (e) {
        fail(e);
      } finally {
        btn.disabled = false;
      }
    }, 'btn-danger');
    detail.appendChild(actions);
    return detail;
  }

  function renderLogs(data) {
    const view = $('#log-view');
    view.textContent = '';
    const lines = asArray(data.lines);
    $('#log-meta').textContent = data.total !== undefined
      ? '匹配 ' + fmtNum(data.total) + ' 条' + (data.truncated ? '，显示最近 ' + lines.length + ' 条' : '')
      : '';
    if (!lines.length) {
      view.appendChild(dashEl('div', 'empty', data.note ? '日志暂不可用：' + data.note : '没有匹配的日志'));
      return;
    }

    // 日志接口从旧到新排列，最近的事件置顶，展开时再构造详情。
    lines.slice().reverse().forEach((line) => {
      const parts = line.split('\t');
      if (parts.length < 3) {
        view.appendChild(dashEl('div', 'log-plain', line.split('?', 1)[0]));
        return;
      }
      const [ip, stamp, req, ua = '', tag = ''] = parts;
      const sp = req.indexOf(' ');
      const method = sp < 0 ? req : req.slice(0, sp);
      const url = sp < 0 ? '' : req.slice(sp + 1).split('?', 1)[0];

      const item = dashEl('div', 'log-item');
      const row = dashEl('div', 'log-line');
      const ipBtn = dashEl('button', 'log-ip', ip);
      ipBtn.title = '按此 IP 过滤';
      ipBtn.addEventListener('click', () => goToLogs(ip));
      const time = dashEl('span', 'log-time', stamp.replace(/^\[|\]$/g, ''));
      const mth = dashEl('span', 'log-method', method.toUpperCase());
      mth.dataset.method = method.toUpperCase();
      const urlEl = dashEl('span', 'log-url', url);
      urlEl.title = url;
      const uaEl = dashEl('span', 'log-ua', ua);
      uaEl.title = ua;
      const cat = categorizeTag(tag);
      const tagEl = dashEl('button', 'log-tag ' + cat.cls, tag ? cat.label : '未分类');
      tagEl.disabled = !tag;
      tagEl.title = tag ? '按此规则过滤：' + tag : '';
      tagEl.addEventListener('click', () => goToLogs(tag.slice(0, 120)));
      const toggle = dashEl('button', 'icon-btn');
      toggle.appendChild(icon('down'));
      toggle.setAttribute('aria-expanded', 'false');
      toggle.setAttribute('aria-label', '事件详情 ' + ip + ' ' + stamp);
      let detail;
      toggle.addEventListener('click', () => {
        if (!detail) {
          detail = logDetails(ip, stamp, method, url, ua, tag);
          item.appendChild(detail);
        }
        const open = item.classList.toggle('is-open');
        detail.hidden = !open;
        toggle.setAttribute('aria-expanded', String(open));
      });
      row.addEventListener('click', (event) => {
        if (!event.target.closest('button')) toggle.click();
      });
      row.append(time, ipBtn, mth, urlEl, uaEl, tagEl, toggle);
      item.appendChild(row);
      view.appendChild(item);
    });
    view.scrollTop = 0;
  }

  async function loadLogs(signal) {
    banner(null);
    $('#log-meta').textContent = '查询中…';
    $('#log-view').textContent = '';
    const params = { limit: $('#log-limit').value, q: $('#log-filter').value.trim() };
    const data = await apiGet('logs', params, signal);
    if (!signal.aborted) renderLogs(data);
  }

  /* ---------------------------------------------------------------- 数据看板 */

  const DASH_WINDOW_LABEL = {
    '1h': '最近 1 小时',
    '24h': '最近 24 小时',
    '7d': '最近 7 天',
    '30d': '最近 30 天',
  };

  /* ---------------------------------------------------------------- 卡片折叠 */

  const COLLAPSE_KEY = 'waf-admin:collapsed';

  function readCollapsed() {
    try {
      const v = JSON.parse(localStorage.getItem(COLLAPSE_KEY) || '{}');
      return v && typeof v === 'object' ? v : {};
    } catch (e) {
      return {};
    }
  }

  function writeCollapsed(map) {
    try {
      localStorage.setItem(COLLAPSE_KEY, JSON.stringify(map));
    } catch (e) { /* 隐私模式/配额满时忽略，折叠退化为不记忆 */ }
  }

  function applyCollapse(card, collapsed) {
    card.classList.toggle('is-collapsed', collapsed);
    const btn = $('.card-toggle', card);
    const name = $('h2, h3', card).textContent;
    btn.title = (collapsed ? '展开' : '收起') + name;
    btn.setAttribute('aria-label', btn.title);
    btn.setAttribute('aria-expanded', String(!collapsed));
  }

  function setupCollapsibleCards() {
    const saved = readCollapsed();
    $$('.card.collapsible[data-collapse]').forEach((card) => {
      const head = card.querySelector('.card-head');
      if (!head || head.querySelector('.card-toggle')) return;

      let right = head.querySelector('.card-head-right');
      if (!right) {
        right = document.createElement('div');
        right.className = 'card-head-right';
        const meta = head.querySelector('.muted');
        if (meta) right.appendChild(meta);
        head.appendChild(right);
      }

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'card-toggle icon-btn';
      btn.appendChild(icon('down'));
      btn.addEventListener('click', () => {
        const next = !card.classList.contains('is-collapsed');
        applyCollapse(card, next);
        const map = readCollapsed();
        map[card.dataset.collapse] = next;
        writeCollapsed(map);
      });
      right.appendChild(btn);

      applyCollapse(card, !!saved[card.dataset.collapse]);
    });
  }

  function dashEl(tag, cls, text) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function fmtNum(n) {
    const v = Number(n);
    if (!isFinite(v)) return '0';
    return v.toLocaleString('zh-CN');
  }

  function pad2(n) {
    return String(n).padStart(2, '0');
  }

  function fmtClock(ts) {
    const d = new Date(ts * 1000);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes());
  }

  function fmtDayTime(ts) {
    const d = new Date(ts * 1000);
    return (d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + fmtClock(ts);
  }

  function fmtSince(ts) {
    if (!ts) return '';
    const d = new Date(ts * 1000);
    const now = new Date();
    const sameDay = d.getFullYear() === now.getFullYear() &&
      d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
    return sameDay ? fmtClock(ts) : fmtDayTime(ts);
  }

  function fmtSample(ts) {
    return fmtSince(ts) + ':' + pad2(new Date(ts * 1000).getSeconds());
  }

  function fmtRange(from, now) {
    if (!from || !now) return '';
    const a = new Date(from * 1000);
    const b = new Date(now * 1000);
    const sameDay = a.getFullYear() === b.getFullYear() &&
      a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
    if (sameDay) return fmtClock(from) + ' ~ ' + fmtClock(now);
    return fmtDayTime(from) + ' ~ ' + fmtDayTime(now);
  }

  const VIEWS = { requests: '请求量', blocked: '拦截量', rate: '拦截率' };

  function fmtRate(value) {
    return value > 0 && value < 0.01 ? '<0.01%' : value.toFixed(2) + '%';
  }

  function fmtValue(bucket, view) {
    if (!bucket) return '—';
    if (view === 'rate') return bucket.total ? fmtRate(UI.chartValue(bucket, view)) : '—';
    return fmtNum(UI.chartValue(bucket, view));
  }

  // 统计起点前的时间段没有观测值。拦截率在分母为零时也应当断开。
  function samples(data) {
    const traffic = data.traffic || {};
    const since = traffic.since || (data.coverage || {}).stats_since;
    if (traffic.available === false) return [];
    return asArray(data.buckets).map((b) => since && b.t + data.step <= since ? null : b);
  }

  function plot(buckets, view, id, max, mini) {
    const svg = svgEl('svg', {
      class: mini ? 'spark' : 'series', viewBox: '0 0 1000 100',
      preserveAspectRatio: 'none', 'aria-hidden': true,
    });
    const fill = svgEl('linearGradient', { id, x1: 0, y1: 0, x2: 0, y2: 1 });
    fill.append(svgEl('stop', { offset: '0%', 'stop-color': 'currentColor', 'stop-opacity': 0.22 }),
      svgEl('stop', { offset: '100%', 'stop-color': 'currentColor', 'stop-opacity': 0.015 }));
    svg.appendChild(fill);
    const segments = [];
    let points;
    buckets.forEach((b, i) => {
      if (!b || (view === 'rate' && !b.total)) {
        points = null;
        return;
      }
      if (!points) {
        points = [];
        segments.push(points);
      }
      const x = 1000 * i / Math.max(1, buckets.length - 1);
      const y = 100 - UI.chartValue(b, view) * 100 / max;
      points.push([x.toFixed(2), y.toFixed(2)]);
    });
    segments.forEach((segment) => {
      const line = 'M' + segment.join(' L');
      const end = segment[segment.length - 1][0];
      const start = segment[0][0];
      if (segment.length > 1) {
        svg.appendChild(svgEl('path', { d: line + ' V100 H' + start + ' Z', fill: 'url(#' + id + ')' }));
      }
      svg.appendChild(svgEl('path', { d: line + (segment.length === 1 ? 'h0.1' : ''),
        fill: 'none', stroke: 'currentColor', 'stroke-width': segment.length === 1 ? 5 : (mini ? 1.8 : 2.5),
        'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke' }));
    });
    return svg;
  }

  function renderDashKpis(data) {
    const traffic = data.traffic || {};
    const buckets = samples(data);
    const available = traffic.available !== false;
    const totals = { total: traffic.requests, n: traffic.blocked };
    const wrap = $('#dash-kpis');
    wrap.textContent = '';
    const labels = { requests: '请求总量', blocked: '拦截次数', rate: '拦截率' };
    Object.keys(VIEWS).forEach((view) => {
      const box = dashEl('div', 'card kpi is-' + view);
      const title = dashEl('div', 'kpi-label', labels[view]);
      const mark = dashEl('span', 'kpi-icon');
      mark.appendChild(icon(view));
      title.prepend(mark);
      const value = available ? fmtValue(totals, view) : '—';
      box.append(title, dashEl('strong', 'kpi-value', value));
      if (value !== '—' && buckets.length) {
        box.appendChild(plot(buckets, view, 'spark-' + view, UI.chartMax(buckets.filter(Boolean), view), true));
      }
      wrap.appendChild(box);
    });
  }

  function renderHealth(data) {
    const waf = data.waf || {};
    const mode = UI.protectionMode(waf);
    const badge = $('#waf-mode');
    badge.className = 'status status-' + mode.kind;
    badge.textContent = mode.text;
    badge.hidden = false;
    const wrap = $('#dash-health');
    wrap.textContent = '';
    const row = (name, value, symbol, tab, note) => {
      const line = dashEl(tab ? 'button' : 'div', 'health-row');
      const label = dashEl('span', '', name);
      if (note) label.appendChild(dashEl('small', '', note));
      line.append(icon(symbol), label, dashEl('strong', '', value));
      if (tab) {
        line.appendChild(icon('arrow'));
        line.addEventListener('click', () => switchTab(tab));
      }
      wrap.appendChild(line);
      return line;
    };
    const at = data.banned_count_at;
    const stamp = at > 0 ? '快照 ' + fmtSample(at) : at === 0 ? '等待采样' : '';
    row('本地封禁', UI.snapshotCount(data.banned, at, data.banned_count_partial,
      data.banned_count_approximate), 'ban', 'banned', stamp).title = '打开封禁列表查看完整的本地条目';
    row('检测规则', fmtNum(data.rules_total), 'shield', 'rules');
    row('规则例外', waf.rule_exceptions == null ? '—' : fmtNum(waf.rule_exceptions), 'list', 'lists');
    const policy = { open: '放行', closed: '拒绝' };
    row('故障策略', policy[waf.failure_mode] || '—', 'settings', 'settings').title = '业务 location 可单独覆盖此策略';
    if (waf.redis_enabled || waf.rdb_entries > 0) {
      row('Redis 黑名单', UI.snapshotCount(waf.rdb_entries, at, waf.rdb_entries_partial,
        data.banned_count_approximate), 'server', null, stamp);
      if (waf.redis_enabled) {
        const last = waf.redis_last_success > 0 ? '最近成功 ' + fmtSample(waf.redis_last_success) : '暂无成功记录';
        const errors = waf.redis_sync_errors == null ? '—' : fmtNum(waf.redis_sync_errors);
        wrap.appendChild(dashEl('p', 'sync-note', last + ' · 累计失败 ' + errors + ' 次'));
      }
    }
    if (waf.log && waf.log.buffered) row('日志待落盘', fmtNum(waf.log.buffered), 'log');
    if (waf.failures && waf.failures.total) {
      row('累计内部故障', fmtNum(waf.failures.total), 'settings', null,
        '放行 ' + fmtNum(waf.failures.fail_open) + ' · 拒绝 ' + fmtNum(waf.failures.fail_closed));
    }
    if (waf.regex && waf.regex.runtime_errors) row('累计正则错误', fmtNum(waf.regex.runtime_errors), 'shield');
    if (waf.log && waf.log.dropped) row('累计日志丢弃', fmtNum(waf.log.dropped), 'log');

    const meters = dashEl('div', 'meters');
    const dicts = waf.dicts || {};
    [['urllimit', 'URL 限速'], ['iplimit', 'IP 限速']].forEach(([name, label]) => {
      const d = dicts[name];
      if (!d || !d.capacity) return;
      const pct = Math.min(100, Math.max(0, Math.round(d.used / d.capacity * 100)));
      const meter = dashEl('div', 'meter' + (pct >= 85 ? ' high' : ''));
      meter.append(dashEl('span', '', label + '字典'), dashEl('strong', '', pct + '%'));
      const track = dashEl('span', 'meter-track');
      const bar = dashEl('span');
      bar.style.width = pct + '%';
      track.appendChild(bar);
      meter.appendChild(track);
      meters.appendChild(meter);
    });
    if (meters.childElementCount) wrap.appendChild(meters);
  }

  function renderAnalysis(data) {
    const totals = data.totals || {};
    const log = data.log || {};
    const available = log.available !== false;
    const wrap = $('#dash-totals');
    wrap.textContent = '';
    if (available) {
      [['日志命中', totals.attacks], ['来源 IP', totals.unique_ips],
       ['规则命中', totals.rule_hits], ['黑名单命中', totals.blacklist_hits]].forEach(([name, count]) => {
        const metric = dashEl('span', '', name);
        metric.appendChild(dashEl('strong', '', fmtNum(count)));
        wrap.appendChild(metric);
      });
    } else {
      wrap.textContent = '攻击日志不可用';
    }
    const oldest = (data.coverage || {}).log_oldest;
    const source = log.truncated ? '日志已截断，仅扫描 attack.log 末尾 4 MiB' : '扫描 attack.log';
    const stamp = log.sampled_at ? '采样于 ' + fmtSample(log.sampled_at) +
      (log.cached ? '（复用 ' + fmtNum(log.cache_seconds) + ' 秒内的缓存）' : '') + '。' : '';
    $('#dash-chart-note').textContent = available
      ? source + '，共 ' + fmtNum(log.scanned) + ' 行。排名和命中数仅统计所选时间内的事件。' + stamp +
        (oldest && oldest > data.from + 300 ? '最早可见事件为 ' + fmtDayTime(oldest) + '。' : '') +
        '流量趋势来自共享计数器。'
      : '未生成攻击日志或文件不可读，请检查日志设置与读取权限。';
    [['ips', 'ip'], ['rules', 'rule'], ['urls', 'url']].forEach(([key, field]) => {
      renderDashRank('#dash-' + key, asArray(data['top_' + key]), field,
        available ? '该时间段没有命中记录' : '暂无可用日志');
    });
  }

  function renderDashAlert(data, previous) {
    const box = $('#dash-alert');
    const waf = data.waf || {};
    const messages = [];
    if (!waf.ready) messages.push('WAF 未就绪：' + (waf.error || 'core 尚未初始化'));
    if (waf.ready && !waf.enabled) messages.push('WAF 已停用，请求不参与检测');
    if (waf.ready && waf.enabled && waf.redirect === false) messages.push('观察模式下，规则命中不会触发拦截或自动封禁');
    if (waf.ready && (waf.attacklog === false || (waf.log && waf.log.disabled))) messages.push('当前未记录新的攻击日志');
    if (data.traffic && data.traffic.available === false) messages.push('请求计数器不可用，请检查 waf_stats');
    if (waf.redis_enabled && waf.redis_sync_failed) {
      const reason = waf.redis_last_error ? '（' + waf.redis_last_error + '）' : '';
      messages.push('Redis 黑名单同步失败' + reason + '，请核查连接和错误日志');
    }
    if (waf.degraded) messages.push('规则检测降级：' + (waf.degraded_reason || '规则未能全部加载'));
    if (previous) {
      for (const [group, name, label, unit] of [
        ['failures', 'fail_open', '故障放行', '次'], ['failures', 'fail_closed', '故障拒绝', '次'],
        ['regex', 'runtime_errors', '正则运行错误', '次'], ['log', 'dropped', '攻击日志丢弃', '条']
      ]) {
        const old = previous[group]?.[name], current = waf[group]?.[name];
        if (Number.isFinite(old) && current > old) {
          messages.push('上次刷新后新增' + label + ' ' + fmtNum(current - old) + ' ' + unit);
        }
      }
    }

    box.textContent = '';
    if (!messages.length) {
      box.hidden = true;
      return;
    }
    const text = dashEl('div', '', messages.join('。'));
    box.appendChild(text);
    const link = dashEl('a', 'alert-action', '查看运行指标');
    link.href = '/waf-metrics';
    link.target = '_blank';
    link.rel = 'noopener';
    box.appendChild(link);
    box.hidden = false;
  }

  function renderTrendTable() {
    const data = state.dashData;
    const wrap = $('#dash-chart-table');
    if (!data || !$('.chart-data').open || wrap.childElementCount) return;
    const table = dashEl('table', 'data');
    table.setAttribute('aria-label', '流量趋势明细');
    const head = table.createTHead().insertRow();
    ['起始时间', ...Object.values(VIEWS)].forEach((label) => head.appendChild(dashEl('th', '', label)));
    const tbody = table.createTBody();
    samples(data).forEach((bucket, i) => {
      const row = tbody.insertRow();
      row.insertCell().textContent = fmtDayTime(data.buckets[i].t);
      Object.keys(VIEWS).forEach((key) => { row.insertCell().textContent = fmtValue(bucket, key); });
    });
    wrap.appendChild(table);
  }

  function bindChartCursor(area, data, buckets, view, max) {
    const cursor = dashEl('div', 'chart-cursor');
    const dot = dashEl('span', 'chart-dot');
    const tooltip = dashEl('div', 'chart-tooltip');
    cursor.append(dot, tooltip);
    area.appendChild(cursor);
    area.tabIndex = 0;
    area.setAttribute('role', 'slider');
    area.setAttribute('aria-label', '流量趋势，使用左右方向键查看时段');
    area.setAttribute('aria-valuemin', '1');
    area.setAttribute('aria-valuemax', String(buckets.length));
    let index = buckets.length - 1;
    function show(i) {
      index = Math.min(buckets.length - 1, Math.max(0, i));
      const pct = 100 * index / Math.max(1, buckets.length - 1);
      const point = buckets[index];
      cursor.hidden = false;
      cursor.style.left = pct + '%';
      dot.hidden = !point || (view === 'rate' && !point.total);
      if (!dot.hidden) dot.style.bottom = (100 * UI.chartValue(point, view) / max) + '%';
      tooltip.classList.toggle('left', pct > 50);
      const text = [fmtDayTime(data.buckets[index].t)];
      tooltip.replaceChildren(dashEl('strong', '', text[0]));
      Object.keys(VIEWS).forEach((key) => {
        const value = fmtValue(point, key);
        text.push(VIEWS[key] + ' ' + value);
        const line = dashEl('div', '', VIEWS[key]);
        line.appendChild(dashEl('b', '', value));
        tooltip.appendChild(line);
      });
      area.setAttribute('aria-valuenow', String(index + 1));
      area.setAttribute('aria-valuetext', text.join('，'));
    }
    show(index);
    cursor.hidden = true;
    const locate = (e) => {
      const bounds = area.getBoundingClientRect();
      const next = Math.round((e.clientX - bounds.left) / bounds.width * (buckets.length - 1));
      if (cursor.hidden || next !== index) show(next);
    };
    area.addEventListener('pointermove', locate);
    area.addEventListener('pointerdown', locate);
    area.addEventListener('pointerleave', () => { if (!area.matches(':focus-visible')) cursor.hidden = true; });
    area.addEventListener('focus', () => show(index));
    area.addEventListener('blur', () => { cursor.hidden = true; });
    area.addEventListener('keydown', (e) => {
      const keys = { ArrowLeft: index - 1, ArrowRight: index + 1, ArrowDown: index - 1,
        ArrowUp: index + 1, Home: 0, End: buckets.length - 1 };
      if (e.key === 'Escape') cursor.hidden = true;
      if (Object.hasOwn(keys, e.key)) {
        e.preventDefault();
        show(keys[e.key]);
      }
    });
  }

  function renderDashChart(data) {
    const box = $('#dash-chart');
    const summary = $('#dash-chart-summary');
    const buckets = samples(data);
    const view = state.dash.chartView;
    const valid = buckets.filter((b) => b && (view !== 'rate' || b.total));
    box.className = 'chart is-' + view;
    box.textContent = '';
    summary.textContent = '';
    $$('#chart-view button').forEach((btn) => {
      const active = btn.dataset.view === view;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
    $('.chart-data').hidden = !buckets.length;
    if (!valid.length) {
      box.appendChild(dashEl('div', 'empty', (data.traffic || {}).available === false
        ? '计数器不可用' : '当前时间范围暂无可用数据'));
      return;
    }

    const max = UI.chartScale(valid, view);
    const area = dashEl('div', 'chart-plot');
    for (let i = 0; i <= 4; i++) {
      const value = max * (4 - i) / 4;
      const label = view === 'rate' ? Number(value.toPrecision(4)) + '%'
        : value >= 1e8 ? value / 1e8 + '亿' : value >= 1e4 ? value / 1e4 + '万' : fmtNum(value);
      const tick = dashEl('span', 'chart-tick', label);
      tick.style.top = (i * 25) + '%';
      area.appendChild(tick);
    }
    area.appendChild(plot(buckets, view, 'chart-gradient', max, false));
    const axis = dashEl('div', 'chart-axis');
    for (let i = 0; i <= 6; i++) {
      const idx = Math.round(i * (buckets.length - 1) / 6);
      const ts = data.buckets[idx].t;
      const label = data.unit === 'day' ? fmtDayTime(ts).split(' ')[0]
        : data.window === '7d' ? fmtDayTime(ts) : fmtClock(ts);
      const tick = dashEl('span', '', label);
      tick.style.left = (idx * 100 / Math.max(1, buckets.length - 1)) + '%';
      axis.appendChild(tick);
    }
    if (data.window === '7d') axis.classList.add('long-labels');
    bindChartCursor(area, data, buckets, view, max);
    box.append(area, axis);

    const peak = valid.reduce((a, b) => UI.chartValue(b, view) > UI.chartValue(a, view) ? b : a);
    const latest = dashEl('span', '', '最新');
    latest.appendChild(dashEl('strong', '', fmtValue(buckets[buckets.length - 1], view)));
    const high = dashEl('span', '', '峰值');
    high.append(dashEl('strong', '', fmtValue(peak, view)), ' · ' + fmtDayTime(peak.t));
    summary.append(latest, high);
  }

  function renderDashRank(selector, items, field, emptyText) {
    const wrap = $(selector);
    wrap.textContent = '';
    if (!items.length) {
      wrap.appendChild(dashEl('div', 'empty', emptyText));
      return;
    }
    const max = items[0].n || 1;
    items.forEach((it, i) => {
      const label = String(it[field]);
      const row = dashEl('button', 'rank-row');
      row.title = '在攻击日志中查找 ' + label;
      row.addEventListener('click', () => goToLogs(UI.logQuery(label, it.truncated)));
      const track = dashEl('span', 'rank-bar-wrap');
      const bar = dashEl('span', 'rank-bar');
      bar.style.width = Math.max(1, it.n / max * 100) + '%';
      track.appendChild(bar);
      row.append(dashEl('span', 'rank-no', pad2(i + 1)), dashEl('span', 'rank-label', label),
        track, dashEl('span', 'rank-n', fmtNum(it.n)));
      wrap.appendChild(row);
    });
  }

  function renderDashboard(data) {
    const previous = state.dashData && state.dashData.waf;
    state.dashData = data;
    $('#dash-content').hidden = false;
    $('#dash-message').hidden = true;
    renderDashKpis(data);
    renderHealth(data);
    renderDashAlert(data, previous);
    renderDashChart(data);
    $('#dash-chart-table').textContent = '';
    renderTrendTable();
    renderAnalysis(data);
    const unit = data.unit === 'day' ? '每天' : (data.step < 3600 ? '每 5 分钟' : '每小时');
    const since = (data.traffic || {}).since;
    const range = fmtRange(data.from, data.now) + ' · ' + unit;
    $('#dash-chart-meta').replaceChildren(icon('calendar'), range +
      (since > data.from + 300 ? ' · 自 ' + fmtSince(since) + ' 起有统计' : ''));
    const now = data.now || Math.floor(Date.now() / 1000);
    $('#dash-updated').textContent = '更新于 ' + fmtSample(now);
  }

  function stopDashTimer() {
    clearTimeout(state.dashTimer);
    state.dashTimer = null;
  }

  function startDashTimer() {
    stopDashTimer();
    if (document.hidden || state.activeTab !== 'dashboard' || !$('#dash-auto').checked) return;
    // 完成后再计时，同一时刻只允许一个查询。键盘查看图表或排名时保留焦点。
    state.dashTimer = setTimeout(() => {
      if ($('#dash-content').contains(document.activeElement) && document.activeElement.matches(':focus-visible')) startDashTimer();
      else loadTab('dashboard');
    }, 30000);
  }

  /* ---------------------------------------------------------------- 标签页 */

  const TITLES = {
    dashboard: '数据看板',
    settings: '基础配置',
    rules: '检测规则',
    lists: '黑白名单',
    banned: '封禁列表',
    logs: '攻击日志',
  };

  function updateBusy(tab) {
    const busy = state.pending.has(tab);
    const panel = $('.panel[data-panel="' + tab + '"]');
    panel.setAttribute('aria-busy', String(busy));
    if (tab in state.dirty) panel.inert = busy;
    if (tab === state.activeTab) $('#btn-refresh').disabled = busy;
  }

  async function loadTab(tab, force = false) {
    const pending = state.pending.get(tab);
    const period = state.dash.window;
    if (pending) {
      if (force || tab === 'logs' || (tab === 'dashboard' && pending.period !== period)) pending.abort();
      else return pending.done;
    }
    const request = new AbortController();
    request.period = period;
    state.pending.set(tab, request);
    updateBusy(tab);
    const message = $('#dash-message');
    const hasSnapshot = state.dashData && state.dashData.window === period;
    if (tab === 'dashboard') {
      stopDashTimer();
      if (hasSnapshot && $('#dash-content').hidden) renderDashboard(state.dashData);
      if (!hasSnapshot) {
        $('#dash-content').hidden = true;
        $('#waf-mode').hidden = true;
        $('#dash-chart-meta').textContent = '';
        $('#dash-updated').textContent = '';
        message.className = 'banner';
        message.textContent = '正在读取' + DASH_WINDOW_LABEL[period] + '的统计数据…';
        message.hidden = false;
      }
    }
    if (!state.loaded.size) setStatus('加载中');
    if (tab === 'banned') $('#banned-table').inert = true;
    const loaders = {
      dashboard: async () => {
        const data = await apiGet('dashboard', { window: period }, request.signal);
        if (!request.signal.aborted) renderDashboard(data);
      },
      rules: loadRules, lists: loadLists, settings: loadSettings,
      logs: loadLogs, banned: loadBanned,
    };
    request.done = loaders[tab](request.signal).then(() => {
      if (request.signal.aborted) return;
      state.loaded.add(tab);
      setStatus('已连接', 'ok');
      if (tab === 'banned') $('#banned-table').inert = false;
    }).catch((error) => {
      if (request.signal.aborted || state.activeTab !== tab) return;
      if (tab === 'logs') $('#log-meta').textContent = '查询失败';
      if (tab === 'banned') {
        state.banned = [];
        $('#banned-table').textContent = '';
        $('#banned-count').textContent = '读取失败';
      }
      if (tab !== 'dashboard') {
        fail(error);
        return;
      }
      setStatus('连接异常', 'err');
      $('#waf-mode').hidden = true;
      message.className = 'banner is-err';
      message.textContent = (hasSnapshot ? '刷新失败，当前显示上次成功的数据。' : '看板加载失败。') + error.message;
      message.hidden = false;
    }).finally(() => {
      if (state.pending.get(tab) !== request) return;
      state.pending.delete(tab);
      updateBusy(tab);
      if (tab === 'dashboard') startDashTimer();
    });
    return request.done;
  }

  function switchTab(tab) {
    const previous = state.activeTab;
    if (previous !== tab && !(previous in state.dirty)) {
      state.pending.get(previous)?.abort();
      state.pending.delete(previous);
    }
    state.activeTab = tab;
    $$('.nav-item').forEach((b) => {
      const active = b.dataset.tab === tab;
      b.classList.toggle('is-active', active);
      if (active) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    });
    $$('.panel').forEach((p) => p.classList.toggle('is-active', p.dataset.panel === tab));
    $('#page-title').textContent = TITLES[tab];
    document.title = TITLES[tab] + ' · NGINX WAF';
    $('#waf-mode').hidden = true;
    $('#dash-updated').hidden = tab !== 'dashboard';
    banner(null);
    stopDashTimer();
    window.scrollTo(0, 0);
    updateBusy(tab);
    if (tab === 'settings' && state.settingsSaved) {
      banner('当前显示上次保存的配置。执行 nginx -s reload 后，请刷新以读取运行值。', 'ok');
    }
    if (tab in state.dirty && state.loaded.has(tab)) return;
    return loadTab(tab);
  }

  async function saveEditor(kind) {
    if (state.pending.has(kind) || !state.dirty[kind]) return;
    state.pending.set(kind, { saving: true });
    updateBusy(kind);
    try {
      if (kind === 'settings') {
        await apiPost({ action: 'settings', values: collectSettings() });
        // config 接口在 reload 前仍返回旧运行值，保存成功后保留当前表单。
        clearDirty(kind);
        state.settingsSaved = true;
      } else {
        await saveTextFiles(kind);
      }
      const message = TITLES[kind] + '已保存，执行 nginx -s reload 后生效。';
      toast(message);
      if (state.activeTab === kind) banner(message, 'ok');
    } catch (e) {
      if (state.activeTab !== kind) toast(TITLES[kind] + '：' + e.message, true);
      else if (kind === 'settings') showSettingsError(e);
      else if (kind === 'rules') showRuleError(e);
      else banner(e.message, 'err');
    } finally {
      state.pending.delete(kind);
      updateBusy(kind);
    }
  }

  /* ---------------------------------------------------------------- 绑定 */

  function bind() {
    $$('[data-icon]').forEach((el) => el.prepend(icon(el.dataset.icon)));
    let dark = false;
    try { dark = localStorage.getItem('waf-admin:theme') === 'dark'; } catch (_) { /* 使用默认浅色 */ }
    setTheme(dark);
    $('#btn-theme').addEventListener('click', () => {
      dark = !dark;
      setTheme(dark);
      try { localStorage.setItem('waf-admin:theme', dark ? 'dark' : 'light'); } catch (_) { /* 本次有效 */ }
    });
    setupCollapsibleCards();

    $$('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });
    $('#btn-refresh').addEventListener('click', () => {
      const tab = state.activeTab;
      const warnings = [];
      if (state.dirty[tab]) warnings.push('刷新会丢弃「' + TITLES[tab] + '」未保存的修改。');
      if (tab === 'settings' && state.settingsSaved) warnings.push('刷新只读取运行值，尚未重载的修改不会显示。');
      if (warnings.length && !window.confirm(warnings.join('') + '是否继续？')) return;
      banner(null);
      loadTab(tab);
    });

    $('#form-settings').addEventListener('submit', (e) => e.preventDefault());
    $('#settings-filter').addEventListener('input', filterSettings);
    Object.keys(state.dirty).forEach((kind) => {
      $('#btn-save-' + kind).addEventListener('click', () => saveEditor(kind));
    });

    const tabs = $$('#rule-tabs button');
    tabs.forEach((btn, i) => {
      btn.id = 'tab-' + btn.dataset.file;
      btn.setAttribute('aria-controls', 'editor-' + btn.dataset.file);
      btn.addEventListener('click', () => selectRuleFile(btn.dataset.file));
      btn.addEventListener('keydown', (e) => {
        const next = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i + tabs.length - 1) % tabs.length,
          Home: 0, End: tabs.length - 1 }[e.key];
        if (next === undefined) return;
        e.preventDefault();
        tabs[next].focus();
        tabs[next].click();
      });
    });
    $('#btn-rule-search').addEventListener('click', findRule);
    $('#rule-search').addEventListener('keydown', (event) => {
      if (event.key === 'Enter') findRule();
    });
    $$('#chart-view button').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.dash.chartView = btn.dataset.view;
        if (state.dashData) renderDashChart(state.dashData);
      });
    });

    [['#form-settings', 'settings'], ['#form-rules', 'rules'], ['#form-lists', 'lists']]
      .forEach(([selector, kind]) => {
        $(selector).addEventListener('input', (event) => {
          markDirty(kind);
          clearControlError(event.target);
          const editor = event.target.closest('.code-editor');
          if (editor) editor.classList.remove('is-invalid');
        });
      });

    $('#btn-log-search').addEventListener('click', () => loadTab('logs'));
    $('#log-limit').addEventListener('change', () => loadTab('logs'));
    $('#log-filter').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.isComposing) loadTab('logs');
    });

    $('#btn-simulate').addEventListener('click', runSimulate);
    $('#sim-subject').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        $('#btn-simulate').click();
      }
    });
    $$('.sim-controls .input').forEach((el) => {
      el.addEventListener('input', () => { $('#sim-result').textContent = ''; });
    });
    $('#dash-logs').addEventListener('click', () => goToLogs(''));
    $('.chart-data').addEventListener('toggle', renderTrendTable);

    // 看板：时间范围切换 + 自动刷新开关
    $$('#dash-window button').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.dash.window = btn.dataset.window;
        $$('#dash-window button').forEach((b) => {
          const on = b === btn;
          b.classList.toggle('is-active', on);
          b.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
        loadTab('dashboard');
      });
    });

    $('#dash-auto').addEventListener('change', startDashTimer);
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) stopDashTimer();
      else if (state.activeTab === 'dashboard' && $('#dash-auto').checked) loadTab('dashboard');
    });

    $('#banned-filter').addEventListener('input', () => renderBanned(state.banned));

    $('#btn-add-ban').addEventListener('click', async (ev) => {
      const input = $('#banned-new');
      const ip = input.value.trim();
      if (!ip) {
        toast('请输入要封禁的 IP', true);
        return;
      }
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        const duration = $('#ban-ttl');
        const ttl = Number(duration.value) || undefined;
        if (!window.confirm('确认封禁 ' + ip + '？时长为' + duration.selectedOptions[0].text + '。已有封禁将更新。')) return;
        await banAddress(ip, '管理台手动封禁', ttl);
        if (input.value.trim() === ip) input.value = '';
        if (state.activeTab === 'banned') await loadTab('banned', true);
      } catch (e) {
        fail(e);
      } finally {
        btn.disabled = false;
      }
    });

    $('#banned-new').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') $('#btn-add-ban').click();
    });

    window.addEventListener('beforeunload', (event) => {
      if (!hasDirty()) return;
      event.preventDefault();
      event.returnValue = '';
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    bind();
    switchTab('dashboard');
  });
})();
