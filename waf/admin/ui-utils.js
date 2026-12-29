(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.WafUI = factory();
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function chartValue(bucket, view) {
    const total = Number(bucket.total || 0);
    const blocked = Number(bucket.n || 0);
    if (view === 'rate') return total > 0 ? blocked / total * 100 : 0;
    return view === 'requests' ? total : blocked;
  }

  function chartMax(buckets, view) {
    let max = 0;
    (buckets || []).forEach((bucket) => {
      max = Math.max(max, chartValue(bucket, view));
    });
    return max || 1;
  }

  function formatRemaining(expire, nowSeconds) {
    if (!expire) return '永久';
    let seconds = Math.max(0, Math.floor(expire - nowSeconds));
    if (seconds <= 0) return '已到期';
    if (seconds < 60) return '剩余 ' + seconds + ' 秒';
    const days = Math.floor(seconds / 86400);
    seconds %= 86400;
    const hours = Math.floor(seconds / 3600);
    seconds %= 3600;
    const minutes = Math.floor(seconds / 60);
    const rest = seconds % 60;
    if (days > 0) return '剩余 ' + days + ' 天 ' + hours + ' 小时';
    if (hours > 0) return '剩余 ' + hours + ' 小时 ' + minutes + ' 分';
    return '剩余 ' + minutes + ' 分 ' + rest + ' 秒';
  }

  function lineOffset(text, line) {
    const source = String(text || '');
    const lines = source.split('\n');
    let offset = 0;
    for (let i = 0; i < Math.max(0, line - 1) && i < lines.length; i += 1) {
      offset += lines[i].length + 1;
    }
    return Math.min(offset, source.length);
  }

  // 四条等距网格线。计数轴只用整数，小比例允许小数。
  function chartScale(buckets, view) {
    const step = chartMax(buckets, view) / 4;
    const unit = Math.pow(10, Math.floor(Math.log10(step)));
    const nice = [1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find((x) => x * unit >= step);
    const interval = (nice || 10) * unit;
    return 4 * (view === 'rate' ? interval : Math.ceil(interval));
  }

  function protectionMode(waf) {
    if (!waf.ready) return { text: '未就绪', kind: 'err' };
    if (!waf.enabled) return { text: '防护已停用', kind: 'warn' };
    if (waf.degraded) return { text: '检测降级', kind: 'err' };
    if (waf.redirect === false) return { text: '观察模式', kind: 'warn' };
    if (waf.redirect === true) return { text: '拦截模式', kind: 'ok' };
    return { text: '已启用', kind: 'idle' };
  }

  function logQuery(value, truncated) {
    // 看板会把超过长度的标签截断，附加的省略号不属于日志原文。
    const text = String(value);
    return text.endsWith('...') && (truncated || (truncated == null && new TextEncoder().encode(text).length >= 123))
      ? text.slice(0, -3).replace(/\uFFFD$/, '') : text;
  }

  function snapshotCount(value, at, partial, approximate) {
    if (value == null || at === 0) return '—';
    const count = Number(value).toLocaleString('zh-CN');
    if (partial) return count + '（部分）';
    return approximate ? '约 ' + count : count;
  }

  return { chartValue, chartMax, chartScale, formatRemaining, lineOffset, protectionMode, logQuery, snapshotCount };
}));
