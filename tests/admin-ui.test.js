const test = require('node:test');
const assert = require('node:assert/strict');
const ui = require('../waf/admin/ui-utils.js');

const buckets = [
  { total: 10000, n: 10 },
  { total: 20000, n: 100 },
  { total: 0, n: 0 },
];

test('拦截量使用独立定标，不受请求峰值影响', () => {
  assert.equal(ui.chartMax(buckets, 'requests'), 20000);
  assert.equal(ui.chartMax(buckets, 'blocked'), 100);
  assert.equal(ui.chartValue(buckets[1], 'blocked'), 100);
});

test('拦截率按每个时间桶单独计算', () => {
  assert.equal(ui.chartValue(buckets[0], 'rate'), 0.1);
  assert.equal(ui.chartValue(buckets[1], 'rate'), 0.5);
  assert.equal(ui.chartMax(buckets, 'rate'), 0.5);
  assert.equal(ui.chartValue(buckets[2], 'rate'), 0);
});

test('空数据使用安全比例，不产生 NaN', () => {
  assert.equal(ui.chartMax([], 'blocked'), 1);
  assert.equal(ui.chartMax([{ total: 0, n: 0 }], 'rate'), 1);
});

test('四等分的计数轴覆盖峰值，每一格均为整数', () => {
  const series = [{ total: 87654, n: 3 }, { total: 500, n: 13 }];
  for (const view of ['requests', 'blocked']) {
    const scale = ui.chartScale(series, view);
    assert.ok(scale >= ui.chartMax(series, view));
    assert.ok(Number.isInteger(scale / 4));
  }
  assert.ok(ui.chartScale(series, 'blocked') < ui.chartScale(series, 'requests'));
});

test('很小的拦截率仍能使用小数刻度，最高点不会被裁掉', () => {
  const series = [{ total: 3000000, n: 1 }, { total: 80000, n: 0 }];
  const scale = ui.chartScale(series, 'rate');
  assert.ok(scale >= 100 / 3000000);
  assert.ok(scale < 0.0001);
});

test('缺少序列或全零时坐标轴仍有效，真零计数不受最小刻度影响', () => {
  const zero = { total: 0, n: 0 };
  for (const view of ['requests', 'blocked', 'rate']) {
    assert.equal(ui.chartValue(zero, view), 0);
    for (const data of [null, undefined, [], [zero]]) {
      const scale = ui.chartScale(data, view);
      assert.ok(Number.isFinite(scale) && scale > 0);
    }
  }
});

test('防护状态优先报告未就绪、停用或降级，避免误报正在拦截', () => {
  const active = { ready: true, enabled: true, redirect: true };
  assert.deepEqual(ui.protectionMode({}), { text: '未就绪', kind: 'err' });
  assert.deepEqual(ui.protectionMode({ ...active, ready: false, degraded: true }),
    { text: '未就绪', kind: 'err' });
  assert.deepEqual(ui.protectionMode({ ...active, enabled: false, degraded: true }),
    { text: '防护已停用', kind: 'warn' });
  assert.deepEqual(ui.protectionMode({ ...active, degraded: true }),
    { text: '检测降级', kind: 'err' });
});

test('仅凭实际拦截开关区分拦截与观察，兼容未上报该字段的旧接口', () => {
  const waf = { ready: true, enabled: true, attacklog: false };
  assert.deepEqual(ui.protectionMode({ ...waf, redirect: true }), { text: '拦截模式', kind: 'ok' });
  assert.deepEqual(ui.protectionMode({ ...waf, redirect: false }), { text: '观察模式', kind: 'warn' });
  assert.deepEqual(ui.protectionMode(waf), { text: '已启用', kind: 'idle' });
});

test('榜单联动保留原始关键词，只去掉截断时附加的省略号', () => {
  const prefix = '/reports/' + 'a'.repeat(111);
  assert.equal(ui.logQuery(prefix + '...'), prefix);
  assert.equal(ui.logQuery(prefix + '...', false), prefix + '...');
  assert.equal(ui.logQuery('中'.repeat(39) + '...', true), '中'.repeat(39));
  assert.equal(ui.logQuery('中'.repeat(40) + '...'), '中'.repeat(40));
  for (const value of ['2001:db8::1', '/中文/A+B/%2F', '[abcd] a...b', '/status…', '/path/...']) {
    assert.equal(ui.logQuery(value), value);
  }
});

test('区分未采样、部分统计、后台快照及旧接口返回的精确计数', () => {
  assert.equal(ui.snapshotCount(undefined), '—');
  assert.equal(ui.snapshotCount(0, 0, true, true), '—');
  assert.equal(ui.snapshotCount(7, 100, true, true), '7（部分）');
  assert.equal(ui.snapshotCount(9, 100, false, true), '约 9');
  assert.equal(ui.snapshotCount(0), '0');
});

test('封禁剩余时间覆盖永久、到期、分钟和小时', () => {
  assert.equal(ui.formatRemaining(null, 1000), '永久');
  assert.equal(ui.formatRemaining(999, 1000), '已到期');
  assert.equal(ui.formatRemaining(1065, 1000), '剩余 1 分 5 秒');
  assert.equal(ui.formatRemaining(1000 + 3661, 1000), '剩余 1 小时 1 分');
});

test('行号偏移支持规则查找定位', () => {
  assert.equal(ui.lineOffset('a\nbb\nccc', 1), 0);
  assert.equal(ui.lineOffset('a\nbb\nccc', 2), 2);
  assert.equal(ui.lineOffset('a\nbb\nccc', 3), 5);
  assert.equal(ui.lineOffset('a\nbb\nccc', 99), 8);
});
