// tests/run.js
// 用 fengari（JS 实现的 Lua 5.3 虚拟机）执行 tests/run.lua，
// 并额外扫描 LuaJIT(5.1) 不支持的新语法，避免测试通过但线上跑不起来。

const { lua, lauxlib, lualib, to_luastring, to_jsstring } = require('fengari');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');

function fail(msg) {
  console.error(msg);
  process.exit(1);
}

// ---------------------------------------------------------------- 语法扫描

const BANNED = [
  [/\/\//, 'Lua 5.2+ integer division //'],
  [/\bgoto\b/, 'Lua 5.2+ goto'],
  [/<<|>>/, 'Lua 5.3 bitwise shift'],
  [/[^=<>~]~[^=]/, 'Lua 5.3 bitwise xor'],
];

function stripCode(src) {
  return src
    .replace(/--\[\[[\s\S]*?\]\]/g, '')
    .replace(/--[^\n]*/g, '')
    .replace(/\[\[[\s\S]*?\]\]/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''")
    .replace(/"(?:\\.|[^"\\])*"/g, '""');
}

function luaFiles(dir, out = []) {
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    const st = fs.statSync(full);
    if (st.isDirectory()) {
      if (name === 'node_modules') continue;
      luaFiles(full, out);
    } else if (name.endsWith('.lua')) {
      out.push(full);
    }
  }
  return out;
}

// ---------------------------------------------------------------- 语法检查

const L = lauxlib.luaL_newstate();
lualib.luaL_openlibs(L);

function compile(name, src) {
  const status = lauxlib.luaL_loadbuffer(
    L, to_luastring(src), null, to_luastring('@' + name));
  if (status !== lua.LUA_OK) {
    const err = lua.lua_tojsstring(L, -1);
    lua.lua_settop(L, 0);
    fail(`SYNTAX FAIL ${path.relative(ROOT, name)}\n  ${err}`);
  }
  lua.lua_settop(L, 0);
}

const files = luaFiles(path.join(ROOT, 'waf')).concat(luaFiles(path.join(ROOT, 'tests')));
let banned = 0;

for (const f of files) {
  const src = fs.readFileSync(f, 'utf8');
  compile(f, src);

  const code = stripCode(src);
  for (const [re, why] of BANNED) {
    const m = code.match(re);
    if (m) {
      banned++;
      console.error(`LUA51 FAIL ${path.relative(ROOT, f)} -> ${why} near ${JSON.stringify(code.slice(Math.max(0, m.index - 30), m.index + 30))}`);
    }
  }
}

if (banned > 0) {
  fail(`${banned}块 Lua 5.1 不兼容语法`);
}

console.log(`语法检查通过：${files.length} 个 Lua 文件`);

// ---------------------------------------------------------------- 逻辑测试

const testPath = path.join(ROOT, 'tests', 'run.lua');
const testSrc = fs.readFileSync(testPath, 'utf8');

const status = lauxlib.luaL_loadbuffer(
  L, to_luastring(testSrc), null, to_luastring('@' + testPath));
if (status !== lua.LUA_OK) {
  fail('测试文件语法错误: ' + lua.lua_tojsstring(L, -1));
}

process.chdir(ROOT);

const callStatus = lua.lua_pcall(L, 0, lua.LUA_MULTRET, 0);
if (callStatus !== lua.LUA_OK) {
  fail('测试执行失败: ' + to_jsstring(lua.lua_tostring(L, -1)));
}

console.log('逻辑测试通过');
