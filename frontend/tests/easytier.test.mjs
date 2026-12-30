import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UTILS_PATH = path.resolve(__dirname, "../src/utils/easytier.ts");

// Load TypeScript module via dynamic import after transpile or pure JS helper check using typescript compiler.
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const ts = require("typescript");

function loadEasyTierUtils() {
  const src = fs.readFileSync(UTILS_PATH, "utf8");
  const { outputText } = ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  });
  const mod = { exports: {} };
  const fn = new Function("exports", "module", outputText);
  fn(mod.exports, mod);
  return mod.exports;
}

const { splitEasyTierList, formatEasyTierUptime, getEasyTierBadge, EASYTIER_COMPOSE_SNIPPET } = loadEasyTierUtils();

test("splitEasyTierList splits commas, Chinese commas, spaces, and newlines", () => {
  assert.deepEqual(
    splitEasyTierList("tcp://relay.example.test:11010,\n udp://192.0.2.10:11010，wg://198.51.100.2:11011 "),
    ["tcp://relay.example.test:11010", "udp://192.0.2.10:11010", "wg://198.51.100.2:11011"]
  );
  assert.deepEqual(splitEasyTierList("  \n  "), []);
});

test("formatEasyTierUptime formats seconds, minutes, hours, and days", () => {
  assert.equal(formatEasyTierUptime(0), "< 1m");
  assert.equal(formatEasyTierUptime(42), "42s");
  assert.equal(formatEasyTierUptime(125), "2m");
  assert.equal(formatEasyTierUptime(3665), "1h 1m");
  assert.equal(formatEasyTierUptime(90061), "1d 1h");
});

test("getEasyTierBadge reflects driver, binary, tun, running, and error states", () => {
  const base = {
    enabled: false,
    uds_supported: true,
    status: {
      ok: true,
      installed: true,
      tun_available: true,
      cli_installed: true,
      running: false,
      virtual_ip: "",
      peer_count: 0,
      last_error: "",
    },
  };

  assert.deepEqual(getEasyTierBadge({ ...base, uds_supported: false }), {
    label: "需原生 UDS 网关",
    tone: "warning",
  });
  assert.deepEqual(getEasyTierBadge({ ...base, status: null }), {
    label: "网关未连接",
    tone: "critical",
  });
  assert.deepEqual(getEasyTierBadge({ ...base, status: { ...base.status, installed: false } }), {
    label: "未安装 easytier-core",
    tone: "warning",
  });
  assert.deepEqual(getEasyTierBadge({ ...base, status: { ...base.status, tun_available: false } }), {
    label: "缺少 /dev/net/tun",
    tone: "warning",
  });
  assert.deepEqual(getEasyTierBadge(base), {
    label: "已就绪 · 未启用",
    tone: "info",
  });
  assert.deepEqual(
    getEasyTierBadge({
      ...base,
      enabled: true,
      status: { ...base.status, running: true, virtual_ip: "198.51.100.1/24", peer_count: 2 },
    }),
    { label: "运行中 · 198.51.100.1 · 2 节点", tone: "good" }
  );
  assert.deepEqual(
    getEasyTierBadge({ ...base, enabled: true, status: { ...base.status, running: false } }),
    { label: "异常 / 未运行", tone: "critical" }
  );
  assert.deepEqual(
    getEasyTierBadge({ ...base, enabled: false, status: { ...base.status, running: false, last_error: "start failed" } }),
    { label: "异常 / 未运行", tone: "critical" }
  );
});

test("compose mount snippet includes /dev/net/tun and easytier-core", () => {
  assert.ok(EASYTIER_COMPOSE_SNIPPET.includes("/dev/net/tun:/dev/net/tun"));
  assert.ok(EASYTIER_COMPOSE_SNIPPET.includes("/usr/local/bin/easytier-core"));
});
