import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { computeGlobeProjectionFrame } from "../src/utils/dashboardGeo.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const srcRoot = resolve(__dirname, "../src");

function readSrc(rel) {
  return readFileSync(resolve(srcRoot, rel), "utf8");
}

test("computeGlobeProjectionFrame scales cleanly across standard and ultrawide viewports without overlapping side rails", () => {
  const cases = [
    { name: "1440x900", w: 1440, h: 530, inset: 285 },
    { name: "1920x1080", w: 1920, h: 710, inset: 373 },
    { name: "2560x1080", w: 2560, h: 710, inset: 461 },
    { name: "2560x1440", w: 2560, h: 1052, inset: 461 },
    { name: "3440x1440", w: 3440, h: 1052, inset: 464 },
    { name: "3840x2160", w: 3840, h: 1720, inset: 464 },
    { name: "5120x1440", w: 5120, h: 1052, inset: 464 },
  ];

  const byName = new Map();
  for (const c of cases) {
    const cx = c.w / 2;
    const global = computeGlobeProjectionFrame({ w: c.w, h: c.h, cx, inset: c.inset }, 0);
    const focus = computeGlobeProjectionFrame({ w: c.w, h: c.h, cx, inset: c.inset }, 1);
    byName.set(c.name, { global, focus });

    // Never collide with left/right rails.
    assert.ok(cx - global.r >= c.inset, `${c.name} global globe overlaps rail`);
    assert.ok(cx - focus.r >= c.inset, `${c.name} focus globe overlaps rail`);
    // Top ticks stay inside the viewport without clipping.
    const tickReach = 27 * (global.r / 418);
    assert.ok(global.cy - global.r > tickReach, `${c.name} top ticks clip outside scene`);
  }

  // Ultrawide high-res displays expand beyond the old 660/720 caps.
  assert.ok(byName.get("3440x1440").global.r > 660);
  assert.ok(byName.get("3440x1440").focus.r > 720);
  assert.ok(byName.get("3840x2160").global.r > byName.get("3440x1440").global.r);
  assert.ok(byName.get("3840x2160").global.r <= 980);
  assert.ok(byName.get("3840x2160").focus.r <= 1100);

  // Mobile narrow viewport keeps compact layout without rail inset.
  const mobile = computeGlobeProjectionFrame({ w: 390, h: 310, cx: 195, inset: 0 }, 0);
  assert.ok(mobile.r > 0 && mobile.r <= 210);
  assert.equal(mobile.cy, mobile.globalR + 32);

  // Focus mode on 4K expands beyond global radius while staying within side rail bounds and cap.
  const uhdFocus = byName.get("3840x2160").focus;
  const uhdGlobal = byName.get("3840x2160").global;
  assert.ok(uhdFocus.r > uhdGlobal.r && uhdFocus.r <= 1100);
  assert.ok(1920 - uhdFocus.r >= 464);

  // Non-negative lower bound protection against negative or zero dimensions.
  for (const edge of [
    { w: -1, h: 100, cx: -0.5, inset: 0 },
    { w: 100, h: -5, cx: 50, inset: 0 },
    { w: 0, h: 0, cx: 0, inset: 0 },
  ]) {
    const g = computeGlobeProjectionFrame(edge, 0);
    const f = computeGlobeProjectionFrame(edge, 1);
    assert.ok(Number.isFinite(g.r) && g.r >= 0);
    assert.ok(Number.isFinite(g.globalR) && g.globalR >= 0);
    assert.ok(Number.isFinite(f.r) && f.r >= 0);
    assert.ok(Number.isFinite(f.focusR) && f.focusR >= 0);
  }
});

test("TrafficDashboard StackedTrendChart observes persistent container across empty-to-data transitions and prevents X-axis label overlap", () => {
  const traffic = readSrc("pages/TrafficDashboard.tsx");
  // Both empty state and data state share containerRef so ResizeObserver stays attached across transitions.
  const refMatches = traffic.match(/ref=\{containerRef\}/g) || [];
  assert.ok(refMatches.length >= 2, "containerRef must be attached in both empty and data branches");
  assert.match(traffic, /new ResizeObserver\(sync\)/);
  assert.match(traffic, /ro\.disconnect\(\)/);
  assert.match(traffic, /const minLabelGapPx = 72/);
  assert.match(traffic, /\(lastIdx - idx\) \* slotW >= minLabelGapPx/);
});

test("Dashboard.css uses fluid full-width widescreen container while preserving compact breakpoints", () => {
  const css = readSrc("pages/Dashboard.css");

  assert.match(css, /--pgd-max-w:100%/);
  assert.doesNotMatch(css, /--pgd-max-w:2160px/);
  assert.match(css, /--pgd-edge-x:var\(--pgd-pad\)/);
  assert.match(css, /--pgd-panel-h:clamp\(270px,20svh,340px\)/);
  assert.match(css, /\.pg-dashboard \.rail\{[^}]*width:clamp\(240px,16\.5vw,390px\)/);
  assert.match(css, /\.pg-dashboard \.summary\.summary-2col\{[^}]*760px/);

  // Existing responsive breakpoints remain intact.
  for (const bp of [
    "@media (max-width:1280px)",
    "@media (max-width:1120px)",
    "@media (max-width:970px)",
    "@media (max-width:760px)",
    "@media (max-width:580px)",
    "@media (max-width:380px)",
    "@media(min-width:971px) and (max-height:899px)",
  ]) {
    assert.ok(css.includes(bp), `missing preserved breakpoint: ${bp}`);
  }
});

test("Main console layout and key pages expand cleanly on widescreen while keeping compact auth and comfortable settings", () => {
  const app = readSrc("App.tsx");
  assert.match(app, /w-full max-w-\[2400px\] mx-auto/);
  assert.doesNotMatch(app, /<div className="max-w-6xl mx-auto">/);
  // Login & startup loading cards stay compact.
  assert.match(app, /pp-card pg-page-enter p-6 text-center text-sm max-w-sm w-full/);
  assert.match(app, /pp-card pg-page-enter p-8 space-y-5 w-full max-w-sm/);

  const topbar = readSrc("components/Topbar.tsx");
  assert.match(topbar, /max-w-md xl:max-w-lg 2xl:max-w-2xl/);

  const indexCss = readSrc("index.css");
  assert.match(indexCss, /--breakpoint-3xl:\s*131\.25rem/);

  const overview = readSrc("pages/Overview.tsx");
  assert.match(overview, /lg:grid-cols-3 2xl:grid-cols-4 3xl:grid-cols-5/);

  const scenes = readSrc("pages/ScenesRegions.tsx");
  assert.match(scenes, /xl:grid-cols-3 2xl:grid-cols-4 3xl:grid-cols-5/);

  const nodes = readSrc("pages/NodesManager.tsx");
  assert.match(nodes, /lg:grid-cols-2 2xl:grid-cols-3 3xl:grid-cols-4/);
  assert.match(nodes, /md:grid-cols-2 2xl:grid-cols-3 3xl:grid-cols-4/);

  const settings = readSrc("pages/SystemSettings.tsx");
  assert.match(settings, /space-y-5 w-full max-w-\[1680px\] mx-auto/);
});
