import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");
const require = createRequire(import.meta.url);
const ts = require("typescript");

function walkTsx(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkTsx(fullPath));
    } else if (fullPath.endsWith(".tsx")) {
      out.push(fullPath);
    }
  }
  return out;
}

function getCardTagInfo(openingElement, sf) {
  const attrs = openingElement.attributes?.properties || [];
  let classText = "";
  let styleText = "";
  for (const attr of attrs) {
    if (!ts.isJsxAttribute(attr)) continue;
    const name = attr.name.getText(sf);
    if (name === "className" && attr.initializer) {
      classText = attr.initializer.getText(sf);
    } else if (name === "style" && attr.initializer) {
      styleText = attr.initializer.getText(sf);
    }
  }
  const tagName = openingElement.tagName.getText(sf);
  const isPP = tagName === "SectionCard" || /\bpp-card\b/.test(classText);
  const hasBorder =
    /border:\s*["'`]1px solid/.test(styleText) ||
    /\bborder\b(?!-0|-t|-b|-l|-r|-x|-y)/.test(classText);
  const hasRounded = /\brounded-(lg|xl|2xl)\b/.test(classText);
  const isBoxed = !isPP && hasBorder && hasRounded && (tagName === "div" || tagName === "section");
  const line = sf.getLineAndCharacterOfPosition(openingElement.getStart(sf)).line + 1;
  return { isPP, isBoxed, line };
}

test("no TSX component nests pp-card/SectionCard inside another card or exceeds 2 boxed layers", () => {
  const nestedCards = [];
  const deepBoxes = [];

  for (const file of walkTsx(SRC_DIR)) {
    const rel = path.relative(SRC_DIR, file);
    const source = fs.readFileSync(file, "utf8");
    const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

    function visit(node, ppDepth, boxDepth, chain) {
      if (ts.isJsxElement(node)) {
        const info = getCardTagInfo(node.openingElement, sf);
        const nextPP = ppDepth + (info.isPP ? 1 : 0);
        const nextBox = boxDepth + (info.isPP || info.isBoxed ? 1 : 0);
        const nextChain =
          info.isPP || info.isBoxed
            ? [...chain, `${info.isPP ? "PP" : "BOX"}:L${info.line}`]
            : chain;
        if (info.isPP && ppDepth >= 1) {
          nestedCards.push(`${rel}: ${nextChain.join(" -> ")}`);
        }
        if ((info.isPP || info.isBoxed) && nextBox >= 3) {
          deepBoxes.push(`${rel} (d=${nextBox}): ${nextChain.join(" -> ")}`);
        }
        for (const child of node.children) {
          visit(child, nextPP, nextBox, nextChain);
        }
        return;
      }
      ts.forEachChild(node, (child) => visit(child, ppDepth, boxDepth, chain));
    }

    visit(sf, 0, 0, []);
  }

  assert.deepEqual(nestedCards, [], `Found nested pp-card/SectionCard:\n${nestedCards.join("\n")}`);
  assert.deepEqual(deepBoxes, [], `Found >=3-layer nested bordered boxes:\n${deepBoxes.join("\n")}`);
});

test("all main business pages adopt flat UI primitives and cover all six primitive families", () => {
  const requiredPagePrimitives = {
    "pages/SystemSettings.tsx": [
      "SectionCard",
      "SubSection",
      "OptionCardGrid",
      "SegmentedControl",
      "StatusBanner",
      "SecretInput",
    ],
    "pages/Overview.tsx": ["StatusBanner"],
    "pages/RulesWorkbench.tsx": ["SubSection", "StatusBanner"],
    "pages/ScenesRegions.tsx": ["StatusBanner"],
    "pages/NodesManager.tsx": ["EmptyState"],
    "pages/DevicesCenter.tsx": ["EmptyState", "StatusBanner"],
    "pages/Connections.tsx": ["EmptyState", "SegmentedControl"],
    "pages/DnsManager.tsx": ["StatusBanner", "SubSection"],
    "pages/TrafficDashboard.tsx": ["SectionCard"],
    "pages/PublishHistory.tsx": ["SubSection"],
  };

  const observed = new Set();
  for (const [rel, expectedSymbols] of Object.entries(requiredPagePrimitives)) {
    const src = fs.readFileSync(path.join(SRC_DIR, rel), "utf8");
    const importMatch = src.match(/import\s*\{([^}]+)\}\s*from\s*["']\.\.\/components\/ui["']/);
    assert.ok(importMatch, `${rel} must import from ../components/ui`);
    const imported = importMatch[1]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    for (const sym of expectedSymbols) {
      assert.ok(imported.includes(sym), `${rel} must import ${sym} from ../components/ui`);
      observed.add(sym);
    }
  }

  for (const primitive of [
    "SectionCard",
    "SubSection",
    "SegmentedControl",
    "OptionCardGrid",
    "StatusBanner",
    "EmptyState",
    "SecretInput",
  ]) {
    assert.ok(observed.has(primitive), `Primitive ${primitive} must be actively adopted`);
  }
});

test("SectionCard and SubSection expose backward-compatible optional layout props", () => {
  const src = fs.readFileSync(path.join(SRC_DIR, "components/ui/SectionCard.tsx"), "utf8");
  assert.match(src, /headerClassName\?: string/);
  assert.match(src, /style\?: React\.CSSProperties/);
  assert.match(src, /id\?: string/);
  assert.match(src, /<section\s+id=\{id\}/);
});
