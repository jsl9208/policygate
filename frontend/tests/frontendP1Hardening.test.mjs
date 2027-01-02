import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcRoot = path.resolve(__dirname, "../src");

function readSrc(relPath) {
  return fs.readFileSync(path.join(srcRoot, relPath), "utf8");
}

test("RulesWorkbench checks target group order in migrate_inline and forwards yamlDirty to ClientRoutesPanel", () => {
  const wb = readSrc("pages/RulesWorkbench.tsx");
  assert.match(wb, /targetGroup!\.index\s*<\s*diagMeta\.matchedIdx/);
  assert.match(wb, /targetGroupInCopy\s*&&\s*targetGroupInCopy\.index\s*<\s*origIdx/);
  assert.match(wb, /overrideScope === "migrate_inline"[\s\S]*?overrideDomainGuard\.allowMigrateRemoval/);
  assert.match(wb, /<ClientRoutesPanel[\s\S]*?yamlDirty=\{yamlDirty\}/);

  const clientPanel = readSrc("components/ClientRoutesPanel.tsx");
  assert.match(clientPanel, /yamlDirty\?: boolean/);
  assert.match(clientPanel, /if\s*\(\s*yamlDirty\s*\)\s*\{[\s\S]*?VISUAL_WRITE_DIRTY_YAML_MESSAGE/);
});

test("ScenesRegions and GroupIconsCard guard missing scenes/regions and main.tsx wraps App in ErrorBoundary", () => {
  const scenes = readSrc("pages/ScenesRegions.tsx");
  assert.doesNotMatch(scenes, /policy\.scenes\.(map|filter|findIndex|length|\[)/);
  assert.doesNotMatch(scenes, /policy\.regions\.list\.(map|filter|findIndex|length|\[)/);
  assert.doesNotMatch(scenes, /policy\.regions\.auto_type/);

  const icons = readSrc("components/GroupIconsCard.tsx");
  assert.doesNotMatch(icons, /policy\.scenes\.map/);
  assert.doesNotMatch(icons, /policy\.regions\.list\.map/);

  const mainTsx = readSrc("main.tsx");
  assert.match(mainTsx, /<ErrorBoundary>\s*<App \/>\s*<\/ErrorBoundary>/);

  const boundary = readSrc("components/ErrorBoundary.tsx");
  assert.match(boundary, /getDerivedStateFromError/);
  assert.match(boundary, /componentDidCatch/);
});

test("SystemUpdateDrawer guards stale responses with fetchSeqRef and uses serial setTimeout polling", () => {
  const drawer = readSrc("components/SystemUpdateDrawer.tsx");
  assert.match(drawer, /const fetchSeqRef = useRef\(0\)/);
  assert.match(drawer, /seq === fetchSeqRef\.current/);
  assert.doesNotMatch(drawer, /window\.setInterval\s*\(/);
  assert.match(drawer, /window\.setTimeout\s*\(/);
});

test("RemoteAccessCard uses formRevisionRef, loadSeqRef, dirty-safe refreshSignal, and orphaned device removal UI", () => {
  const card = readSrc("components/RemoteAccessCard.tsx");
  assert.match(card, /const formRevisionRef = useRef<number \| null>\(null\)/);
  assert.match(card, /const loadSeqRef = useRef\(0\)/);
  assert.match(card, /const isFormDirtyRef = useRef\(false\)/);
  assert.match(card, /if\s*\(\s*isFormDirtyRef\.current\s*\)\s*\{\s*void refreshReadOnlySideSlices\(\)/);
  assert.match(card, /findOrphanedEndpointDevices\(ep\.selected_devices,\s*devicesMap\)/);
  assert.match(card, /ra-ep-orphaned-devices-/);
});

test("NodesManager resets reality fields on non-vless switch and sends explicit trimmed reality_short_id", () => {
  const nodes = readSrc("pages/NodesManager.tsx");
  assert.match(nodes, /reality_enabled:\s*nextType === "vless"\s*\?\s*form\.reality_enabled\s*:\s*false/);
  assert.match(nodes, /reality_enabled:\s*form\.type === "vless"\s*\?\s*form\.reality_enabled\s*:\s*false/);
  assert.match(
    nodes,
    /reality_short_id:\s*form\.type === "vless" && form\.reality_enabled \? form\.reality_short_id\.trim\(\) : undefined/
  );
});

test("TrafficDashboard guards filter switches and polling with reqSeqRef and AbortController", () => {
  const traffic = readSrc("pages/TrafficDashboard.tsx");
  assert.match(traffic, /const reqSeqRef = useRef\(0\)/);
  assert.match(traffic, /const abortCtrlRef = useRef<AbortController \| null>\(null\)/);
  assert.match(traffic, /abortCtrlRef\.current\?\.abort\(\)/);
  assert.match(traffic, /new AbortController\(\)/);
  assert.match(traffic, /seq !== reqSeqRef\.current/);

  const client = readSrc("api/client.ts");
  assert.match(client, /getTrafficSummary:[\s\S]*?signal\?: AbortSignal/);
});

test("DnsManager guards querylog and domain inspection modal with independent monotonic seq refs", () => {
  const dns = readSrc("pages/DnsManager.tsx");
  assert.match(dns, /const querylogSeqRef = useRef\(0\)/);
  assert.match(dns, /const simSeqRef = useRef\(0\)/);
  assert.match(dns, /seq === querylogSeqRef\.current/);
  assert.match(dns, /seq === simSeqRef\.current/);
  assert.match(dns, /const closeSimModal = useCallback\(\(\) => \{\s*simSeqRef\.current \+= 1;/);
});
