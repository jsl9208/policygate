import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

function readSrc(relPath) {
  return fs.readFileSync(new URL(`../src/${relPath}`, import.meta.url), "utf8");
}

test("App.tsx delegates shell chrome to dedicated Sidebar, MobileBottomNav, LoginView, and DirtyDraftBanner components", () => {
  const appSource = readSrc("App.tsx");
  const navItemsSource = readSrc("components/navItems.tsx");
  const sidebarSource = readSrc("components/Sidebar.tsx");
  const mobileNavSource = readSrc("components/MobileBottomNav.tsx");
  const loginViewSource = readSrc("components/LoginView.tsx");
  const dirtyBannerSource = readSrc("components/DirtyDraftBanner.tsx");

  // App.tsx imports and renders the extracted shell components without keeping inline nav/sidebar state.
  assert.match(appSource, /import \{ Sidebar \} from "\.\/components\/Sidebar";/);
  assert.match(appSource, /import \{ MobileBottomNav \} from "\.\/components\/MobileBottomNav";/);
  assert.match(appSource, /import \{ LoginView \} from "\.\/components\/LoginView";/);
  assert.match(appSource, /import \{ DirtyDraftBanner \} from "\.\/components\/DirtyDraftBanner";/);
  assert.doesNotMatch(appSource, /\bconst NAV_ITEMS\b/);
  assert.doesNotMatch(appSource, /\basideRef\b/);
  assert.doesNotMatch(appSource, /\bhoverIndicator\b/);
  assert.doesNotMatch(appSource, /\bResizeObserver\b/);

  // Shared nav metadata is imported by both desktop and mobile navigation components.
  assert.match(navItemsSource, /export const NAV_ITEMS: NavItem\[\]/);
  assert.match(sidebarSource, /from "\.\/navItems"/);
  assert.match(mobileNavSource, /from "\.\/navItems"/);

  // Sidebar encapsulates scrollable aside, hover/active indicators, ResizeObserver, and version button.
  assert.match(sidebarSource, /overflow-y-auto/);
  assert.match(sidebarSource, /new ResizeObserver\(/);
  assert.match(sidebarSource, /pg-sidebar-hover-indicator/);
  assert.match(sidebarSource, /pg-sidebar-indicator/);
  assert.match(sidebarSource, /data-testid="sidebar-app-version"/);

  // LoginView and DirtyDraftBanner keep expected accessible and layout markers.
  assert.match(loginViewSource, /role="alert"/);
  assert.match(loginViewSource, /autoComplete="current-password"/);
  assert.match(dirtyBannerSource, /去预演并发布/);
  assert.match(dirtyBannerSource, /type="button"/);
});

test("Drawer base unifies portal, backdrop, and Escape dismissal across panel drawers while leaving DashboardDrawer isolated", () => {
  const drawerSource = readSrc("components/Drawer.tsx");
  const systemUpdateSource = readSrc("components/SystemUpdateDrawer.tsx");
  const exitProbeSource = readSrc("components/NodeExitProbeDrawer.tsx");
  const connInspectorSource = readSrc("components/ConnectionInspectorDrawer.tsx");
  const dashboardDrawerSource = readSrc("components/DashboardDrawer.tsx");

  // Shared Drawer base provides portal, modal focus containment, top-most Escape guard, dialog/complementary roles, and backdrop modes.
  assert.match(drawerSource, /export function Drawer\(/);
  assert.match(drawerSource, /createPortal\(content, document\.body\)/);
  assert.match(drawerSource, /e\.key !== "Escape"/);
  assert.match(drawerSource, /window\.addEventListener\("keydown", onKeyDown\)/);
  assert.match(drawerSource, /aria-modal=\{isDialog \? "true" : undefined\}/);
  assert.match(drawerSource, /data-pg-drawer-backdrop="true"/);
  assert.match(drawerSource, /function getFocusableElements\(/);
  assert.match(drawerSource, /function hasHigherOpenDialog\(/);
  assert.match(drawerSource, /DOCUMENT_POSITION_FOLLOWING/);
  assert.match(drawerSource, /document\.addEventListener\("focusin", onFocusIn, true\)/);
  assert.match(drawerSource, /e\.key !== "Tab"/);
  assert.match(drawerSource, /previousActive\.focus\(\)/);

  // All three console drawers consume Drawer and no longer duplicate createPortal shells.
  for (const [name, src] of [
    ["SystemUpdateDrawer", systemUpdateSource],
    ["NodeExitProbeDrawer", exitProbeSource],
    ["ConnectionInspectorDrawer", connInspectorSource],
  ]) {
    assert.match(src, /import \{ Drawer \} from "\.\/Drawer";/, `${name} must import Drawer`);
    assert.match(src, /<Drawer\b/, `${name} must render Drawer`);
    assert.doesNotMatch(src, /createPortal\(/, `${name} must not duplicate createPortal`);
  }

  // ConnectionInspectorDrawer preserves non-blocking desktop complementary behavior and outside-click data attribute.
  assert.match(connInspectorSource, /role="complementary"/);
  assert.match(connInspectorSource, /backdrop="mobile"/);
  assert.match(connInspectorSource, /closeOnEscape=\{!modalOpen\}/);
  assert.match(connInspectorSource, /"data-pg-conn-drawer": "true"/);

  // NodeExitProbeDrawer preserves abort cleanup on unmount.
  assert.match(exitProbeSource, /request\.current\?\.abort\(\)/);

  // DashboardDrawer remains an isolated fullscreen dashboard dialog.
  assert.doesNotMatch(dashboardDrawerSource, /import \{ Drawer \} from "\.\/Drawer"/);
  assert.match(dashboardDrawerSource, /<dialog\b/);
});

test("ui primitives barrel exports all six flat primitives with accessible semantics and theme variables", () => {
  const barrelSource = readSrc("components/ui/index.ts");
  const sectionCardSource = readSrc("components/ui/SectionCard.tsx");
  const statusBannerSource = readSrc("components/ui/StatusBanner.tsx");
  const segmentedSource = readSrc("components/ui/SegmentedControl.tsx");
  const optionGridSource = readSrc("components/ui/OptionCardGrid.tsx");
  const secretInputSource = readSrc("components/ui/SecretInput.tsx");
  const emptyStateSource = readSrc("components/ui/EmptyState.tsx");

  for (const symbol of [
    "SectionCard",
    "SubSection",
    "StatusBanner",
    "SegmentedControl",
    "OptionCardGrid",
    "SecretInput",
    "EmptyState",
  ]) {
    assert.match(barrelSource, new RegExp(`\\b${symbol}\\b`), `index.ts must export ${symbol}`);
  }

  // SectionCard (L1 .pp-card) + SubSection (L2 borderless divider or surface-2 tint)
  assert.match(sectionCardSource, /pp-card/);
  assert.match(sectionCardSource, /borderTop: "1px solid var\(--grid\)"/);
  assert.match(sectionCardSource, /background: "var\(--surface-2\)"/);

  // StatusBanner tones + alert/status accessibility roles
  for (const tone of ["info", "good", "warning", "critical"]) {
    assert.match(statusBannerSource, new RegExp(`\\b${tone}:\\s*\\{`));
  }
  assert.match(statusBannerSource, /tone === "critical" \|\| tone === "warning" \? "alert" : "status"/);

  // SegmentedControl tablist/tab semantics + keyboard navigation with roving focus
  assert.match(segmentedSource, /role="tablist"/);
  assert.match(segmentedSource, /role="tab"/);
  assert.match(segmentedSource, /aria-selected=\{active\}/);
  assert.match(segmentedSource, /ArrowLeft/);
  assert.match(segmentedSource, /ArrowRight/);
  assert.match(segmentedSource, /Home/);
  assert.match(segmentedSource, /End/);
  assert.match(segmentedSource, /buttonRefs\.current\[nextEntry\.index\]\?\.focus\(\)/);

  // OptionCardGrid radiogroup/radio semantics + roving tabIndex + arrow key navigation with focus sync
  assert.match(optionGridSource, /role="radiogroup"/);
  assert.match(optionGridSource, /role="radio"/);
  assert.match(optionGridSource, /aria-checked=\{selected\}/);
  assert.match(optionGridSource, /tabIndex=\{tabStop \? 0 : -1\}/);
  assert.match(optionGridSource, /ArrowLeft/);
  assert.match(optionGridSource, /ArrowUp/);
  assert.match(optionGridSource, /ArrowRight/);
  assert.match(optionGridSource, /ArrowDown/);
  assert.match(optionGridSource, /buttonRefs\.current\[nextEntry\.index\]\?\.focus\(\)/);
  assert.match(optionGridSource, /1\.5px solid var\(--accent\)/);

  // SecretInput password/text toggle with Eye/EyeOff and accessible labels
  assert.match(secretInputSource, /type=\{revealed \? "text" : "password"\}/);
  assert.match(secretInputSource, /<EyeOff size=\{15\} \/>/);
  assert.match(secretInputSource, /<Eye size=\{15\} \/>/);
  assert.match(secretInputSource, /aria-label=\{revealed \? hideLabel : showLabel\}/);
  assert.match(secretInputSource, /aria-pressed=\{revealed\}/);

  // EmptyState single-layer surface-2 container without double-dashed outer frame
  assert.match(emptyStateSource, /background: "var\(--surface-2\)"/);
  assert.doesNotMatch(emptyStateSource, /border-dashed/);

  // None of the new shell or UI primitive files access localStorage directly or embed external URLs.
  const allNewFiles = [
    "components/navItems.tsx",
    "components/Sidebar.tsx",
    "components/MobileBottomNav.tsx",
    "components/LoginView.tsx",
    "components/DirtyDraftBanner.tsx",
    "components/Drawer.tsx",
    "components/ui/SectionCard.tsx",
    "components/ui/StatusBanner.tsx",
    "components/ui/SegmentedControl.tsx",
    "components/ui/OptionCardGrid.tsx",
    "components/ui/SecretInput.tsx",
    "components/ui/EmptyState.tsx",
    "components/ui/index.ts",
  ];
  for (const rel of allNewFiles) {
    const src = readSrc(rel);
    assert.doesNotMatch(src, /\blocalStorage\b/, `${rel} must not access localStorage directly`);
    assert.doesNotMatch(src, /https?:\/\//, `${rel} must not embed external URLs`);
  }
});
