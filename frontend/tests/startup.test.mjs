import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

import {
  createDelayedLoadingController,
  LOADING_REVEAL_DELAY_MS,
  persistThemePreference,
  readInitialDarkTheme,
  resolveStartupViewState,
  THEME_BG_COLORS,
} from "../src/utils/startup.ts";

const themeInitSource = fs.readFileSync(
  new URL("../public/theme-init.js", import.meta.url),
  "utf8"
);

function runThemeInit({
  pathname = "/",
  savedTheme = null,
  storageThrows = false,
  prefersDark = false,
  matchMediaThrows = false,
  hasThemeColorMeta = true,
} = {}) {
  const root = {
    dataset: {},
    style: {},
  };
  let metaContent = "#111111";
  const meta = hasThemeColorMeta
    ? {
        setAttribute(name, value) {
          if (name === "content") metaContent = value;
        },
      }
    : null;

  const localStorage = storageThrows
    ? {
        getItem() {
          throw new Error("SecurityError: storage blocked");
        },
      }
    : {
        getItem(key) {
          return key === "pp-theme" ? savedTheme : null;
        },
      };

  const matchMedia = matchMediaThrows
    ? () => {
        throw new Error("matchMedia unavailable");
      }
    : (query) => ({
        matches: query === "(prefers-color-scheme: dark)" && prefersDark,
      });

  const windowObj = {
    location: { pathname },
    localStorage,
    matchMedia,
  };
  const documentObj = {
    documentElement: root,
    querySelector(selector) {
      return selector === 'meta[name="theme-color"]' ? meta : null;
    },
  };

  vm.runInNewContext(themeInitSource, {
    window: windowObj,
    document: documentObj,
  });

  return {
    theme: root.dataset.theme,
    colorScheme: root.style.colorScheme,
    backgroundColor: root.style.backgroundColor,
    metaContent,
  };
}

test("theme-init applies persisted pp-theme=dark and pp-theme=light before first paint", () => {
  const darkRes = runThemeInit({ savedTheme: "dark", prefersDark: false });
  assert.deepEqual(darkRes, {
    theme: "dark",
    colorScheme: "dark",
    backgroundColor: THEME_BG_COLORS.dark,
    metaContent: THEME_BG_COLORS.dark,
  });

  const lightRes = runThemeInit({ savedTheme: "light", prefersDark: true });
  assert.deepEqual(lightRes, {
    theme: "light",
    colorScheme: "light",
    backgroundColor: THEME_BG_COLORS.light,
    metaContent: THEME_BG_COLORS.light,
  });
});

test("theme-init falls back to prefers-color-scheme when pp-theme is absent or invalid", () => {
  const sysDark = runThemeInit({ savedTheme: null, prefersDark: true });
  assert.equal(sysDark.theme, "dark");
  assert.equal(sysDark.backgroundColor, THEME_BG_COLORS.dark);

  const sysLight = runThemeInit({ savedTheme: "unexpected", prefersDark: false });
  assert.equal(sysLight.theme, "light");
  assert.equal(sysLight.backgroundColor, THEME_BG_COLORS.light);
});

test("theme-init forces dark theme and dashboard background on /dashboard", () => {
  for (const path of ["/dashboard", "/dashboard/", "/DASHBOARD"]) {
    const res = runThemeInit({ pathname: path, savedTheme: "light", prefersDark: false });
    assert.deepEqual(res, {
      theme: "dark",
      colorScheme: "dark",
      backgroundColor: THEME_BG_COLORS.dashboard,
      metaContent: THEME_BG_COLORS.dashboard,
    });
  }
});

test("theme-init handles throwing localStorage and matchMedia gracefully", () => {
  const fallbackDark = runThemeInit({ storageThrows: true, prefersDark: true });
  assert.equal(fallbackDark.theme, "dark");
  assert.equal(fallbackDark.backgroundColor, THEME_BG_COLORS.dark);

  const bothThrow = runThemeInit({
    storageThrows: true,
    matchMediaThrows: true,
    hasThemeColorMeta: false,
  });
  assert.equal(bothThrow.theme, "light");
  assert.equal(bothThrow.backgroundColor, THEME_BG_COLORS.light);
});

test("readInitialDarkTheme and persistThemePreference tolerate storage failures", () => {
  const throwingStorage = {
    getItem() {
      throw new Error("denied");
    },
    setItem() {
      throw new Error("quota");
    },
  };
  assert.equal(readInitialDarkTheme(throwingStorage, () => ({ matches: true })), true);
  assert.equal(readInitialDarkTheme(throwingStorage, () => ({ matches: false })), false);
  assert.doesNotThrow(() => persistThemePreference(throwingStorage, true));
});

test("delayed loading suppresses fast transient flashes and reveals only after threshold", () => {
  const timers = new Map();
  let nextId = 1;
  const changes = [];
  const controller = createDelayedLoadingController(
    (visible) => changes.push(visible),
    LOADING_REVEAL_DELAY_MS,
    {
      setTimeout(fn, ms) {
        const id = nextId++;
        timers.set(id, { fn, ms });
        return id;
      },
      clearTimeout(id) {
        timers.delete(id);
      },
    }
  );

  // Fast load completes before delay threshold -> never flashes loading card
  controller.update(true);
  assert.equal(controller.isVisible(), false);
  assert.equal(timers.size, 1);
  assert.equal([...timers.values()][0].ms, LOADING_REVEAL_DELAY_MS);

  controller.update(false);
  assert.equal(timers.size, 0);
  assert.equal(controller.isVisible(), false);
  assert.deepEqual(changes, []);

  // Slow load stays active past threshold -> reveals loading card, then hides on completion
  controller.update(true);
  assert.equal(timers.size, 1);
  const [{ fn }] = [...timers.values()];
  fn();
  assert.equal(controller.isVisible(), true);
  assert.deepEqual(changes, [true]);

  controller.update(false);
  assert.equal(controller.isVisible(), false);
  assert.deepEqual(changes, [true, false]);

  controller.dispose();
});

test("resolveStartupViewState shows errors immediately without waiting for delay", () => {
  assert.equal(
    resolveStartupViewState({ loading: true, error: "network down", delayedLoadingVisible: false }),
    "error"
  );
  assert.equal(
    resolveStartupViewState({ loading: false, error: "api 500", delayedLoadingVisible: false }),
    "error"
  );
  assert.equal(
    resolveStartupViewState({ loading: true, error: "", delayedLoadingVisible: false }),
    "blank"
  );
  assert.equal(
    resolveStartupViewState({ loading: true, error: "", delayedLoadingVisible: true }),
    "loading"
  );
  assert.equal(
    resolveStartupViewState({ loading: false, error: "", delayedLoadingVisible: false }),
    "ready"
  );
});
