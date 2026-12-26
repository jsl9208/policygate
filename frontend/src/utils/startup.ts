export const LOADING_REVEAL_DELAY_MS = 180;

export const THEME_BG_COLORS = {
  dark: "#111111",
  light: "#f6f6f4",
  dashboard: "#030a16",
} as const;

export type StartupViewState = "error" | "loading" | "blank" | "ready";

export function resolveStartupViewState(input: {
  loading: boolean;
  error?: string | null;
  delayedLoadingVisible: boolean;
}): StartupViewState {
  if (input.error) return "error";
  if (!input.loading) return "ready";
  return input.delayedLoadingVisible ? "loading" : "blank";
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem?(key: string, value: string): void;
}

export type MatchMediaLike = (query: string) => { matches: boolean };

export function readInitialDarkTheme(
  storage?: StorageLike | null,
  matchMedia?: MatchMediaLike | null
): boolean {
  try {
    const saved = storage?.getItem("pp-theme");
    if (saved === "dark") return true;
    if (saved === "light") return false;
  } catch {
    // ignore storage access errors (e.g. private browsing restrictions)
  }
  try {
    return Boolean(matchMedia?.("(prefers-color-scheme: dark)").matches);
  } catch {
    return false;
  }
}

export function persistThemePreference(storage: StorageLike | null | undefined, dark: boolean): void {
  try {
    storage?.setItem?.("pp-theme", dark ? "dark" : "light");
  } catch {
    // ignore storage quota/privacy errors
  }
}

export interface DelayedLoadingTimerEnv {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(id: unknown): void;
}

export interface DelayedLoadingController {
  isVisible(): boolean;
  update(active: boolean): void;
  dispose(): void;
}

/**
 * Delays showing transient loading indicators until loading has persisted
 * beyond `delayMs` so fast LAN refreshes never flash intermediate cards.
 */
export function createDelayedLoadingController(
  onChange: (visible: boolean) => void,
  delayMs = LOADING_REVEAL_DELAY_MS,
  env: DelayedLoadingTimerEnv = {
    setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
    clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
  }
): DelayedLoadingController {
  let visible = false;
  let timerId: unknown = null;
  let activeState = false;

  const clearPending = () => {
    if (timerId !== null) {
      env.clearTimeout(timerId);
      timerId = null;
    }
  };

  const setVisible = (next: boolean) => {
    if (visible === next) return;
    visible = next;
    onChange(next);
  };

  return {
    isVisible: () => visible,
    update: (active: boolean) => {
      if (active === activeState && (active ? visible || timerId !== null : !visible && timerId === null)) {
        return;
      }
      activeState = active;
      if (!active) {
        clearPending();
        setVisible(false);
        return;
      }
      if (delayMs <= 0) {
        clearPending();
        setVisible(true);
        return;
      }
      if (!visible && timerId === null) {
        timerId = env.setTimeout(() => {
          timerId = null;
          if (activeState) {
            setVisible(true);
          }
        }, delayMs);
      }
    },
    dispose: () => {
      activeState = false;
      clearPending();
    },
  };
}
