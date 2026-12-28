import { useRef } from "react";
import type React from "react";

export interface OptionCardItem<T extends string> {
  value: T;
  title: React.ReactNode;
  description?: React.ReactNode;
  icon?: React.ReactNode;
  badge?: React.ReactNode;
  disabled?: boolean;
}

export interface OptionCardGridProps<T extends string> {
  value: T;
  onChange: (value: T) => void;
  options: readonly OptionCardItem<T>[];
  ariaLabel: string;
  columns?: 1 | 2 | 3;
  className?: string;
}

const COLUMN_CLASSES: Record<1 | 2 | 3, string> = {
  1: "grid-cols-1",
  2: "grid-cols-1 sm:grid-cols-2",
  3: "grid-cols-1 sm:grid-cols-3",
};

/**
 * Interactive single-select mode card grid (functional L2 accent selection border).
 */
export function OptionCardGrid<T extends string>({
  value,
  onChange,
  options,
  ariaLabel,
  columns = 2,
  className = "",
}: OptionCardGridProps<T>) {
  const buttonRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const firstEnabled = options.find((opt) => !opt.disabled);
  const hasSelectedEnabled = options.some((opt) => !opt.disabled && opt.value === value);
  const rovingValue = hasSelectedEnabled ? value : firstEnabled?.value;

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (
      e.key !== "ArrowLeft" &&
      e.key !== "ArrowUp" &&
      e.key !== "ArrowRight" &&
      e.key !== "ArrowDown"
    ) {
      return;
    }
    const enabled = options
      .map((opt, index) => ({ opt, index }))
      .filter(({ opt }) => !opt.disabled);
    if (enabled.length === 0) return;

    const focusedPos =
      typeof document !== "undefined"
        ? enabled.findIndex(({ index }) => buttonRefs.current[index] === document.activeElement)
        : -1;
    const selectedPos = enabled.findIndex(({ opt }) => opt.value === value);
    const currentPos = focusedPos >= 0 ? focusedPos : selectedPos >= 0 ? selectedPos : 0;
    const delta = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : -1;
    const nextEntry = enabled[(currentPos + delta + enabled.length) % enabled.length];

    e.preventDefault();
    if (nextEntry.opt.value !== value) {
      onChange(nextEntry.opt.value);
    }
    buttonRefs.current[nextEntry.index]?.focus();
  };

  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      onKeyDown={handleKeyDown}
      className={`grid gap-2.5 ${COLUMN_CLASSES[columns]} ${className}`.trim()}
    >
      {options.map((opt, index) => {
        const selected = opt.value === value;
        const tabStop = !opt.disabled && opt.value === rovingValue;
        return (
          <button
            key={opt.value}
            ref={(el) => {
              buttonRefs.current[index] = el;
            }}
            type="button"
            role="radio"
            aria-checked={selected}
            tabIndex={tabStop ? 0 : -1}
            disabled={opt.disabled}
            onClick={() => {
              if (!opt.disabled && opt.value !== value) {
                onChange(opt.value);
              }
            }}
            className="rounded-xl p-3.5 text-left cursor-pointer transition-colors disabled:opacity-45 disabled:cursor-not-allowed space-y-1.5"
            style={{
              background: selected ? "var(--accent-soft)" : "var(--surface-2)",
              border: selected ? "1.5px solid var(--accent)" : "1px solid var(--border)",
              color: "var(--text-primary)",
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                {opt.icon && (
                  <span
                    className="inline-flex shrink-0"
                    style={{ color: selected ? "var(--accent)" : "var(--text-secondary)" }}
                  >
                    {opt.icon}
                  </span>
                )}
                <span className="text-[13px] font-semibold truncate">{opt.title}</span>
              </div>
              {opt.badge}
            </div>
            {opt.description !== undefined && (
              <div className="text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                {opt.description}
              </div>
            )}
          </button>
        );
      })}
    </div>
  );
}
