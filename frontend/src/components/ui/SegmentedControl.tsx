import { useRef } from "react";
import type React from "react";

export interface SegmentedOption<T extends string> {
  value: T;
  label: React.ReactNode;
  icon?: React.ReactNode;
  badge?: React.ReactNode;
  disabled?: boolean;
}

export interface SegmentedControlProps<T extends string> {
  value: T;
  onChange: (value: T) => void;
  options: readonly SegmentedOption<T>[];
  ariaLabel: string;
  fullWidth?: boolean;
  size?: "sm" | "md";
  className?: string;
}

export function SegmentedControl<T extends string>({
  value,
  onChange,
  options,
  ariaLabel,
  fullWidth = false,
  size = "md",
  className = "",
}: SegmentedControlProps<T>) {
  const buttonRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const padClass = size === "sm" ? "px-2.5 py-1 text-xs" : "px-3 py-1.5 text-[13px]";

  const firstEnabled = options.find((opt) => !opt.disabled);
  const hasActiveEnabled = options.some((opt) => !opt.disabled && opt.value === value);
  const rovingValue = hasActiveEnabled ? value : firstEnabled?.value;

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (
      e.key !== "ArrowLeft" &&
      e.key !== "ArrowRight" &&
      e.key !== "Home" &&
      e.key !== "End"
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
    const currentPos = focusedPos >= 0 ? focusedPos : selectedPos;

    let nextEntry = enabled[0];
    if (e.key === "Home") {
      nextEntry = enabled[0];
    } else if (e.key === "End") {
      nextEntry = enabled[enabled.length - 1];
    } else if (e.key === "ArrowRight") {
      nextEntry =
        currentPos >= 0
          ? enabled[(currentPos + 1) % enabled.length]
          : enabled[0];
    } else {
      nextEntry =
        currentPos >= 0
          ? enabled[(currentPos - 1 + enabled.length) % enabled.length]
          : enabled[enabled.length - 1];
    }

    e.preventDefault();
    if (nextEntry.opt.value !== value) {
      onChange(nextEntry.opt.value);
    }
    buttonRefs.current[nextEntry.index]?.focus();
  };

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      onKeyDown={handleKeyDown}
      className={`${fullWidth ? "flex w-full" : "inline-flex"} items-center gap-1 rounded-lg p-1 ${className}`.trim()}
      style={{ background: "var(--surface-2)" }}
    >
      {options.map((opt, index) => {
        const active = opt.value === value;
        const tabStop = !opt.disabled && opt.value === rovingValue;
        return (
          <button
            key={opt.value}
            ref={(el) => {
              buttonRefs.current[index] = el;
            }}
            type="button"
            role="tab"
            aria-selected={active}
            tabIndex={tabStop ? 0 : -1}
            disabled={opt.disabled}
            onClick={() => {
              if (!opt.disabled && opt.value !== value) {
                onChange(opt.value);
              }
            }}
            className={`${fullWidth ? "flex-1" : ""} inline-flex items-center justify-center gap-1.5 rounded-md font-medium border-0 cursor-pointer transition-colors disabled:opacity-45 disabled:cursor-not-allowed ${padClass}`}
            style={
              active
                ? {
                    background: "var(--surface-1)",
                    color: "var(--accent)",
                    boxShadow: "0 1px 2px rgba(15, 23, 42, 0.08)",
                  }
                : {
                    background: "transparent",
                    color: "var(--text-secondary)",
                  }
            }
          >
            {opt.icon && <span className="inline-flex shrink-0">{opt.icon}</span>}
            <span className="truncate">{opt.label}</span>
            {opt.badge}
          </button>
        );
      })}
    </div>
  );
}
