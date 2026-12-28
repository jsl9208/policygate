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
  const padClass = size === "sm" ? "px-2.5 py-1 text-xs" : "px-3 py-1.5 text-[13px]";

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    const enabled = options.filter((opt) => !opt.disabled);
    if (enabled.length < 2) return;
    const idx = enabled.findIndex((opt) => opt.value === value);
    if (idx < 0) return;
    e.preventDefault();
    const delta = e.key === "ArrowRight" ? 1 : -1;
    const next = enabled[(idx + delta + enabled.length) % enabled.length];
    onChange(next.value);
  };

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      onKeyDown={handleKeyDown}
      className={`${fullWidth ? "flex w-full" : "inline-flex"} items-center gap-1 rounded-lg p-1 ${className}`.trim()}
      style={{ background: "var(--surface-2)" }}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="tab"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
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
