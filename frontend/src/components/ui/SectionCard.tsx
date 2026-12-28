import type React from "react";

export interface SectionCardProps {
  id?: string;
  icon?: React.ReactNode;
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  badges?: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
  bodyClassName?: string;
  children: React.ReactNode;
}

/**
 * Top-level (L1) console card container.
 * Pairs with `SubSection` to enforce a maximum 2-layer flat visual hierarchy.
 */
export function SectionCard({
  id,
  icon,
  title,
  subtitle,
  badges,
  actions,
  className = "",
  bodyClassName = "space-y-4",
  children,
}: SectionCardProps) {
  const hasHeader =
    icon !== undefined ||
    title !== undefined ||
    subtitle !== undefined ||
    badges !== undefined ||
    actions !== undefined;

  return (
    <section
      id={id}
      className={`pp-card p-5 space-y-4 ${className}`.trim()}
    >
      {hasHeader && (
        <header className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1">
            {(icon !== undefined || title !== undefined || badges !== undefined) && (
              <div className="flex items-center gap-2 flex-wrap">
                {icon !== undefined && (
                  <span className="inline-flex shrink-0" style={{ color: "var(--accent)" }}>
                    {icon}
                  </span>
                )}
                {title !== undefined && (
                  <h2 className="m-0 text-[15px] font-semibold leading-snug">
                    {title}
                  </h2>
                )}
                {badges}
              </div>
            )}
            {subtitle !== undefined && (
              <p className="m-0 text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                {subtitle}
              </p>
            )}
          </div>
          {actions !== undefined && (
            <div className="flex items-center gap-2 flex-wrap shrink-0">{actions}</div>
          )}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export interface SubSectionProps {
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
  variant?: "divider" | "tinted";
  className?: string;
  children: React.ReactNode;
}

/**
 * Borderless internal grouping (L2) inside a `SectionCard`.
 * Uses either a subtle top hairline divider or a soft surface tint so nested
 * content never stacks extra card borders or shadows.
 */
export function SubSection({
  title,
  subtitle,
  actions,
  variant = "divider",
  className = "",
  children,
}: SubSectionProps) {
  const hasHeader = title !== undefined || subtitle !== undefined || actions !== undefined;
  const variantClass =
    variant === "tinted"
      ? "rounded-xl p-3.5 space-y-3"
      : "pt-4 space-y-3";
  const variantStyle: React.CSSProperties =
    variant === "tinted"
      ? { background: "var(--surface-2)" }
      : { borderTop: "1px solid var(--grid)" };

  return (
    <div className={`${variantClass} ${className}`.trim()} style={variantStyle}>
      {hasHeader && (
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 space-y-0.5">
            {title !== undefined && (
              <h3 className="m-0 text-[13px] font-semibold leading-snug">
                {title}
              </h3>
            )}
            {subtitle !== undefined && (
              <p className="m-0 text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                {subtitle}
              </p>
            )}
          </div>
          {actions !== undefined && (
            <div className="flex items-center gap-2 flex-wrap shrink-0">{actions}</div>
          )}
        </div>
      )}
      {children}
    </div>
  );
}
