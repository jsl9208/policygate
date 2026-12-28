import React, { useEffect } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";

export interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  headerExtra?: React.ReactNode;
  header?: React.ReactNode;
  footer?: React.ReactNode;
  widthClass?: string;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  role?: "dialog" | "complementary";
  backdrop?: "always" | "mobile" | "none";
  closeOnBackdropClick?: boolean;
  closeOnEscape?: boolean;
  panelRef?: React.Ref<HTMLElement>;
  panelClassName?: string;
  panelStyle?: React.CSSProperties;
  panelDataAttributes?: Record<string, string>;
  headerClassName?: string;
  headerStyle?: React.CSSProperties;
  bodyClassName?: string;
  bodyWrapper?: boolean;
  closeLabel?: string;
  closeTitle?: string;
  children: React.ReactNode;
}

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  headerExtra,
  header,
  footer,
  widthClass = "max-w-[448px]",
  ariaLabel,
  ariaLabelledBy,
  role = "dialog",
  backdrop = "always",
  closeOnBackdropClick = true,
  closeOnEscape = true,
  panelRef,
  panelClassName,
  panelStyle,
  panelDataAttributes,
  headerClassName,
  headerStyle,
  bodyClassName = "flex-1 min-h-0 overflow-y-auto px-5 py-4",
  bodyWrapper = true,
  closeLabel = "关闭",
  closeTitle,
  children,
}: DrawerProps) {
  useEffect(() => {
    if (!open || !closeOnEscape) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      if (
        role === "complementary" &&
        typeof document !== "undefined" &&
        document.querySelector('[role="dialog"], [aria-modal="true"]')
      ) {
        return;
      }
      onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, closeOnEscape, role, onClose]);

  if (!open) return null;

  const isDialog = role === "dialog";
  const defaultHeader = (title !== undefined || subtitle !== undefined || headerExtra !== undefined) ? (
    <div
      className={headerClassName ?? "px-5 py-4 shrink-0"}
      style={headerStyle ?? { borderBottom: "1px solid var(--border)" }}
    >
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          {title !== undefined && (
            <div className="flex items-center gap-2 flex-wrap">{title}</div>
          )}
          {subtitle !== undefined && (
            <div className="text-[11px] mt-0.5 truncate" style={{ color: "var(--text-muted)" }}>
              {subtitle}
            </div>
          )}
        </div>
        <button
          type="button"
          className="pp-btn !p-1.5 shrink-0"
          onClick={onClose}
          aria-label={closeLabel}
          title={closeTitle}
        >
          <X size={15} />
        </button>
      </div>
      {headerExtra}
    </div>
  ) : null;

  const panelBody = (
    <>
      {header ?? defaultHeader}
      {bodyWrapper ? <div className={bodyClassName}>{children}</div> : children}
      {footer}
    </>
  );

  const panel = (
    <aside
      ref={panelRef}
      role={role}
      aria-modal={isDialog ? "true" : undefined}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      className={panelClassName ?? `w-full ${widthClass} h-full flex flex-col`}
      style={
        panelStyle ??
        (panelClassName
          ? undefined
          : {
              background: "var(--drawer-surface)",
              borderLeft: "1px solid var(--border)",
              boxShadow: "var(--drawer-shadow)",
            })
      }
      {...panelDataAttributes}
    >
      {panelBody}
    </aside>
  );

  const content =
    backdrop === "always" ? (
      <div
        data-pg-drawer-backdrop="true"
        className="fixed inset-0 z-50 flex justify-end"
        style={{
          background: "var(--glass-backdrop)",
          backdropFilter: "blur(3px)",
          WebkitBackdropFilter: "blur(3px)",
        }}
        onClick={(e) => {
          if (closeOnBackdropClick && e.target === e.currentTarget) {
            onClose();
          }
        }}
      >
        {panel}
      </div>
    ) : (
      <>
        {backdrop === "mobile" && (
          <div
            data-pg-drawer-backdrop="true"
            className="lg:hidden fixed inset-0 z-40 pg-modal-backdrop"
            aria-hidden="true"
            onPointerDown={(e) => e.stopPropagation()}
            onClick={closeOnBackdropClick ? onClose : undefined}
          />
        )}
        {panel}
      </>
    );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(content, document.body);
  }
  return content;
}
