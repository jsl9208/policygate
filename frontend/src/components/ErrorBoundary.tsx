import React from "react";

interface ErrorBoundaryProps {
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, errorMessage: "" };
  }

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    const message =
      error instanceof Error
        ? error.message || error.name
        : typeof error === "string"
          ? error
          : "页面渲染出现未预期异常";
    return { hasError: true, errorMessage: message };
  }

  componentDidCatch(error: unknown, info: React.ErrorInfo): void {
    console.error("[PolicyGate] UI render error:", error, info.componentStack);
  }

  private handleReset = () => {
    this.setState({ hasError: false, errorMessage: "" });
  };

  private handleReload = () => {
    window.location.reload();
  };

  render(): React.ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div
        role="alert"
        className="min-h-screen flex items-center justify-center p-6"
        style={{ background: "var(--canvas, #0f172a)", color: "var(--text-primary, #f8fafc)" }}
      >
        <div
          className="pp-card max-w-md w-full p-6 space-y-4"
          style={{
            background: "var(--surface-1, #1e293b)",
            border: "1px solid var(--border, rgba(148,163,184,0.2))",
          }}
        >
          <div className="space-y-1.5">
            <h1 className="text-base font-semibold m-0">页面渲染发生异常</h1>
            <p className="text-xs leading-relaxed m-0" style={{ color: "var(--text-secondary, #cbd5e1)" }}>
              当前视图遇到了无法解析的数据或渲染错误（例如草稿缺少必要字段）。你可以尝试重置当前视图或重新加载页面。
            </p>
          </div>
          {this.state.errorMessage && (
            <pre
              className="m-0 rounded-lg p-2.5 text-[11px] mono overflow-auto max-h-32 whitespace-pre-wrap break-words"
              style={{
                background: "var(--surface-2, rgba(15,23,42,0.6))",
                color: "var(--critical-ink, #f87171)",
              }}
            >
              {this.state.errorMessage}
            </pre>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="pp-btn pp-btn-primary text-xs" onClick={this.handleReload}>
              重新加载页面
            </button>
            <button type="button" className="pp-btn text-xs" onClick={this.handleReset}>
              尝试恢复视图
            </button>
          </div>
        </div>
      </div>
    );
  }
}
