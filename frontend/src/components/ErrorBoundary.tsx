import { Component, ErrorInfo, ReactNode } from "react";
import { PageState } from "./ui";

/** Route-level error boundary: a page that throws while rendering (or a code chunk that no longer exists after a
 *  deploy) shows a recoverable message inside the shell instead of blanking the application. Keyed on the path by the
 *  caller, so navigating elsewhere starts clean. */
export class RouteErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidCatch(error: Error, info: ErrorInfo) { console.error("Page error", error, info.componentStack); }
  render() {
    const e = this.state.error;
    if (!e) return this.props.children;
    const stale = /Loading chunk|dynamically imported module|Importing a module script failed/i.test(e.message);
    return (
      <PageState title={stale ? "A newer version of Sentinel is available" : "This page could not be displayed"}>
        <p>{stale ? "The application was updated since this tab was opened. Reload to continue."
          : "An unexpected error occurred while rendering this page. Other pages are not affected."}</p>
        {!stale && <p className="mt-2 font-mono text-xs text-subtle break-all">{e.message}</p>}
        <div className="mt-4 flex gap-2">
          <button type="button" className="btn btn-primary" onClick={() => window.location.reload()}>Reload</button>
          {!stale && <button type="button" className="btn" onClick={() => this.setState({ error: null })}>Try again</button>}
        </div>
      </PageState>
    );
  }
}
