import { Component, createRef, type ReactNode } from "react";

/** What stands in for a page that failed while it was drawn, so that nothing ever leaves an empty window (C9). The menu
 * stays, another address starts afresh (`at`), and the fault goes to the browser's console for whoever reports it. */
export class ErrorBoundary extends Component<{ at?: string; children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  heading = createRef<HTMLHeadingElement>();

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidUpdate(before: { at?: string }, was: { failed: boolean }) {
    if (this.state.failed && before.at !== this.props.at) this.setState({ failed: false });
    else if (this.state.failed && !was.failed) this.heading.current?.focus();
  }

  componentDidMount() {
    if (this.state.failed) this.heading.current?.focus();
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="not-found" role="alert">
        <h1 ref={this.heading} tabIndex={-1}>This page could not be shown</h1>
        <p>Something in it was not as the console expects. Nothing was changed or lost on the server. Load the page again; if it stays like this, the text in the browser&apos;s console says what failed.</p>
        <p className="links">
          <button type="button" className="primary" onClick={() => window.location.reload()}>Load the page again</button>
          <a href="/app/">Back to the start page</a>
        </p>
      </div>
    );
  }
}
