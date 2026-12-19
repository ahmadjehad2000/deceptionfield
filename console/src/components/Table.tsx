import type { ReactNode } from "react";

/** Every table of the console: named for assistive technology, framed, and scrolled sideways (never the page) when it is too wide. */
export function Table({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="table-wrap">
      <table aria-label={label}>{children}</table>
    </div>
  );
}
