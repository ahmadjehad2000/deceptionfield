import { useEffect, useRef, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { usePageTitle } from "../title";

/** A page for something that is not there or not yours (UI-102): a heading that says so, focused like any page's,
 * why if it helps, and the way back. One shape for every page, so a screen reader hears the same thing. */
export function NotFound({ title, children, back }: { title: string; children?: ReactNode; back: { to: string; label: string } }) {
  usePageTitle(title);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <div className="not-found">
      <h1 ref={heading} tabIndex={-1}>{title}</h1>
      {children && <p>{children}</p>}
      <p><Link to={back.to}>{back.label}</Link></p>
    </div>
  );
}
