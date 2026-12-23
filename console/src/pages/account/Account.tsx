import { useEffect, useRef } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useSession } from "../../session";
import { usePageTitle } from "../../title";
import { Branding } from "./Branding";
import { Devices } from "./Devices";
import { Preferences } from "./Preferences";
import { Security } from "./Security";
import { Tokens } from "./Tokens";

const TABS = [
  { id: "preferences", label: "Preferences", body: <Preferences /> },
  { id: "security", label: "Security", body: <Security /> },
  { id: "tokens", label: "API tokens", body: <Tokens /> },
  { id: "devices", label: "Devices", body: <Devices /> },
  { id: "branding", label: "Branding", body: <Branding /> },
] as const;

/** /account: what a person sets for themselves; an administrator finds the organization's branding here too. */
export function Account() {
  usePageTitle("Your settings");
  const { me } = useSession();
  const [search] = useSearchParams();
  const tabs = TABS.filter((t) => t.id !== "branding" || me?.org_role === "mssp_admin");
  const tab = tabs.find((t) => t.id === search.get("tab")) ?? tabs[0];
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <div className="account-page">
      <h1 ref={heading} tabIndex={-1}>Your settings</h1>
      <p className="lede">Signed in as <strong>{me?.username}</strong>.</p>
      <nav className="page-tabs" aria-label="Your settings">
        {tabs.map((t) => <Link key={t.id} to={t.id === tabs[0].id ? "/account" : `/account?tab=${t.id}`} aria-current={t.id === tab.id ? "page" : undefined}>{t.label}</Link>)}
      </nav>
      <div key={tab.id}>{tab.body}</div>
    </div>
  );
}
