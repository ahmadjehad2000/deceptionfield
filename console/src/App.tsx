import { Account } from "./pages/account/Account";
import { BrowserRouter, Navigate, Outlet, Route, Routes, useParams } from "react-router-dom";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Layout } from "./components/Layout";
import { RequireSession } from "./components/RequireSession";
import { SetupGate } from "./components/SetupGate";
import { ClientDetail } from "./pages/ClientDetail";
import { Destination } from "./pages/Destination";
import { Destinations } from "./pages/Destinations";
import { ClientMonitoring } from "./pages/ClientMonitoring";
import { Source } from "./pages/Source";
import { Detections } from "./pages/detections/Detections";
import { DetectionEditor } from "./pages/detections/Editor";
import { Playbooks } from "./pages/playbooks/Playbooks";
import { AgentPage } from "./pages/agent/AgentPage";
import { Sources } from "./pages/Sources";
import { Incident } from "./pages/Incident";
import { Incidents } from "./pages/Incidents";
import { Invite } from "./pages/Invite";
import { Dashboard } from "./pages/Dashboard";
import { Onboard } from "./pages/Onboard";
import { Setup } from "./pages/Setup";
import { Usage } from "./pages/Usage";
import { CampaignsPage } from "./pages/Campaigns";
import { Settings } from "./pages/settings/Settings";
import { OpsChecks, OpsDeployment, OpsDeployments, OpsTrace } from "./pages/ops/Deployments";
import { OpsDelivery, OpsFleet } from "./pages/ops/Fleet";
import { OpsFindings, OpsObservation, OpsObservations, OpsOverview, OpsPlacements } from "./pages/ops/Lists";
import { OpsIntelligence, OpsRuntime, OpsSiteDestinations } from "./pages/ops/Settings";
import { monitoringPath } from "./portal";
import { SessionProvider, useSession } from "./session";
import { StepUp } from "./components/StepUp";

/** Pages that create or edit are not part of the read-only portal: a portal user is sent to their landing page. */
function StaffOnly() {
  const { me } = useSession();
  return me?.portal ? <Navigate to="/" replace /> : <Outlet />;
}

/** Organization pages the menu shows only to MSSP roles: anyone else who types the address goes to their start page
 * instead of a page that cannot load (UI-101). */
function OrgOnly() {
  const { me } = useSession();
  return me && !me.org_role ? <Navigate to="/" replace /> : <Outlet />;
}

/** Someone with only site roles has no clients to list: their home is the operations overview. */
function Home() {
  const { me } = useSession();
  const siteOnly = me && !me.portal && me.org_role === null && Object.keys(me.clients).length === 0 && Object.keys(me.sites).length > 0;
  return siteOnly ? <Navigate to="/ops" replace /> : <Dashboard />;
}

/** The client page carries edit controls, so a portal user gets the client's monitoring page in its place. */
function ClientHome() {
  const { me } = useSession();
  const { slug = "" } = useParams();
  return me?.portal ? <Navigate to={monitoringPath(slug)} replace /> : <ClientDetail />;
}

export function ConsoleRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/setup" element={<Setup />} />
        <Route path="/invite" element={<Invite />} />
        <Route element={<RequireSession />}>
          <Route element={<SetupGate />}>
            <Route path="/" element={<Home />} />
            <Route path="/clients" element={<Navigate to="/" replace />} />
            <Route element={<StaffOnly />}>
              <Route path="/clients/new" element={<Onboard />} />
              <Route path="/clients/:slug/onboard" element={<Onboard />} />
              <Route path="/clients/:slug/destinations" element={<Destinations />} />
              <Route element={<OrgOnly />}>
                <Route path="/destinations" element={<Destinations />} />
                <Route path="/destinations/:id" element={<Destination />} />
                <Route path="/campaigns" element={<CampaignsPage />} />
              </Route>
              <Route path="/usage" element={<Usage />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="/settings/ai" element={<Navigate to="/settings?tab=ai" replace />} />
            </Route>
            <Route path="/clients/:slug/monitoring" element={<ClientMonitoring />} />
            <Route path="/clients/:slug/incidents" element={<Incidents />} />
            <Route path="/clients/:slug/agents/:name" element={<AgentPage />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:id" element={<Incident />} />
            <Route path="/account" element={<Account />} />
            <Route path="/sources" element={<Sources />} />
            <Route path="/sources/:ip" element={<Source />} />
            <Route path="/detections" element={<Detections />} />
            <Route path="/detections/new" element={<DetectionEditor />} />
            <Route path="/detections/:slug" element={<DetectionEditor />} />
            <Route path="/playbooks" element={<Playbooks />} />
            <Route element={<StaffOnly />}>
              <Route path="/ops" element={<OpsOverview />} />
              <Route path="/ops/findings" element={<OpsFindings />} />
              <Route path="/ops/findings/:id/intelligence" element={<OpsIntelligence />} />
              <Route path="/ops/observations" element={<OpsObservations />} />
              <Route path="/ops/observations/:id" element={<OpsObservation />} />
              <Route path="/ops/placements" element={<OpsPlacements />} />
              <Route path="/ops/deployments" element={<OpsDeployments />} />
              <Route path="/ops/deployments/:name" element={<OpsDeployment />} />
              <Route path="/ops/deployments/:name/checks" element={<OpsChecks />} />
              <Route path="/ops/deployments/:name/checks/:id" element={<OpsTrace />} />
              <Route path="/ops/sensors/:name/runtime" element={<OpsRuntime />} />
              <Route path="/ops/fleet" element={<OpsFleet />} />
              <Route path="/ops/fleet/:name/:destination" element={<OpsDelivery />} />
              <Route path="/ops/destinations" element={<OpsSiteDestinations />} />
            </Route>
            <Route path="/clients/:slug" element={<ClientHome />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Route>
      </Route>
    </Routes>
  );
}

export function App() {
  return (
    <ErrorBoundary>
      <SessionProvider>
        <BrowserRouter basename="/app">
          <ConsoleRoutes />
        </BrowserRouter>
        <StepUp />
      </SessionProvider>
    </ErrorBoundary>
  );
}
