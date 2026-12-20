import { Account } from "./pages/account/Account";
import { BrowserRouter, Navigate, Outlet, Route, Routes, useParams } from "react-router-dom";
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
import { Settings } from "./pages/settings/Settings";
import { monitoringPath } from "./portal";
import { SessionProvider, useSession } from "./session";

/** Pages that create or edit are not part of the read-only portal: a portal user is sent to their landing page. */
function StaffOnly() {
  const { me } = useSession();
  return me?.portal ? <Navigate to="/" replace /> : <Outlet />;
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
            <Route path="/" element={<Dashboard />} />
            <Route path="/clients" element={<Navigate to="/" replace />} />
            <Route element={<StaffOnly />}>
              <Route path="/clients/new" element={<Onboard />} />
              <Route path="/clients/:slug/onboard" element={<Onboard />} />
              <Route path="/clients/:slug/destinations" element={<Destinations />} />
              <Route path="/destinations" element={<Destinations />} />
              <Route path="/destinations/:id" element={<Destination />} />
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
    <SessionProvider>
      <BrowserRouter basename="/app">
        <ConsoleRoutes />
      </BrowserRouter>
    </SessionProvider>
  );
}
