import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@rf/tokens.css";
import "./styles.css";
import "./pages.css";
import { App } from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
