import { useState } from "react";
import { PRODUCT_NAME, PRODUCT_TAGLINE } from "../brand";
import rudraxLogo from "../assets/rudrax.svg";
import { apiFetch, checkCloudAccess, cloudMode, setCloudAccessToken } from "../services/api";

export default function CloudAccess({ children }) {
  const [unlocked, setUnlocked] = useState(false);
  const [status, setStatus] = useState("");
  const [checking, setChecking] = useState(false);

  async function unlock(event) {
    event.preventDefault();
    if (checking) return;
    const input = new FormData(event.currentTarget);
    setCloudAccessToken(String(input.get("access") || "").trim());
    setChecking(true);
    setStatus("Checking access. A cold start may take about a minute.");
    try {
      const response = await apiFetch("/api/v1/capabilities");
      const access = await checkCloudAccess(response);
      if (access === "ready") setUnlocked(true);
      else {
        setCloudAccessToken("");
        setStatus(access === "denied" ? "The workspace access token was rejected." : "The backend is starting or unavailable. Try again shortly.");
      }
    } catch {
      setCloudAccessToken("");
      setStatus("The backend is unreachable. Try again shortly.");
    } finally {
      setChecking(false);
    }
  }

  if (!cloudMode || unlocked) return children;

  return (
    <main className="workspace-access">
      <p className="workspace-access-label">Restricted access</p>
      <img src={rudraxLogo} alt="" width="44" height="44" />
      <h1>{PRODUCT_NAME}</h1>
      <p>{PRODUCT_TAGLINE}</p>
      <p>Enter your access token to open a browser-scoped investigation workspace.</p>
      <form onSubmit={unlock}>
        <label htmlFor="workspace-access">Workspace access token</label>
        <input id="workspace-access" name="access" type="password" autoComplete="off" required />
        <button type="submit" disabled={checking}>Open analysis workspace</button>
        {status && <p role="status">{status}</p>}
      </form>
    </main>
  );
}
