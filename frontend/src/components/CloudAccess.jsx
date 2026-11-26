import { useState } from "react";
import { apiFetch, cloudMode, setCloudAccessToken } from "../services/api";

export default function CloudAccess({ children }) {
  const [unlocked, setUnlocked] = useState(false);
  const [status, setStatus] = useState("");

  async function unlock(event) {
    event.preventDefault();
    const input = new FormData(event.currentTarget);
    setCloudAccessToken(String(input.get("access") || "").trim());
    setStatus("Checking access...");
    try {
      const response = await apiFetch("/api/v1/capabilities");
      if (!response.ok) throw new Error("Access denied or service unavailable.");
      setUnlocked(true);
    } catch {
      setCloudAccessToken("");
      setStatus("Access denied or service unavailable.");
    }
  }

  if (!cloudMode || unlocked) return children;

  return (
    <main className="mx-auto max-w-md p-6">
      <h1>Malware Analysis Platform</h1>
      <form className="grid gap-4" onSubmit={unlock}>
        <label htmlFor="demo-access">Demo access token</label>
        <input id="demo-access" name="access" type="password" autoComplete="off" required />
        <button type="submit">Open analysis workspace</button>
        <p role="status">{status}</p>
      </form>
    </main>
  );
}
