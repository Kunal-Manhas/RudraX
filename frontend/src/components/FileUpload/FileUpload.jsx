import { useEffect, useRef, useState } from "react";
import { apiFetch, cloudMode, workspaceRequest } from "../../services/api";

const groups = {
  windows: "Windows executable analysis",
  dll: "DLL analysis",
  linux: "Linux executable analysis",
  signature: "Signature detection",
  ioc: "IOC extraction",
  incident: "Incident correlation",
};

export default function FileUpload({ onUploadSuccess }) {
  const input = useRef(null);
  const [catalog, setCatalog] = useState(null);
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [fixtureLoading, setFixtureLoading] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;
    workspaceRequest("/demo/fixtures?expanded=true").then((data) => { if (current) setCatalog(data); })
      .catch(() => { if (current) setError("Upload policy is temporarily unavailable."); });
    return () => { current = false; };
  }, []);

  function select(files) {
    const selected = files[0];
    setFile(null);
    setMessage("");
    setError("");
    if (!selected) return;
    if (files.length !== 1) { setError("Choose one file at a time."); return; }
    if (!selected.size) { setError("The selected file is empty."); return; }
    if (catalog?.upload_limit && selected.size > catalog.upload_limit) {
      setError("The selected file exceeds the upload limit."); return;
    }
    setFile(selected);
  }

  async function handleUpload(event) {
    event.preventDefault();
    if (!file || loading) return;
    setLoading(true);
    setMessage("");
    setError("");
    try {
      const body = new FormData();
      body.append("file", file);
      const response = await apiFetch("/api/v1/samples/upload", { method: "POST", body });
      const data = await response.json().catch(() => ({}));
      const duplicate = response.status === 409;
      const uploaded = response.ok ? data.sample : duplicate ? data.detail?.sample : null;
      if (!uploaded?.id) {
        throw new Error(typeof data.detail === "string" ? data.detail : data.detail?.message || "Upload failed.");
      }
      setMessage(duplicate ? "Identical SHA-256 found. The existing sample is ready to use." : "Upload complete. The sample is ready for static analysis.");
      setFile(null);
      input.current.value = "";
      onUploadSuccess(uploaded);
    } catch (failure) {
      setError(failure.message);
    } finally {
      setLoading(false);
    }
  }

  async function useFixture(fixture, download = false) {
    setFixtureLoading(true);
    setError("");
    try {
      let payload;
      if (typeof fixture.text === "string") {
        payload = new Blob([fixture.text], { type: "text/plain" });
      } else {
        const response = await apiFetch(`/api/v1/demo/fixtures/${encodeURIComponent(fixture.id)}/download`);
        if (!response.ok) throw new Error("The approved fixture is temporarily unavailable.");
        payload = await response.blob();
        if (payload.size !== fixture.size) throw new Error("The approved fixture did not match the catalog size.");
      }
      if (download) {
        const href = URL.createObjectURL(payload);
        const link = document.createElement("a");
        link.href = href;
        link.download = fixture.name;
        link.click();
        setTimeout(() => URL.revokeObjectURL(href), 1000);
      } else {
        input.current.value = "";
        select([new File([payload], fixture.name, { type: payload.type })]);
      }
    } catch (failure) {
      setError(failure.message);
    } finally {
      setFixtureLoading(false);
    }
  }

  const privateMode = catalog?.upload_mode === "private";
  const uploadHelp = privateMode
    ? (catalog.private_parser_ready ? "Private intake accepts supported PE executables, DLLs, and ELF files."
      : "The isolated private parser is unavailable. Harmless demo fixtures remain available.")
    : catalog?.upload_mode === "demo" || cloudMode ? "Approved harmless fixtures only."
      : "Static inspection accepts text and binaries. Ghidra requires a supported compiled binary.";

  return (
    <div className="workspace-upload">
      <form onSubmit={handleUpload}>
        <div className={"upload-dropzone" + (dragging ? " dragging" : "")}
          onDragOver={(event) => { event.preventDefault(); if (!loading) setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(event) => {
            event.preventDefault();
            setDragging(false);
            if (!loading && !fixtureLoading) { input.current.value = ""; select(event.dataTransfer.files); }
          }}>
          <span className="upload-mark" aria-hidden="true">↑</span>
          <label htmlFor="sample-upload">Choose a file or drop it here</label>
          <input id="sample-upload" ref={input} type="file" disabled={loading || fixtureLoading}
            aria-describedby="upload-restrictions" onChange={(event) => select(event.target.files)} />
          <p id="upload-restrictions">{uploadHelp}
            {catalog?.upload_limit ? " Maximum size " + (catalog.upload_limit / 1048576).toLocaleString(undefined, { maximumFractionDigits: 2 }) + " MiB." : ""}</p>
        </div>
        {file && <p className="workspace-selection">{file.name} <span>{file.size.toLocaleString()} bytes</span></p>}
        <button type="submit" className="workspace-primary" disabled={!file || loading || fixtureLoading}>{loading ? "Uploading…" : "Upload sample"}</button>
      </form>
      <section className="workspace-fixtures" aria-labelledby="fixture-title">
        <h3 id="fixture-title">Harmless demo fixtures</h3>
        <p>Select a fixture for static analysis or download a copy. All fixtures are harmless teaching materials. The original notes also support prepared synthetic behavior.</p>
        {Object.entries(groups).map(([key, title]) => {
          const entries = catalog?.fixtures?.filter((fixture) => (fixture.group || "incident") === key);
          if (!entries?.length) return null;
          return <details className="workspace-fixture-group" key={key} open={key === "windows"}>
            <summary>{title}</summary>
            <ul>{entries.map((fixture) => <li key={fixture.id}>
              <strong>{fixture.name}</strong>
              <p>{fixture.format || "Text"} · {(fixture.size ?? new Blob([fixture.text]).size).toLocaleString()} bytes</p>
              {fixture.description && <p>{fixture.description}</p>}
              {fixture.capabilities?.length > 0 && <p>{fixture.capabilities.join(" · ")}</p>}
              <button type="button" disabled={loading || fixtureLoading} aria-label={`Select ${fixture.name}`}
                onClick={() => useFixture(fixture)}>Select</button>
              <button type="button" disabled={loading || fixtureLoading} aria-label={`Download ${fixture.name}`}
                onClick={() => useFixture(fixture, true)}>Download</button>
            </li>)}</ul>
          </details>;
        })}
        <p className="workspace-muted">{cloudMode && !privateMode ? "Keep personal and confidential files out of the public demo." : "Use only files you are authorized to analyze."} Any external sandbox submission requires separate consent.</p>
      </section>
      {message && <p className="workspace-notice success" role="status">{message}</p>}
      {error && <p className="workspace-notice" role="alert">{error}</p>}
    </div>
  );
}
