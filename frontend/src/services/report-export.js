import { PRODUCT_NAME } from "../brand.js";

function escapeHtml(value) {
  const entities = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(value ?? "").replace(/[&<>"']/g, (char) => entities[char]);
}

export function reportJson(report) {
  return JSON.stringify({ ...report, product: PRODUCT_NAME }, null, 2) + "\n";
}

export function printableReport(report) {
  const render = escapeHtml;
  const sections = report.sections.map(({ title, lines }) =>
    "<section><h2>" + render(title) + "</h2><ul>" +
    lines.map((line) => "<li>" + render(line) + "</li>").join("") + "</ul></section>",
  ).join("");
  const source = report.source === "ai_assisted" ? "AI-assisted interpretation" : "Deterministic evidence report";
  const provider = report.provider ? " · " + render(report.provider) + " / " + render(report.model) : "";
  return "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">" +
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">" +
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
    "<title>RudraX | Investigation report</title>" +
    "<style>body{font:16px/1.5 system-ui,sans-serif;color:#182230;margin:2rem auto;padding:0 1.5rem;max-width:52rem}" +
    "header{border-bottom:3px solid #F04444}h2{font-size:1.15rem}li{overflow-wrap:anywhere}" +
    "@media print{body{font-size:11pt;margin:0;padding:0}h2{break-after:avoid}li{break-inside:avoid}}</style>" +
    "<header><h1>RudraX</h1><p>Investigation report · Schema " + render(report.schema_version) +
    "</p><p>" + source + provider + "</p><p>Analyzed " + render(report.analysis_timestamp) +
    " · Generated " + render(report.generated_at) + "</p></header>" + sections + "</html>";
}

export function downloadReport(report, format) {
  const html = format === "html";
  const blob = new Blob([html ? printableReport(report) : reportJson(report)], {
    type: html ? "text/html;charset=utf-8" : "application/json;charset=utf-8",
  });
  const href = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = href;
  link.download = "rudrax-investigation-report." + (html ? "html" : "json");
  link.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}
