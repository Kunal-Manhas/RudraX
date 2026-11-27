const names = {capstone: "Capstone", lief: "LIEF", yara: "YARA"};
const failures = {timeout: "Advanced inspection timed out.", resource_limit: "Advanced inspection reached its resource limit.",
  isolation_unavailable: "The isolated parser is unavailable.", result_limit: "Advanced output exceeded its size limit."};

export default function AdvancedStatic({ result }) {
  if (!result) return null;
  const { capstone, lief, yara } = result.evidence || {};
  return <section aria-labelledby="advanced-static-title">
    <h2 id="advanced-static-title">Advanced static analysis</h2>
    <p role="status">{result.status === "unavailable" ? failures[result.error_code] ||
      "Advanced evidence is unavailable." : result.status === "partial" ?
        "Some advanced evidence is unavailable." : "Passive inspection completed."}</p>
    {result.format && <p>{result.format} · {result.architecture} · {result.bits}-bit</p>}
    {result.entry_point && <p>Entry point <code>{result.entry_point}</code></p>}
    <ul>{Object.entries(result.components || {}).map(([key, component]) => (
      <li key={key}>{Object.hasOwn(names, key) ? names[key] : key} · {component.status}</li>
    ))}</ul>
    {capstone && <details>
      <summary>Disassembly summary</summary>
      <p>{capstone.instructions} instructions decoded in a {capstone.bytes_sampled}-byte window.</p>
      <pre>{JSON.stringify(capstone.top_mnemonics, null, 2)}</pre>
    </details>}
    {lief && <details><summary>Structure and symbols</summary>
      <pre>{JSON.stringify(lief, null, 2)}</pre>
    </details>}
    {yara && <details><summary>YARA matches ({yara.matches.length})</summary>
      <p>Rule set {yara.ruleset}. Review matches in context.</p>
      <ul>{yara.matches.map((rule) => <li key={rule}>{rule}
        {Object.hasOwn(yara.demonstration || {}, rule) &&
          <p>Demonstration signature from {yara.demo_ruleset}. {yara.demonstration[rule]}</p>}
      </li>)}</ul>
    </details>}
    {result.format && <p className="workspace-muted">Evidence is limited to sampled code and available symbols. Decompilation is unavailable in this engine.</p>}
  </section>;
}
