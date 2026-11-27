"""Build the durable report snapshot and its more restrictive outbound projection."""

import ipaddress
import math
from pathlib import Path
import re
from urllib.parse import urlsplit

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.analysis import Analysis
from backend.app.models.ioc import IOC
from backend.app.models.sample import Sample
from backend.app.schemas.investigation_report import AISelection, ReportDocument, ReportSection, SECTIONS, VERSION
from backend.app.services.demo_fixtures import LIBRARY_HASHES
from backend.app.services.ghidra_analyzer import read_ghidra_evidence
from backend.app.services.import_classifier import API_LOOKUP
from backend.app.services.static_results import load_static_result
from correlation.behavior_risk_scoring import assess_external_behavior
from correlation.risk_scoring import calculate_risk


ACTIONS = {
    "preserve": "Preserve the original evidence and record the sample hashes in the case notes.",
    "review": "Review the cited evidence in the investigation workspace and validate its context.",
    "monitor": "Review authorized endpoint and network logs for corroborating activity.",
    "isolate": "Consider isolating affected systems according to your incident response procedure.",
}
IOC_TYPES = ("domains", "urls", "ips", "file_paths", "registry_keys", "commands", "emails")
FIXTURE_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
))


def mapping(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return value if isinstance(value, list) else []


def number(value, maximum):
    return value if type(value) is int and 0 <= value <= maximum else None


def reserve_indicator(kind: str, value: str) -> str | None:
    """Export only reserved test indicators. Strip URL paths and credentials."""
    if kind == "ips":
        try:
            address = ipaddress.ip_address(value)
            return str(address) if any(address in network for network in FIXTURE_NETWORKS) else None
        except ValueError:
            return None
    if kind == "urls":
        try:
            url = urlsplit(value)
            host = url.hostname
            if url.scheme not in ("http", "https") or not host or url.username:
                return None
        except ValueError:
            return None
    elif kind == "domains":
        host = value.lower().rstrip(".")
    else:
        return None
    if host not in {"example.test", "example.invalid", "example.example", "example.com", "example.net", "example.org"}:
        return None
    return "host " + host if kind == "urls" else host


def match_count(db: Session, source_ids: list[str], sample_id: str) -> int:
    src = select(IOC.ioc_type, IOC.normalized_value).where(IOC.analysis_id.in_(source_ids)).subquery()
    other = select(IOC.analysis_id, IOC.ioc_type, IOC.normalized_value).subquery()
    count = db.scalar(
        select(func.count(func.distinct(Analysis.sample_id)))
        .select_from(Analysis).join(other, other.c.analysis_id == Analysis.id)
        .join(src, and_(src.c.ioc_type == other.c.ioc_type, src.c.normalized_value == other.c.normalized_value))
        .where(Analysis.sample_id != sample_id, Analysis.status == "completed",
               or_(Analysis.analysis_type == "static",
                   and_(Analysis.analysis_type == "dynamic", Analysis.execution_mode == "external",
                        Analysis.result_data["evidence_verified"].as_boolean().is_(True),
                        Analysis.result_data["coverage"].as_string() == "task_report")))
    )
    return count or 0


def ghidra_counts(db: Session, sample: Sample) -> dict[str, int]:
    analysis = db.scalar(select(Analysis).where(
        Analysis.sample_id == sample.id, Analysis.analysis_type == "ghidra", Analysis.status == "completed",
    ).order_by(Analysis.created_at.desc(), Analysis.id.desc()).limit(1))
    if not analysis or not analysis.result_path:
        return {}
    path = Path(analysis.result_path).resolve()
    if path.name != "ghidra_evidence.json" or not path.is_relative_to(Path(settings.result_storage_path).resolve()):
        return {}
    try:
        evidence = read_ghidra_evidence(path)
    except (OSError, ValueError, RecursionError):
        return {}
    origin = mapping(evidence.get("provenance"))
    if (evidence.get("schema_version") != 1 or origin.get("provider") != "ghidra"
            or origin.get("sha256") != sample.sha256 or origin.get("analysis_id") != analysis.id
            or origin.get("mode") != "passive_static" or origin.get("sample_executed") is not False):
        return {}
    return {field: len(items(evidence.get(field))[:128]) for field in ("functions", "imports", "exports")}


def hybrid_summary_counts(evidence: dict, digest: str) -> dict[str, int]:
    provenance = mapping(evidence.get("provenance"))
    if (evidence.get("coverage") != "summary_only" or provenance.get("provider") != "hybrid_analysis"
            or provenance.get("identity_verified") is not True or provenance.get("sha256") != digest):
        return {}
    reported = mapping(evidence.get("reported_iocs"))
    counts = {key: len(items(reported.get(key))[:128]) for key in ("domains", "ips")}
    totals = mapping(evidence.get("reported_totals"))
    counts.update({key: count for key in ("processes", "network_connections")
                   if (count := number(totals.get(key), 10**7)) is not None})
    return counts


def prepare_snapshot(db: Session, analysis: Analysis, sample: Sample) -> dict:
    static = load_static_result(analysis, Path(settings.result_storage_path).resolve())
    pe = mapping(static.get("pe"))
    fingerprints = {}
    for key, width in (("sha256", 64), ("sha1", 40), ("md5", 32)):
        value = getattr(sample, key)
        if isinstance(value, str) and re.fullmatch(rf"[a-fA-F0-9]{{{width}}}", value):
            fingerprints[key] = value.lower()

    facts = {}
    def fact(key, section, value, line, *actions):
        facts[key] = {"section": section, "value": value, "line": line, "actions": list(actions)}

    kind = sample.file_type if sample.file_type in {
        "PE", "PE32", "ELF", "PDF", "ZIP", "GZIP", "CAB", "RAR", "7Z", "PNG", "JPEG", "GIF", "SQLite",
        "Java Class", "WebAssembly", "Unknown",
    } else "Unclassified"
    byte_size = number(sample.size, 100 * 1024 * 1024)
    fact("sample", "Sample overview", {"type": kind, "size": byte_size},
         f"Detected type: {kind}. Size: {byte_size if byte_size is not None else 'unavailable'} bytes.", "preserve")
    fixture = LIBRARY_HASHES.get(sample.sha256)
    if fixture:
        incident = fixture["group"] == "incident"
        description = ("Fictional incident context. Indicators were extracted from the supplied teaching notes."
                       if incident else "Source-reviewed harmless teaching fixture. Findings were extracted by the pipeline.")
        fact("demo_fixture", "Sample overview", {"simulated_incident": incident}, description, "review")
    arch = pe.get("architecture")
    if arch in ("x86", "x64", "arm", "arm64"):
        fact("pe_architecture", "Sample overview", arch, f"PE architecture: {arch}.", "review")
    flags = len(items(pe.get("packing_indicators")))
    exports = len(items(pe.get("exports")))
    if pe:
        fact("pe_metadata", "Static analysis",
             {"exports": exports, "certificate_metadata": bool(pe.get("certificate_table"))},
             f"PE exports: {exports}. Certificate metadata present: {bool(pe.get('certificate_table'))}. "
             "Certificate authenticity was not assessed.", "review")
    entropy = static.get("entropy")
    if type(entropy) in (int, float) and math.isfinite(entropy) and 0 <= entropy <= 8:
        fact("entropy", "Static analysis", round(entropy, 3),
             f"File entropy: {entropy:.3f} bits per byte. Entropy can reflect compression or packing.", "review")
    section_entropy = [
        value for section in items(pe.get("sections"))[:96]
        if type(value := mapping(section).get("entropy")) in (int, float) and math.isfinite(value) and 0 <= value <= 8
    ]
    if section_entropy:
        peak = round(max(section_entropy), 3)
        fact("section_entropy", "Static analysis", peak,
             f"Peak reported PE section entropy: {peak:.3f} bits per byte.", "review")
    if flags:
        fact("packing", "Static analysis", flags,
             f"Executable sections with packing indicators: {flags}. These indicators warrant inspection.", "review")
    if static.get("pe_status") == "malformed":
        fact("malformed_pe", "Static analysis", True, "The PE header could not be parsed reliably.", "review")
    groups = mapping(mapping(pe.get("import_classification")).get("categories"))
    categories = sorted({code for code in API_LOOKUP.values() if code in groups})[:16]
    allowed_apis = {
        api.lower() for category in categories
        for api in items(mapping(groups[category]).get("imports"))[:64]
        if isinstance(api, str) and api.lower() in API_LOOKUP
    }
    if categories:
        fact("classified_imports", "Static analysis", categories,
             "Suspicious import categories: " + ", ".join(categories) + ". Known APIs: "
             + ", ".join(sorted(allowed_apis)[:20]) + ". Imports indicate capability.", "review")
    string_count = number(mapping(static.get("strings")).get("count"), 10**7)
    if string_count is not None:
        fact("string_count", "Static analysis", string_count,
             f"Extracted strings: {string_count}. Raw strings are omitted.", "review")
    if base64_count := number(mapping(static.get("strings")).get("base64_candidates"), 10**7):
        fact("base64_candidates", "Static analysis", base64_count,
             f"Printable Base64 candidates: {base64_count}. These are encoding observations.", "review")
    if counts := ghidra_counts(db, sample):
        fact("ghidra_static", "Static analysis", counts,
             "Ghidra passive static evidence (bounded): "
             + ", ".join(f"{key} {count}" for key, count in counts.items()) + ".", "review")
    advanced = mapping(static.get("advanced_static"))
    if (advanced.get("source") == "lightweight_advanced_static" and advanced.get("schema_version") == 1
            and advanced.get("execution") == "passive" and advanced.get("sample_sha256") == sample.sha256
            and advanced.get("status") in ("completed", "partial")
            and advanced.get("format") in ("PE", "ELF") and advanced.get("architecture") in ("x86", "x64", "arm64")):
        evidence = mapping(advanced.get("evidence"))
        capstone = mapping(evidence.get("capstone"))
        yara = mapping(evidence.get("yara"))
        findings = {"format": advanced["format"], "architecture": advanced["architecture"],
                    "instruction_count": number(capstone.get("instructions"), 256),
                    "signature_count": len(yara["matches"][:16]) if isinstance(yara.get("matches"), list) else None}
        fact("advanced_static", "Static analysis", findings,
             f"Lightweight passive evidence for {findings['format']} {findings['architecture']}. "
             f"Decoded instructions: {findings['instruction_count'] if findings['instruction_count'] is not None else 'N/A'}. "
             f"Signature matches: {findings['signature_count'] if findings['signature_count'] is not None else 'N/A'}. "
             "Review matches in context.", "review")
        if "Rudrax_Demo_Console_Marker" in items(yara.get("matches"))[:16]:
            fact("demo_signature", "Static analysis", True,
                 "YARA demonstration signature matched the harmless RudraX marker.", "review")

    risk = calculate_risk(static)
    score = number(risk.get("score"), 100)
    severity = risk.get("severity") if risk.get("severity") in ("minimal", "low", "medium", "high", "critical") else None
    fact("static_risk", "Risk assessment", {"score": score, "severity": severity},
         f"Deterministic static assessment: {score if score is not None else 'N/A'} / 100"
         + (f" ({severity})." if severity else "."), "review", *("isolate",) if score is not None and score >= 70 else ())

    external_history = db.scalars(select(Analysis).where(
        Analysis.sample_id == sample.id, Analysis.analysis_type == "dynamic",
        Analysis.execution_mode == "external",
    ).order_by(Analysis.created_at.desc(), Analysis.id.desc()).limit(8)).all()
    verified_job = next((job for job in external_history if job.status == "completed"
                         and mapping(job.result_data).get("evidence_verified") is True
                         and mapping(job.result_data).get("coverage") == "task_report"), None)
    ext = verified_job or (external_history[0] if external_history else None)
    dynamic = mapping(ext.result_data) if ext and ext.status == "completed" else {}
    external_risk = assess_external_behavior(ext.status, dynamic) if ext else {"score": None}
    verified = verified_job is not None
    hybrid_counts = next((counts for job in external_history if job.status == "completed"
                          if (counts := hybrid_summary_counts(mapping(job.result_data), sample.sha256))), {})
    synthetic = db.scalar(select(Analysis.id).where(
        Analysis.sample_id == sample.id, Analysis.execution_mode == "synthetic",
        Analysis.status == "completed",
    ).limit(1)) is not None

    if verified:
        provider = mapping(dynamic.get("provenance")).get("provider")
        provider_name = "Triage" if provider == "triage" else "sandbox"
        counts = {key: len(items(dynamic.get(key))) for key in ("processes", "files", "network", "dns")}
        fact("verified_dynamic", "Dynamic behavior", counts,
             f"Verified {provider_name} task observations: " + ", ".join(f"{key} {val}" for key, val in counts.items())
             + ". Registry activity was unavailable.", "monitor", "review")
        behavioral = number(external_risk.get("score"), 100)
        fact("behavior_risk", "Risk assessment", behavioral,
             f"Deterministic behavior assessment: {behavioral if behavioral is not None else 'N/A'}.", "review")
        techniques = sorted({code for code in items(mapping(dynamic.get("classifications")).get("mitre_attack"))
                             if isinstance(code, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", code)})[:24]
        if techniques:
            fact("mitre", "MITRE ATT&CK", techniques,
                 "Provider-inferred mappings: " + ", ".join(techniques) + ". Corroborate before attribution.", "review")
    elif not hybrid_counts:
        stage = ext.status if ext and ext.status in ("queued", "running", "failed") else "unverified" if ext else "unavailable"
        fact("dynamic_limit", "Dynamic behavior", {"status": stage, "synthetic": synthetic},
             f"Verified dynamic evidence: {stage}. Behavior risk: N/A. "
             + ("Synthetic telemetry is excluded." if synthetic else "No verified task report was available."), "review")
    if hybrid_counts:
        fact("hybrid_summary" if verified else "dynamic_limit", "Dynamic behavior",
             {"status": "summary_only", "indicators": hybrid_counts},
             "Hybrid Analysis summary matched the sample. Reported counts for "
             + ", ".join(f"{name.replace('_', ' ')}: {value}" for name, value in hybrid_counts.items())
             + ". Runtime attribution unavailable for this summary. "
             "Behavior risk from this summary: N/A.", "review")

    cached = mapping(sample.hash_reputation)
    status = cached.get("status") if cached.get("status") in ("unknown", "completed") else "unavailable"
    stats = mapping(mapping(cached.get("reputation")).get("last_analysis_stats"))
    categories = {name: stats[name] for name in ("malicious", "suspicious", "undetected", "harmless")
                  if number(stats.get(name), 10000) is not None}
    reputation = mapping(cached.get("reputation"))
    tags = sorted({tag for tag in items(reputation.get("tags"))[:128] if tag in (
        "trojan", "ransomware", "worm", "spyware", "packed", "signed", "peexe",
    )})
    fact("reputation", "Threat intelligence", {"status": status, "stats": categories, "tags": tags},
         f"Stored VirusTotal hash lookup: {status}."
         + (" " + ", ".join(f"{name}: {value}" for name, value in categories.items()) + "." if categories else "")
         + (" Provider-inferred tags: " + ", ".join(tags) + "." if tags else ""),
         "review")

    analysis_ids = [analysis.id] + ([ext.id] if verified else [])
    records = db.execute(select(IOC.ioc_type, IOC.value).where(
        IOC.analysis_id.in_(analysis_ids), IOC.ioc_type.in_(IOC_TYPES),
    ).order_by(IOC.ioc_type, IOC.value).limit(257)).all()
    totals, previews = {}, set()
    for kind, value in set(records[:256]):
        totals[kind] = totals.get(kind, 0) + 1
        if safe := reserve_indicator(kind, value):
            previews.add(safe)
    fact("iocs", "Indicators of compromise", totals,
         ("Bounded persisted IOC counts: " + ", ".join(f"{key}: {totals[key]}" for key in sorted(totals))
          if totals else "No persisted IOCs were available in the selected evidence.")
         + (". Sampled at 256 records" if len(records) > 256 else "") + ".", "monitor", "review")
    count = match_count(db, analysis_ids, sample.id)
    if count:
        fact("shared_iocs", "Indicators of compromise", count,
             f"Other samples with exact shared indicators: {count}. Shared indicators are investigation leads.", "monitor")
    if not facts.get("mitre"):
        fact("mitre_limit", "MITRE ATT&CK", "unavailable",
             "No evidence-supported technique mappings were available in the selected snapshot.", "review")
    fact("limitations", "Analysis limitations", True,
         "Raw artifacts, filenames, credentials and non-demonstration indicator values are excluded. "
         "Incomplete evidence cannot establish that a sample is safe.", "preserve", "review")
    return {
        "analysis_timestamp": (analysis.completed_at or analysis.created_at).isoformat(),
        "facts": facts, "hashes": fingerprints, "indicator_examples": sorted(previews)[:24],
    }


def outbound_evidence(snapshot: dict) -> dict:
    return {"facts": [
        {"id": key, "value": item["value"], "allowed_actions": item["actions"]}
        for key, item in sorted(snapshot["facts"].items())
    ]}


def build_document(snapshot: dict, now: str, config: dict | None = None, selection: AISelection | None = None) -> dict:
    facts = snapshot["facts"]
    if selection:
        highlights = selection.highlights
        recommendations = [(rec.action, rec.evidence_ref) for rec in selection.recommendations]
        if len(set(highlights)) != len(highlights) or any(ref not in facts for ref in highlights):
            raise ValueError("Unknown or repeated highlight.")
        if len(set(recommendations)) != len(recommendations) or any(
            ref not in facts or action not in facts[ref]["actions"] for action, ref in recommendations
        ):
            raise ValueError("Unsupported recommendation.")
    else:
        highlights = [key for key in ("static_risk", "verified_dynamic", "dynamic_limit", "reputation") if key in facts]
        recommendations = [("preserve", "sample"), ("review", "static_risk")]
        if facts["iocs"]["value"]:
            recommendations.append(("monitor", "iocs"))

    grouped = {title: [] for title in SECTIONS}
    for ref, item in facts.items():
        grouped[item["section"]].append((item["line"], ref))
    grouped["Executive summary"] = [(facts[ref]["line"], ref) for ref in highlights]
    grouped["Sample overview"] += [(f"{key.upper()}: {value}", "sample") for key, value in snapshot["hashes"].items()]
    if snapshot["indicator_examples"]:
        grouped["Indicators of compromise"].append(
            ("Reserved demonstration indicators: " + ", ".join(snapshot["indicator_examples"]), "iocs")
        )
    grouped["Mitigation and recommendations"] = [(ACTIONS[action], ref) for action, ref in recommendations]
    return ReportDocument(
        schema_version=VERSION, source="ai_assisted" if selection else "deterministic",
        provider=config["provider"] if config and selection else None,
        model=config["model"] if config and selection else None,
        generated_at=now, analysis_timestamp=snapshot["analysis_timestamp"],
        sections=[ReportSection(
            title=title, lines=[f"[{ref}] {line}" for line, ref in entries] or ["No additional evidence was available."],
            evidence_refs=list(dict.fromkeys(ref for _, ref in entries)),
        ) for title, entries in grouped.items()],
    ).model_dump()
