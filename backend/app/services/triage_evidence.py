"""Normalize allowlisted fields from a Triage task report."""

import ipaddress
import re
from datetime import datetime
from urllib.parse import urlsplit

from backend.app.services.providers import ProviderError


def obj(value):
    return value if isinstance(value, dict) else {}


def rows(value):
    return [item for item in value[:128] if isinstance(item, dict)] if isinstance(value, list) else []


def label(value):
    if isinstance(value, str):
        return "".join(char for char in value[:240] if char.isprintable()).strip() or None
    return None


def strings(value):
    return sorted({item for field in value[:128] if (item := label(field))}) if isinstance(value, list) else []


def integer(value):
    return value if type(value) is int and 0 <= value < 2**53 else None


def domain(value):
    return value.lower().rstrip(".") if re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.?", value or "") else None


def ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.isoformat() if parsed.utcoffset() is not None else None
    except (TypeError, ValueError):
        return None


def destination(value):
    if not value:
        return None
    if address := ip(value):
        return address
    try:
        return ip(urlsplit("//" + value).hostname)
    except ValueError:
        return None


def normalize_report(sample_id: str, sha256: str, summary: dict, task_id: str | None, report: dict) -> dict:
    sample = obj(report.get("sample"))
    task = obj(report.get("task"))
    if (sample.get("id") not in (None, sample_id)
            or sample.get("sha256") not in (None, sha256)
            or task.get("id") not in (None, task_id, f"{sample_id}-{task_id}")):
        raise ProviderError("Triage report identity did not match.", code="identity_mismatch")
    processes = [
        {"procid": integer(row.get("procid")), "pid": integer(row.get("pid")),
         "ppid": integer(row.get("ppid")), "image": label(row.get("image")),
         "started": integer(row.get("started")), "original": row.get("orig") is True}
        for row in rows(report.get("processes"))
    ]
    files = [
        {"path": label(row.get("path")), "name": label(row.get("name")),
         "procid": integer(row.get("procid")), "at": integer(row.get("at"))}
        for row in rows(report.get("dumped")) if label(row.get("path")) or label(row.get("name"))
    ]
    network = obj(report.get("network"))
    flows = [
        {"destination": destination(label(row.get("dst"))), "domain": domain(label(row.get("domain"))),
         "protocol": label(row.get("proto")), "procid": integer(row.get("procid"))}
        for row in rows(network.get("flows")) if label(row.get("dst")) or label(row.get("domain"))
    ]
    dns = []
    for row in rows(network.get("requests")):
        request, response = obj(row.get("dns_request")), obj(row.get("dns_response"))
        if not request and not response:
            continue
        names = {domain(name) for name in strings(request.get("domains"))}
        names.update(domain(label(question.get("name"))) for question in rows(request.get("questions")))
        addresses = {ip(value) for value in strings(response.get("ip"))}
        addresses.update(ip(label(answer.get("value"))) for answer in rows(response.get("answers")))
        dns.append({"domains": sorted(names - {None})[:16], "ips": sorted(addresses - {None})[:16]})

    analysis = obj(report.get("analysis"))
    signatures = rows(report.get("signatures"))
    techniques = set(strings(analysis.get("ttp")))
    for row in signatures:
        techniques.update(strings(row.get("ttp")))
    verified = bool(
        task_id and sample.get("sha256") == sha256
        and task.get("id") in (task_id, f"{sample_id}-{task_id}")
        and any(row["original"] and row["pid"] is not None for row in processes)
        and not report.get("errors")
    )
    origins = {p["procid"] for p in processes if p["original"] and p["procid"] is not None}
    file_match = any(row["procid"] in origins for row in files)
    flow_match = any(row["procid"] in origins for row in flows if row["destination"] or row["domain"])
    correlations = []
    if verified and (file_match or flow_match):
        behavior = ("process_file_network_activity" if file_match and flow_match
                    else "process_file_activity" if file_match else "process_network_activity")
        correlations.append({"behavior": behavior, "confidence": 1.0,
                             "description": "Provider observations share the original process identifier."})

    return {
        "execution_mode": "external", "execution_type": "provider_report",
        "evidence_verified": verified, "sample_executed": True if verified else None,
        "coverage": "partial" if not verified or not isinstance(report.get("network"), dict) else "task_report",
        "provenance": {"provider": "triage", "sample_id": sample_id, "task_id": task_id,
                       "report_url": f"https://tria.ge/{sample_id}/{task_id}" if task_id else None,
                       "sha256": sha256, "schema_version": label(report.get("version")),
                       "created": timestamp(summary.get("created")),
                       "completed": timestamp(summary.get("completed"))},
        "processes": processes, "files": files, "network": flows, "dns": dns,
        "registry": None,
        "classifications": {"source": "provider_inference", "tags": strings(analysis.get("tags")),
                            "signatures": sorted({name for row in signatures if (name := label(row.get("name")))}),
                            "mitre_attack": sorted(t for t in techniques if re.fullmatch(r"T\d{4}(?:\.\d{3})?", t))},
        "correlations": correlations,
        "iocs": {
            "domains": sorted(({row["domain"] for row in flows} | {d for row in dns for d in row["domains"]}) - {None}),
            "ips": sorted(({row["destination"] for row in flows} | {a for row in dns for a in row["ips"]}) - {None}),
        },
    }
