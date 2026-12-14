"""In-memory sample vault, static analysis and imported sandbox evidence."""

import base64
import binascii
import gzip
import json
import math
import mimetypes
import re
import secrets
import time
import uuid
from collections import Counter
from pathlib import Path

from fastapi import HTTPException, Request, Response

from .analysis import hashes, ioc, local_report, scan
from .cases import record
from .core import api, auth, body, cert, demo, now

profiles = demo["profiles"]
vault = {s["id"]: s for s in demo["samples"]}
buffers = {k: base64.b64decode(v) for k, v in demo["seedBytes"].items()}
raw_reports = {}
upload_chunks = {}
base = "/api/sandbox/samples"


def find(id):
    if id not in vault:
        raise HTTPException(404, "Sample not found")
    return vault[id]


def lookup(rows, id):
    for r in rows:
        if not id or r["id"] == id:
            return r
    raise HTTPException(404, "Run or report not found")


def identify(name, raw):
    ext = Path(name).suffix.lower()
    for prefix, kind, mime in [
        (b"MZ", "Windows PE Executable", "application/x-msdownload"),
        (b"\x7fELF", "Linux ELF Binary", "application/x-elf"),
        (b"%PDF", "PDF Document", "application/pdf"),
        (b"PK\x03\x04", "ZIP Archive", "application/zip"),
        (b"\x89PNG", "PNG Image", "image/png"),
        (b"\xff\xd8\xff", "JPEG Image", "image/jpeg"),
        (b"GIF8", "GIF Image", "image/gif"),
        (b"\x1f\x8b", "GZIP Archive", "application/gzip"),
        (b"\xd0\xcf\x11\xe0", "Office Compound Document", "application/x-ole-storage"),
    ]:
        if raw.startswith(prefix):
            return kind, mime
    text = raw[:1024].decode("utf-8-sig", "replace")
    if ext == ".ps1" or re.search(
        r"(?im)^\s*(?:#![^\r\n]*\bpwsh\b|(?:powershell|pwsh)(?:\.exe)?\s+-[a-z]|invoke-expression\s+[$('\"@]|\$\w+\s*=\s*\[convert\]::frombase64string\s*\()",
        text,
    ):
        return "PowerShell Script", "text/x-powershell"
    if ext in (".html", ".htm") or re.search(
        r"<!doctype html|<html\b|<form\b", text, re.I
    ):
        return "HTML Document / Web Lure", "text/html"
    if ext in (".js", ".py", ".sh", ".cmd", ".bat", ".vbs", ".hta"):
        return "Executable Script", "text/plain"
    if "\x00" not in text and "\ufffd" not in text:
        return "Plaintext / Structured Document", mimetypes.guess_type(name)[
            0
        ] or "text/plain"
    return "Generic Binary / Text", "application/octet-stream"


def make_sample(u, name, raw):
    kind, mime = identify(name, raw)
    n = len(raw)
    entropy = round(
        -sum((count / n) * math.log2(count / n) for count in Counter(raw).values()), 2
    )
    ext = Path(name).suffix.lower()
    mismatch = (
        kind.startswith("Windows PE") and ext not in (".exe", ".dll", ".sys", ".scr")
    ) or (kind.startswith("PDF") and ext != ".pdf")
    return dict(
        id="smp_" + secrets.token_hex(8),
        filename=name,
        **hashes(raw),
        sizeBytes=n,
        mimeType=mime,
        magicType=kind,
        magicBytes=raw[:16].hex(),
        architecture=None,
        extension=ext or "none",
        extensionMismatch=mismatch,
        doubleExtension=bool(
            re.search(r"\.(pdf|docx?|xlsx?|txt|png|jpg)\.\w+$", name, re.I)
        ),
        entropy=entropy,
        isSeeded=False,
        uploadedAt=now(),
        uploadedBy=u["name"],
        runsCount=0,
        attachedReportsCount=0,
        latestRun=None,
        attachedReports=[],
        runs=[],
    )


def answer(run, q):
    if not isinstance(q, str) or not q.strip():
        raise HTTPException(400, "Question is required")
    words = set(re.findall(r"\w{4,}", q.lower()))
    matches = [
        e
        for e in run["evidenceLedger"]
        if words.intersection(re.findall(r"\w+", str(e).lower()))
    ]
    if "hash" in q.lower() or "sha256" in q.lower():
        text = run["hashes"]["sha256"]
    elif matches:
        text = " ".join(e["detail"] for e in matches[:3])
    else:
        text = "No direct evidence for this question. " + run["executiveSummary"]
    return dict(
        question=q,
        answer=text,
        assessment="NOT_OBSERVED" if not matches else "SUSPECTED",
        evidenceIds=[e["id"] for e in matches[:3]],
    )


async def run_sample(s, d, u):
    profile = d.get("profile") or "windows-10-x64"
    if profile not in [x["id"] for x in profiles]:
        raise HTTPException(422, "Unknown profile")
    report = (
        lookup(s["attachedReports"], d["attachedReportId"])
        if d.get("attachedReportId")
        else None
    )
    start = time.perf_counter()
    timestamp = now()
    raw = buffers.get(s["id"])
    if raw is None:
        raise HTTPException(409, "Sample data is unavailable. Upload the file again.")
    text = raw[:200000].decode(errors="replace")
    risk, _, flags, hits, links, _ = scan(text, raw)
    if s["extensionMismatch"] or s["doubleExtension"]:
        flags.append("File extension discrepancy")
        risk = max(55, risk)
    imported = report if report and not report["hashMismatch"] and report["format"] != "unread" else None
    if imported and imported["signatures"]:
        flags.append("Imported report contains signatures")
        risk = max(50, risk)
    # Sandbox reports have a three-state contract distinct from general detection.
    if risk >= 70 or any(h["verdict"] == "malicious" for h in hits):
        verdict = "DANGEROUS"
    elif risk >= 35 or hits:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"
    family = (
        hits[0]["rule"]
        if hits
        else ("Review recommended" if verdict != "SAFE" else "Benign Artifact")
    )
    severity = (
        "CRITICAL"
        if risk >= 85
        else "HIGH"
        if verdict == "DANGEROUS"
        else "MEDIUM"
        if verdict == "SUSPICIOUS"
        else "LOW"
    )
    confidence = risk or 20
    summary = (
        ", ".join(flags) or "No local threat indicators matched"
    ) + ". Static triage only. The file was not executed and safety is unconfirmed."
    if report and report["hashMismatch"]:
        summary += " Report excluded due to a SHA-256 mismatch."
    elif report and not imported:
        summary += " Report excluded because its format has not been mapped."
    evidence = []

    def add(category, title, detail):
        key = f"ev_{len(evidence) + 1:04}"
        evidence.append(
            dict(
                id=key,
                tool="Python static analysis",
                category=category,
                title=title,
                detail=detail,
                severity="INFO" if category == "STATIC" else severity,
                rawSnippet=detail[:500],
            )
        )
        return key

    static = add(
        "STATIC",
        "File type and hashes",
        f"{s['magicType']}, SHA256 {s['sha256']}, entropy {s['entropy']}",
    )
    for hit in hits:
        add("YARA", hit["rule"], hit["description"])
    processes = []
    signatures = []
    files = []
    if imported:
        key = add("EXTERNAL_REPORT", "Imported report", imported["filename"])
        processes = [
            dict(
                pid=p["pid"],
                ppid=p["ppid"],
                image=p["name"],
                commandLine=p["commandLine"],
                integrity="unknown",
                outcome="Reported",
                suspicious=False,
                evidenceId=key,
            )
            for p in imported["processes"]
        ]
        signatures = [
            dict(
                name=x["name"],
                description=x["description"],
                severity=2,
                techniqueIds=[],
                marks=[],
                evidenceId=key,
            )
            for x in imported["signatures"]
        ]
        files = [
            dict(
                action="Dropped",
                path=x,
                details="Imported report",
                suspicious=False,
                evidenceId=key,
            )
            for x in imported["droppedFiles"]
        ]
    strings = re.findall(r"[\x20-\x7e]{5,200}", text)
    ips = list(dict.fromkeys(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))[:50]
    hosts = imported["networkHosts"] if imported else []
    network = []
    for value in dict.fromkeys(links + ips + hosts):
        score, v, *_ = scan(value)
        key = add("NETWORK", "Network indicator", value)
        network.append(
            dict(
                indicator=value,
                kind="URL" if value in links else "IP" if value in ips else "DOMAIN",
                protocol=value.split(":")[0] if value in links else "unknown",
                verdict={
                    "DANGEROUS": "malicious",
                    "SUSPICIOUS": "suspicious",
                    "SAFE": "clean",
                }.get(v, "inconclusive"),
                confidence=score,
                note="Local lookup only",
                evidenceId=key,
            )
        )
    digests = {k: s[k] for k in ("sha256", "sha512", "sha1", "md5")}
    checks = [
        dict(
            algorithm=k.upper(),
            hash=h,
            verdict="malicious" if h in ioc else "inconclusive",
            confidence=99 if h in ioc else 0,
            note="Matched" if h in ioc else "No local match",
            source="Local feed",
        )
        for k, h in digests.items()
        if k != "sha512"
    ]
    findings = [
        dict(
            text=e["detail"],
            evidenceIds=[e["id"]],
            basis="Static" if e["category"] != "EXTERNAL_REPORT" else "Dynamic",
            techniqueIds=[],
        )
        for e in evidence
    ]
    duration = max(1, round(1000 * (time.perf_counter() - start)))
    actor = dict(
        agentKey="static",
        agentName="Static analyst",
        confidence=confidence,
        summary=summary,
    )
    event = dict(
        **actor,
        id="disc_static",
        round="Opening",
        kind="message",
        roleLabel="static",
        claims=findings,
        fullReport="\n".join(e["detail"] for e in evidence),
        timestamp=timestamp[11:16],
        status="ok",
    )
    attached = (
        dict(
            reportId=report["id"],
            **{
                k: report[k]
                for k in (
                    "filename",
                    "format",
                    "taskId",
                    "hashMismatch",
                    "targetSha256",
                    "signatureCount",
                )
            },
        )
        if report
        else None
    )
    obj_id = "file--" + str(uuid.uuid4())
    bundle = dict(
        type="bundle",
        id="bundle--" + str(uuid.uuid4()),
        objects=[
            dict(
                type="file",
                spec_version="2.1",
                id=obj_id,
                name=s["filename"],
                hashes={"SHA-256": s["sha256"]},
            )
        ],
    )
    r = dict(
        id="run_" + secrets.token_hex(8),
        sampleId=s["id"],
        profile=profile,
        staticProvider="Python + YARA",
        sandboxProvider="Imported report" if imported else "Static only",
        status="COMPLETED",
        startedAt=timestamp,
        completedAt=now(),
        durationMs=duration,
        verdict=verdict,
        riskScore=risk,
        confidence=confidence,
        severity=severity,
        family=family,
        familyDescription=summary,
        tactics=[],
        executiveSummary=summary,
        keyFindings=findings,
        recommendations=[
            dict(
                category="other",
                action="Verify file provenance",
                rationale="Local analysis cannot establish safety.",
                priority="P1" if risk >= 50 else "P2",
            )
        ],
        pipelineStages=[
            dict(
                key="analysis",
                label="Static analysis",
                kind="analysis",
                ran=True,
                reason="",
                agents=["Static analyst"],
                durationMs=duration,
            )
        ],
        hashes=digests,
        entropy=dict(
            value=s["entropy"], classification="High" if s["entropy"] > 7 else "Normal"
        ),
        magicBytes=s["magicBytes"],
        architecture=s["architecture"],
        packerHint=None,
        staticImports=[],
        staticSections=[],
        staticExports=[],
        embeddedResources=[],
        apiCapabilities={},
        decodedConfig=[],
        callMap=dict(imageBase=None, roots=[], functions=[]),
        yaraMatches=hits,
        hashLookups=checks,
        extractedStrings=dict(
            urls=links,
            ips=ips,
            domains=hosts,
            commands=[],
            pathsAndRegistry=[],
            printableSample=strings[:60],
            totalExtracted=len(strings),
        ),
        hexPreview=[
            f"{i:08x}  " + raw[i : i + 16].hex(" ")
            for i in range(0, min(len(raw), 256), 16)
        ],
        processes=processes,
        fileOperations=files,
        registryOperations=[],
        sandboxSignatures=signatures,
        networkIndicators=network,
        mitreTechniques=[],
        generatedRules=[],
        stixBundle=bundle,
        evidenceLedger=evidence,
        qaResults=[],
        agentRoster=[
            dict(
                key="static",
                name="Static analyst",
                role="static",
                messageCount=1,
                toolCount=1,
                status="done",
            )
        ],
        discussionEvents=[event],
        debate=dict(
            outcome=summary,
            consensusVerdict=verdict,
            rounds=[],
            agentReports=[dict(**actor, evidenceIds=[static])],
        ),
        attachedReportSummary=attached,
    )
    questions = d.get("questions") or str(d.get("questionsText", "")).splitlines()
    if not isinstance(questions, list):
        raise HTTPException(400, "Expected a question list")
    r["qaResults"] = [answer(r, q) for q in questions[:20] if q]
    # Keep the case report aligned with the final sandbox verdict, including
    # imported evidence. A second generic scan omitted those findings.
    result = dict(
        verdict=verdict, score=risk / 10, confidence=confidence,
        reports=[local_report(verdict, confidence, summary, hits, flags)],
    )
    await record(u, s["filename"], "FILE", [result], context=summary, channel="Sandbox")
    s["runs"].insert(0, r)
    s.update(
        runsCount=len(s["runs"]),
        latestRun=dict(
            yaraCount=len(hits),
            mitreCount=0,
            **{
                k: r[k]
                for k in (
                    "id",
                    "profile",
                    "verdict",
                    "riskScore",
                    "severity",
                    "family",
                    "completedAt",
                )
            },
        ),
    )
    return r


@api.get("/api/sandbox/profiles")
async def profile_list(req: Request):
    auth(req)
    return dict(profiles=profiles)


@api.get(base)
async def listing(req: Request):
    auth(req)
    return dict(
        profiles=profiles,
        samples=[
            {k: v for k, v in s.items() if k not in ("runs", "attachedReports")}
            for s in sorted(vault.values(), key=lambda x: x["uploadedAt"], reverse=True)
        ],
    )


@api.post(base)
async def upload(req: Request, response: Response):
    u = auth(req)
    d = await body(req)
    raw = d.get("_bytes")
    if not raw:
        raise HTTPException(400, "File required")
    if len(raw) > 15 * 1024**2:
        raise HTTPException(413, "Maximum sample size is 15 MB")
    digest = hashes(raw)["sha256"]
    s = next((x for x in vault.values() if x["sha256"] == digest), None)
    duplicate = s is not None
    if not duplicate:
        s = make_sample(u, d["_filename"], raw)
        vault[s["id"]] = s
        buffers[s["id"]] = raw
        response.status_code = 201
    if not s["runs"] and str(d.get("autoAnalyze", "true")).lower() != "false":
        try:
            await run_sample(s, d, u)
        except HTTPException:
            if not duplicate:
                del vault[s["id"]], buffers[s["id"]]
            raise
    return dict(deduplicated=duplicate, sample=s, latestRun=next(iter(s["runs"]), None))


@api.post(base + "/upload-chunk")
async def upload_chunk(req: Request, response: Response):
    u = auth(req)
    raw_body = await req.body()
    if len(raw_body) > 3 * 1024**2:
        raise HTTPException(413, "Upload chunk exceeds 3 MB")
    try:
        d = json.loads(raw_body or b"{}")
    except (ValueError, RecursionError):
        raise HTTPException(400, "Invalid upload chunk payload")
    if not isinstance(d, dict):
        raise HTTPException(400, "Invalid upload chunk payload")

    upload_id = d.get("uploadId")
    filename = d.get("filename")
    chunk_index = d.get("chunkIndex")
    total_chunks = d.get("totalChunks")
    data_base64 = d.get("dataBase64")
    if (
        not isinstance(upload_id, str)
        or not upload_id
        or not isinstance(filename, str)
        or not filename
        or not isinstance(chunk_index, int)
        or not isinstance(total_chunks, int)
        or total_chunks < 1
        or total_chunks > 256
        or chunk_index < 0
        or chunk_index >= total_chunks
        or not isinstance(data_base64, str)
    ):
        raise HTTPException(400, "Invalid upload chunk payload")

    try:
        chunk = base64.b64decode(data_base64, validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(400, "Invalid upload chunk encoding")

    entry = upload_chunks.get(upload_id)
    if entry is None:
        entry = {
            "filename": filename,
            "profile": d.get("profile") or "windows-10-x64",
            "autoAnalyze": d.get("autoAnalyze", True),
            "totalChunks": total_chunks,
            "parts": [None] * total_chunks,
        }
        upload_chunks[upload_id] = entry
    elif (
        entry["filename"] != filename
        or entry["totalChunks"] != total_chunks
    ):
        raise HTTPException(400, "Upload session mismatch")

    entry["parts"][chunk_index] = chunk
    if any(part is None for part in entry["parts"]):
        return dict(status="chunk_received", chunkIndex=chunk_index)

    raw = b"".join(part for part in entry["parts"])
    upload_chunks.pop(upload_id, None)
    if len(raw) > 15 * 1024**2:
        raise HTTPException(413, "Maximum sample size is 15 MB")

    digest = hashes(raw)["sha256"]
    s = next((x for x in vault.values() if x["sha256"] == digest), None)
    duplicate = s is not None
    if not duplicate:
        s = make_sample(u, filename, raw)
        vault[s["id"]] = s
        buffers[s["id"]] = raw
        response.status_code = 201
    d = {
        "profile": entry["profile"],
        "autoAnalyze": str(entry["autoAnalyze"]).lower(),
    }
    if not s["runs"] and str(d["autoAnalyze"]).lower() != "false":
        try:
            await run_sample(s, d, u)
        except HTTPException:
            if not duplicate:
                del vault[s["id"]], buffers[s["id"]]
            raise
    return dict(deduplicated=duplicate, sample=s, latestRun=next(iter(s["runs"]), None))


@api.get(base + "/{id}")
async def detail(req: Request, id: str):
    auth(req)
    return find(id)


@api.delete(base + "/{id}")
async def delete(req: Request, id: str):
    auth(req)
    for report in find(id)["attachedReports"]:
        raw_reports.pop(report["id"], None)
    del vault[id], buffers[id]
    return dict(deleted=True, id=id)


@api.post(base + "/{id}/analyze")
async def run(req: Request, id: str):
    u = auth(req)
    payload = await body(req)
    s = find(id)
    return dict(run=await run_sample(s, payload, u), sample=s)


@api.post(base + "/{id}/ask")
async def ask(req: Request, id: str):
    auth(req)
    d = await body(req)
    return answer(lookup(find(id)["runs"], d.get("runId")), d.get("question"))


@api.get(base + "/{id}/export")
async def export(req: Request, id: str, runId: str = "", format: str = "json"):
    auth(req)
    s = find(id)
    r = lookup(s["runs"], runId)
    if format in ("md", "markdown"):
        text = (
            f"# {s['filename']}\n\n{r['verdict']} ({r['riskScore']}/100)\n\n{r['executiveSummary']}\n\n"
            + "\n".join("- " + e["detail"] for e in r["evidenceLedger"])
        )
        return Response(
            text,
            media_type="text/markdown",
            headers={"Content-Disposition": 'attachment; filename="report.md"'},
        )
    return r


def values(obj, path):
    if not isinstance(path, str) or not path or len(path) > 256:
        return []
    parts = (
        path.removeprefix("$").strip(".").replace("[", ".").replace("]", "").split(".")
    )
    items = [obj]
    for part in parts:
        if not part:
            continue
        out = []
        for item in items:
            if isinstance(item, list):
                if part == "*":
                    out.extend(item)
                elif part.isdigit() and int(part) < len(item):
                    out.append(item[int(part)])
            elif isinstance(item, dict) and part in item:
                out.append(item[part])
        items = out
    return [v for x in items for v in (x if isinstance(x, list) else [x])]


@api.post("/api/sandbox/rest-mapping/preview")
async def preview(req: Request):
    auth(req)
    d = await body(req)
    obj = d.get("sample")
    mapping = d.get("mapping")
    if not isinstance(obj, (dict, list)) or not isinstance(mapping, dict):
        raise HTTPException(400, "Invalid sample or mapping")
    channels = {}
    for name in "processes signatures dropped_files hosts domains dns http tcp udp registry calls places channels".split():
        path = mapping.get(name, "")
        invalid = bool(path) and not str(path).startswith("$")
        found = [] if invalid else values(obj, path)
        n = sum(v not in (None, "") for v in found)
        channels[name] = dict(
            matched=len(found),
            kept=min(200, n),
            dropped=len(found) - min(200, n),
            truncated=n > 200,
        )
        if invalid:
            channels[name]["error"] = "JSONPath must start with $"
    return dict(
        channels=channels,
        target_sha256=next(iter(values(obj, mapping.get("target_sha256"))), None),
    )


def parse_report(r, s, obj, mapping):
    def read(key, *paths):
        for p in [mapping.get(key), *paths]:
            found = values(obj, p)
            if found:
                return found[:200]
        return []

    def field(x, *keys):
        if not isinstance(x, dict):
            return str(x)[:500]
        return next((str(x[k])[:500] for k in keys if x.get(k) != None), "")

    def number(x):
        return int(x) if x.isdecimal() and len(x) < 12 else 0

    sha = str(
        next(iter(read("sha256", "target.file.sha256", "sha256", "target_sha256")), "")
    ).lower()
    sigs = [
        dict(
            name=field(x, "name", "title", "rule"),
            description=field(x, "description", "detail"),
            severity=field(x, "severity") or "medium",
        )
        for x in read("signatures", "signatures")
    ]
    processes = [
        dict(
            pid=number(field(x, "pid", "process_id")),
            ppid=number(field(x, "ppid", "parent_id")),
            name=field(x, "name", "process_name", "image"),
            commandLine=field(x, "command_line", "commandLine"),
        )
        for x in read("processes", "behavior.processes", "processes")
    ]
    hosts = [
        field(x, "ip", "host", "domain")
        for x in read("network", "network.hosts", "hosts")
    ]
    r.update(
        targetSha256=sha or None,
        hashMismatch=bool(sha and sha != s["sha256"]),
        signatureCount=len(sigs),
        signatures=sigs,
        processes=processes,
        networkHosts=[h for h in hosts if h],
        droppedFiles=[
            field(x, "path", "name")
            for x in read("dropped", "dropped", "dropped_files")
        ],
    )
    if r["hashMismatch"]:
        r["warning"] = "Report SHA-256 does not match this sample."
    else:
        r.pop("warning", None)
    return r


@api.post(base + "/{id}/reports", status_code=201)
async def attach(req: Request, id: str):
    u = auth(req)
    s = find(id)
    d = await body(req)
    raw = d.get("_bytes")
    if raw is not None and len(raw) > 2 * 1024**2:
        raise HTTPException(413, "Maximum report size is 2 MB")
    try:
        if raw is not None and raw.startswith(b"\x1f\x8b"):
            try:
                raw = gzip.decompress(raw)
            except (gzip.BadGzipFile, EOFError, OSError):
                raise HTTPException(400, "Invalid gzip sandbox report")
            if len(raw) > 2 * 1024**2:
                raise HTTPException(413, "Decompressed report exceeds 2 MB")
        obj = json.loads(raw) if raw is not None else d.get("report", d)
    except (ValueError, RecursionError):
        raise HTTPException(400, "Invalid JSON report")
    if not isinstance(obj, dict):
        raise HTTPException(400, "Expected a report object")
    fmt = (
        "cape"
        if "CAPE" in obj
        else "cuckoo"
        if "behavior" in obj
        else "anyrun"
        if "analysis" in obj
        else "generic-sandbox"
    )
    r = dict(
        id=secrets.token_hex(10),
        sampleId=id,
        filename=str(d.get("_filename") or d.get("filename") or "report.json"),
        format=fmt,
        taskId=str(
            next(iter(values(obj, "info.id")), obj.get("task_id", obj.get("id", "")))
        ),
        uploadedAt=now(),
        uploadedBy=u["name"],
        proposal=None,
    )
    parse_report(r, s, obj, {})
    if fmt == "generic-sandbox" and not any(
        [r["signatures"], r["processes"], r["networkHosts"], r["droppedFiles"]]
    ):
        r.update(
            format="unread",
            proposal=dict(
                v=1,
                fields={
                    k: dict(value=k, evidence=[k], confidence="low")
                    for k in list(obj)[:10]
                },
                declaration=dict(name="custom", mapping={k: k for k in list(obj)[:10]}),
            ),
        )
    raw_reports[r["id"]] = obj
    s["attachedReports"].insert(0, r)
    s["attachedReportsCount"] = len(s["attachedReports"])
    return r


@api.post(base + "/{id}/reports/{rid}/accept-format")
async def accept(req: Request, id: str, rid: str):
    cert(req)
    s = find(id)
    r = lookup(s["attachedReports"], rid)
    decl = (await body(req)).get("declaration")
    if (
        not isinstance(decl, dict)
        or not decl.get("name")
        or not isinstance(decl.get("mapping"), dict)
    ):
        raise HTTPException(400, "Expected a named mapping")
    parse_report(r, s, raw_reports[rid], decl["mapping"])
    r.update(format="generic-sandbox", proposal=None)
    return r
