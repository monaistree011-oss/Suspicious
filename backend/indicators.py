import base64
import os
import re
from collections import Counter
from ipaddress import ip_address
from urllib.parse import quote, urlsplit

import httpx
from fastapi import HTTPException, Request

from .analysis import host, ioc, ioc_key, refang, scan
from .core import api, body, cert, notify, now

kinds = (
    "url",
    "ip",
    "domain",
    "hash_md5",
    "hash_sha1",
    "hash_sha256",
    "filename",
    "email",
)


# Same local brand list as the original IOC report form. A match calls for
# review before reporting and never overrides a risk signal.
BRAND_DOMAINS = set(
    [
        "paypal.com",
        "paypal.me",
        "microsoft.com",
        "office.com",
        "office365.com",
        "live.com",
        "outlook.com",
        "microsoftonline.com",
        "apple.com",
        "icloud.com",
        "google.com",
        "gmail.com",
        "googleapis.com",
        "amazon.com",
        "docusign.com",
        "docusign.net",
        "dropbox.com",
        "adobe.com",
        "chase.com",
        "wellsfargo.com",
        "bankofamerica.com",
        "netflix.com",
        "github.com",
        "githubusercontent.com",
        "linkedin.com",
        "okta.com",
        "stripe.com",
        "coinbase.com",
        "meridian.example",
    ]
)


def restore(value):
    value = re.sub(r"\[dot\]|\(\.\)", ".", value.strip(), flags=re.IGNORECASE)
    return refang(re.sub(r"\[(?:at|@)\]", "@", value, flags=re.IGNORECASE))


def domain(value):
    value = value.removesuffix(".")
    try:
        value = value.encode("idna").decode().lower()
    except UnicodeError:
        raise ValueError
    if len(value) > 253 or not re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})",
        value,
    ):
        raise ValueError
    return value


def normalize(kind, value):
    if re.search(r"[\x00-\x1f\x7f]", value):
        raise ValueError
    if kind == "filename":
        if "/" in value or "\\" in value or value in (".", ".."):
            raise ValueError
        return value
    if re.search(r"\s", value):
        raise ValueError
    if kind == "ip":
        return str(ip_address(value))
    if kind == "domain":
        return domain(value)
    if kind == "email":
        local, sep, name = value.partition("@")
        if not sep or not re.fullmatch(r"[^@/\\:]+", local):
            raise ValueError
        return local + "@" + domain(name)
    if kind == "url":
        if "://" not in value:
            value = "https://" + value
        url = urlsplit(value)
        if (
            url.scheme not in ("http", "https")
            or not url.hostname
            or "\\" in url.netloc
        ):
            raise ValueError
        try:
            address = ip_address(url.hostname)
            name = f"[{address}]" if address.version == 6 else str(address)
        except ValueError:
            name = domain(url.hostname)
        port = f":{url.port}" if url.port is not None else ""
        userinfo = url.netloc.rpartition("@")[0] + "@" if "@" in url.netloc else ""
        return url._replace(netloc=userinfo + name + port).geturl()
    size = {"hash_md5": 32, "hash_sha1": 40, "hash_sha256": 64}[kind]
    if len(value) != size or not re.fullmatch("[a-fA-F0-9]+", value):
        raise ValueError
    return value.lower()


def parse(d, block=False):
    if not isinstance(d, dict):
        raise HTTPException(400, "Invalid indicator")
    raw = d.get("iocValue") or d.get("value")
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 2048:
        raise HTTPException(400, "Provide an indicator of 1 to 2048 characters.")
    val = restore(raw)
    kind = d.get("iocType") or d.get("kind")
    if block and not kind:
        kind = ioc.get(ioc_key(val), {}).get(
            "iocType", "url" if "://" in val else "domain"
        )
    if not val or len(val) > 2048 or kind not in kinds:
        raise HTTPException(400, "Invalid indicator type or value")
    try:
        val = normalize(kind, val)
        if len(val) > 2048:
            raise ValueError
    except ValueError as exc:
        label = {
            "ip": "IPv4 or IPv6 address",
            "url": "HTTP or HTTPS URL",
            "domain": "domain without a scheme or path",
            "hash_md5": "32-character MD5 hash",
            "hash_sha1": "40-character SHA-1 hash",
            "hash_sha256": "64-character SHA-256 hash",
        }.get(kind, kind)
        raise HTTPException(400, f"Enter a valid {label}.") from exc
    return kind, val


def check(d):
    kind, val = parse(d)
    name = host(val) if kind == "url" else val if kind in ("domain", "ip") else None
    item = ioc.get(ioc_key(val))
    matched_by = "exact"
    if not item and kind == "url":
        item = ioc.get(name)
        matched_by = "host"
    risk, v, signals, *_ = scan(val)
    return dict(
        found=bool(item),
        blocked=bool(item and item["blocked"]),
        ioc=item,
        matchedBy=matched_by if item else None,
        confidence=item["confidence"] if item else risk,
        assessment=dict(
            normalizedDomain=name,
            officialBrand=bool(
                name and any(name == b or name.endswith("." + b) for b in BRAND_DOMAINS)
            ),
            verdict={
                "DANGEROUS": "malicious",
                "SUSPICIOUS": "suspicious",
                "SAFE": "clean",
            }.get(v, "unknown"),
            riskScore=risk,
            summary=", ".join(signals) or "No local match.",
            indicators=signals,
        ),
        kind=kind,
        value=val,
    )


async def enrich(kind, val):
    key = os.getenv("VT_API_KEY") or os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return dict(
            configured=False,
            status="not_configured",
            note="VirusTotal key not configured.",
        )
    resource = {"url": "urls", "ip": "ip_addresses", "domain": "domains"}.get(
        kind, "files" if kind.startswith("hash_") else ""
    )
    if not resource:
        return dict(configured=True, status="unsupported", note="Unsupported indicator")
    ident = (
        base64.urlsafe_b64encode(val.encode()).decode().rstrip("=")
        if kind == "url"
        else quote(val, safe="")
    )
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            r = await client.get(
                f"https://www.virustotal.com/api/v3/{resource}/{ident}",
                headers={"x-apikey": key},
            )
            if r.status_code == 404:
                return dict(configured=True, status="not_found", note="No report")
            r.raise_for_status()
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return dict(
                configured=True, status="checked", note="VirusTotal analysis", **stats
            )
    except (httpx.HTTPError, KeyError, ValueError):
        return dict(configured=True, status="error", note="Lookup failed")


@api.post("/api/iocs/check")
@api.post("/api/v1/ioc/check")
async def single(req: Request, enrich_lookup: bool = False):
    cert(req)
    result = check(await body(req))
    if req.query_params.get("enrich") == "true" or enrich_lookup:
        vt = await enrich(result["kind"], result["value"])
        result.update(virustotal=vt, enrichment=dict(virustotal=vt))
    return result


@api.post("/api/iocs/bulk")
@api.post("/api/v1/ioc/bulk-check")
async def bulk(req: Request):
    cert(req)
    d = await body(req)
    items = d.get("iocs", d.get("items"))
    if not isinstance(items, list) or not 1 <= len(items) <= 100:
        raise HTTPException(400, "Provide 1 to 100 indicators")
    results = []
    for index, entry in enumerate(items, 1):
        try:
            results.append(check(entry))
        except HTTPException as exc:
            raise HTTPException(
                exc.status_code, f"Indicator {index}: {exc.detail}"
            ) from exc
    if req.url.path.endswith("/bulk"):
        return results
    found = sum(r["found"] for r in results)
    counts = Counter(malicious=0, suspicious=0, clean=0, unknown=0)
    counts.update(r["assessment"]["verdict"] for r in results)
    return dict(
        results=results,
        summary=dict(
            total=len(results), found=found, notFound=len(results) - found, **counts
        ),
    )


@api.get("/api/iocs/stats")
@api.get("/api/v1/ioc/stats")
async def stats(req: Request):
    cert(req)
    types = Counter(i["iocType"] for i in ioc.values())
    severity = Counter(i["severity"] for i in ioc.values())
    return dict(
        total=len(ioc),
        blocked=sum(bool(i["blocked"]) for i in ioc.values()),
        byType=types,
        bySeverity=severity,
        by_kind=types,
        by_severity=severity,
    )


def legacy(i):
    return dict(
        i,
        kind=i["iocType"],
        value=i["iocValue"],
        threat_type=i["threatType"],
        created_at=i.get("firstSeenAt"),
    )


@api.get("/api/iocs")
@api.get("/api/v1/ioc/search")
async def search(req: Request, limit: int = 100, offset: int = 0):
    cert(req)
    q = req.query_params
    needle = restore(q.get("search") or q.get("q") or "").lower()
    filters = dict(
        iocType=q.get("iocType") or q.get("kind"),
        severity=q.get("severity"),
        threatType=q.get("threatType"),
    )
    rows = [
        i
        for i in reversed(ioc.values())
        if (needle in i["iocValue"].lower() or needle in i["threatType"].lower())
        and all(not v or i[k] == v for k, v in filters.items())
    ]
    limit = min(500, max(1, limit))
    offset = max(offset, 0)
    page = rows[offset : offset + limit]
    if req.url.path.endswith("/iocs"):
        return [legacy(i) for i in page]
    return dict(iocs=page, total=len(rows), offset=offset, limit=limit)


@api.post("/api/iocs", status_code=201)
@api.post("/api/v1/ioc/report", status_code=201)
@api.post("/api/v1/ioc/block")
async def report(req: Request):
    cert(req)
    d = await body(req)
    block = req.url.path.endswith("/block")
    kind, value = parse(d, block)
    key = ioc_key(value)
    prior = ioc.get(key, {})
    if prior and prior["iocType"] != kind:
        raise HTTPException(
            409, "This value is already recorded under another IOC type."
        )
    severity = d.get("severity") or prior.get(
        "severity", "critical" if block else "medium"
    )
    confidence = d.get("confidence", prior.get("confidence", 90 if block else 70))
    if (
        severity not in ("low", "medium", "high", "critical")
        or type(confidence) not in (int, float)
        or not 0 <= confidence <= 100
    ):
        raise HTTPException(400, "Invalid severity or confidence")
    item = dict(
        id=prior.get("id", len(ioc) + 1),
        iocType=kind,
        iocValue=value,
        severity=severity,
        confidence=confidence,
        blocked=block or prior.get("blocked", False),
        threatType=str(
            d.get("threatType")
            or d.get("threat_type")
            or prior.get("threatType")
            or "Reported"
        ),
        firstSeenAt=prior.get("firstSeenAt", now()),
        lastSeenAt=now(),
        sources=prior.get("sources", 0) + (0 if block and prior else 1),
    )
    ioc[key] = item
    await notify(
        "DANGEROUS" if block else "SUSPICIOUS",
        "Indicator blocked" if block else "Indicator reported",
    )
    return legacy(item)
