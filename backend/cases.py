import calendar
import ipaddress
import itertools
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser

from fastapi import HTTPException, Request

from .analysis import analyze, metrics, refang
from .core import api, auth, body, cases, cert, notify, now, users

ids = itertools.count(max(699, max(c["id"] for c in cases)) + 1)
originals = {}


def serialize(c, u):
    if u["is_cert"] or u["is_admin"]:
        return c
    return dict(c, comments=[m for m in c["comments"] if not m["is_internal"]])


def get_case(req, id):
    u = auth(req)
    for c in cases:
        if c["id"] == id and (
            u["is_cert"] or u["is_admin"] or u["email"] == c["user_email"]
        ):
            return c
    raise HTTPException(404, "Case not found")


def indicators(text):
    items = {}
    for raw in re.split(r"[\s,;]+", text):
        val = refang(raw).strip("()<>")
        if not val:
            continue
        if re.fullmatch(r"(?i)(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})", val):
            kind = "hash"
        elif re.match(r"(?i)^(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?:[/:?#]|$)", val):
            kind = "url"
        else:
            try:
                if not ipaddress.ip_address(val).is_global:
                    continue
            except ValueError:
                continue
            kind = "ip"
        items[val] = dict(raw=raw, refanged=val, kind=kind, unwrapped_from=None)
        if len(items) > 100:
            raise HTTPException(400, "Maximum 100 indicators")
    return list(items.values())


def apply_results(c, results):
    reports = []
    for i, r in enumerate(results):
        item = c["indicators"][i] if i < len(c["indicators"]) else {}
        for report in r["reports"]:
            reports.append(
                dict(
                    report,
                    id=c["id"] * 1000 + len(reports),
                    submission_id=c["id"],
                    artifact_id=i,
                    indicator_value=item.get("refanged", c["artifact_display"]),
                    indicator_kind=item.get("kind", c["type"]),
                )
            )
    worst = max(results, key=lambda x: (x["score"], x["verdict"] == "INCONCLUSIVE"))
    c.update(
        verdict=worst["verdict"],
        score=worst["score"],
        confidence=worst["confidence"],
        reports=reports,
        tests_count=len(reports),
        reports_count=len(reports),
        status="DONE",
    )


async def record(u, display, kind, results, items=None, context=None, channel="Check"):
    c = dict(
        id=next(ids),
        date=now(),
        user_email=u["email"],
        user_name=u["name"],
        type=kind,
        channel=channel,
        artifact_display=display,
        comments=[],
        indicators=items or [],
        context=context,
        raw_payload=None,
    )
    apply_results(c, results)
    cases.append(c)
    await notify(c["verdict"], f"{kind} analysis completed ({c['verdict']})")
    return c


@api.get("/api/submissions")
@api.get("/api/investigation")
def listing(req: Request, limit: int = 500, search: str = ""):
    all_users = req.url.path.endswith("investigation")
    u = cert(req) if all_users else auth(req)
    rows = [
        serialize(c, u)
        for c in cases
        if (all_users or c["user_email"] == u["email"])
        and any(
            search.lower() in str(c.get(k)).lower()
            for k in (
                "id",
                "user_email",
                "verdict",
                "type",
                "status",
                "artifact_display",
            )
        )
    ]
    return sorted(rows, key=lambda c: (c["date"], c["id"]), reverse=True)[
        : max(1, limit)
    ]


@api.post("/api/submissions", status_code=201)
async def submit(req: Request):
    u = auth(req)
    data = await body(req)
    text = data.get("indicators_text") or "\n".join(
        str(i.get("refanged") or i.get("raw") or "") if isinstance(i, dict) else str(i)
        for i in data.get("indicators", [])
    )
    items = indicators(str(text))
    if not items:
        raise HTTPException(400, "No valid public indicators found")
    display, kind = (
        (items[0]["refanged"], items[0]["kind"].upper())
        if len(items) == 1
        else (f"{len(items)} indicators", "IOC")
    )
    return await record(
        u,
        display,
        kind,
        [analyze(i["refanged"]) for i in items],
        items,
        data.get("context"),
    )


@api.post("/api/submissions/upload", status_code=201)
async def upload(req: Request):
    u = auth(req)
    data = await body(req)
    raw = data.get("_bytes")
    if not raw or len(raw) > 25 * 1024**2:
        raise HTTPException(400, "Upload a nonempty file up to 25 MB")
    name = data["_filename"]
    text = raw[:200000].decode(errors="replace")
    kind = "FILE"
    if name.lower().endswith(".msg"):
        raise HTTPException(400, "Export Outlook messages as .eml")
    if name.lower().endswith(".eml"):
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        part = msg.get_body(preferencelist=("plain", "html"))
        text = f"{msg.get('From', '')} {msg.get('Subject', '')}\n" + (
            part.get_content() if part else text
        )
        kind = "MAIL"
    c = await record(u, name, kind, [analyze(text, raw)], context=data.get("context"))
    originals[c["id"]] = (text, raw)
    return c


@api.get("/api/submissions/{id}")
@api.get("/api/submissions/{id}/analysis")
async def detail(req: Request, id: int):
    c = serialize(get_case(req, id), auth(req))
    return c["reports"] if req.url.path.endswith("analysis") else c


@api.post("/api/submissions/{id}/recheck")
async def recheck(req: Request, id: int):
    c = get_case(req, id)
    if id in originals:
        results = [analyze(*originals[id])]
    elif c["indicators"]:
        results = [analyze(i["refanged"]) for i in c["indicators"]]
    else:
        raise HTTPException(409, "The original content is unavailable for reanalysis.")
    apply_results(c, results)
    return serialize(c, auth(req))


@api.post("/api/submissions/{id}/comments", status_code=201)
async def comment(req: Request, id: int):
    u = auth(req)
    c = get_case(req, id)
    d = await body(req)
    text = str(d.get("body") or "").strip()
    if not text:
        raise HTTPException(400, "Comment cannot be empty")
    item = dict(
        id=len(c["comments"]) + 1,
        author_name=u["name"],
        author_email=u["email"],
        created_at=now(),
        body=text,
        is_internal=bool(d.get("is_internal") and u["is_cert"]),
    )
    c["comments"].append(item)
    return item


@api.patch("/api/investigation/{id}")
async def patch(req: Request, id: int):
    cert(req)
    c = get_case(req, id)
    d = await body(req)
    if d.get("verdict") in [
        "SAFE",
        "SUSPICIOUS",
        "INCONCLUSIVE",
        "DANGEROUS",
        "FAILURE",
    ]:
        c["verdict"] = d["verdict"]
    if d.get("status") in ["PENDING", "RUNNING", "DONE", "FAILURE"]:
        c["status"] = d["status"]
    if "context" in d:
        c["context"] = d["context"]
    return c


@api.get("/api/model/metrics")
@api.post("/api/model/metrics/refresh")
async def model(req: Request, modality: str = "all"):
    auth(req)
    return metrics((await body(req)).get("modality", modality), now())


@api.get("/api/dashboard")
def dashboard(req: Request, year: int = 2026, month: int = 10, scope: str = "Overall"):
    user = cert(req)
    if not 1 <= month <= 12 or not 2020 <= year <= 2035:
        raise HTTPException(400, "Invalid reporting period")
    today = datetime.now(timezone.utc).date()
    start = f"{year}-{month:02}"
    prev = (datetime(year, month, 1) - timedelta(days=1)).strftime("%Y-%m")
    owners = {
        u["email"]
        for u in users
        if scope == "Overall" or not user["country"] or u["country"] == scope
    }

    def period(prefix):
        return [
            c
            for c in cases
            if c["date"].startswith(prefix) and c["user_email"] in owners
        ]

    rows, old = period(start), period(prev)
    kinds = Counter(c["type"] for c in rows)
    counts = Counter(
        "failure" if c["status"] == "FAILURE" else c["verdict"].lower()
        for c in rows
        if c["status"] in ("DONE", "FAILURE")
    )
    total = counts.total()

    def pct(n, d):
        return round(100 * n / d) if d else 0

    outcomes = {
        k: dict(count=counts[k], pct=pct(counts[k], total))
        for k in ["safe", "inconclusive", "suspicious", "dangerous", "failure"]
    }
    weeks = Counter(min(3, (int(c["date"][8:10]) - 1) // 8) for c in rows)
    old_d = sum(c["verdict"] == "DANGEROUS" for c in old)
    delta = len(rows) - len(old)
    danger = counts["dangerous"]
    urls = Counter(c["verdict"] for c in cases if c["type"] == "URL")
    types = Counter(c["type"] for c in cases)
    stats = dict(
        totalUsers=len(users),
        totalUrlsScanned=urls.total(),
        safeUrls=urls["SAFE"],
        suspiciousUrls=urls["SUSPICIOUS"],
        dangerousUrls=urls["DANGEROUS"],
        todaysScans=sum(c["date"][:10] == str(today) for c in cases),
        weeklyScans=sum(
            str(today - timedelta(days=6)) <= c["date"][:10] <= str(today)
            for c in cases
        ),
        totalThreats=sum(c["verdict"] == "DANGEROUS" for c in cases),
        emailsScanned=types["MAIL"],
        credentialsScanned=types["CREDENTIAL"],
        filesScanned=types["FILE"],
        transfersScanned=types["TRANSFER"],
        smsScanned=types["SMS"],
        urlsAnalyzed=urls.total(),
        suspiciousCases=urls["SUSPICIOUS"],
        safeResults=urls["SAFE"],
        totalScans=len(cases),
        activeSessions=1,
    )
    return dict(
        stats=stats,
        month=month,
        year=year,
        scope=scope,
        month_label=calendar.month_name[month],
        has_country=bool(user["country"]),
        reports_total=len(rows),
        prev_reports_total=len(old),
        reports_delta=delta,
        reports_delta_pct=pct(delta, len(old)),
        weekly_sparkline=[dict(week=f"W{i + 1}", count=weeks[i]) for i in range(4)],
        dangerous_total=danger,
        dangerous_pct_of_verdict=pct(danger, total),
        prev_dangerous_total=old_d,
        dangerous_delta=danger - old_d,
        dangerous_delta_pct=pct(danger - old_d, old_d),
        reporters_total=len({c["user_email"] for c in rows}),
        new_accounts_month=sum(u["created_at"].startswith(start) for u in users),
        outcomes_total_with_verdict=total,
        outcomes=outcomes,
        in_progress=len(rows) - total,
        reported_breakdown=dict(
            emails=kinds["MAIL"],
            files=kinds["FILE"],
            urls=kinds["URL"],
            ips=kinds["IP"],
            hashes=kinds["HASH"],
            ioc_groups=kinds["IOC"],
        ),
    )
