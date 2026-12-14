"""Local analysis. Never execute uploaded content or visit submitted URLs."""

import hashlib
import io
import json
import re
import shutil
import time
from collections import Counter
from urllib.parse import urlsplit

import yara
from fastapi import HTTPException
from PIL import Image

from .core import DATA

# libyara treats ordinary groups as non-capturing.
rules = yara.compile(
    source=(DATA / "local_rules.yar").read_text(encoding="utf8").replace("(?:", "(")
)


def records(pattern):
    return [
        entry
        for f in DATA.glob(pattern)
        for entry in json.loads(f.read_text(encoding="utf8"))
    ]


training = records("kaggle_phishing*.json")
known = {r["content"].strip().lower(): r for r in training if r["split"] == "train"}
ioc = {}
for row in records("kaggle_ioc*.json"):
    if row["label"] in ("phishing", "malicious"):
        value = row["content"].strip().lower()
        ioc[value] = dict(
            iocType=row["type"],
            iocValue=value,
            blocked=False,
            severity="high",
            confidence=90,
            threatType=row["label"],
            sources=1,
        )
for line in (DATA / "hash_blocklist.txt").read_text().splitlines():
    if line and not line.startswith("#"):
        value, kind, desc = map(str.strip, line.split("|", 2))
        ioc[value] = dict(
            iocType="hash_" + {32: "md5", 40: "sha1", 64: "sha256"}[len(value)],
            iocValue=value,
            blocked=True,
            severity="high",
            confidence=99,
            threatType=desc,
            sources=1,
        )


def hashes(data):
    return {
        name: hashlib.new(name, data).hexdigest()
        for name in ("md5", "sha1", "sha256", "sha512")
    }


def refang(text):
    return re.sub(
        r"\bhxxp",
        "http",
        text.replace("[.]", ".").replace("[:] ", ":").replace("[:]", ":"),
        flags=re.I,
    )


def urls(text):
    return list(
        dict.fromkeys(
            s.rstrip(".,;)")
            for s in re.findall(r'https?://[^\s<>"\']+', refang(text), re.I)
        )
    )[:100]


def host(url):
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


patterns = {
    "Urgency or account pressure": (
        18,
        r"\b(urgent|immediately|limited time|suspend\w*|expired?|final notice|act now|avoid.{0,80}closure)\b",
    ),
    "Request for credentials": (
        26,
        r"\b(password|credential\w*|passcode|otp|mfa|pin|login|log in|sign.in|authenticate)\b",
    ),
    "Verification or payment request": (
        20,
        r"\b(verify|confirm|reset|click here|wire transfer|bank details|update your|payment|claim your|gift card|prize)\b",
    ),
    "Suspicious script operations": (
        48,
        r"encodedcommand|frombase64string\s*\(|invoke-expression\s+|document\.cookie|eval\(atob|wscript\.shell|createRemoteThread",
    ),
    "Unusual URL structure": (
        32,
        r"https?://(?:[^/\s]*@|(?:\d{1,3}\.){3}\d+|[^/\s]*\.(?:xyz|top|click|zip|tk|ru)\b|(?:bit\.ly|tinyurl\.com)/)",
    ),
}


def ioc_key(value):
    # URL paths, queries and fragments can be case-sensitive.
    parts = re.match(r"^https?://[^/?#\s]+", value, re.IGNORECASE)
    return parts[0].lower() + value[parts.end():] if parts else value.lower()


def scan(text, data=None, *, evaluate=False, points=None):
    text = refang(text[:200000])
    raw = data if data is not None else text.encode()
    link = urls(text)
    signals = {k: w for k, (w, p) in patterns.items() if re.search(p, text, re.I)}
    if link and signals:
        signals["Link with risk indicators"] = 15
    rule_score = min(100, sum(signals.values()))
    matches = []
    try:
        hits = rules.match(data=raw, timeout=4)
    except yara.TimeoutError:
        raise HTTPException(422, "Rule scan timed out")
    for hit in hits:
        matches.append(
            dict(
                rule=hit.rule,
                tags=hit.tags,
                **hit.meta,
                matchedStrings=[s.identifier for s in hit.strings],
                matchedBy=["YARA"],
                sampleStrings=[
                    dict(identifier=s.identifier, offset=s.instances[0].offset)
                    for s in hit.strings
                    if s.instances
                ],
                sampleMatchDetail=hit.meta["description"],
            )
        )
        signals[hit.rule] = max(0, hit.meta["confidence"] - sum(signals.values()))
    record = known.get(text.strip().lower()) if not evaluate else None
    risk = sum(signals.values())
    after_yara = min(100, risk)
    if record and record["label"] == "phishing":
        risk = max(96, risk)
        signals["Training set match"] = 96
    candidates = [text.strip(), *link, *(host(u) for u in link)]
    if data is not None:
        candidates.extend(hashes(raw).values())
    for val in candidates:
        if ioc_key(val) in ioc:
            risk = max(98, risk)
            signals["Local threat feed match"] = 98
            break
    after_reputation = min(100, risk)
    if data and data.startswith((b"MZ", b"\x7fELF")):
        risk = max(55, risk)
        signals["Executable file header"] = 55
    score = min(100, risk)
    if points is not None:
        # Count only the increase at each stage. Several checks set a minimum
        # score, so adding their raw confidences would count the same risk twice.
        points.update(
            rules=rule_score + (score - after_reputation),
            yara=after_yara - rule_score,
            reputation=after_reputation - after_yara,
        )
    verdict = (
        "DANGEROUS"
        if score >= 80
        else "SUSPICIOUS"
        if score >= 50
        else "SAFE"
        if record and record["label"] in ("benign", "legitimate", "safe") and not risk
        else "INCONCLUSIVE"
    )
    return score, verdict, list(signals), matches, link, record


try:
    from winrt.windows.graphics.imaging import BitmapDecoder
    from winrt.windows.media.ocr import OcrEngine
    from winrt.windows.storage.streams import DataWriter, InMemoryRandomAccessStream

    engine = OcrEngine.try_create_from_user_profile_languages()
except (ImportError, OSError):
    engine = None
ocr_enabled = bool(engine or shutil.which("tesseract"))


async def read_image(data):
    if len(data) > 5 * 1024**2:
        raise HTTPException(413, "Maximum image size is 5 MB")
    try:
        img = Image.open(io.BytesIO(data), formats=["JPEG", "GIF", "WEBP", "PNG"])
        if img.width * img.height > 16000000:
            raise HTTPException(413, "Image resolution is too large")
        img.load()
    except (OSError, ValueError, Image.DecompressionBombError):
        raise HTTPException(400, "Invalid image")
    if not ocr_enabled:
        raise HTTPException(
            503, "Install Tesseract OCR on the server and restart to read images."
        )
    if engine:
        img.thumbnail((OcrEngine.max_image_dimension, OcrEngine.max_image_dimension))
        png = io.BytesIO()
        img.convert("RGB").save(png, format="PNG")
        stream = InMemoryRandomAccessStream()
        writer = DataWriter(stream)
        writer.write_bytes(png.getvalue())
        await writer.store_async()
        writer.detach_stream()
        stream.seek(0)
        decoder = await BitmapDecoder.create_async(stream)
        bitmap = await decoder.get_software_bitmap_async()
        return (await engine.recognize_async(bitmap)).text
    import asyncio

    import pytesseract

    try:
        return await asyncio.to_thread(pytesseract.image_to_string, img, timeout=15)
    except RuntimeError:
        raise HTTPException(422, "Could not extract text from the image.")


def score_sources(points):
    total = sum(points.values())
    shares = {k: v * 100 // total if total else 0 for k, v in points.items()}
    if total:
        # Distribute rounding remainders so the displayed percentages sum to 100.
        order = sorted(points, key=lambda k: points[k] * 100 % total, reverse=True)
        for key in order[:100 - sum(shares.values())]:
            shares[key] += 1
    return {
        key: dict(points=value, contribution=shares[key])
        for key, value in points.items()
    }


def local_report(verdict, confidence, message, hits, flags):
    return dict(
        analyzer_name="LocalRules",
        analyzer_title="Local rules and reputation",
        tier=1,
        verdict={
            "DANGEROUS": "malicious",
            "SUSPICIOUS": "suspicious",
            "SAFE": "safe",
        }.get(verdict, "inconclusive"),
        risk_label=verdict.title(),
        counted=True,
        status="SUCCESS",
        confidence=confidence,
        note=message,
        evidence=dict(matched_rules=[x["rule"] for x in hits], matched_signals=flags),
    )


def analyze(text, data=None, mode="text", ocr=None):
    start = time.perf_counter()
    points = {}
    score, v, flags, hits, links, record = scan(text, data, points=points)
    p = score / 100
    label = int(score >= 50)
    confidence = score if score else (90 if v == "SAFE" else 20)
    message = (
        "Local indicators: " + ", ".join(flags)
        if flags
        else (
            "Known benign example."
            if v == "SAFE"
            else "No matching local indicators. Safety is unconfirmed."
        )
    )
    url = links[0] if links else None
    report = local_report(v, confidence, message, hits, flags)

    def metric(active, detail):
        return dict(
            active=active,
            contribution=0,
            risk_score=None,
            detail=detail,
        )

    contrib = dict(
        bert=metric(False, "No neural classifier"),
        resnet=metric(False, "No vision classifier"),
        ocr=metric(ocr is not None, "Text extraction only"),
        sources=score_sources(points),
        top_contributor=max(points, key=points.get) if score else None,
        text=None,
        url=None,
        image=None,
        ocr_score=None,
        heuristics=points["rules"] / 100,
        llm=None,
    )
    fusion = dict(
        fused_prob=p,
        label=label,
        text=None,
        url=None,
        img=None,
        ocr=contrib["ocr_score"],
    )
    return dict(
        mode=mode,
        provider="Local",
        model="Python rules + YARA",
        verdict=v,
        score=score / 10,
        confidence=confidence,
        label=label,
        phishing_score=p,
        probs=dict(benign=1 - p, phishing=p),
        dataset_match=dict(
            matched=bool(record),
            source=record and record["source"],
            category=record and record["label"],
        ),
        model_contributions=contrib,
        explanation=message,
        explanation_source="local",
        latency_ms=round(1000 * (time.perf_counter() - start)),
        llm_provider=None,
        llm_model=None,
        fusion=fusion,
        ocr=dict(text=ocr, duration_ms=None),
        ocr_text=ocr,
        ocr_duration_ms=None,
        url=url,
        extracted_url=url,
        reports=[report],
        signals=flags,
        recommendations=["Verify the sender independently before taking action."],
        limitations=[
            "Local static analysis only. Risk scores are heuristic estimates."
        ],
        summary=message,
        reply=message,
        raw=dict(fusion=fusion),
    )


def metrics(mode, now):
    if mode not in ("email", "url", "script", "sms"):
        mode = "all"
    rows = []
    features = Counter()
    for row in training:
        if row["split"] != "test":
            continue
        if mode != "all" and row["type"] != mode:
            continue
        start = time.perf_counter()
        score, _, flags, *_ = scan(row["content"], evaluate=True)
        features.update(flags)
        rows.append(
            (
                row["type"],
                row["label"] == "phishing",
                score / 100,
                (time.perf_counter() - start) * 1000,
            )
        )

    def pct(a, b):
        return round(100 * a / b, 2) if b else 0

    def result(items, t):
        counts = Counter((actual, s >= t) for _, actual, s, _ in items)
        tn, fp, fn, tp = [
            counts[k]
            for k in [(False, False), (False, True), (True, False), (True, True)]
        ]
        recall = pct(tp, tp + fn)
        return dict(
            threshold=t,
            accuracy=pct(tp + tn, len(items)),
            precision=pct(tp, tp + fp),
            recall=recall,
            f1Score=pct(2 * tp, 2 * tp + fp + fn),
            balancedAccuracy=(recall + pct(tn, tn + fp)) / 2,
            fpr=pct(fp, fp + tn),
            fnr=pct(fn, fn + tp),
            confusionMatrix=dict(
                trueNegative=tn, falsePositive=fp, falseNegative=fn, truePositive=tp
            ),
            avgLatencyMs=round(sum(r[3] for r in items) / max(len(items), 1), 3),
        )

    main = result(rows, 0.5)
    breakdown = []
    for k in sorted(set(r[0] for r in rows)):
        group = [r for r in rows if r[0] == k]
        breakdown.append(
            dict(modality=k, label=k.upper(), samples=len(group), **result(group, 0.5))
        )
    return dict(
        **main,
        modality=mode,
        evaluatedSamples=len(rows),
        thresholdSweep=[result(rows, n / 10) for n in range(1, 10)],
        modalityBreakdown=breakdown,
        featureImportances=[
            dict(
                feature=k,
                label=k,
                category="URL"
                if "URL" in k
                else "Script"
                if "script" in k
                else "Fusion"
                if k not in patterns
                else "NLP",
                importance=pct(n, features.total()),
            )
            for k, n in features.most_common()
        ],
        model=dict(
            algorithm="Python rule evaluation",
            fusionAlpha=1,
            decisionThreshold=0.5,
            featureCount=len(features),
            activeAnalyzers=["YARA", "URL", "Text"],
            evaluatedAt=now,
        ),
        training=dict(
            policy="Bundled test split only. Exact training lookup disabled. Rules are not automatically promoted.",
            promoted=False,
            baselineF1=90,
            candidateMetrics=main,
            decisionThreshold=0.5,
        ),
    )
