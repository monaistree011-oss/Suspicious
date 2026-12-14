"""Optional provider connections with per-user credentials and fixed service URLs."""

import asyncio
import json
import os
import re
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException, Request

from .analysis import ocr_enabled
from .core import ROOT, api, auth, body, now

catalog = {
    p["id"]: p
    for p in json.loads((ROOT / "backend/providers.json").read_text(encoding="utf8"))
}
saved = {}

NON_CHAT_TOKENS = (
    "whisper",
    "tts",
    "orpheus",
    "embed",
    "moderation",
    "image",
    "dall-e",
    "realtime",
    "audio",
    "transcribe",
    "guard",
    "babbage",
    "davinci",
    "search",
    "diarize",
    "live",
)


def is_chat_model(model_id: str) -> bool:
    low = model_id.lower()
    return not any(tok in low for tok in NON_CHAT_TOKENS)


def normalize_provider_id(raw: object) -> str:
    pid = str(raw or "").lower().strip()
    return "ollama" if pid == "custom" else pid


def merge_llm_headers(req: Request, d: dict) -> dict:
    merged = dict(d or {})
    explicit_provider = normalize_provider_id(merged.get("provider"))
    if explicit_provider == "local":
        return merged
    h_provider = normalize_provider_id(req.headers.get("x-llm-provider"))
    h_key = str(req.headers.get("x-llm-api-key") or "").strip()
    h_model = str(req.headers.get("x-llm-model") or "").strip()
    h_base = str(req.headers.get("x-llm-base-url") or "").strip()
    if not explicit_provider and h_provider:
        merged["provider"] = h_provider
    elif not explicit_provider and h_key:
        merged["provider"] = "groq"
    if not merged.get("apiKey") and h_key:
        merged["apiKey"] = h_key
    if not merged.get("model") and h_model:
        merged["model"] = h_model
    if not merged.get("baseUrl") and h_base:
        merged["baseUrl"] = h_base
    return merged


def _validate_custom_base_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(400, "Use a valid http:// or https:// base URL")
    return cleaned


def resolve(uid, d):
    cfg = saved.get(uid, {}) if uid is not None else {}
    provider = normalize_provider_id(d.get("provider") or cfg.get("provider") or "gemini")
    if provider not in catalog:
        raise HTTPException(400, "Unknown provider")
    if provider != cfg.get("provider"):
        cfg = {}
    p = catalog[provider]
    model = str(d.get("model") or cfg.get("model") or p["defaultModel"])
    if not re.fullmatch(r"[\w.:/-]{1,180}", model) or ".." in model:
        raise HTTPException(400, "Invalid model")
    default_base = (
        p["baseUrl"]
        if provider != "ollama"
        else os.getenv("OLLAMA_BASE_URL", p["baseUrl"]).rstrip("/")
    )
    if provider == "ollama":
        candidate = str(d.get("baseUrl") or cfg.get("baseUrl") or default_base).strip()
        base = _validate_custom_base_url(candidate)
    else:
        base = default_base
        if d.get("baseUrl") and str(d["baseUrl"]).rstrip("/") != base:
            raise HTTPException(400, "Use the configured provider URL")
    key = (
        ""
        if d.get("clearApiKey")
        else str(d.get("apiKey") or cfg.get("apiKey") or "").strip()
    )
    return p, model, base, key


def public(uid):
    cfg = saved.get(uid)
    rows = []
    for name, p in catalog.items():
        server = (
            bool(os.getenv(p["envKey"]))
            if p["envKey"]
            else os.getenv("OLLAMA_ENABLED", "").lower() == "true"
        )
        byo = bool(
            cfg and cfg["provider"] == name and (cfg["apiKey"] or name == "ollama")
        )
        effective_base = (
            cfg["baseUrl"] if byo and cfg.get("baseUrl") else p["baseUrl"]
        )
        rows.append(
            dict(
                p,
                baseUrl=effective_base,
                serverConfigured=server,
                byoConfigured=byo,
                configured=byo or server,
                keySource="byo" if byo else "server" if server else "none",
                apiKeyHint=cfg.get("apiKeyHint", "") if byo else "",
                note="Configured" if byo or server else "Configure a provider key.",
            )
        )
    visible = {k: v for k, v in cfg.items() if k != "apiKey"} if cfg else None
    active = (
        "byo"
        if cfg and cfg["enabled"] and any(p["byoConfigured"] for p in rows)
        else "server"
        if any(p["serverConfigured"] for p in rows)
        else "local"
    )
    return dict(
        ok=True,
        config=visible,
        providers=rows,
        activeSource=active,
        byo=visible,
        ocr_enabled=ocr_enabled,
        fusion_enabled=True,
    )


@api.get("/api/multimodal/providers")
@api.get("/api/llm/config")
@api.put("/api/llm/config")
@api.delete("/api/llm/config")
async def config(req: Request):
    uid = auth(req)["id"]
    if req.method == "DELETE":
        saved.pop(uid, None)
    if req.method == "PUT":
        d = await body(req)
        p, m, url, key = resolve(uid, d)
        try:
            temp = max(0, min(2, float(d.get("temperature", 0.2))))
            tokens = max(16, min(4096, int(d.get("maxTokens", 512))))
        except (ValueError, TypeError, OverflowError):
            raise HTTPException(400, "Invalid model settings")
        saved[uid] = dict(
            enabled=bool(d.get("enabled", True)),
            provider=p["id"],
            model=m,
            baseUrl=url,
            apiKey=key,
            hasApiKey=bool(key),
            apiKeyHint="****" + key[-4:] if len(key) > 8 else "",
            temperature=temp,
            maxTokens=tokens,
            supportsVision=bool(d.get("supportsVision")),
            updatedAt=now(),
            verifiedAt=None,
        )
    return public(uid)


async def _parse_provider_error(resp: httpx.Response) -> str:
    msg = ""
    try:
        data = resp.json()
        if isinstance(data, list) and data:
            data = data[0]
        if isinstance(data, dict):
            err = data.get("error", data)
            if isinstance(err, dict):
                msg = str(err.get("message") or err.get("detail") or json.dumps(err))
            else:
                msg = str(err)
        else:
            msg = str(data)
    except Exception:
        msg = (resp.text or "").strip()
    clean = (msg or f"HTTP {resp.status_code}").strip()
    low = clean.lower()
    if "experiencing high demand" in low or "unavailable" in low:
        return "This model is currently experiencing high demand upstream. Spikes in demand are usually temporary. Please try another model or retry shortly."
    return clean[:240]


def _format_status_reason(status_code: int, prov_err: str) -> str:
    if status_code == 401:
        if "User not found" in prov_err:
            return (
                "OpenRouter rejected this key ('User not found'). Note: This key is an account "
                "Management/Provisioning key, which cannot be used for model inference. "
                "Please generate a standard API key on openrouter.ai/keys."
            )
        return "The provider rejected this API key."
    if status_code == 403:
        return "This key is not permitted to use this model."
    if status_code == 404:
        return "Model not found or not available to this key."
    if status_code == 429:
        return "Key is valid but currently rate-limited or out of quota/credits."
    if status_code == 503 or "experiencing high demand" in prov_err.lower():
        return "This model is currently experiencing high demand upstream. Spikes in demand are usually temporary. Please try another model or retry shortly."
    return prov_err


async def fetch_models(uid, d):
    p, _, url, explicit_key = resolve(uid, d)
    provider = p["id"]
    key = explicit_key or (os.getenv(p["envKey"]) if p["envKey"] else "")
    has_explicit_auth = bool(explicit_key or (provider == "ollama" and d.get("baseUrl")))
    if not key and provider != "ollama":
        details = [
            {"id": m, "free": False if m in p.get("paidModels", []) else True}
            for m in p["models"]
        ]
        return p["models"], details, "catalog"

    gemini = provider == "gemini"
    headers = (
        {"x-goog-api-key": key}
        if gemini
        else {"Authorization": "Bearer " + (key or "ollama")}
    )
    models_url = (
        url.rstrip("/") + "/models"
        if provider != "ollama"
        else url.rstrip("/") + ("/models" if url.rstrip("/").endswith("/v1") else "/v1/models")
    )
    try:
        async with httpx.AsyncClient(timeout=30, headers=headers) as client:
            response = await client.get(models_url)
            if response.status_code in (401, 403):
                if has_explicit_auth:
                    raise HTTPException(401, "The provider rejected this API key.")
                return p["models"], [], "catalog"
            if not response.is_success:
                detail = await _parse_provider_error(response)
                if has_explicit_auth:
                    raise HTTPException(502, detail)
                return p["models"], [], "catalog"
            data = response.json()
            details = []
            seen = set()
            raw_items = data.get("models", []) if gemini else data.get("data", [])
            for item in raw_items or []:
                raw_id = item.get("name") if gemini else item.get("id")
                mid = str(raw_id or "").removeprefix("models/").strip()
                if not mid or mid in seen or not is_chat_model(mid):
                    continue
                if gemini and isinstance(item.get("supportedGenerationMethods"), list):
                    if "generateContent" not in item["supportedGenerationMethods"]:
                        continue
                seen.add(mid)
                free = None
                if provider == "openrouter":
                    pricing = item.get("pricing") or {}
                    try:
                        prompt_p = float(pricing.get("prompt", 1))
                        comp_p = float(pricing.get("completion", 1))
                        free = prompt_p == 0 and comp_p == 0
                    except (TypeError, ValueError):
                        free = mid.endswith(":free")
                details.append({"id": mid, "free": free})
            details.sort(key=lambda x: x["id"])
            ids = [x["id"] for x in details]
            if not ids:
                return p["models"], [], "catalog"
            return ids, details, "provider"
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        if has_explicit_auth:
            raise HTTPException(
                502,
                "Could not reach the provider. Request timed out or provider is unreachable.",
            )
        return p["models"], [], "catalog"


async def call(uid, d, prompt=None):
    p, m, url, key = resolve(uid, d)
    provider = p["id"]
    if prompt is None:
        ids, _, _ = await fetch_models(uid, d)
        return ids
    key = key or (os.getenv(p["envKey"]) if p["envKey"] else "")
    if not key and provider != "ollama":
        raise HTTPException(400, "Provider API key required")
    gemini = provider == "gemini"
    headers = (
        {"x-goog-api-key": key}
        if gemini
        else {"Authorization": "Bearer " + (key or "ollama")}
    )
    opts = saved.get(uid, {}) if uid is not None else {}
    try:
        async with httpx.AsyncClient(timeout=45, headers=headers) as client:
            if gemini:
                endpoint = url.rstrip("/") + "/models/" + m + ":generateContent"
                payload = dict(
                    contents=[dict(parts=[dict(text=prompt)])],
                    generationConfig=dict(
                        maxOutputTokens=opts.get("maxTokens", 512),
                        temperature=opts.get("temperature", 0.2),
                    ),
                )
            else:
                chat_base = url.rstrip("/")
                if provider == "ollama" and not chat_base.endswith("/v1"):
                    chat_base += "/v1"
                endpoint = chat_base + "/chat/completions"
                payload = dict(
                    model=m,
                    messages=[dict(role="user", content=prompt)],
                    temperature=opts.get("temperature", 0.2),
                )
                payload["max_completion_tokens" if provider == "openai" else "max_tokens"] = (
                    opts.get("maxTokens", 512)
                )

            response = await client.post(endpoint, json=payload)
            if response.status_code == 503:
                await asyncio.sleep(0.5)
                response = await client.post(endpoint, json=payload)
            if response.status_code == 429:
                detail = await _parse_provider_error(response)
                raise HTTPException(429, _format_status_reason(429, detail))
            response.raise_for_status()
            result = response.json()
            if isinstance(result, list) and result:
                result = result[0]
            if isinstance(result, dict) and "error" in result:
                err_val = result["error"]
                err_msg = (
                    str(err_val.get("message") or "Upstream error.")
                    if isinstance(err_val, dict)
                    else str(err_val)
                )
                raise HTTPException(502, f"Model error: {err_msg[:200]}")
            if gemini:
                candidate = result["candidates"][0]
                finished = candidate.get("finishReason") in (None, "STOP")
                answer = "".join(
                    part.get("text", "") for part in candidate["content"]["parts"]
                    if not part.get("thought")
                )
            else:
                choice = result["choices"][0]
                finished = choice.get("finish_reason") in (None, "stop")
                answer = choice["message"]["content"]
            if not finished or not isinstance(answer, str) or not answer.strip():
                raise HTTPException(502, "The provider returned an incomplete explanation.")
            return answer.strip()
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
        raise HTTPException(
            502, "Provider request failed. Check credentials, model and connectivity."
        )


@api.get("/api/v1/llm/models")
@api.post("/api/llm/models")
@api.post("/api/llm/test")
@api.post("/api/v1/llm/verify")
async def verify(req: Request):
    uid = auth(req)["id"]
    raw_d = dict(req.query_params) if req.method == "GET" else await body(req)
    d = merge_llm_headers(req, raw_d)
    p, m, url, key = resolve(uid, d)
    if req.url.path.endswith("/models"):
        models, model_details, source = await fetch_models(uid, d)
        return dict(
            ok=True,
            provider=p["id"],
            models=models,
            modelDetails=model_details,
            source=source,
        )

    effective_key = key or (os.getenv(p["envKey"]) if p["envKey"] else "")
    if not effective_key and p["id"] != "ollama":
        return dict(
            ok=False,
            provider=p["id"],
            model=m,
            status=400,
            reason=f"Enter a {p['label']} API key or configure it on the server first.",
        )

    gemini = p["id"] == "gemini"
    headers = (
        {"x-goog-api-key": effective_key}
        if gemini
        else {"Authorization": "Bearer " + (effective_key or "ollama")}
    )
    if gemini:
        endpoint = url.rstrip("/") + "/models/" + m + ":generateContent"
        payload = dict(
            contents=[dict(parts=[dict(text="Reply with OK.")])],
            generationConfig=dict(maxOutputTokens=128),
        )
    else:
        chat_base = url.rstrip("/")
        if p["id"] == "ollama" and not chat_base.endswith("/v1"):
            chat_base += "/v1"
        endpoint = chat_base + "/chat/completions"
        payload = dict(model=m, messages=[dict(role="user", content="Reply with OK.")])
        payload["max_completion_tokens" if p["id"] == "openai" else "max_tokens"] = 128

    try:
        async with httpx.AsyncClient(timeout=45, headers=headers) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code == 503:
                await asyncio.sleep(0.5)
                resp = await client.post(endpoint, json=payload)
            if resp.is_success:
                try:
                    data = resp.json()
                    if isinstance(data, list) and data:
                        data = data[0]
                    if isinstance(data, dict) and "error" in data:
                        err_val = data["error"]
                        err_msg = (
                            str(err_val.get("message") or "Upstream error.")
                            if isinstance(err_val, dict)
                            else str(err_val)
                        )
                        return dict(
                            ok=False,
                            provider=p["id"],
                            model=m,
                            status=502,
                            reason=f"Model error: {err_msg[:200]}",
                        )
                except ValueError:
                    pass
                c = saved.get(uid)
                if c and c["provider"] == p["id"] and c["model"] == m and c["apiKey"] == key:
                    c["verifiedAt"] = now()
                return dict(
                    ok=True,
                    provider=p["id"],
                    model=m,
                    status=200,
                    reason="Key and model verified.",
                )

            prov_err = await _parse_provider_error(resp)
            return dict(
                ok=False,
                provider=p["id"],
                model=m,
                status=resp.status_code,
                reason=_format_status_reason(resp.status_code, prov_err),
            )
    except (httpx.HTTPError, ValueError):
        return dict(
            ok=False,
            provider=p["id"],
            model=m,
            status=0,
            reason="Could not reach the provider within timeout. Network may be slow or provider unresponsive.",
        )
