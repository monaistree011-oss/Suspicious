"""Exercise the ASGI application without a network connection or live credentials."""

import io
import base64
import gzip
import unittest
from unittest.mock import patch

import httpx
from PIL import Image, ImageDraw, ImageFont

from .analysis import ioc, ocr_enabled
from .main import app


class Contract(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        )
        self.addAsyncCleanup(self.client.aclose)
        self.assertEqual((await self.client.get("/api/me")).status_code, 401)
        await self.request(
            "POST", "auth/login", json={"username": "admin", "password": "suspicious"}
        )

    async def request(self, method, path, **opts):
        result = await self.client.request(method, "/api/" + path, **opts)
        self.assertTrue(
            result.is_success, (path, result.status_code, result.text[:150])
        )
        return result.json()

    async def test_session(self):
        self.assertTrue((await self.request("GET", "auth/session"))["authenticated"])
        await self.request("POST", "auth/logout")
        self.assertEqual((await self.client.get("/api/me")).status_code, 401)
        await self.request(
            "POST",
            "auth/login",
            json=dict(username="camila.reyes", password="suspicious"),
        )
        self.assertEqual((await self.client.get("/api/dashboard")).status_code, 403)
        self.assertEqual(
            (await self.client.get("/api/submissions/43")).status_code, 404
        )

    @patch.dict("os.environ", {"DEMO_SSO": "true"})
    async def test_local_sso_sessions_on_separate_ports(self):
        original = "http://127.0.0.1:8000/api"
        alternate = "http://127.0.0.1:8003/api"
        for url in (original, alternate):
            result = await self.client.post(url + "/auth/sso")
            self.assertEqual(result.status_code, 200)
            self.assertTrue((await self.client.get(url + "/auth/session")).json()["authenticated"])
            self.assertEqual((await self.client.get(url + "/me")).status_code, 200)
        await self.client.post(alternate + "/auth/logout")
        self.assertEqual((await self.client.get(alternate + "/me")).status_code, 401)
        self.assertEqual((await self.client.get(original + "/me")).status_code, 200)
        await self.client.post(original + "/auth/logout")

    async def test_routes(self):
        for path in (
            "docs",
            "health",
            "config",
            "me",
            "submissions",
            "investigation",
            "dashboard",
            "model/metrics",
            "sandbox/samples",
            "sandbox/profiles",
            "v1/health",
            "v1/status",
            "v1/monitoring/events",
            "llm/config",
            "multimodal/providers",
            "iocs",
            "iocs/stats",
            "v1/ioc/search",
            "v1/ioc/stats",
        ):
            await self.request("GET", path)

    async def test_cases(self):
        c = await self.request(
            "POST",
            "submissions",
            json=dict(indicators_text="hxxps://demo[.]example\n8.8.8.8"),
        )
        self.assertEqual(c["reports_count"], 2)
        path = "submissions/" + str(c["id"])
        await self.request("POST", path + "/comments", json=dict(body="Review"))
        await self.request("POST", path + "/recheck")
        self.assertEqual(len((await self.request("GET", path))["comments"]), 1)
        await self.request(
            "PATCH", "investigation/" + str(c["id"]), json=dict(verdict="SAFE")
        )
        self.assertEqual((await self.request("GET", path))["verdict"], "SAFE")
        await self.request(
            "POST",
            "submissions/upload",
            files={"file": ("message.eml", b"Subject: Test\n\nTeam notes")},
        )

    @patch.dict(ioc)
    async def test_ioc(self):
        item = dict(iocType="domain", iocValue="blocked.example")
        await self.request("POST", "v1/ioc/report", json=item)
        await self.request("POST", "v1/ioc/block", json=item)
        check = await self.request("POST", "v1/ioc/bulk-check", json={"iocs": [item]})
        self.assertTrue(check["results"][0]["blocked"])
        r = await self.request(
            "POST", "v1/analyze/url", json=dict(url="https://blocked.example/test")
        )
        self.assertEqual(r["verdict"], "DANGEROUS")

    @patch.dict(ioc, clear=True)
    async def test_ioc_bulk_verdicts_and_hosts(self):
        await self.request("POST", "v1/ioc/block", json={
            "iocType": "domain", "iocValue": "Blocked[dot]example"
        })
        items = [
            {"iocType": "url", "iocValue": "hxxps[:]//Blocked[.]example/Case"},
            {"iocType": "email", "iocValue": "team[at]public(.)example"},
            {"iocType": "ip", "iocValue": "2001:0db8::1"},
        ]
        result = await self.request("POST", "v1/ioc/bulk-check", json={"iocs": items})
        self.assertEqual(result["summary"], {
            "total": 3, "found": 1, "notFound": 2, "malicious": 1,
            "suspicious": 0, "clean": 0, "unknown": 2,
        })
        url, email, address = result["results"]
        self.assertTrue(url["blocked"])
        self.assertEqual(url["matchedBy"], "host")
        self.assertEqual(url["value"], "https://blocked.example/Case")
        self.assertEqual(email["value"], "team@public.example")
        self.assertEqual(address["value"], "2001:db8::1")
        self.assertEqual(address["kind"], "ip")
        self.assertIsNone(address["ioc"])

    @patch.dict(ioc, clear=True)
    async def test_ioc_search_report_and_block(self):
        indicator = {"iocType": "url", "iocValue": "https://team.example/Review"}
        await self.request("POST", "v1/ioc/report", json={
            **indicator, "severity": "low", "threatType": "Review sample", "confidence": 0
        })
        await self.request("POST", "v1/ioc/block", json=indicator)
        for needle in ("SAMPLE", "team[.]example"):
            rows = await self.request("GET", "v1/ioc/search", params={
                "search": needle, "severity": "low", "iocType": "url",
            })
            self.assertEqual(rows["total"], 1)
            self.assertEqual(rows["iocs"][0]["confidence"], 0)
            self.assertEqual(rows["iocs"][0]["sources"], 1)
        stats = await self.request("GET", "v1/ioc/stats")
        self.assertEqual((stats["total"], stats["blocked"]), (1, 1))
        other = await self.request("POST", "v1/ioc/check", json={
            "iocType": "url", "iocValue": "https://team.example/review"
        })
        self.assertFalse(other["found"])

    async def test_ioc_validation_and_brand_warning(self):
        for kind, value in (
            ("ip", "300.2.3.4"), ("ip", "foo:bar"), ("url", "https://bad.example:70000"),
            ("domain", "https://public.example"), ("hash_sha256", "a" * 32),
            ("email", "a@@b.example"), ("filename", "folder/file.pdf"),
        ):
            bad = {"iocType": kind, "iocValue": value}
            response = await self.client.post("/api/v1/ioc/report", json=bad)
            self.assertEqual(response.status_code, 400, bad)
        good = {"iocType": "domain", "iocValue": "docs.github.com"}
        result = await self.request("POST", "v1/ioc/check", json=good)
        self.assertTrue(result["assessment"]["officialBrand"])
        self.assertNotIn("enrichment", result)
        bulk = await self.client.post("/api/v1/ioc/bulk-check", json={"iocs": [good, bad]})
        self.assertEqual(bulk.status_code, 400)
        self.assertIn("Indicator 2", bulk.json()["detail"])

    async def test_detection(self):
        for path in (
            "text_check",
            "v1/analyze/text",
            "detection/analyze",
            "v1/analyze/multimodal",
            "chat",
        ):
            r = await self.request(
                "POST",
                path,
                json={
                    "text": "Urgent! Verify your password immediately https://demo.example"
                },
            )
            self.assertIn(r["verdict"], ("SUSPICIOUS", "DANGEROUS"))
        await self.request("POST", "scan/file", files={"file": ("hello.txt", b"hello")})
        r = await self.request("POST", "llm/models", json={"provider": "gemini"})
        self.assertTrue(r["models"])

    @patch.dict(ioc, {"test.example": {"iocType": "domain"}})
    async def test_pipeline_contributions(self):
        clean = await self.request("POST", "v1/analyze/text", json={"text": "Hello world"})
        metrics = clean["model_contributions"]
        self.assertIsNone(metrics["top_contributor"])
        self.assertTrue(all(s["contribution"] == 0 for s in metrics["sources"].values()))

        for path, payload, expected in (
            ("v1/analyze/text", {"mode": "sms", "text": "Urgent, verify your password"}, "rules"),
            ("v1/analyze/url", {"url": "https://test.example/login"}, "reputation"),
            ("v1/analyze/text", {"mode": "script", "text": "AutoOpen CreateObject"}, "yara"),
        ):
            with self.subTest(path=path, expected=expected):
                result = await self.request("POST", path, json=payload)
                metrics = result["model_contributions"]
                sources = metrics["sources"]
                self.assertEqual(metrics["top_contributor"], expected)
                self.assertEqual(sum(s["contribution"] for s in sources.values()), 100)
                self.assertEqual(sum(s["points"] for s in sources.values()), round(result["phishing_score"] * 100))
                self.assertFalse(metrics["bert"]["active"] or metrics["resnet"]["active"])
                if expected == "reputation":
                    self.assertEqual(sources["rules"], {"points": 41, "contribution": 42})
                    self.assertEqual(sources["reputation"], {"points": 57, "contribution": 58})

    @patch("backend.main.providers.call", return_value="Test explanation")
    async def test_provider_explains_without_scoring(self, provider):
        result = await self.request(
            "POST", "multimodal/analyze",
            files={"provider": (None, "groq"), "mode": (None, "emails"),
                   "query": (None, "Please verify your password")},
        )
        provider.assert_awaited_once()
        prompt = provider.await_args.args[2]
        self.assertIn(result["verdict"], prompt)
        self.assertIn("Please verify your password", prompt)
        self.assertEqual(result["explanation_source"], "provider")
        self.assertEqual(result["model_contributions"]["sources"]["rules"]["contribution"], 100)
        self.assertIsNone(result["model_contributions"]["llm"])

    @patch("backend.providers.httpx.AsyncClient.post")
    async def test_provider_incomplete_reply_preserves_local_scan(self, post):
        for finish, content in (("length", "Cut off -"), ("stop", None), ("stop", "   ")):
            with self.subTest(finish=finish, content=content):
                post.return_value = httpx.Response(
                    200, request=httpx.Request("POST", "https://test.example"),
                    json={"choices": [{"finish_reason": finish, "message": {"content": content}}]},
                )
                # Use the existing in-process ASGI client without mocking its request.
                response = await self.client.request(
                    "POST", "/api/multimodal/analyze",
                    json={"provider": "groq", "apiKey": "test", "mode": "urls",
                          "query": "https://test.example/"},
                )
                self.assertEqual(response.status_code, 200)
                result = response.json()
                self.assertEqual(result["explanation_source"], "local")
                self.assertIn("incomplete", result["explanation_warning"])
                self.assertEqual(result["verdict"], "INCONCLUSIVE")
                self.assertIsNone(result["model_contributions"]["top_contributor"])
                self.assertEqual(result["explanation"], result["summary"])

    @unittest.skipUnless(ocr_enabled, "Requires an OCR engine")
    async def test_image(self):
        image = Image.new("RGB", (640, 120), "white")
        ImageDraw.Draw(image).text(
            (20, 20), "Hello world", fill="black", font=ImageFont.load_default(size=48)
        )
        data = io.BytesIO()
        image.save(data, "PNG")
        result = await self.request(
            "POST", "v1/analyze/image", files={"file": ("demo.png", data.getvalue())}
        )
        self.assertIn("hello", result["ocr_text"].lower())
        self.assertTrue(result["model_contributions"]["ocr"]["active"])
        self.assertEqual(result["model_contributions"]["ocr"]["contribution"], 0)
        self.assertIsNone(result["model_contributions"]["top_contributor"])

    async def test_sandbox(self):
        base = "sandbox/samples"
        files = {"file": ("skills.txt", b"Skills: PowerShell and Python")}
        s = (await self.request("POST", base, files=files))["sample"]
        self.assertIn("Plaintext", s["magicType"])
        self.assertEqual(s["latestRun"]["verdict"], "SAFE")
        self.assertIn("not executed", s["runs"][0]["executiveSummary"])
        self.assertTrue((await self.request("POST", base, files=files))["deduplicated"])
        path = base + "/" + s["id"]
        report = await self.request(
            "POST",
            path + "/reports",
            json={"target_sha256": "a" * 64, "signatures": [{"name": "test"}]},
        )
        run = (
            await self.request(
                "POST", path + "/analyze", json={"attachedReportId": report["id"]}
            )
        )["run"]
        self.assertTrue(run["attachedReportSummary"]["hashMismatch"])
        self.assertFalse(run["sandboxSignatures"])
        self.assertEqual((await self.request("GET", path + "/export"))["id"], run["id"])
        self.assertEqual(
            (await self.request("POST", path + "/ask", json={"question": "sha256?"}))[
                "answer"
            ],
            s["sha256"],
        )
        await self.request("DELETE", path)
        self.assertEqual((await self.client.get("/api/" + path)).status_code, 404)

    async def test_sandbox_run_history_and_case_consistency(self):
        base = "sandbox/samples"
        upload = await self.request("POST", base, files={
            "file": ("history-check.txt", b"Harmless sandbox history example")
        })
        sample = upload["sample"]
        path = base + "/" + sample["id"]
        first = sample["runs"][0]
        attached = await self.request("POST", path + "/reports", json={
            "target_sha256": sample["sha256"],
            "signatures": [{"name": "Synthetic test observation"}],
        })
        result = await self.request("POST", path + "/analyze", json={
            "profile": "static-triage", "attachedReportId": attached["id"],
            "questions": ["What is the SHA256?"],
        })
        run = result["run"]
        self.assertEqual(run["verdict"], "SUSPICIOUS")
        self.assertEqual(run["qaResults"][0]["answer"], sample["sha256"])
        self.assertEqual(result["sample"]["latestRun"]["id"], run["id"])
        self.assertEqual(result["sample"]["runs"], [run, first])
        for selected in (first, run):
            exported = await self.request("GET", path + "/export", params={"runId": selected["id"]})
            self.assertEqual(exported, selected)
        cases = await self.request("GET", "submissions", params={"search": sample["filename"]})
        latest = next(c for c in cases if c["verdict"] == run["verdict"])
        report = latest["reports"][0]
        self.assertEqual(report["verdict"], "suspicious")
        self.assertEqual(report["note"], run["executiveSummary"])
        self.assertEqual(report["confidence"], run["confidence"])
        self.assertIn("Imported report contains signatures", report["evidence"]["matched_signals"])
        await self.request("DELETE", path)

    async def test_sandbox_failed_run_preserves_history(self):
        base = "sandbox/samples"
        sample = (await self.request("POST", base, files={
            "file": ("history-failure.txt", b"Harmless sandbox failed run example")
        }))["sample"]
        path = base + "/" + sample["id"]
        for payload, status in (({"profile": "invalid"}, 422), ({"attachedReportId": "missing"}, 404)):
            response = await self.client.post("/api/" + path + "/analyze", json=payload)
            self.assertEqual(response.status_code, status)
            self.assertEqual(await self.request("GET", path), sample)
        unknown = await self.request("POST", path + "/reports", json={"extra": "unmapped"})
        second = (await self.request("POST", path + "/analyze", json={
            "attachedReportId": unknown["id"]
        }))["run"]
        self.assertIn("excluded", second["executiveSummary"])
        self.assertEqual(second["sandboxProvider"], "Static only")
        await self.request("DELETE", path)

    async def test_sandbox_chunk_and_gzip_report(self):
        base = "sandbox/samples"
        upload_id = "contract-chunk-upload"
        raw = b"Chunked sample: " + (b"x" * 4096)
        first = raw[:2048]
        second = raw[2048:]
        for index, chunk in enumerate((first, second)):
            result = await self.request(
                "POST",
                base + "/upload-chunk",
                json={
                    "uploadId": upload_id,
                    "filename": "chunked.txt",
                    "profile": "windows-10-x64",
                    "autoAnalyze": True,
                    "chunkIndex": index,
                    "totalChunks": 2,
                    "dataBase64": base64.b64encode(chunk).decode("ascii"),
                },
            )
            if index == 0:
                self.assertEqual(result["status"], "chunk_received")
            else:
                s = result["sample"]
        path = base + "/" + s["id"]
        json_gzip = gzip.compress(
            b'{"target_sha256":"a","signatures":[{"name":"gzip-rule"}]}'
        )
        attached = await self.request(
            "POST",
            path + "/reports",
            files={"file": ("report.json.gz", json_gzip, "application/gzip")},
        )
        self.assertEqual(attached["format"], "generic-sandbox")
        self.assertEqual(attached["signatureCount"], 1)
        await self.request("DELETE", path)

    async def test_mapping(self):
        r = await self.request(
            "POST",
            "sandbox/rest-mapping/preview",
            json={
                "sample": {"items": [{"name": "item"}]},
                "mapping": {"hosts": "$.items[*].name"},
            },
        )
        self.assertEqual(r["channels"]["hosts"]["kept"], 1)

    async def test_provider_secret(self):
        r = await self.request(
            "PUT",
            "llm/config",
            json={"provider": "openai", "apiKey": "test-placeholder-only"},
        )
        self.assertNotIn("test-placeholder-only", str(r))
        await self.request("DELETE", "llm/config")
