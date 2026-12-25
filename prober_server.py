#!/usr/bin/env python3
"""
prober_server.py — Lightweight HTTP API + SQLite cache wrapper for Prober-M1.

Designed to run locally or inside Docker so vulnerability management workflows
(such as qwen_sca_agent.py) can enrich Trivy CVEs with fix commits, fixed versions,
and exact vulnerable files/functions via simple HTTP calls.

Endpoints:
  GET  /health          Health check & default model info
  GET  /models          List supported AI models/providers and credential readiness
  GET  /cve/<cve_id>    Enrich a single CVE (supports ?ai_model=...&source=osv&enrich=1&refresh=0)
  POST /cve/batch       Enrich up to 20 CVEs in one call
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

from flask import Flask, jsonify, request

import config
from library import list_supported_models, resolve_model_spec
from prober import get_vulnerability_fix_data

app = Flask(__name__)

CACHE_DB_PATH = Path(os.environ.get("PROBER_CACHE_DB", str(Path(__file__).resolve().parent / "prober_cache.sqlite3")))
CACHE_TTL_SECONDS = int(os.environ.get("PROBER_CACHE_TTL_HOURS", "168")) * 3600  # 7 days default
DEFAULT_AI_MODEL = os.environ.get("PROBER_DEFAULT_AI_MODEL", "openai")
DEFAULT_SOURCE = os.environ.get("PROBER_DEFAULT_SOURCE", "osv")
PROBER_API_KEY = os.environ.get("PROBER_API_KEY", "").strip()
MAX_BATCH_SIZE = int(os.environ.get("PROBER_MAX_BATCH_SIZE", "20"))

_ID_RE = re.compile(r"^(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$", re.IGNORECASE)
_DB_LOCK = threading.Lock()


def _init_cache_db(db_path: Path | None = None) -> None:
    target = db_path or CACHE_DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    with _DB_LOCK:
        with sqlite3.connect(target) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cve_cache (
                    cve_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    enriched INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (cve_id, source, provider, model, enriched)
                )
                """
            )
            conn.commit()


def _cache_get(
    cve_id: str,
    source: str,
    provider: str,
    model: str,
    enriched: bool,
    db_path: Path | None = None,
) -> dict | None:
    target = db_path or CACHE_DB_PATH
    if not target.exists():
        return None
    with _DB_LOCK:
        with sqlite3.connect(target) as conn:
            row = conn.execute(
                """
                SELECT created_at, payload_json
                FROM cve_cache
                WHERE cve_id = ? AND source = ? AND provider = ? AND model = ? AND enriched = ?
                """,
                (cve_id.upper(), source.lower(), provider, model, int(enriched)),
            ).fetchone()
    if not row:
        return None
    created_at, payload_json = row
    if CACHE_TTL_SECONDS > 0 and (time.time() - created_at) > CACHE_TTL_SECONDS:
        return None
    try:
        return json.loads(payload_json)
    except json.JSONDecodeError:
        return None


def _cache_set(
    cve_id: str,
    source: str,
    provider: str,
    model: str,
    enriched: bool,
    payload: dict,
    db_path: Path | None = None,
) -> None:
    target = db_path or CACHE_DB_PATH
    _init_cache_db(target)
    with _DB_LOCK:
        with sqlite3.connect(target) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO cve_cache
                    (cve_id, source, provider, model, enriched, created_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id.upper(),
                    source.lower(),
                    provider,
                    model,
                    int(enriched),
                    time.time(),
                    json.dumps(payload),
                ),
            )
            conn.commit()


def _check_auth():
    expected = os.environ.get("PROBER_API_KEY", PROBER_API_KEY).strip()
    if not expected:
        return None
    provided = request.headers.get("X-API-Key", "").strip()
    if not provided:
        auth = request.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
    if provided != expected:
        return jsonify({"error": "Unauthorized: invalid or missing API key"}), 401
    return None


def _parse_bool(val, default: bool) -> bool:
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def _normalize_vuln_id(raw_id: str) -> str:
    """Normalize CVE IDs to uppercase (CVE-...) and GHSA IDs to OSV's exact casing (GHSA-xxxx-xxxx-xxxx)."""
    s = (raw_id or "").strip()
    if s.upper().startswith("GHSA-"):
        return "GHSA-" + s[5:].lower()
    return s.upper()


def _lookup_single_cve(
    cve_id: str,
    ai_model: str,
    source: str,
    model_override: str | None = None,
    reasoning_effort: str | None = None,
    base_url: str | None = None,
    enable_enrichment: bool = True,
    refresh: bool = False,
) -> tuple[dict, int]:
    cleaned_id = _normalize_vuln_id(cve_id)
    if not _ID_RE.match(cleaned_id):
        return {"error": f"Invalid vulnerability ID '{cve_id}'. Expected CVE-YYYY-NNNN or GHSA-xxxx-xxxx-xxxx."}, 400

    src = (source or DEFAULT_SOURCE).strip().lower()
    if src not in ("osv", "nvd"):
        return {"error": f"Invalid source '{source}'. Must be 'osv' or 'nvd'."}, 400

    try:
        provider, resolved_model = resolve_model_spec(ai_model, model_override=model_override)
        if base_url and provider == "openai":
            provider = "local"
    except ValueError as exc:
        return {"error": str(exc)}, 400

    start = time.time()
    if not refresh:
        cached = _cache_get(cleaned_id, src, provider, resolved_model, enable_enrichment)
        if cached is not None:
            result = dict(cached)
            result["cached"] = True
            result["elapsed_sec"] = round(time.time() - start, 3)
            return result, 200

    # Capture internal print diagnostics so server output stays clean
    log_buf = io.StringIO()
    effective_src = src
    try:
        with contextlib.redirect_stdout(log_buf):
            data = get_vulnerability_fix_data(
                cleaned_id,
                os.environ.get("GITHUB_TOKEN", config.AppConfig.GITHUB_TOKEN),
                ai_model,
                src,
                model_override=model_override,
                reasoning_effort=reasoning_effort,
                base_url=base_url,
                enable_enrichment=enable_enrichment,
            )
            # Automatic NVD fallback when OSV has no record for legacy CVEs (e.g. CVE-2015-9235)
            if not data and src == "osv" and cleaned_id.startswith("CVE-"):
                effective_src = "nvd"
                data = get_vulnerability_fix_data(
                    cleaned_id,
                    os.environ.get("GITHUB_TOKEN", config.AppConfig.GITHUB_TOKEN),
                    ai_model,
                    "nvd",
                    model_override=model_override,
                    reasoning_effort=reasoning_effort,
                    base_url=base_url,
                    enable_enrichment=enable_enrichment,
                )
    except Exception as exc:
        return {
            "error": f"Prober lookup failed for {cleaned_id}: {exc}",
            "cve_id": cleaned_id,
            "ai_provider": provider,
            "ai_model": resolved_model,
        }, 502

    if not data:
        return {"error": f"No vulnerability data found for {cleaned_id} in {effective_src}", "cve_id": cleaned_id}, 404

    _cache_set(cleaned_id, src, provider, resolved_model, enable_enrichment, data)
    result = dict(data)
    result["source_used"] = effective_src
    result["cached"] = False
    result["elapsed_sec"] = round(time.time() - start, 3)
    return result, 200


@app.get("/health")
def health():
    _init_cache_db()
    return jsonify({
        "status": "ok",
        "default_ai_model": DEFAULT_AI_MODEL,
        "default_source": DEFAULT_SOURCE,
        "cache_db": str(CACHE_DB_PATH),
    })


@app.get("/models")
def models():
    auth_err = _check_auth()
    if auth_err:
        return auth_err
    return jsonify({"models": list_supported_models()})


@app.get("/cve/<cve_id>")
def get_cve(cve_id: str):
    auth_err = _check_auth()
    if auth_err:
        return auth_err

    ai_model = request.args.get("ai_model") or request.args.get("provider") or DEFAULT_AI_MODEL
    source = request.args.get("source") or DEFAULT_SOURCE
    model_override = request.args.get("model") or None
    reasoning_effort = request.args.get("reasoning_effort") or None
    base_url = request.args.get("base_url") or None
    enable_enrichment = _parse_bool(request.args.get("enrich"), default=True)
    refresh = _parse_bool(request.args.get("refresh"), default=False)

    payload, status = _lookup_single_cve(
        cve_id=cve_id,
        ai_model=ai_model,
        source=source,
        model_override=model_override,
        reasoning_effort=reasoning_effort,
        base_url=base_url,
        enable_enrichment=enable_enrichment,
        refresh=refresh,
    )
    return jsonify(payload), status


@app.post("/cve/batch")
def batch_cve():
    auth_err = _check_auth()
    if auth_err:
        return auth_err

    body = request.get_json(silent=True) or {}
    cves = body.get("cves")
    if not isinstance(cves, list) or not cves:
        return jsonify({"error": "Request JSON must include a non-empty 'cves' list."}), 400
    if len(cves) > MAX_BATCH_SIZE:
        return jsonify({"error": f"Batch size {len(cves)} exceeds limit of {MAX_BATCH_SIZE}."}), 400

    ai_model = body.get("ai_model") or DEFAULT_AI_MODEL
    source = body.get("source") or DEFAULT_SOURCE
    model_override = body.get("model") or None
    reasoning_effort = body.get("reasoning_effort") or None
    base_url = body.get("base_url") or None
    enable_enrichment = _parse_bool(body.get("enrich"), default=True)
    refresh = _parse_bool(body.get("refresh"), default=False)

    results = []
    for cid in cves:
        payload, status = _lookup_single_cve(
            cve_id=str(cid),
            ai_model=ai_model,
            source=source,
            model_override=model_override,
            reasoning_effort=reasoning_effort,
            base_url=base_url,
            enable_enrichment=enable_enrichment,
            refresh=refresh,
        )
        results.append({"cve_id": _normalize_vuln_id(str(cid)), "status": status, "result": payload})

    return jsonify({"count": len(results), "results": results}), 200


if __name__ == "__main__":
    _init_cache_db()
    host = os.environ.get("PROBER_HOST", "127.0.0.1")
    port = int(os.environ.get("PROBER_PORT", "8090"))
    print(f"Starting Prober-M1 HTTP service on http://{host}:{port} (default model={DEFAULT_AI_MODEL})")
    app.run(host=host, port=port, threaded=True)
