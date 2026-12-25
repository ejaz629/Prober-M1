from __future__ import annotations

import ast
import asyncio
import json
import os
import requests
import regex as re
from bs4 import BeautifulSoup
from config import AppConfig

try:
    import tiktoken
except ImportError:
    tiktoken = None

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

# # Define project information (kept for backwards compatibility)
PROJECT_ID = AppConfig.Google_PROJECT_ID
LOCATION = AppConfig.LOCATION
MODEL_ID = AppConfig.GEMINI_MODEL

SYSTEM_INSTRUCTION_LINES = [
    "You are an expert Software Vulnerability Management Analyst.",
    "Your mission is to identify, assess, and prioritize software vulnerabilities in systems.",
    "You should answer the questions asked in the prompt relevant to identification of fix/patch commits,"
    " vulnerable files and functions, and other vulnerability relevant information.",
]
SYSTEM_INSTRUCTION = " ".join(SYSTEM_INSTRUCTION_LINES)

EXPECTED_RESULT_KEYS = (
    "fix_commit",
    "fixed_versions",
    "fix_exists",
    "vulnerability_details",
    "vulnerable_artifacts",
    "repo",
)


def _get_setting(env_name: str, default_value: str = "") -> str:
    """Read a runtime env var first, falling back to AppConfig defaults."""
    val = os.environ.get(env_name)
    if val is not None and val != "":
        return val
    return default_value


def _normalize_openai_base_url(url: str) -> str:
    """Normalize URLs like http://host:8000/v1/chat/completions -> http://host:8000/v1."""
    cleaned = (url or "").strip().rstrip("/")
    for suffix in ("/chat/completions", "/completions", "/responses"):
        if cleaned.endswith(suffix):
            cleaned = cleaned[: -len(suffix)]
            break
    return cleaned


def _get_openai_client(api_key: str | None = None, base_url: str | None = None):
    if OpenAI is None:
        raise ImportError("The 'openai' package is required. Install with: pip install openai")
    key = api_key if api_key is not None else _get_setting("OPENAI_API_KEY", AppConfig.OPENAI_API_KEY)
    if base_url:
        return OpenAI(api_key=key or "local-sec-eval-key", base_url=_normalize_openai_base_url(base_url))
    if not key:
        raise ValueError("Missing OPENAI_API_KEY. Set OPENAI_API_KEY in environment or .env.")
    # Pin official OpenAI base_url explicitly so LOCAL_LLM_BASE_URL / OPENAI_BASE_URL env vars never hijack OpenAI calls
    return OpenAI(api_key=key, base_url="https://api.openai.com/v1")


def _is_openai_reasoning_model(model_name: str) -> bool:
    m = (model_name or "").lower().strip()
    return (
        m.startswith("gpt-5")
        or m.startswith("gpt-6")
        or m.startswith("o1")
        or m.startswith("o3")
        or m.startswith("o4")
    )


def _claude_forbids_temperature(model_name: str) -> bool:
    m = (model_name or "").lower().strip()
    return any(
        m.startswith(prefix)
        for prefix in (
            "claude-opus-4",
            "claude-opus-5",
            "claude-sonnet-4",
            "claude-sonnet-5",
            "claude-4",
            "claude-5",
        )
    )


def _is_gemini4_model(model_name: str) -> bool:
    m = (model_name or "").lower().strip()
    return m.startswith("gemini-4") or "carbon" in m or "argon" in m


def resolve_model_spec(ai_model: str, model_override: str | None = None) -> tuple[str, str]:
    """
    Resolve a CLI/API model name or alias into (provider, concrete_model_id).

    Providers: 'openai', 'claude', 'gemini', 'sec-gemini', 'local'.
    """
    raw = (ai_model or "").strip()
    key = raw.lower()

    default_openai = _get_setting("OPENAI_MODEL", AppConfig.OPENAI_MODEL)
    default_claude = _get_setting("CLAUDE_MODEL", AppConfig.CLAUDE_MODEL)
    default_gemini = _get_setting("GEMINI_MODEL", AppConfig.GEMINI_MODEL)
    default_sg = _get_setting("SG_MODEL", AppConfig.SG_MODEL)
    default_local = _get_setting(
        "LOCAL_LLM_MODEL",
        _get_setting("MODEL", AppConfig.LOCAL_LLM_MODEL),
    )

    alias_map = {
        # OpenAI
        "openai": ("openai", default_openai),
        "gpt-5.6": ("openai", "gpt-5.6"),
        "gpt5.6": ("openai", "gpt-5.6"),
        "gpt-6-sol": ("openai", "gpt-6-sol"),
        "gpt6-sol": ("openai", "gpt-6-sol"),
        "gpt-6-astra": ("openai", "gpt-6-astra"),
        "gpt6-astra": ("openai", "gpt-6-astra"),
        "gpt-5": ("openai", "gpt-5"),
        "gpt-4o": ("openai", "gpt-4o"),
        "gpt-4o-mini": ("openai", "gpt-4o-mini"),
        # Anthropic Claude
        "claude": ("claude", default_claude),
        "anthropic": ("claude", default_claude),
        "claude-opus-5-5": ("claude", "claude-opus-5-5"),
        "opus-5.5": ("claude", "claude-opus-5-5"),
        "opus-5-5": ("claude", "claude-opus-5-5"),
        "opus55": ("claude", "claude-opus-5-5"),
        "claude-opus-4-8": ("claude", "claude-opus-4-8"),
        "opus-4.8": ("claude", "claude-opus-4-8"),
        "opus-4-8": ("claude", "claude-opus-4-8"),
        "opus48": ("claude", "claude-opus-4-8"),
        # Google Gemini / Vertex AI (Carbon & Argon)
        "gemini": ("gemini", default_gemini),
        "carbon": ("gemini", "gemini-4-carbon"),
        "gemini-4-carbon": ("gemini", "gemini-4-carbon"),
        "argon": ("gemini", "gemini-4-argon"),
        "gemini-4-argon": ("gemini", "gemini-4-argon"),
        # Sec-Gemini (Carbon & Argon via sec-gemini SDK)
        "sec-gemini": ("sec-gemini", default_sg),
        "secgemini": ("sec-gemini", default_sg),
        "sg": ("sec-gemini", default_sg),
        "sec-gemini-carbon": ("sec-gemini", "gemini-4-carbon"),
        "sg-carbon": ("sec-gemini", "gemini-4-carbon"),
        "sec-gemini-argon": ("sec-gemini", "gemini-4-argon"),
        "sg-argon": ("sec-gemini", "gemini-4-argon"),
        # Local OpenAI-compatible (Qwen4 / vLLM / llama.cpp)
        "qwen4": ("local", default_local),
        "local": ("local", default_local),
        "vllm": ("local", default_local),
        "openai-compatible": ("local", default_local),
    }

    if key in alias_map:
        provider, model_id = alias_map[key]
    elif key.startswith(("gpt-", "o1", "o3", "o4", "chatgpt-")):
        provider, model_id = "openai", raw
    elif key.startswith("claude-"):
        provider, model_id = "claude", raw
    elif key.startswith("gemini-"):
        provider, model_id = "gemini", raw
    elif key.startswith(("sec-gemini:", "secgemini:", "sg:")):
        provider, model_id = "sec-gemini", raw.split(":", 1)[1].strip() or default_sg
    elif key.startswith(("qwen", "local:")) or "/" in raw:
        provider = "local"
        model_id = raw.split(":", 1)[1].strip() if key.startswith("local:") else raw
    else:
        raise ValueError(
            f"Unsupported AI model '{ai_model}'. Supported providers/models include: "
            "openai (gpt-5.6, gpt-6-sol, gpt-6-astra, gpt-5, gpt-4o), "
            "claude (claude-opus-5-5, claude-opus-4-8), "
            "gemini / carbon / argon (gemini-4-carbon, gemini-4-argon), "
            "sec-gemini (sg-carbon, sg-argon), and local / qwen4."
        )

    if model_override:
        model_id = model_override.strip()

    return provider, model_id


def list_supported_models() -> list[dict]:
    """Return structured info about built-in models and current credential status."""
    has_openai = bool(_get_setting("OPENAI_API_KEY", AppConfig.OPENAI_API_KEY))
    has_claude = bool(_get_setting("ANTHROPIC_API_KEY", AppConfig.ANTHROPIC_API_KEY))
    has_gemini_key = bool(
        _get_setting("GEMINI_API_KEY", "")
        or _get_setting("GOOGLE_API_KEY", AppConfig.GEMINI_API_KEY)
    )
    has_sg = bool(_get_setting("SEC_GEMINI_API_KEY", AppConfig.SEC_GEMINI_API_KEY))
    local_url = _normalize_openai_base_url(
        _get_setting(
            "LOCAL_LLM_BASE_URL",
            _get_setting("LLM_URL", _get_setting("OPENAI_BASE_URL", AppConfig.LOCAL_LLM_BASE_URL)),
        )
    )

    return [
        {
            "provider": "openai",
            "aliases": ["openai", "gpt-5.6", "gpt-6-sol", "gpt-6-astra", "gpt-5", "gpt-4o"],
            "default_model": _get_setting("OPENAI_MODEL", AppConfig.OPENAI_MODEL),
            "auth": "OPENAI_API_KEY (configured)" if has_openai else "OPENAI_API_KEY (missing)",
        },
        {
            "provider": "claude",
            "aliases": ["claude", "claude-opus-5-5", "claude-opus-4-8"],
            "default_model": _get_setting("CLAUDE_MODEL", AppConfig.CLAUDE_MODEL),
            "auth": "ANTHROPIC_API_KEY (configured)" if has_claude else "ANTHROPIC_API_KEY (missing)",
        },
        {
            "provider": "gemini",
            "aliases": ["gemini", "carbon", "argon", "gemini-4-carbon", "gemini-4-argon"],
            "default_model": _get_setting("GEMINI_MODEL", AppConfig.GEMINI_MODEL),
            "auth": (
                "GEMINI_API_KEY/GOOGLE_API_KEY (configured)"
                if has_gemini_key
                else f"Vertex AI ADC (project={_get_setting('GOOGLE_CLOUD_PROJECT', AppConfig.Google_PROJECT_ID)}) or set GEMINI_API_KEY"
            ),
        },
        {
            "provider": "sec-gemini",
            "aliases": ["sec-gemini", "sg-carbon", "sg-argon"],
            "default_model": _get_setting("SG_MODEL", AppConfig.SG_MODEL),
            "auth": "SEC_GEMINI_API_KEY (configured)" if has_sg else "SEC_GEMINI_API_KEY (missing)",
        },
        {
            "provider": "local",
            "aliases": ["qwen4", "local", "vllm"],
            "default_model": _get_setting("LOCAL_LLM_MODEL", _get_setting("MODEL", AppConfig.LOCAL_LLM_MODEL)),
            "auth": f"OpenAI-compatible endpoint ({local_url})",
        },
    ]


def get_vulnerability_prompt(pages_content) -> str:
    """
    Generates the common prompt for extracting vulnerability-related information.
    """
    return f"""
        Extract the following information from the CVE description:

        1. Git fix commit hash or fix commit link that fixes the vulnerability. Make sure the fix commit is a link, not just a hash. Also mention the pull request link that fixes the vulnerability, if it exists. If no such information is available, reply 'None'. Name the key as "fix_commit".

        2. Fixed version after the fix/patches commit is applied, no other words should be included with version. Return in a list format, if available; otherwise reply 'None'. If more than one version is returned, order them from lowest to highest version number. Name the list as "fixed_versions".

        3. Confirm whether a fix for the vulnerability exists. Reply with 'Yes' if the fix is mentioned, otherwise reply 'No'. Name the key as "fix_exists".

        4. Briefly describe the vulnerability along with the CVE ID. Ensure the CVE ID is included in the description. Name the key as "vulnerability_details".

        5. Based on the provided data, extract the vulnerable source files, vulnerable functions by considering the CVE ID. Name the key as "vulnerable_artifacts".

        6. Based on the provided data, extract the project repo URL (e.g., GitHub project URL or any other URL pointing to the open-source project URL). Name the key as "repo". If no project URL is available, reply "None".

        Please provide the response as a single valid JSON object. It should begin with "{{" and end with "}}".
        The JSON object must have the following keys: "fix_commit", "fixed_versions", "fix_exists", "vulnerability_details", "vulnerable_artifacts", and "repo". Do not include any markdown code fences or extra commentary.

        Git content: "{pages_content}"
    """


def _extract_gemini_rest_text(resp_json: dict) -> str:
    """Extract non-thought text parts from a Gemini / Vertex generateContent JSON response."""
    candidates = resp_json.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"Gemini returned no candidates: {resp_json}")
    parts = (candidates[0].get("content") or {}).get("parts") or []
    answer_parts = [
        p.get("text", "")
        for p in parts
        if isinstance(p, dict) and p.get("text") and not p.get("thought")
    ]
    if answer_parts:
        return "".join(answer_parts).strip()
    # Fallback if all parts were tagged or unstructured
    fallback_parts = [p.get("text", "") for p in parts if isinstance(p, dict) and p.get("text")]
    return "".join(fallback_parts).strip()


def _call_gemini_api_rest(prompt_text: str, model_name: str, api_key: str, reasoning_effort: str | None = None) -> str:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
    gen_config: dict = {"maxOutputTokens": 8192}
    if not _is_gemini4_model(model_name):
        gen_config.update({"temperature": 0.2, "topP": 1.0, "topK": 32})
    elif reasoning_effort:
        level = reasoning_effort.strip().upper()
        if level in ("LOW", "MEDIUM", "HIGH"):
            gen_config["thinkingConfig"] = {"thinkingLevel": level}

    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION}]},
        "contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
        "generationConfig": gen_config,
    }
    response = requests.post(
        url,
        headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
        json=payload,
        timeout=300,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Gemini API error ({response.status_code}) for '{model_name}': {response.text}")
    return _extract_gemini_rest_text(response.json())


def _call_vertex_rest(prompt_text: str, model_name: str, project_id: str, location: str, reasoning_effort: str | None = None) -> str:
    import google.auth
    from google.auth.transport.requests import Request as GoogleAuthRequest

    credentials, detected_project = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )
    credentials.refresh(GoogleAuthRequest())
    proj = project_id or detected_project
    if not proj:
        raise ValueError("Missing Google Cloud project ID for Vertex AI (set GOOGLE_CLOUD_PROJECT).")

    host = "aiplatform.googleapis.com" if location == "global" else f"{location}-aiplatform.googleapis.com"
    url = (
        f"https://{host}/v1/projects/{proj}/locations/{location}"
        f"/publishers/google/models/{model_name}:generateContent"
    )
    gen_config: dict = {"maxOutputTokens": 8192}
    if not _is_gemini4_model(model_name):
        gen_config.update({"temperature": 0.2, "topP": 1.0, "topK": 32})
    elif reasoning_effort:
        level = reasoning_effort.strip().upper()
        if level in ("LOW", "MEDIUM", "HIGH"):
            gen_config["thinkingConfig"] = {"thinkingLevel": level}

    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION}]},
        "contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
        "generationConfig": gen_config,
    }
    response = requests.post(
        url,
        headers={
            "Authorization": f"Bearer {credentials.token}",
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=300,
    )
    if response.status_code != 200:
        raise RuntimeError(
            f"Vertex AI error ({response.status_code}) for '{model_name}' (project={proj}, location={location}): {response.text}"
        )
    return _extract_gemini_rest_text(response.json())


def gemini_generate_vulnerability_response(
    pages_content,
    model_name: str | None = None,
    reasoning_effort: str | None = None,
):
    """
    Calls Google Gemini (Carbon / Argon / Gemini models) via:
      1. Google AI Studio Gemini API if GEMINI_API_KEY / GOOGLE_API_KEY is set (unless USE_VERTEXAI=1),
      2. Vertex AI (global endpoint for gemini-4-carbon / gemini-4-argon, regional for legacy models),
      3. Automatic Sec-Gemini fallback for Carbon/Argon when SEC_GEMINI_API_KEY is set and GCP ADC is absent.
    """
    target_model = model_name or _get_setting("GEMINI_MODEL", AppConfig.GEMINI_MODEL)
    prompt_text = truncate_prompt(get_vulnerability_prompt(pages_content), model=target_model, max_tokens=200000)

    use_vertex = os.environ.get("USE_VERTEXAI", "").lower() in ("1", "true", "yes")
    gemini_api_key = _get_setting(
        "GEMINI_API_KEY",
        _get_setting("GOOGLE_API_KEY", AppConfig.GEMINI_API_KEY),
    )

    # Path 1: Google AI Studio / Gemini API key
    if gemini_api_key and not use_vertex:
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=gemini_api_key)
            cfg_kwargs: dict = {
                "system_instruction": SYSTEM_INSTRUCTION,
                "max_output_tokens": 8192,
            }
            if not _is_gemini4_model(target_model):
                cfg_kwargs.update({"temperature": 0.2, "top_p": 1.0, "top_k": 32})
            response = client.models.generate_content(
                model=target_model,
                contents=prompt_text,
                config=types.GenerateContentConfig(**cfg_kwargs),
            )
            return response.text
        except ImportError:
            return _call_gemini_api_rest(
                prompt_text, target_model, gemini_api_key, reasoning_effort=reasoning_effort
            )

    # Path 2: Vertex AI (global for Gemini 4 Carbon/Argon; regional for older Vertex models)
    project_id = _get_setting("GOOGLE_CLOUD_PROJECT", AppConfig.Google_PROJECT_ID)
    location = (
        _get_setting("GEMINI_LOCATION", AppConfig.GEMINI_LOCATION)
        if _is_gemini4_model(target_model)
        else _get_setting("GOOGLE_CLOUD_LOCATION", AppConfig.LOCATION)
    )

    try:
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(vertexai=True, project=project_id, location=location)
            cfg_kwargs = {
                "system_instruction": SYSTEM_INSTRUCTION,
                "max_output_tokens": 8192,
            }
            if not _is_gemini4_model(target_model):
                cfg_kwargs.update({"temperature": 0.2, "top_p": 1.0, "top_k": 32})
            response = client.models.generate_content(
                model=target_model,
                contents=prompt_text,
                config=types.GenerateContentConfig(**cfg_kwargs),
            )
            return response.text
        except ImportError:
            if location == "global" or _is_gemini4_model(target_model):
                return _call_vertex_rest(
                    prompt_text,
                    target_model,
                    project_id,
                    location,
                    reasoning_effort=reasoning_effort,
                )

            import vertexai
            from vertexai.generative_models import (
                GenerationConfig,
                GenerativeModel,
                HarmBlockThreshold,
                HarmCategory,
            )

            vertexai.init(project=project_id, location=location)
            example_model = GenerativeModel(
                target_model,
                system_instruction=SYSTEM_INSTRUCTION_LINES,
            )
            gemini_generation_config = GenerationConfig(
                temperature=0.2,
                top_p=1.0,
                top_k=32,
                candidate_count=1,
                max_output_tokens=8192,
            )
            safety_settings = {
                HarmCategory.HARM_CATEGORY_HARASSMENT: HarmBlockThreshold.OFF,
                HarmCategory.HARM_CATEGORY_HATE_SPEECH: HarmBlockThreshold.OFF,
                HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT: HarmBlockThreshold.OFF,
                HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT: HarmBlockThreshold.OFF,
            }
            response = example_model.generate_content(
                prompt_text,
                generation_config=gemini_generation_config,
                safety_settings=safety_settings,
            )
            return response.text
    except Exception as vertex_err:
        sg_key = _get_setting("SEC_GEMINI_API_KEY", AppConfig.SEC_GEMINI_API_KEY)
        if _is_gemini4_model(target_model) and sg_key:
            print(f"[INFO] Vertex AI unavailable ({vertex_err}); falling back to Sec-Gemini for '{target_model}'.")
            return sec_gemini_generate_vulnerability_response(pages_content, model_name=target_model)
        raise RuntimeError(
            f"Failed to call Gemini model '{target_model}'. Set GEMINI_API_KEY for Google AI Studio, "
            f"configure Google Cloud ADC for Vertex AI (project={project_id}, location={location}), "
            f"or set SEC_GEMINI_API_KEY and use --ai-model sg-carbon / sg-argon. Underlying error: {vertex_err}"
        ) from vertex_err


def sec_gemini_generate_vulnerability_response(
    pages_content,
    model_name: str | None = None,
):
    """
    Calls Google Sec-Gemini (e.g., gemini-4-carbon or gemini-4-argon) via the `sec-gemini` SDK.
    Requires `SEC_GEMINI_API_KEY` and `pip install sec-gemini`.
    """
    target_model = model_name or _get_setting("SG_MODEL", AppConfig.SG_MODEL)
    api_key = _get_setting("SEC_GEMINI_API_KEY", AppConfig.SEC_GEMINI_API_KEY)
    if not api_key:
        raise ValueError(
            f"Missing SEC_GEMINI_API_KEY for Sec-Gemini model '{target_model}'. "
            "Set SEC_GEMINI_API_KEY in environment or .env."
        )

    try:
        import sec_gemini
    except ImportError as exc:
        raise ImportError(
            "The 'sec-gemini' Python package is required for Sec-Gemini models. "
            "Install it with: pip install sec-gemini"
        ) from exc

    prompt_text = truncate_prompt(get_vulnerability_prompt(pages_content), model=target_model, max_tokens=200000)
    full_prompt = f"{SYSTEM_INSTRUCTION}\n\n{prompt_text}"
    meta = {"config.model": target_model}

    async def _run_async() -> str:
        sg_cls = getattr(sec_gemini, "SecGemini", None)
        if sg_cls is None:
            raise RuntimeError("Installed 'sec-gemini' package does not expose 'SecGemini'.")

        client = sg_cls(api_key=api_key)

        # Support async context manager SDK (sec-gemini >= 3.x)
        if hasattr(client, "__aenter__"):
            async with client as active_client:
                if hasattr(active_client, "start") and asyncio.iscoroutinefunction(active_client.start):
                    await active_client.start()

                if hasattr(active_client, "sessions") and hasattr(active_client.sessions, "create"):
                    try:
                        session = await active_client.sessions.create(
                            name="prober-m1",
                            description="Prober-M1 vulnerability fix extraction",
                            meta=meta,
                        )
                    except TypeError:
                        session = await active_client.sessions.create()

                    if hasattr(session, "query"):
                        res = session.query(full_prompt)
                        if asyncio.iscoroutine(res):
                            res = await res
                        return getattr(res, "text", None) or getattr(res, "content", None) or str(res)

                    try:
                        await session.prompt(full_prompt, meta=meta)
                    except TypeError:
                        await session.prompt(full_prompt)

                    chunks: list[str] = []
                    async for msg in session.messages.stream():
                        mtype = msg.get("message_type", "") if isinstance(msg, dict) else getattr(msg, "message_type", "")
                        content = msg.get("content", "") if isinstance(msg, dict) else getattr(msg, "content", "")
                        if str(mtype).upper() in ("MESSAGE_TYPE_RESPONSE", "RESPONSE", "RESULT") and content:
                            chunks.append(str(content))
                    return "\n".join(chunks).strip()

                if hasattr(active_client, "create_session"):
                    create_fn = active_client.create_session
                    try:
                        session = create_fn(meta=meta)
                    except TypeError:
                        session = create_fn()
                    if asyncio.iscoroutine(session):
                        session = await session
                    res = session.query(full_prompt)
                    if asyncio.iscoroutine(res):
                        res = await res
                    return getattr(res, "text", None) or getattr(res, "content", None) or str(res)

        # Fallback for synchronous SecGemini SDK
        if hasattr(client, "create_session"):
            try:
                session = client.create_session(meta=meta)
            except TypeError:
                session = client.create_session()
            res = session.query(full_prompt)
            return getattr(res, "text", None) or getattr(res, "content", None) or str(res)

        raise RuntimeError("Unsupported 'sec-gemini' SDK interface.")

    return asyncio.run(_run_async())


def claude_generate_vulnerability_response(
    pages_text,
    model_name: str | None = None,
    max_tokens: int | None = None,
):
    """
    Calls Anthropic Claude models (e.g., claude-opus-5-5, claude-opus-4-8).
    Uses the `anthropic` SDK if installed, otherwise calls Anthropic's Messages REST API directly.
    """
    target_model = model_name or _get_setting("CLAUDE_MODEL", AppConfig.CLAUDE_MODEL)
    api_key = _get_setting("ANTHROPIC_API_KEY", AppConfig.ANTHROPIC_API_KEY)
    if not api_key:
        raise ValueError(
            f"Missing ANTHROPIC_API_KEY for Claude model '{target_model}'. "
            "Set ANTHROPIC_API_KEY in environment or .env."
        )

    out_tokens = max_tokens or int(_get_setting("CLAUDE_MAX_TOKENS", str(AppConfig.CLAUDE_MAX_TOKENS)))
    api_version = _get_setting("CLAUDE_API_VERSION", AppConfig.CLAUDE_API_VERSION)
    prompt = truncate_prompt(get_vulnerability_prompt(pages_text), model=target_model, max_tokens=180000)

    payload: dict = {
        "model": target_model,
        "max_tokens": out_tokens,
        "system": SYSTEM_INSTRUCTION,
        "messages": [{"role": "user", "content": prompt}],
    }
    if not _claude_forbids_temperature(target_model):
        payload["temperature"] = 0.1

    try:
        import anthropic

        client = anthropic.Anthropic(api_key=api_key)
        response = client.messages.create(**payload)
        text_blocks = [
            getattr(block, "text", "")
            for block in (response.content or [])
            if getattr(block, "type", None) == "text" and getattr(block, "text", None)
        ]
        return "".join(text_blocks).strip()
    except ImportError:
        response = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": api_version,
                "content-type": "application/json",
            },
            json=payload,
            timeout=300,
        )
        if response.status_code != 200:
            raise RuntimeError(
                f"Anthropic API error ({response.status_code}) for '{target_model}': {response.text}"
            )
        body = response.json()
        text_blocks = [
            block.get("text", "")
            for block in (body.get("content") or [])
            if isinstance(block, dict) and block.get("type") == "text" and block.get("text")
        ]
        return "".join(text_blocks).strip()


def truncate_prompt(text, model="gpt-5.6", max_tokens=120000):
    """
    Truncate text so it doesn't exceed the model's context limit.
    Falls back cleanly to o200k_base / cl100k_base or a char budget when offline or for unknown model IDs.
    """
    if not isinstance(text, str):
        text = str(text)

    if tiktoken is not None:
        enc = None
        try:
            enc = tiktoken.encoding_for_model(model)
        except Exception:
            for fallback_enc in ("o200k_base", "cl100k_base"):
                try:
                    enc = tiktoken.get_encoding(fallback_enc)
                    break
                except Exception:
                    continue

        if enc is not None:
            tokens = enc.encode(text)
            if len(tokens) > max_tokens:
                print(f"[WARN] Input too long ({len(tokens)} tokens). Truncating to {max_tokens} tokens.")
                tokens = tokens[:max_tokens]
            return enc.decode(tokens)

    # Offline / airgapped fallback (~4 chars per token)
    max_chars = max_tokens * 4
    if len(text) > max_chars:
        print(f"[WARN] Input too long ({len(text)} chars). Truncating to {max_chars} chars.")
        return text[:max_chars]
    return text


def openai_generate_vulnerability_response(
    pages_text,
    model_name: str | None = None,
    reasoning_effort: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    max_tokens: int | None = None,
):
    """
    Calls OpenAI models (default: gpt-5.6; supports gpt-6-sol, gpt-6-astra, gpt-5, gpt-4o, etc.)
    or any OpenAI-compatible endpoint when `base_url` is provided (e.g., local vLLM / Qwen4).
    """
    target_model = model_name or _get_setting("OPENAI_MODEL", AppConfig.OPENAI_MODEL)
    is_local = bool(base_url)
    input_budget = 50000 if is_local else 120000
    prompt = truncate_prompt(get_vulnerability_prompt(pages_text), model=target_model, max_tokens=input_budget)

    openai_client = _get_openai_client(api_key=api_key, base_url=base_url)
    is_reasoning = (not is_local) and _is_openai_reasoning_model(target_model)

    if is_reasoning:
        effort = reasoning_effort if reasoning_effort is not None else _get_setting(
            "OPENAI_REASONING_EFFORT", AppConfig.OPENAI_REASONING_EFFORT
        )
        completion_budget = max_tokens or int(
            _get_setting("OPENAI_MAX_COMPLETION_TOKENS", str(AppConfig.OPENAI_MAX_COMPLETION_TOKENS))
        )
        kwargs: dict = {
            "model": target_model,
            "messages": [
                {"role": "developer", "content": SYSTEM_INSTRUCTION},
                {"role": "user", "content": prompt},
            ],
            "max_completion_tokens": completion_budget,
        }
        if effort:
            # gpt-6-astra does not support reasoning_effort="none"
            if effort.lower() == "none" and "astra" in target_model.lower():
                kwargs["reasoning_effort"] = "medium"
            else:
                kwargs["reasoning_effort"] = effort
        if kwargs.get("reasoning_effort") == "none" and "astra" not in target_model.lower():
            kwargs["temperature"] = 0.1
    else:
        completion_budget = max_tokens or (
            int(_get_setting("LOCAL_LLM_MAX_TOKENS", str(AppConfig.LOCAL_LLM_MAX_TOKENS)))
            if is_local
            else 4096
        )
        kwargs = {
            "model": target_model,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": SYSTEM_INSTRUCTION},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": completion_budget,
        }

    try:
        response = openai_client.chat.completions.create(**kwargs)
        extracted_info = response.choices[0].message.content or ""
        return extracted_info
    except Exception as err:
        err_msg = str(err).lower()

        # Fallback to OpenAI Responses API if a model is Responses-only
        if (
            not is_local
            and hasattr(openai_client, "responses")
            and (
                "v1/responses" in err_msg
                or "not a chat model" in err_msg
                or "responses api" in err_msg
            )
        ):
            resp_kwargs: dict = {
                "model": target_model,
                "instructions": SYSTEM_INSTRUCTION,
                "input": prompt,
                "max_output_tokens": kwargs.get("max_completion_tokens") or kwargs.get("max_tokens", 8192),
            }
            if is_reasoning and kwargs.get("reasoning_effort"):
                resp_kwargs["reasoning"] = {"effort": kwargs["reasoning_effort"]}
            result = openai_client.responses.create(**resp_kwargs)
            return getattr(result, "output_text", "") or ""

        # Retry without rejected optional reasoning/temperature/role params
        retry_kwargs = dict(kwargs)
        changed = False
        if "reasoning_effort" in err_msg and "reasoning_effort" in retry_kwargs:
            retry_kwargs.pop("reasoning_effort", None)
            changed = True
        if "temperature" in err_msg and "temperature" in retry_kwargs:
            retry_kwargs.pop("temperature", None)
            changed = True
        if "developer" in err_msg and retry_kwargs.get("messages"):
            retry_kwargs["messages"] = [
                {**m, "role": "system" if m.get("role") == "developer" else m.get("role")}
                for m in retry_kwargs["messages"]
            ]
            changed = True
        if changed:
            response = openai_client.chat.completions.create(**retry_kwargs)
            return response.choices[0].message.content or ""

        raise


def local_openai_generate_vulnerability_response(
    pages_text,
    model_name: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    max_tokens: int | None = None,
):
    """
    Calls a local OpenAI-compatible server (e.g., vLLM / llama.cpp serving Qwen4-35B-A3B).
    """
    resolved_url = base_url or _get_setting(
        "LOCAL_LLM_BASE_URL",
        _get_setting("LLM_URL", _get_setting("OPENAI_BASE_URL", AppConfig.LOCAL_LLM_BASE_URL)),
    )
    resolved_key = api_key if api_key is not None else _get_setting(
        "LLM_KEY",
        _get_setting("LOCAL_LLM_API_KEY", AppConfig.LOCAL_LLM_API_KEY),
    )
    resolved_model = model_name or _get_setting(
        "LOCAL_LLM_MODEL",
        _get_setting("MODEL", AppConfig.LOCAL_LLM_MODEL),
    )
    return openai_generate_vulnerability_response(
        pages_text,
        model_name=resolved_model,
        base_url=resolved_url,
        api_key=resolved_key,
        max_tokens=max_tokens,
    )


def generate_vulnerability_response(
    pages_text,
    ai_model: str,
    model_override: str | None = None,
    reasoning_effort: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
) -> tuple[str, str, str]:
    """
    Unified multi-provider dispatcher.
    Returns (raw_response_text, resolved_provider, resolved_model_id).
    """
    provider, model_id = resolve_model_spec(ai_model, model_override=model_override)
    if base_url and provider == "openai":
        provider = "local"

    if provider == "openai":
        text = openai_generate_vulnerability_response(
            pages_text,
            model_name=model_id,
            reasoning_effort=reasoning_effort,
            api_key=api_key,
        )
    elif provider == "claude":
        text = claude_generate_vulnerability_response(
            pages_text,
            model_name=model_id,
        )
    elif provider == "gemini":
        text = gemini_generate_vulnerability_response(
            pages_text,
            model_name=model_id,
            reasoning_effort=reasoning_effort,
        )
    elif provider == "sec-gemini":
        text = sec_gemini_generate_vulnerability_response(
            pages_text,
            model_name=model_id,
        )
    elif provider == "local":
        text = local_openai_generate_vulnerability_response(
            pages_text,
            model_name=model_id,
            base_url=base_url,
            api_key=api_key,
        )
    else:
        raise ValueError(f"Unsupported AI provider: {provider}")

    return text, provider, model_id


def parse_llm_json_response(ai_response: str | None) -> dict:
    """
    Robustly parse an LLM response into a dict.
    Handles <think>...</think> blocks, markdown code fences, valid JSON,
    Python dictionary literals (single quotes / None), and prose-wrapped JSON.
    """
    if not ai_response or not isinstance(ai_response, str):
        return {}

    cleaned = re.sub(r"<think>.*?</think>", "", ai_response, flags=re.DOTALL | re.IGNORECASE).strip()

    # Strip surrounding markdown code fences if present
    fence_match = re.search(r"```(?:json|python|dict)?\s*(.*?)```", cleaned, flags=re.DOTALL | re.IGNORECASE)
    candidates = [cleaned]
    if fence_match:
        candidates.insert(0, fence_match.group(1).strip())

    for text in candidates:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        try:
            parsed = ast.literal_eval(text)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, SyntaxError):
            pass

    # Scan for JSON objects via JSONDecoder().raw_decode (handles braces inside strings)
    decoder = json.JSONDecoder()
    found_dicts: list[dict] = []
    for i, ch in enumerate(cleaned):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(cleaned, i)
            if isinstance(obj, dict):
                found_dicts.append(obj)
        except json.JSONDecodeError:
            continue

    if found_dicts:
        for obj in found_dicts:
            if any(k in obj for k in EXPECTED_RESULT_KEYS):
                return obj
        return found_dicts[0]

    # Final fallback: recursive brace regex + literal_eval (for prose-wrapped Python dict)
    try:
        match = re.search(AppConfig.DICTIONARY_PATTERN, cleaned, re.DOTALL)
        if match:
            snippet = match.group(0)
            for parser in (json.loads, ast.literal_eval):
                try:
                    parsed = parser(snippet)
                    if isinstance(parsed, dict):
                        return parsed
                except Exception:
                    continue
    except Exception:
        pass

    return {}


def openai_validate_result_S2(prompt, model_name: str = "gpt-5"):
    prompt = truncate_prompt(prompt, model=model_name, max_tokens=120000)

    openai_client = _get_openai_client()
    response = openai_client.chat.completions.create(
        model=model_name,
        messages=[
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": prompt},
        ],
        max_completion_tokens=1000,
    )

    print(response)
    extracted_info = response.choices[0].message.content
    return extracted_info


def gpt5_reasoning_query(prompt, model_name: str = "gpt-5"):
    """
    Sends a prompt to GPT-5 reasoning model and returns the output.
    """
    openai_client = _get_openai_client()
    response = openai_client.chat.completions.create(
        model=model_name,
        messages=[
            {"role": "system", "content": "You are a highly logical and reasoning-focused assistant."},
            {"role": "user", "content": prompt},
        ],
        max_completion_tokens=1000,
    )

    return (response.choices[0].message.content or "").strip()


def post_process_llm_generated_content(text):
    """
    Extracts fix commit hash and PR URL from LLM-generated text.

    Args:
    text (str): The LLM-generated output content.

    Returns:
    dict: A dictionary containing the 'fix_commit' and 'pr_url' (if found).
    """
    result = {
        'fix_commit': None,
        'pr_url': None
    }

    # Regex pattern for identifying commit hashes (short 7-character or full 40-character hashes)
    commit_hash_pattern = r'\b([a-f0-9]{7,40})\b'

    # Look for PR URLs (GitHub PR URLs format)
    pr_url_pattern = r'https://github\.com/[^/]+/[^/]+/pull/\d+'

    # Search for commit hash
    commit_hash_match = re.search(commit_hash_pattern, text)
    if commit_hash_match:
        result['fix_commit'] = commit_hash_match.group(1)

    # Search for PR URL
    pr_url_match = re.search(pr_url_pattern, text)
    if pr_url_match:
        result['pr_url'] = pr_url_match.group(0)

    return result


_GITHUB_401_WARNED = False
_NON_TARGET_GITHUB_REPOS = {
    ("cveproject", "cvelistv5"),
    ("cveproject", "cvelist"),
    ("github", "advisory-database"),
}


def _canonicalize_url(url: str) -> str:
    """Normalize a URL for deduplication (strip fragments; strip query params on GitHub URLs)."""
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    cleaned = cleaned.split("#", 1)[0]
    if "github.com" in cleaned.lower():
        cleaned = cleaned.split("?", 1)[0]
    return cleaned.rstrip("/")


def _github_headers(github_token: str | None = None, accept: str = "application/vnd.github.v3+json") -> dict:
    headers = {"Accept": accept}
    if github_token and not _GITHUB_401_WARNED:
        headers["Authorization"] = f"Bearer {github_token}"
    return headers


def _github_get(url, headers=None, params=None, timeout=30):
    """GET a GitHub API URL; if a configured token returns 401, warn once and retry unauthenticated."""
    global _GITHUB_401_WARNED
    req_headers = dict(headers or {})
    if _GITHUB_401_WARNED:
        req_headers = {k: v for k, v in req_headers.items() if k.lower() != "authorization"}
    response = requests.get(url, headers=req_headers, params=params, timeout=timeout)
    if response.status_code == 401 and "Authorization" in req_headers:
        if not _GITHUB_401_WARNED:
            print("[WARN] GitHub token returned 401 (expired/invalid); retrying unauthenticated. Set GITHUB_TOKEN for higher rate limits.")
            _GITHUB_401_WARNED = True
        unauth_headers = {k: v for k, v in req_headers.items() if k.lower() != "authorization"}
        response = requests.get(url, headers=unauth_headers, params=params, timeout=timeout)
    return response


def _extract_github_owner_repo(url: str) -> tuple[str, str] | None:
    """Extract (owner, repo) from a GitHub repository/commit/PR/issue URL, ignoring metadata repos."""
    if not url or not isinstance(url, str):
        return None
    cleaned = _canonicalize_url(url)
    match = re.match(r"https?://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)(?:/.*)?$", cleaned)
    if not match:
        return None
    owner = match.group("owner")
    repo = match.group("repo")
    if repo.endswith(".git"):
        repo = repo[:-4]
    if owner.lower() in ("advisories", "topics", "orgs", "users", "search", "explore"):
        return None
    if (owner.lower(), repo.lower()) in _NON_TARGET_GITHUB_REPOS:
        return None
    return owner, repo


def infer_github_repo(git_repo_url: str | None, references: list | None = None) -> tuple[str, str] | None:
    """Infer target GitHub (owner, repo) from OSV git repo URL or references."""
    if git_repo_url:
        parsed = _extract_github_owner_repo(git_repo_url)
        if parsed:
            return parsed
    for ref in references or []:
        url = ref.get("url", "") if isinstance(ref, dict) else (ref if isinstance(ref, str) else "")
        parsed = _extract_github_owner_repo(url)
        if parsed:
            return parsed
    return None


def _has_fix_candidate_url(urls) -> bool:
    """Return True if any URL already points to a target-repo GitHub commit or pull request."""
    for u in urls or []:
        if not isinstance(u, str):
            continue
        cleaned = _canonicalize_url(u)
        if not _extract_github_owner_repo(cleaned):
            continue
        if re.match(r"https?://github\.com/[^/]+/[^/]+/(commit/[0-9a-fA-F]{7,40}|pull/\d+)$", cleaned):
            return True
    return False


def fetch_github_advisories_by_cve(cve_id: str, github_token: str | None = None) -> list[dict]:
    """Query GitHub Global Security Advisories API for a CVE ID."""
    url = "https://api.github.com/advisories"
    headers = _github_headers(github_token, accept="application/vnd.github+json")
    try:
        response = _github_get(url, headers=headers, params={"cve_id": cve_id}, timeout=20)
        if response.status_code == 200:
            data = response.json()
            return data if isinstance(data, list) else []
        if response.status_code not in (404,):
            print(f"[WARN] GitHub Advisories API returned {response.status_code} for {cve_id}")
    except requests.exceptions.RequestException as exc:
        print(f"[WARN] GitHub Advisories lookup failed for {cve_id}: {exc}")
    return []


def fetch_github_advisory_by_ghsa(ghsa_id: str, github_token: str | None = None) -> dict | None:
    """Query GitHub Global Security Advisories API for a specific GHSA ID."""
    url = f"https://api.github.com/advisories/{ghsa_id}"
    headers = _github_headers(github_token, accept="application/vnd.github+json")
    try:
        response = _github_get(url, headers=headers, timeout=20)
        if response.status_code == 200:
            data = response.json()
            return data if isinstance(data, dict) else None
    except requests.exceptions.RequestException as exc:
        print(f"[WARN] GitHub Advisory fetch failed for {ghsa_id}: {exc}")
    return None


def _extract_osv_versions_and_git_fixes(osv_record: dict) -> tuple[list[str], list[str], list[str]]:
    """Extract (fixed_versions, last_affected_versions, git_fix_commit_urls) from an OSV record."""
    fixed_versions: list[str] = []
    last_affected: list[str] = []
    git_fix_urls: list[str] = []

    for affected in (osv_record or {}).get("affected") or []:
        for rng in affected.get("ranges") or []:
            rtype = (rng.get("type") or "").upper()
            repo_url = (rng.get("repo") or "").rstrip("/")
            owner_repo = _extract_github_owner_repo(repo_url) if repo_url else None
            for ev in rng.get("events") or []:
                if "fixed" in ev and ev["fixed"]:
                    val = str(ev["fixed"]).strip()
                    if rtype == "GIT" and re.fullmatch(r"[0-9a-fA-F]{7,40}", val):
                        if owner_repo:
                            git_fix_urls.append(f"https://github.com/{owner_repo[0]}/{owner_repo[1]}/commit/{val}")
                    else:
                        fixed_versions.append(val)
                if "last_affected" in ev and ev["last_affected"]:
                    val = str(ev["last_affected"]).strip()
                    if not (rtype == "GIT" and re.fullmatch(r"[0-9a-fA-F]{7,40}", val)):
                        last_affected.append(val)

        # Also capture database_specific.last_known_affected_version_range if present
        db_spec = affected.get("database_specific") or {}
        lka = str(db_spec.get("last_known_affected_version_range") or "")
        for m in re.findall(r"\d+\.\d+(?:\.\d+)?", lka):
            if m not in last_affected:
                last_affected.append(m)

    return fixed_versions, last_affected, git_fix_urls


def get_osv_enriched_data(
    cve_id: str,
    github_token: str | None = None,
    expand_aliases: bool = True,
) -> dict | None:
    """
    Tier 1 enrichment for OSV:
      - Fetches primary OSV record for `cve_id`
      - Expands OSV `aliases` (e.g. GHSA-*, PYSEC-*, GO-*, RUSTSEC-*) and merges references, details, and versions
      - Queries GitHub Global Security Advisories API (`?cve_id=...`) for additional commit/PR/advisory links
    """
    primary = get_osv_schema(cve_id)
    if not primary:
        return None

    git_repo_url = get_repo(primary)
    primary_desc = primary.get("details") or primary.get("summary") or "No description available"
    extra_descriptions: list[str] = []
    aliases = list(primary.get("aliases") or [])
    tiers_used: list[str] = []

    merged_refs: list[str] = []
    seen_refs: set[str] = set()

    def _add_ref(raw_ref):
        url = raw_ref.get("url", "") if isinstance(raw_ref, dict) else (raw_ref if isinstance(raw_ref, str) else "")
        canon = _canonicalize_url(url)
        if canon and canon not in seen_refs:
            seen_refs.add(canon)
            merged_refs.append(canon)

    for r in primary.get("references") or []:
        _add_ref(r)

    fixed_versions, last_affected, git_fix_urls = _extract_osv_versions_and_git_fixes(primary)
    for u in git_fix_urls:
        _add_ref(u)

    if expand_aliases:
        # 1. Expand OSV aliases (e.g., GHSA-6v38-4h7w-rj9h)
        expanded_any_alias = False
        for alias_id in aliases[:6]:
            if not alias_id or alias_id == cve_id:
                continue
            alias_rec = get_osv_schema(alias_id)
            if not alias_rec:
                continue
            expanded_any_alias = True
            if not git_repo_url:
                git_repo_url = get_repo(alias_rec)
            alias_details = (alias_rec.get("details") or "").strip()
            if alias_details and alias_details != primary_desc.strip():
                extra_descriptions.append(f"[OSV Alias {alias_id}]\n{alias_details}")
            for r in alias_rec.get("references") or []:
                _add_ref(r)
            f_vers, la_vers, g_fixes = _extract_osv_versions_and_git_fixes(alias_rec)
            fixed_versions.extend(f_vers)
            last_affected.extend(la_vers)
            for u in g_fixes:
                _add_ref(u)
        if expanded_any_alias:
            tiers_used.append("tier1_osv_aliases")

        # 2. Query GitHub Global Advisories API by CVE ID
        gh_advisories = fetch_github_advisories_by_cve(cve_id, github_token=github_token)
        if gh_advisories:
            tiers_used.append("tier1_github_advisory")
            for adv in gh_advisories[:3]:
                ghsa_id = adv.get("ghsa_id")
                if ghsa_id and ghsa_id not in aliases:
                    aliases.append(ghsa_id)
                if adv.get("html_url"):
                    _add_ref(adv["html_url"])
                for ref_url in adv.get("references") or []:
                    _add_ref(ref_url)
                if adv.get("source_code_location") and not git_repo_url:
                    git_repo_url = adv["source_code_location"]
                adv_desc = (adv.get("description") or "").strip()
                if adv_desc and adv_desc not in primary_desc and all(adv_desc[:120] not in d for d in extra_descriptions):
                    extra_descriptions.append(f"[GitHub Advisory {ghsa_id or cve_id}]\n{adv_desc}")
                for vuln in adv.get("vulnerabilities") or []:
                    pv = (vuln.get("first_patched_version") or "").strip()
                    if pv:
                        fixed_versions.append(pv)
                    vvr = str(vuln.get("vulnerable_version_range") or "")
                    for m in re.findall(r"\d+\.\d+(?:\.\d+)?", vvr):
                        if m not in last_affected:
                            last_affected.append(m)

    # Deduplicate version lists preserving order
    fixed_versions = list(dict.fromkeys(v for v in fixed_versions if v))
    last_affected = list(dict.fromkeys(v for v in last_affected if v))

    return {
        "cve_desc": primary_desc,
        "extra_descriptions": extra_descriptions,
        "git_repo_url": git_repo_url,
        "references": merged_refs,
        "aliases": aliases,
        "fixed_versions": fixed_versions,
        "last_affected_versions": last_affected,
        "published_date": primary.get("published") or "",
        "tiers_used": tiers_used,
    }


def enrich_nvd_with_advisories(
    cve_id: str,
    cve_desc: str,
    references: list,
    github_token: str | None = None,
) -> dict:
    """Tier 1 enrichment for NVD source via GitHub Global Security Advisories API."""
    merged_refs: list[str] = []
    seen: set[str] = set()
    for r in references or []:
        canon = _canonicalize_url(r.get("url", "") if isinstance(r, dict) else str(r))
        if canon and canon not in seen:
            seen.add(canon)
            merged_refs.append(canon)

    extra_descriptions: list[str] = []
    aliases: list[str] = []
    fixed_versions: list[str] = []
    last_affected: list[str] = []
    git_repo_url = None
    tiers_used: list[str] = []

    gh_advisories = fetch_github_advisories_by_cve(cve_id, github_token=github_token)
    if gh_advisories:
        tiers_used.append("tier1_github_advisory")
        for adv in gh_advisories[:3]:
            ghsa_id = adv.get("ghsa_id")
            if ghsa_id and ghsa_id not in aliases:
                aliases.append(ghsa_id)
            if adv.get("html_url"):
                canon = _canonicalize_url(adv["html_url"])
                if canon and canon not in seen:
                    seen.add(canon)
                    merged_refs.append(canon)
            for ref_url in adv.get("references") or []:
                canon = _canonicalize_url(ref_url)
                if canon and canon not in seen:
                    seen.add(canon)
                    merged_refs.append(canon)
            if adv.get("source_code_location") and not git_repo_url:
                git_repo_url = adv["source_code_location"]
            adv_desc = (adv.get("description") or "").strip()
            if adv_desc and adv_desc not in (cve_desc or ""):
                extra_descriptions.append(f"[GitHub Advisory {ghsa_id or cve_id}]\n{adv_desc}")
            for vuln in adv.get("vulnerabilities") or []:
                pv = (vuln.get("first_patched_version") or "").strip()
                if pv and pv not in fixed_versions:
                    fixed_versions.append(pv)
                vvr = str(vuln.get("vulnerable_version_range") or "")
                for m in re.findall(r"\d+\.\d+(?:\.\d+)?", vvr):
                    if m not in last_affected:
                        last_affected.append(m)

    return {
        "extra_descriptions": extra_descriptions,
        "git_repo_url": git_repo_url,
        "references": merged_refs,
        "aliases": aliases,
        "fixed_versions": fixed_versions,
        "last_affected_versions": last_affected,
        "tiers_used": tiers_used,
    }


def _extract_cve_keywords(cve_desc: str, cve_id: str) -> list[str]:
    """Extract technical identifiers & keywords from a CVE description for commit scoring."""
    text = cve_desc or ""
    keywords: list[str] = []
    # Technical identifiers: snake_case, CamelCase, file.ext, method()
    for pat in (
        r"\b[a-zA-Z_][a-zA-Z0-9_]*\.[a-zA-Z0-9_]{1,12}\b",  # file.py or Class.method
        r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b",               # snake_case
        r"\b[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*\b",             # CamelCase
    ):
        for m in re.findall(pat, text):
            token = m.strip("().,;:")
            if len(token) >= 3 and token.lower() not in ("cve",):
                keywords.append(token.lower())
                if "." in token:
                    for part in token.split("."):
                        if len(part) >= 3:
                            keywords.append(part.lower())

    stopwords = {
        "the", "and", "for", "with", "that", "this", "from", "into", "when", "where",
        "which", "their", "allows", "allow", "attackers", "attacker", "remote", "local",
        "vulnerability", "vulnerable", "version", "versions", "below", "prior", "before",
        "after", "contains", "method", "function", "object", "without", "using", "issue",
        "found", "classified", "affects", "affecting", "could", "would", "should", "have",
    }
    for word in re.findall(r"\b[a-zA-Z][a-zA-Z0-9_-]{3,}\b", text):
        lw = word.lower()
        if lw not in stopwords and not lw.startswith("cve-"):
            keywords.append(lw)

    return list(dict.fromkeys(keywords))[:25]


def _match_tag_for_version(tags: list[str], version: str) -> str | None:
    """Match a semantic version string (e.g. '1.9.0') against repository tag names ('v1.9.0', '1.9.0', etc.)."""
    if not version:
        return None
    v = version.strip().lstrip("vV")
    candidates = [v, f"v{v}", f"V{v}"]
    tag_map = {t.lower(): t for t in tags}
    for cand in candidates:
        if cand.lower() in tag_map:
            return tag_map[cand.lower()]
    # Suffix match (e.g. pkg-1.9.0 or release-1.9.0)
    suffix_re = re.compile(rf"(?:^|[-_/vV]){re.escape(v)}$")
    for t in tags:
        if suffix_re.search(t):
            return t
    return None


def _extract_candidate_file_paths(text: str) -> list[str]:
    """Extract plausible source file paths (e.g. 'public/handlers/functions.php', 'src/fa.c') from CVE/issue text."""
    if not text:
        return []
    exts = r"(?:py|php|js|ts|mjs|cjs|jsx|tsx|c|cc|cpp|h|hpp|go|rs|java|kt|rb|cs|swift|sh|yaml|yml|xml)"
    pat = re.compile(rf"(?<![:/A-Za-z0-9_.-])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.{exts})\b")
    found: list[str] = []
    for m in pat.findall(text):
        cleaned = m.lstrip("./")
        if cleaned and cleaned not in found:
            found.append(cleaned)
    return found[:6]


def _iso_minus_days(iso_ts: str | None, days: int = 30) -> str | None:
    """Return ISO-8601 timestamp shifted back by `days`, or None if unparseable."""
    if not iso_ts or len(iso_ts) < 10:
        return None
    try:
        from datetime import datetime, timedelta, timezone

        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (dt - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def fallback_find_github_fix_candidates(
    owner: str,
    repo: str,
    cve_id: str,
    aliases: list[str] | None,
    cve_desc: str,
    fixed_versions: list[str] | None,
    last_affected_versions: list[str] | None,
    github_token: str | None = None,
    published_date: str | None = None,
    context_text: str | None = None,
) -> tuple[list, list[str], list[str]]:
    """
    Tier 2 scoped repository fallback (only called when Tier 1 found no /commit/ or /pull/ URL):
      2A. Search PRs/Issues in `repo:{owner}/{repo}` for CVE ID or GHSA alias
      2B. Search Commits in `repo:{owner}/{repo}` for CVE ID or GHSA alias
      2C. Compare git tags (`last_affected...fixed`) and score commits by CVE keyword/symbol overlap
      2D. Repo liveness gate (`pushed_at` vs disclosure date) — proves inactivity in 1 API call
      2E. If repo IS active after disclosure: file-specific commit log (`commits?path=...`) + recent PR scan
    Returns (extra_pages_text, discovered_urls, tiers_used).
    """
    extra_pages: list = []
    discovered_urls: list[str] = []
    tiers_used: list[str] = []
    seen_urls: set[str] = set()

    queries = [cve_id] + [a for a in (aliases or []) if a.upper().startswith("GHSA-")][:2]
    headers = _github_headers(github_token, accept="application/vnd.github+json")

    # --- 2A. Scoped PR / Issue search ---
    for q_id in queries:
        try:
            resp = _github_get(
                "https://api.github.com/search/issues",
                headers=headers,
                params={"q": f"repo:{owner}/{repo} {q_id}", "per_page": 5},
                timeout=20,
            )
            if resp.status_code != 200:
                continue
            items = resp.json().get("items") or []
            for item in items:
                html_url = _canonicalize_url(item.get("html_url", ""))
                if not html_url or html_url in seen_urls:
                    continue
                if "pull_request" in item:
                    pr_num = item.get("number")
                    if pr_num:
                        print(f"[Tier 2] Found candidate PR via repo search: {html_url}")
                        pr_details = fetch_github_pr_details(owner, repo, pr_num, github_token)
                        extra_pages.append({
                            "source_url": html_url,
                            "type": "github_pr_tier2_search",
                            "pr_details": pr_details,
                        })
                        seen_urls.add(html_url)
                        discovered_urls.append(html_url)
                        for cu in pr_details.get("commit_urls") or []:
                            if cu not in seen_urls:
                                seen_urls.add(cu)
                                discovered_urls.append(cu)
                        if pr_details.get("merge_commit_url") and pr_details["merge_commit_url"] not in seen_urls:
                            seen_urls.add(pr_details["merge_commit_url"])
                            discovered_urls.append(pr_details["merge_commit_url"])
                        if "tier2_repo_pr_search" not in tiers_used:
                            tiers_used.append("tier2_repo_pr_search")
        except requests.exceptions.RequestException as exc:
            print(f"[WARN] Tier 2 PR search error for {owner}/{repo} ({q_id}): {exc}")

    # --- 2B. Scoped Commit search (only if 2A found nothing) ---
    if not discovered_urls:
        commit_headers = _github_headers(github_token, accept="application/vnd.github.cloak-preview+json")
        for q_id in queries:
            try:
                resp = _github_get(
                    "https://api.github.com/search/commits",
                    headers=commit_headers,
                    params={"q": f"repo:{owner}/{repo} {q_id}", "per_page": 5},
                    timeout=20,
                )
                if resp.status_code != 200:
                    continue
                items = resp.json().get("items") or []
                for item in items:
                    sha = item.get("sha")
                    if not sha:
                        continue
                    commit_url = f"https://github.com/{owner}/{repo}/commit/{sha}"
                    if commit_url in seen_urls:
                        continue
                    print(f"[Tier 2] Found candidate commit via repo search: {commit_url}")
                    commit_info = get_commit_details(owner, repo, sha, github_token)
                    extra_pages.append({
                        "source_url": commit_url,
                        "type": "github_commit_tier2_search",
                        "commit": commit_info or {"sha": sha, "message": (item.get("commit") or {}).get("message", "")},
                    })
                    seen_urls.add(commit_url)
                    discovered_urls.append(commit_url)
                    if "tier2_repo_commit_search" not in tiers_used:
                        tiers_used.append("tier2_repo_commit_search")
            except requests.exceptions.RequestException as exc:
                print(f"[WARN] Tier 2 commit search error for {owner}/{repo} ({q_id}): {exc}")

    # --- 2C. Git tag compare fallback (only if 2A & 2B found nothing and fixed version is known) ---
    if not discovered_urls and fixed_versions:
        try:
            tags_resp = _github_get(
                f"https://api.github.com/repos/{owner}/{repo}/tags",
                headers=headers,
                params={"per_page": 100},
                timeout=20,
            )
            if tags_resp.status_code == 200:
                tags = [t.get("name", "") for t in (tags_resp.json() or []) if t.get("name")]
                head_tag = None
                for fv in fixed_versions:
                    head_tag = _match_tag_for_version(tags, fv)
                    if head_tag:
                        break
                base_tag = None
                for lav in last_affected_versions or []:
                    base_tag = _match_tag_for_version(tags, lav)
                    if base_tag and base_tag != head_tag:
                        break
                if head_tag and not base_tag and head_tag in tags:
                    idx = tags.index(head_tag)
                    if idx + 1 < len(tags):
                        base_tag = tags[idx + 1]

                if head_tag and base_tag and head_tag != base_tag:
                    cmp_resp = _github_get(
                        f"https://api.github.com/repos/{owner}/{repo}/compare/{base_tag}...{head_tag}",
                        headers=headers,
                        timeout=25,
                    )
                    if cmp_resp.status_code == 200:
                        commits = cmp_resp.json().get("commits") or []
                        keywords = _extract_cve_keywords(cve_desc, cve_id)
                        sec_terms = ("fix", "security", "vuln", "cve", "bypass", "validat", "sanitiz", "auth", "inject", "overflow")

                        scored = []
                        for c in commits:
                            sha = c.get("sha")
                            msg = ((c.get("commit") or {}).get("message") or "").lower()
                            if not sha:
                                continue
                            score = sum(3 for kw in keywords if kw in msg)
                            score += sum(1 for st in sec_terms if st in msg)
                            scored.append((score, sha, msg))

                        scored.sort(key=lambda x: x[0], reverse=True)
                        # Pick top scoring commits (or up to 5 if tag range is small)
                        candidates = [x for x in scored if x[0] > 0][:5]
                        if not candidates and len(scored) <= 10:
                            candidates = scored[:5]

                        for score, sha, _ in candidates:
                            commit_url = f"https://github.com/{owner}/{repo}/commit/{sha}"
                            if commit_url in seen_urls:
                                continue
                            print(f"[Tier 2] Inspecting tag-compare candidate ({base_tag}...{head_tag}, score={score}): {commit_url}")
                            commit_info = get_commit_details(owner, repo, sha, github_token)
                            extra_pages.append({
                                "source_url": commit_url,
                                "type": "github_commit_tier2_tag_compare",
                                "tag_range": f"{base_tag}...{head_tag}",
                                "commit": commit_info,
                            })
                            seen_urls.add(commit_url)
                            discovered_urls.append(commit_url)

                        if candidates and "tier2_tag_compare" not in tiers_used:
                            tiers_used.append("tier2_tag_compare")
        except requests.exceptions.RequestException as exc:
            print(f"[WARN] Tier 2 tag compare error for {owner}/{repo}: {exc}")

    # --- 2D. Repo liveness gate + 2E. File-history & recent PR fallback (only if 2A-2C found nothing) ---
    if not discovered_urls:
        repo_active_after_disclosure = True
        pushed_at = ""
        default_branch = ""
        try:
            repo_resp = _github_get(f"https://api.github.com/repos/{owner}/{repo}", headers=headers, timeout=15)
            if repo_resp.status_code == 200:
                rdata = repo_resp.json()
                pushed_at = rdata.get("pushed_at") or ""
                default_branch = rdata.get("default_branch") or ""
                archived = bool(rdata.get("archived"))
                inactive = bool(pushed_at and published_date and pushed_at[:10] < published_date[:10])
                repo_active_after_disclosure = not inactive
                extra_pages.append({
                    "source_url": f"https://github.com/{owner}/{repo}",
                    "type": "github_repo_activity",
                    "default_branch": default_branch,
                    "pushed_at": pushed_at,
                    "archived": archived,
                    "cve_published_at": published_date or None,
                    "inactive_since_cve_published": inactive,
                })
                if "tier2_repo_activity" not in tiers_used:
                    tiers_used.append("tier2_repo_activity")
                if inactive:
                    print(f"[Tier 2] Repo {owner}/{repo} last pushed {pushed_at} (before CVE published {published_date}); skipping deep scan.")
        except requests.exceptions.RequestException as exc:
            print(f"[WARN] Tier 2 repo activity check failed for {owner}/{repo}: {exc}")

        if repo_active_after_disclosure:
            search_blob = "\n".join(x for x in (cve_desc, context_text) if x)
            keywords = _extract_cve_keywords(search_blob, cve_id)
            sec_terms = ("fix", "security", "vuln", "xss", "sqli", "bypass", "sanitiz", "escape", "validat", "encode")
            since_ts = _iso_minus_days(published_date, days=45)

            # 2E-1: File-specific commit log for mentioned vulnerable files
            file_paths = _extract_candidate_file_paths(search_blob)[:4]
            for fp in file_paths:
                try:
                    params = {"path": fp, "per_page": 5}
                    if since_ts:
                        params["since"] = since_ts
                    fc_resp = _github_get(
                        f"https://api.github.com/repos/{owner}/{repo}/commits",
                        headers=headers,
                        params=params,
                        timeout=15,
                    )
                    if fc_resp.status_code != 200:
                        continue
                    for c in (fc_resp.json() or [])[:3]:
                        sha = c.get("sha")
                        if not sha:
                            continue
                        commit_url = f"https://github.com/{owner}/{repo}/commit/{sha}"
                        if commit_url in seen_urls:
                            continue
                        print(f"[Tier 2] Inspecting file-history commit for {fp}: {commit_url}")
                        commit_info = get_commit_details(owner, repo, sha, github_token)
                        extra_pages.append({
                            "source_url": commit_url,
                            "type": "github_commit_tier2_file_history",
                            "matched_path": fp,
                            "commit": commit_info,
                        })
                        seen_urls.add(commit_url)
                        discovered_urls.append(commit_url)
                        if "tier2_file_commits" not in tiers_used:
                            tiers_used.append("tier2_file_commits")
                except requests.exceptions.RequestException as exc:
                    print(f"[WARN] Tier 2 file commit lookup failed for {owner}/{repo} ({fp}): {exc}")

            # 2E-2: Recent PR scan (catches unlinked PRs that don't cite the CVE ID)
            try:
                pr_resp = _github_get(
                    f"https://api.github.com/repos/{owner}/{repo}/pulls",
                    headers=headers,
                    params={"state": "all", "sort": "updated", "direction": "desc", "per_page": 10},
                    timeout=15,
                )
                if pr_resp.status_code == 200:
                    scored_prs = []
                    for pr in pr_resp.json() or []:
                        pr_num = pr.get("number")
                        pr_url = _canonicalize_url(pr.get("html_url", ""))
                        if not pr_num or not pr_url or pr_url in seen_urls:
                            continue
                        if since_ts and (pr.get("updated_at") or "") < since_ts:
                            continue
                        blob = f"{pr.get('title') or ''} {pr.get('body') or ''}".lower()
                        score = sum(3 for kw in keywords if kw in blob)
                        score += sum(2 for fp in file_paths if fp.lower() in blob or fp.rsplit("/", 1)[-1].lower() in blob)
                        score += sum(1 for st in sec_terms if st in blob)
                        if score >= 4:
                            scored_prs.append((score, pr_num, pr_url))

                    scored_prs.sort(key=lambda x: x[0], reverse=True)
                    for score, pr_num, pr_url in scored_prs[:2]:
                        print(f"[Tier 2] Inspecting recent matching PR (score={score}): {pr_url}")
                        pr_details = fetch_github_pr_details(owner, repo, pr_num, github_token)
                        extra_pages.append({
                            "source_url": pr_url,
                            "type": "github_pr_tier2_recent_scan",
                            "pr_details": pr_details,
                        })
                        seen_urls.add(pr_url)
                        discovered_urls.append(pr_url)
                        if "tier2_recent_prs" not in tiers_used:
                            tiers_used.append("tier2_recent_prs")
            except requests.exceptions.RequestException as exc:
                print(f"[WARN] Tier 2 recent PR scan failed for {owner}/{repo}: {exc}")

    return extra_pages, discovered_urls, tiers_used


def process_github_references_prober(references, github_token):
    analysed_pages = set()
    attempted_urls = set()
    pages_text = []
    links = []
    seen_links = set()
    general_references = {}

    queue = list(references or [])
    idx = 0
    while idx < len(queue):
        reference = queue[idx]
        idx += 1

        if isinstance(reference, dict):
            url = reference.get("url", "")
        elif isinstance(reference, str):
            url = reference
        else:
            continue

        canonical_url = _canonicalize_url(url)
        if not canonical_url or canonical_url in analysed_pages or canonical_url in attempted_urls:
            continue
        attempted_urls.add(canonical_url)

        # 1. GitHub Issues / Pull Requests
        if match := re.match(
            r"https?://github\.com/(?P<author>[^/]+)/(?P<repo>[^/]+)/(issues|pull)/(?P<number>\d+)$",
            canonical_url,
        ):
            author, repo_name, issue_or_pr, number = match.groups()

            if issue_or_pr == "issues":
                print("issues", canonical_url)
                issue_title, issue_body, comments, commit_info = get_github_data(canonical_url, github_token)
                referenced_urls = get_events_from_issue(github_token, author, repo_name, number)

                pages_text.append({
                    "source_url": canonical_url,
                    "type": "github_issue",
                    "title": issue_title,
                    "body": issue_body,
                    "comments": comments,
                    "commit_info": commit_info,
                })
                analysed_pages.add(canonical_url)
                for rurl in referenced_urls:
                    rcanon = _canonicalize_url(rurl)
                    if rcanon and rcanon not in seen_links and rcanon not in analysed_pages:
                        seen_links.add(rcanon)
                        links.append(rcanon)
                        analysed_pages.add(rcanon)

            elif issue_or_pr == "pull":
                print("pull", canonical_url)
                print(author, repo_name, issue_or_pr)

                pr_parsed = extract_github_pr_details(canonical_url)
                if pr_parsed:
                    owner, repo, pr_number = pr_parsed
                    pr_details = fetch_github_pr_details(owner, repo, pr_number, github_token)

                    print("Pull Request Body:")
                    print("\nIssue Comments:")
                    for comment in pr_details["issue_comments"]:
                        print(f"- {comment}")

                    print("\nReview Comments:")
                    for comment in pr_details["review_comments"]:
                        print(f"- {comment}")

                    print("\nCommit Hashes:")
                    for sha in pr_details["commit_hashes"]:
                        print(f"- {sha}")

                    pages_text.append({
                        "source_url": canonical_url,
                        "type": "github_pr",
                        "pr_details": pr_details,
                    })
                    analysed_pages.add(canonical_url)

        # 2. GitHub Commit URLs -> fetch structured diff via Commits API (not noisy HTML!)
        elif match := re.match(
            r"https?://github\.com/(?P<author>[^/]+)/(?P<repo>[^/]+)/commit/(?P<sha>[0-9a-fA-F]{7,40})$",
            canonical_url,
        ):
            author, repo_name, sha = match.groups()
            print("commit", canonical_url)
            commit_info = get_commit_details(author, repo_name, sha, github_token)
            if commit_info:
                pages_text.append({
                    "source_url": canonical_url,
                    "type": "github_commit",
                    "commit": commit_info,
                })
            else:
                page_content = fetch_page_content(canonical_url)
                if page_content:
                    pages_text.append({"source_url": canonical_url, "content": page_content})
            analysed_pages.add(canonical_url)

        # 3. GitHub Security Advisories -> structured Advisory API + queue discovered commit/PR links
        elif match := re.search(
            r"https?://github\.com/(?:[^/]+/[^/]+/security/)?advisories/(?P<ghsa>GHSA-[a-z0-9-]+)$",
            canonical_url,
            re.IGNORECASE,
        ):
            ghsa_id = match.group("ghsa")
            print("advisory", canonical_url)
            adv_data = fetch_github_advisory_by_ghsa(ghsa_id, github_token=github_token)
            if adv_data:
                pages_text.append({
                    "source_url": canonical_url,
                    "type": "github_advisory",
                    "ghsa_id": adv_data.get("ghsa_id", ghsa_id),
                    "summary": adv_data.get("summary"),
                    "description": adv_data.get("description"),
                    "references": adv_data.get("references") or [],
                })
                for ref_url in adv_data.get("references") or []:
                    rcanon = _canonicalize_url(ref_url)
                    if rcanon and rcanon not in analysed_pages:
                        queue.append(rcanon)
            else:
                page_content = fetch_page_content(canonical_url)
                if page_content:
                    pages_text.append({"source_url": canonical_url, "content": page_content})
            analysed_pages.add(canonical_url)

        # 4. GitHub Release Tags -> structured Releases API
        elif match := re.match(
            r"https?://github\.com/(?P<author>[^/]+)/(?P<repo>[^/]+)/releases/tag/(?P<tag>[^/]+)$",
            canonical_url,
        ):
            author, repo_name, tag = match.groups()
            print("release", canonical_url)
            rel_resp = _github_get(
                f"https://api.github.com/repos/{author}/{repo_name}/releases/tags/{tag}",
                headers=_github_headers(github_token),
                timeout=20,
            )
            if rel_resp.status_code == 200:
                rel_data = rel_resp.json()
                pages_text.append({
                    "source_url": canonical_url,
                    "type": "github_release",
                    "tag": tag,
                    "name": rel_data.get("name"),
                    "body": rel_data.get("body"),
                })
            else:
                page_content = fetch_page_content(canonical_url)
                if page_content:
                    pages_text.append({"source_url": canonical_url, "content": page_content})
            analysed_pages.add(canonical_url)

        # 5. Bare GitHub repository root URL (record repo without dumping noisy homepage HTML)
        elif re.match(r"https?://github\.com/[^/]+/[^/]+$", canonical_url):
            analysed_pages.add(canonical_url)

        # 5b. GitHub blob/tree file URLs (e.g., CVEProject/cvelistV5 JSON) -> fetch raw file directly to avoid github.com HTML 429s
        elif match := re.match(
            r"https?://github\.com/(?P<author>[^/]+)/(?P<repo>[^/]+)/(?:blob|tree)/(?P<ref>[^/]+)/(?P<path>.+\.[a-zA-Z0-9]+)$",
            canonical_url,
        ):
            author, repo_name, ref, file_path = match.groups()
            raw_url = f"https://raw.githubusercontent.com/{author}/{repo_name}/{ref}/{file_path}"
            try:
                raw_resp = requests.get(raw_url, timeout=15)
                if raw_resp.status_code == 200 and raw_resp.text.strip():
                    pages_text.append({"source_url": canonical_url, "content": raw_resp.text[:50000]})
                    analysed_pages.add(canonical_url)
                else:
                    page_content = fetch_page_content(canonical_url)
                    if page_content:
                        pages_text.append({"source_url": canonical_url, "content": page_content})
                        analysed_pages.add(canonical_url)
            except requests.exceptions.RequestException:
                page_content = fetch_page_content(canonical_url)
                if page_content:
                    pages_text.append({"source_url": canonical_url, "content": page_content})
                    analysed_pages.add(canonical_url)

        # 6. Other GitHub pages
        elif re.match(r"https?://github\.com(/.*)?", canonical_url):
            if re.search(r"github\.com/.+/(issues|pull)/\d+", canonical_url):
                print(f"Skipping GitHub Issue/PR: {canonical_url}")
            else:
                page_content = fetch_page_content(canonical_url)
                if page_content:
                    pages_text.append({"source_url": canonical_url, "content": page_content})
                    analysed_pages.add(canonical_url)

        # 7. General non-GitHub references (CERT/CC, NVD, advisories, blogs)
        else:
            page_content = fetch_page_content(canonical_url)
            if page_content:
                pages_text.append({"source_url": canonical_url, "content": page_content})
                analysed_pages.add(canonical_url)

    return pages_text, links, analysed_pages, general_references


def extract_github_pr_details(url):
    """
    Extracts the owner, repository name, and pull request number from a GitHub PR URL.

    :param url: GitHub PR URL (e.g., https://github.com/owner/repo/pull/123)
    :return: Tuple (owner, repo, pr_number) or None if URL is invalid
    """
    pattern = r"https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/pull/(?P<pr_number>\d+)"
    match = re.match(pattern, url)

    if match:
        return match.group("owner"), match.group("repo"), int(match.group("pr_number"))
    else:
        print("Invalid GitHub PR URL format.")
        return None


def fetch_github_pr_details(owner, repo, pr_number, github_token):
    """
    Fetches the pull request title, body, merge commit SHA, comments, commit hashes, and changed file patches.
    """
    headers = _github_headers(github_token)

    base_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}"
    print(base_url)

    # 1. Fetch PR metadata & body
    pr_title = None
    pr_body = None
    merge_commit_sha = None
    pr_response = _github_get(base_url, headers=headers)
    if pr_response.status_code == 200:
        pr_data = pr_response.json()
        pr_title = pr_data.get("title")
        merge_commit_sha = pr_data.get("merge_commit_sha")
        if pr_data.get("body", "") is not None:
            pr_body = pr_data.get("body", "").strip()
        else:
            pr_body = "None"
    else:
        print(f"Failed to fetch PR details: {pr_response.status_code}, {pr_response.text}")

    # 2. Fetch PR issue comments (from Issues API)
    issue_comments_url = f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments"
    issue_comments = fetch_paginated_results(issue_comments_url, headers, "body")

    # 3. Fetch PR review comments (from Reviews API)
    review_comments_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/comments"
    review_comments = fetch_paginated_results(review_comments_url, headers, "body")

    # 4. Fetch PR commit hashes
    commits_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/commits"
    commit_hashes = fetch_paginated_results(commits_url, headers, "sha")
    commit_urls = [f"https://github.com/{owner}/{repo}/commit/{sha}" for sha in commit_hashes if sha]

    # 5. Fetch changed files & patches (capped to keep prompts focused)
    pr_files = []
    files_resp = _github_get(f"{base_url}/files", headers=headers, params={"per_page": 25}, timeout=20)
    if files_resp.status_code == 200:
        for f in (files_resp.json() or [])[:25]:
            pr_files.append({
                "filename": f.get("filename"),
                "patch": (f.get("patch") or "No patch available")[:4000],
            })

    return {
        "pr_url": f"https://github.com/{owner}/{repo}/pull/{pr_number}",
        "pr_title": pr_title,
        "pr_body": pr_body,
        "merge_commit_sha": merge_commit_sha,
        "merge_commit_url": (
            f"https://github.com/{owner}/{repo}/commit/{merge_commit_sha}"
            if merge_commit_sha
            else None
        ),
        "issue_comments": issue_comments,
        "review_comments": review_comments,
        "commit_hashes": commit_hashes,
        "commit_urls": commit_urls,
        "files": pr_files,
    }


def fetch_paginated_results(url, headers, key):
    """
    Fetches paginated GitHub API results.

    :param url: API URL
    :param headers: Headers for authentication
    :param key: Key to extract from JSON response
    :return: List of extracted values
    """
    results = []
    while url:
        response = _github_get(url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            results.extend([(item.get(key) or "").strip() for item in data if isinstance(item, dict) and key in item])
            # Get the next page URL if pagination is present
            url = get_next_page_url(response)
        else:
            print(f"Failed to fetch data from {url}: {response.status_code}, {response.text}")
            break
    return results


def get_next_page_url(response):
    """
    Extracts the next page URL from GitHub API response headers.

    :param response: Requests response object
    :return: Next page URL or None
    """
    link_header = response.headers.get("Link", "")
    if link_header:
        links = {rel.split("=")[1]: url.strip("<>") for url, rel in
                 [link.split("; ") for link in link_header.split(", ")]}
        return links.get('"next"')
    return None


def fetch_pull_request_merge_commit(url, github_token):
    """
    Fetches the merge commit SHA of a GitHub pull request.

    :param url: The GitHub API URL of the pull request.
    :param github_token: The GitHub personal access token.
    :return: The merge commit SHA if available, else None.
    """
    headers = _github_headers(github_token)

    try:
        response = _github_get(url, headers=headers)
        response.raise_for_status()  # Raises an error for 4xx/5xx responses

        pr_data = response.json()

        # Ensure the response contains the expected key
        if isinstance(pr_data, dict) and "merge_commit_sha" in pr_data:
            return pr_data["merge_commit_sha"]

        print(f"Unexpected response format: {pr_data}")
        return None

    except requests.exceptions.RequestException as e:
        print(f"GitHub API request error: {e}")
        return None


def fetch_page_content(url):
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0 "
                          "Safari/537.36"
        }
        response = requests.get(url, headers=headers, timeout=5)  # Add timeout to avoid hanging
        if response.status_code == 200:
            soup = BeautifulSoup(response.text, 'html.parser')

            # Extract all visible text (you could fine-tune this based on your needs)
            visible_text = soup.get_text(separator="\n", strip=True)

            if visible_text:
                return visible_text
            else:
                print("No visible text found on the page.")
                return None
        else:
            print(f"Failed to fetch page: {url}, Status Code: {response.status_code}")
            return None
    except requests.exceptions.RequestException as e:
        print(f"Request error for {url}: {e}")
    return None


def get_cve_desc(cve_id):
    osv_schema = get_osv_schema(cve_id)
    if not osv_schema:
        print(f"No OSV entry for {cve_id}.")
        return None, None, f"No OSV entry for {cve_id}."

    # Extract CVE description
    cve_desc = osv_schema['details']
    git_repo_url = get_repo(osv_schema)

    return cve_desc, git_repo_url, osv_schema['affected']


def get_repo(schema):
    repo = None
    if not isinstance(schema, dict):
        return None
    for affected in schema.get('affected', []) or []:
        for ran in affected.get('ranges', []) or []:
            if ran.get('type') == 'GIT':
                repo = ran.get('repo')

    return repo


def get_repo_osv(schema):
    return get_repo(schema)


def get_osv_schema(cve_id):
    api_url = f"https://api.osv.dev/v1/vulns/{cve_id}"
    response = requests.get(api_url)

    # Check if the request was successful
    if response.status_code == 200:
        # Parse the JSON response
        data = response.json()
        return data
    else:
        # Handle the error
        print(f"Error: {response.status_code} - {response.text}")
        return None


def extract_fixed_values(data):
    fixed_values = []
    last_affected = None
    fix_found = False
    # Loop through each item in the list
    for item in data:
        # Loop through each range in the 'ranges' list
        for rng in item.get('ranges', []):
            # Loop through each event in the 'events' list
            for event in rng.get('events', []):
                # Check if 'fixed' key is in the event
                if 'fixed' in event:
                    fixed_values.append(event['fixed'])
                    fix_found = True
                if 'last_affected' in event:
                    last_affected = event['last_affected']

    return fix_found, set(fixed_values), last_affected


def process_llm_results(llm_res, dictionary_pattern):
    try:
        # Search for the dictionary pattern in the LLM results
        match = re.search(dictionary_pattern, llm_res, re.DOTALL)
        if match:
            content = match.group(0)
        else:
            print("No match found for the pattern. Continuing to next result.")
            return 0

        # Parse the result to JSON
        parsed_result = json.loads(content)
        return parsed_result
    except json.JSONDecodeError as e:
        print("Error parsing output from LLM:", e)


def extract_cve_data(cve_id):
    """
    Extracts the CVE description and full GitHub URLs for a given CVE ID from NVD API response.
    """
    nvd_api_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"

    try:
        # Send request to NVD API
        response = requests.get(nvd_api_url)
        response.raise_for_status()  # Raise exception for bad status codes
        data = response.json()

        # Check if vulnerabilities exist in the response
        if "vulnerabilities" in data and data["vulnerabilities"]:
            cve_item = data["vulnerabilities"][0]["cve"]

            # Extract description
            descriptions = cve_item.get("descriptions", [])
            description = ""
            for desc in descriptions:
                if desc.get("lang") == "en":  # Extract the English description
                    description = desc.get("value", "")

            # Extract GitHub URLs from references (no need to modify URLs)
            github_urls = [
                ref["url"] for ref in cve_item.get("references", [])
                if "github.com" in ref["url"]
            ]

            # Return description and full GitHub URLs
            return description, github_urls if github_urls else None
        else:
            print(f"No CVE entry found for {cve_id}")
            return None, None
    except requests.exceptions.RequestException as e:
        print(f"Error fetching data for {cve_id}: {e}")
        return None, None
    except json.JSONDecodeError as e:
        print(f"Error decoding JSON for {cve_id}: {e}")
        return None, None


def get_events_from_issue(github_token, owner, repo, issue_number):
    # headers = {"Authorization": f"token {github_token}"}
    # headers = {'Accept': 'application/vnd.github.v3+json'}
    page = 1
    headers = _github_headers(github_token, accept="application/vnd.github.mockingbird-preview+json")
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{issue_number}/timeline"

    references = []
    response = _github_get(url, headers=headers)

    if response.status_code != 200:
        print(f"Error: Unable to fetch timeline (Status {response.status_code})")
        return []

    timeline_events = response.json()

    for event in timeline_events:
        if event.get("event") == "cross-referenced" or event.get("event") == "referenced" or event.get(
                "event") == "closed":
            if "commit_id" in event and event['commit_id'] is not None:
                references.append(f"https://github.com/{owner}/{repo}/commit/{event['commit_id']}")
            elif "source" in event and "issue" in event["source"]:
                references.append(event["source"]["issue"]["html_url"])
    return references


def parse_issue_url(issue_url):
    # Regular expression to extract owner, repo, and issue number
    pattern = r"https://github.com/([^/]+)/([^/]+)/issues/(\d+)"
    match = re.match(pattern, issue_url)

    if match:
        repo_owner = match.group(1)
        repo_name = match.group(2)
        issue_number = int(match.group(3))
        return repo_owner, repo_name, issue_number
    else:
        print("Invalid GitHub issue URL.")
        return None, None, None


def parse_github_url(url):
    """Parses a GitHub URL to extract owner, repo, and relevant number/identifier (issue, pull request, or commit)."""
    clean_url = (url or "").split("#", 1)[0].split("?", 1)[0].rstrip("/")
    parts = clean_url.split('/')
    if len(parts) < 5:
        return None, None, None, None

    repo_owner = parts[3]
    repo_name = parts[4]

    # Detect if it's an issue, pull request, or commit
    if 'issues' in parts:
        issue_number = parts[-1]
        return repo_owner, repo_name, issue_number, 'issue'
    elif 'pull' in parts:
        pr_number = parts[-1]
        return repo_owner, repo_name, pr_number, 'pr'
    elif 'commit' in parts:
        commit_sha = parts[-1]
        return repo_owner, repo_name, commit_sha, 'commit'
    else:
        return None, None, None, None


def get_commit_details(repo_owner, repo_name, commit_sha, token):
    url = f"https://api.github.com/repos/{repo_owner}/{repo_name}/commits/{commit_sha}"
    headers = _github_headers(token)

    response = _github_get(url, headers=headers)

    if response.status_code == 200:
        commit_data = response.json()
        commit_info = {
            "sha": commit_sha,
            "commit_url": f"https://github.com/{repo_owner}/{repo_name}/commit/{commit_sha}",
            "message": commit_data.get("commit", {}).get("message", ""),
            "files": [],
        }

        for file in (commit_data.get("files") or [])[:25]:
            commit_info["files"].append({
                "filename": file["filename"],
                "patch": (file.get("patch") or "No patch available")[:4000],
            })

        return commit_info

    else:
        print(f"Error: Unable to fetch commit {commit_sha}. Status Code: {response.status_code}")
        return None


def get_github_data(url, token):
    repo_owner, repo_name, identifier, data_type = parse_github_url(url)
    if not repo_owner:
        print("Invalid URL format")
        return None, None, None, None

    headers = _github_headers(token)

    if data_type == 'issue':
        # GitHub API URL for getting issue details
        api_url = f"https://api.github.com/repos/{repo_owner}/{repo_name}/issues/{identifier}"
        comments_url = f"https://api.github.com/repos/{repo_owner}/{repo_name}/issues/{identifier}/comments"

        # Fetch issue details
        issue_response = _github_get(api_url, headers=headers)
        if issue_response.status_code != 200:
            print(f"Failed to fetch issue details: {issue_response.status_code}")
            return None, None, None, None

        issue_data = issue_response.json()
        issue_title = issue_data['title']
        issue_body = issue_data['body']

        # Fetch comments for the issue
        comments_response = _github_get(comments_url, headers=headers)
        if comments_response.status_code != 200:
            print(f"Failed to fetch comments: {comments_response.status_code}")
            return issue_title, issue_body, None, None
        # comments_data = comments_response.json()
        # comments = [comment['body'] for comment in comments_data]
        try:
            comments_data = comments_response.json()

            # Ensure it's a list before iterating
            if isinstance(comments_data, list):
                comments = [comment['body'] for comment in comments_data if
                            isinstance(comment, dict) and 'body' in comment]
            else:
                print("Unexpected response format: comments_data is not a list")
                comments = None

        except ValueError as e:
            print(f"Failed to parse JSON response: {e}")
            comments = None

        return issue_title, issue_body, comments, None

    elif data_type == 'pr':
        # GitHub API URL for getting pull request details
        api_url = f"https://api.github.com/repos/{repo_owner}/{repo_name}/pulls/{identifier}"

        # Fetch pull request details
        pr_response = _github_get(api_url, headers=headers)
        if pr_response.status_code != 200:
            print(f"Failed to fetch pull request details: {pr_response.status_code}")
            return None, None, None, None

        pr_data = pr_response.json()
        pr_title = pr_data['title']
        pr_body = pr_data['body']
        pr_user = pr_data['user']['login']

        commit_info_ = None
        merge_commit_sha = pr_data.get("merge_commit_sha", None)
        if merge_commit_sha:
            commit_info_ = get_commit_details(repo_owner, repo_name, merge_commit_sha, token)

        return pr_title, pr_body, pr_user, commit_info_

    elif data_type == 'commit':
        # GitHub API URL for getting commit details
        api_url = f"https://api.github.com/repos/{repo_owner}/{repo_name}/commit/{identifier}"

        commit_info = get_commit_details(repo_owner, repo_name, identifier, token)

        return commit_info, None, None, None

    else:
        print("Unknown data type")
        return None, None, None, None
