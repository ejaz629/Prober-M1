from __future__ import annotations

import os
from pathlib import Path

_ENV_PATH = Path(__file__).resolve().parent / ".env"


def _load_env_file(env_path: Path) -> None:
    """Load key=value pairs from .env without overriding already-set environment variables."""
    try:
        from dotenv import load_dotenv
        load_dotenv(dotenv_path=env_path, override=False)
        return
    except ImportError:
        pass

    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


_load_env_file(_ENV_PATH)


def _env_int(name: str, default: int) -> int:
    val = os.environ.get(name, "").strip()
    return int(val) if val else default


class AppConfig:
    # OpenAI (configured via .env or environment variables)
    OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
    OPENAI_MODEL = os.environ.get("OPENAI_MODEL") or "gpt-5.6"
    OPENAI_REASONING_EFFORT = os.environ.get("OPENAI_REASONING_EFFORT") or "medium"
    OPENAI_MAX_COMPLETION_TOKENS = _env_int("OPENAI_MAX_COMPLETION_TOKENS", 8192)

    # Anthropic Claude
    ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
    CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL") or "claude-opus-5-5"
    CLAUDE_MAX_TOKENS = _env_int("CLAUDE_MAX_TOKENS", 8192)
    CLAUDE_API_VERSION = os.environ.get("CLAUDE_API_VERSION") or "2023-06-01"

    # Google Gemini / Vertex AI (Carbon / Argon / Gemini)
    GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY", "")
    Google_PROJECT_ID = os.environ.get("GOOGLE_CLOUD_PROJECT", "")
    GEMINI_MODEL = os.environ.get("GEMINI_MODEL") or "gemini-4-carbon"
    GEMINI_LOCATION = os.environ.get("GEMINI_LOCATION") or "global"
    LOCATION = os.environ.get("GOOGLE_CLOUD_LOCATION") or "australia-southeast1"

    # Sec-Gemini (Carbon / Argon via sec-gemini SDK)
    SEC_GEMINI_API_KEY = os.environ.get("SEC_GEMINI_API_KEY", "")
    SG_MODEL = os.environ.get("SG_MODEL") or "gemini-4-carbon"
    SG_MODE = os.environ.get("SG_MODE") or "deep"

    # Local OpenAI-compatible server (e.g. vLLM / llama.cpp serving Qwen4-35B-A3B)
    LOCAL_LLM_BASE_URL = (
        os.environ.get("LOCAL_LLM_BASE_URL")
        or os.environ.get("LLM_URL")
        or os.environ.get("OPENAI_BASE_URL")
        or "http://127.0.0.1:8000/v1"
    )
    LOCAL_LLM_API_KEY = (
        os.environ.get("LLM_KEY")
        or os.environ.get("LOCAL_LLM_API_KEY")
        or "local-sec-eval-key"
    )
    LOCAL_LLM_MODEL = (
        os.environ.get("LOCAL_LLM_MODEL")
        or os.environ.get("MODEL")
        or "Qwen/Qwen4-35B-A3B"
    )
    LOCAL_LLM_MAX_TOKENS = _env_int("LOCAL_LLM_MAX_TOKENS", 4096)

    # GitHub API token
    GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")

    # Regex constants
    DICTIONARY_PATTERN = r'\{(?:[^{}]++|(?R))*\}'
    VERSION_PATTERN = r'\d+\.\d+\.\d+'


