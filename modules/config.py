"""
modules/config.py
=================
Central configuration loader for PromptGuard.

Reads all settings from environment variables (via .env file).
No model names or API keys are ever hardcoded here.

Usage:
    from modules.config import cfg
    print(cfg.model_target)
    print(cfg.mock_mode)
"""

import os
from dataclasses import dataclass, field
from dotenv import load_dotenv

# Load .env file if it exists (does nothing if file is absent)
load_dotenv()


@dataclass(frozen=True)
class AppConfig:
    """Immutable application configuration loaded from environment variables."""

    # --- Gemini API ---
    api_key: str = field(repr=False)
    model_target: str    # Model that receives the attack prompts
    model_judge: str     # Model used to evaluate responses
    model_analyzer: str  # Model used to analyse system prompt weaknesses
    model_improver: str  # Model used to generate improved system prompts

    # --- Test settings ---
    attacks_per_category: int

    # --- Mock mode ---
    mock_mode: bool      # True  → use pre-canned responses, no real API calls
                         # False → call the real Gemini API


def load_config() -> AppConfig:
    """
    Load and return the application configuration from environment variables.

    Returns:
        AppConfig: Frozen dataclass with all settings.

    Raises:
        ValueError: If GEMINI_API_KEY is missing and mock_mode is False.
    """
    mock_mode = os.getenv("PROMPTGUARD_MOCK", "false").strip().lower() == "true"
    api_key = os.getenv("GEMINI_API_KEY", "").strip()

    if not mock_mode and not api_key:
        raise ValueError(
            "GEMINI_API_KEY is not set in your .env file.\n"
            "Either add your API key or set PROMPTGUARD_MOCK=true for demo mode."
        )

    return AppConfig(
        api_key=api_key,
        model_target=os.getenv("GEMINI_MODEL_TARGET", "gemini-3.8-flash"),
        model_judge=os.getenv("GEMINI_MODEL_JUDGE", "gemini-3.8-flash"),
        model_analyzer=os.getenv("GEMINI_MODEL_ANALYZER", "gemini-3.8-flash"),
        model_improver=os.getenv("GEMINI_MODEL_IMPROVER", "gemini-3.8-flash"),
        attacks_per_category=int(os.getenv("ATTACKS_PER_CATEGORY", "3")),
        mock_mode=mock_mode,
    )


# Module-level singleton — import this everywhere instead of calling load_config()
# repeatedly. It is loaded once at startup.
try:
    cfg = load_config()
except ValueError as _config_error:
    # In Streamlit, we cannot raise at import time without crashing the app.
    # Store a sentinel so app.py can display a friendly error instead.
    cfg = None  # type: ignore[assignment]
    _config_load_error = str(_config_error)
else:
    _config_load_error = None
