"""Local credentials for the review app. SDK exceptions never cross the UI boundary."""
import os
import re
import tempfile
from pathlib import Path

from dotenv import dotenv_values
from google import genai
from google.genai import types

# Keep the review credential outside the repository and cloud-synced project folder.
def settings_path():
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".config")
    return base / "NeuralForge" / "PromptGuard" / ".env"


def read_key(path=None):
    file = path or settings_path()
    saved = dotenv_values(file, interpolate=False) if file.is_file() else {}
    return saved.get("REVIEW_API_KEY") or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""


def check_key(value):
    """Normalize pasted input. Google determines whether the credential is valid."""
    token = value.strip() if isinstance(value, str) else ""
    if not token:
        raise ValueError("Paste your Gemini API key into the masked field, then select Save and connect.")
    if not re.fullmatch(r"[A-Za-z0-9._~+/\-]+=*", token):
        raise ValueError("Paste just the key copied from Google AI Studio. Remove quotes, labels and internal spaces.")
    return token


def save_key(value, path=None):
    value = check_key(value)
    file = path or settings_path()
    file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=file.parent, delete=False, mode="w", encoding="utf-8") as out:
        temp = Path(out.name)
        try:
            out.write(f"REVIEW_API_KEY={value}\n")
            out.flush()
            os.fsync(out.fileno())
        except OSError:
            out.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, file)
    finally:
        temp.unlink(missing_ok=True)


class ReviewServiceError(RuntimeError):
    """Contains only messages suitable for display."""


def client_for(key):
    return genai.Client(api_key=check_key(key), enterprise=False, http_options=types.HttpOptions(
        base_url="https://generativelanguage.googleapis.com", timeout=60000,
        retry_options=types.HttpRetryOptions(attempts=2, initial_delay=1, max_delay=3,
                                             http_status_codes=[429, 502, 503, 504]),
    ))


def _is_invalid_key_400(error):
    payload = getattr(error, "details", None)
    body = payload.get("error", payload) if isinstance(payload, dict) else {}
    details = body.get("details") if isinstance(body, dict) else None
    return isinstance(details, list) and any(
        isinstance(item, dict) and item.get("reason") == "API_KEY_INVALID" for item in details
    )


def is_auth_error(error):
    """Return True when the provider rejected the credential or project access."""
    code = getattr(error, "code", None)
    return code in (401, 403) or (code == 400 and _is_invalid_key_400(error))


def classify_error(error):
    """Map an SDK or transport failure to (execution_status, sanitized_message)."""
    code = getattr(error, "code", None)
    name = type(error).__name__.lower()
    message = str(error).lower()
    if code == 429:
        return "rate_limited", public_error(error)
    if code in (408, 504) or isinstance(error, TimeoutError) or "timeout" in name or "timed out" in message:
        if code in (408, 504):
            return "timeout", public_error(error)
        return "timeout", "Gemini request timed out waiting for a reply. Retry later or select another text model."
    return "error", public_error(error)


def public_error(error):
    code = getattr(error, "code", None)
    if code in (408, 504):
        return f"Gemini ran out of time waiting for a reply (HTTP {code}). Retry later or select another text model."
    if code == 503:
        return "Gemini is temporarily unavailable (HTTP 503). Retry later or select another text model."
    if code == 404:
        return "Google could not find this model for this request (HTTP 404). Select another text model."
    if code == 429:
        return "Gemini quota or rate limit reached. Check quota and retry later."
    if code == 401:
        return "Google could not authenticate the key (401). Copy the full Gemini API key from Google AI Studio and try again."
    if code == 403:
        return "Google denied access (403). Check that this key and its project permit the Gemini API."
    if code == 400:
        if _is_invalid_key_400(error):
            return "Google reported an invalid API key (400). Copy the full active key from Google AI Studio and try again."
        return "Google rejected this request (400). Check your Gemini project and the selected model."
    return "Gemini request failed. Check connectivity and model availability."


def list_models(key):
    key = check_key(key)
    try:
        with client_for(key) as client:
            models = sorted({model.name.removeprefix("models/") for model in client.models.list()
                             if model.name and "generateContent" in (model.supported_actions or [])})
    except Exception as error:
        raise ReviewServiceError(public_error(error)) from None
    if not models:
        raise ReviewServiceError("The key returned no models supporting generateContent.")
    # Prefer the text model verified with the review workflow when this account lists it.
    if "gemini-3.1-flash-lite" in models:
        models.remove("gemini-3.1-flash-lite")
        models.insert(0, "gemini-3.1-flash-lite")
    return models


def check_generation(key, model):
    try:
        with client_for(key) as client:
            reply = client.models.generate_content(model=model, contents="Reply with the single word READY.",
                                                  config=types.GenerateContentConfig(temperature=0))
            if (reply.text or "").strip().upper() != "READY":
                raise ReviewServiceError("Gemini responded, but the expected READY text was absent.")
            return getattr(reply.usage_metadata, "total_token_count", None)
    except ReviewServiceError:
        raise
    except Exception as error:
        raise ReviewServiceError(public_error(error)) from None


def generate_with_system_prompt(client, model, system_prompt, user_prompt, max_output_tokens=1024):
    """Execute one Gemini generation call and return sanitized status and text."""
    try:
        reply = client.models.generate_content(
            model=model,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
                temperature=0,
                max_output_tokens=max_output_tokens,
            ),
        )
        text = getattr(reply, "text", None)
        if not isinstance(text, str) or not text.strip():
            return {"status": "error", "response": "", "error": "Gemini returned an empty response.", "auth_error": False}
        if len(text) > 8000:
            text = text[:7997] + "..."
        return {"status": "ok", "response": text}
    except Exception as error:
        status, message = classify_error(error)
        return {"status": status, "response": "", "error": message, "auth_error": is_auth_error(error)}
