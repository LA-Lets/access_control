import http.client
import json
import re
from pathlib import Path

from os_acm.core.config import settings

_AUTH_BLOB_URL = re.compile(
    r"\Ahttps://github\.com/LA-Lets/auth/blob/"
    r"(?P<ref>main|[0-9a-fA-F]{40})/"
    r"os_auth/integration/acm_permissions\.py\Z"
)
_AUTH_RAW_URL = re.compile(
    r"\Ahttps://raw\.githubusercontent\.com/LA-Lets/auth/"
    r"(?P<sha>[0-9a-fA-F]{40})/"
    r"os_auth/integration/acm_permissions\.py\Z"
)
_COMMIT_SHA = re.compile(r"\A[0-9a-fA-F]{40}\Z")
_MAX_CONFIG_BYTES = 64 * 1024
_HTTP_TIMEOUT_SECONDS = 10


class PermissionConfigSourceUnavailable(RuntimeError):
    pass


def resolve_permission_config_path(path: str) -> str:
    source = path.strip()
    if not source:
        raise ValueError("Permission configuration path cannot be empty.")

    blob_match = _AUTH_BLOB_URL.fullmatch(source)
    if blob_match is not None:
        ref = blob_match.group("ref")
        sha = _resolve_commit_sha() if ref.lower() == "main" else ref.lower()
        pinned_url = _raw_url(sha)
        _read_pinned_github_config(pinned_url)
        return pinned_url

    raw_match = _AUTH_RAW_URL.fullmatch(source)
    if raw_match is not None:
        sha = raw_match.group("sha").lower()
        pinned_url = _raw_url(sha)
        _read_pinned_github_config(pinned_url)
        return pinned_url

    if source.startswith(("https://", "http://")) or "://" in source:
        raise ValueError(
            "Remote permission sources must be the Auth GitHub permission file."
        )

    candidate = Path(source).expanduser().resolve()
    root = Path(settings.permission_config_root).expanduser().resolve()
    if root not in candidate.parents and candidate != root:
        raise ValueError("Permission configuration path is outside the trusted root.")
    if candidate.suffix != ".py" or not candidate.is_file():
        raise ValueError("Permission configuration path must be an existing Python file.")
    return str(candidate)


def read_permission_config_source(path: str) -> str:
    raw_match = _AUTH_RAW_URL.fullmatch(path)
    if raw_match is not None:
        content = _read_pinned_github_config(path)
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("Remote permission configuration must be UTF-8.") from error
    return Path(path).read_text(encoding="utf-8")


def _resolve_commit_sha() -> str:
    response = _request_github(
        "api.github.com",
        "/repos/LA-Lets/auth/git/ref/heads/main",
        {
            "Accept": "application/vnd.github+json",
            "User-Agent": "os-acm",
        },
    )
    try:
        payload = json.loads(response)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise PermissionConfigSourceUnavailable(
            "GitHub returned an invalid commit response."
        ) from error

    obj = payload.get("object") if isinstance(payload, dict) else None
    sha = obj.get("sha") if isinstance(obj, dict) else None
    if not isinstance(sha, str) or _COMMIT_SHA.fullmatch(sha) is None:
        raise PermissionConfigSourceUnavailable(
            "GitHub did not return a valid commit SHA."
        )
    return sha.lower()


def _raw_url(sha: str) -> str:
    return (
        "https://raw.githubusercontent.com/LA-Lets/auth/"
        f"{sha}/os_auth/integration/acm_permissions.py"
    )


def _read_pinned_github_config(url: str) -> bytes:
    match = _AUTH_RAW_URL.fullmatch(url)
    if match is None:
        raise ValueError("Remote permission source must use a pinned Auth commit.")
    sha = match.group("sha").lower()
    return _request_github(
        "raw.githubusercontent.com",
        f"/LA-Lets/auth/{sha}/os_auth/integration/acm_permissions.py",
        {"User-Agent": "os-acm"},
    )


def _request_github(host: str, path: str, headers: dict[str, str]) -> bytes:
    connection = http.client.HTTPSConnection(host, timeout=_HTTP_TIMEOUT_SECONDS)
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        if response.status == 404:
            raise ValueError("The Auth permission file or GitHub ref was not found.")
        if response.status != 200:
            raise PermissionConfigSourceUnavailable(
                f"GitHub returned HTTP {response.status}."
            )
        content = response.read(_MAX_CONFIG_BYTES + 1)
        if len(content) > _MAX_CONFIG_BYTES:
            raise ValueError("Permission configuration exceeds the 64 KiB limit.")
        return content
    except (OSError, http.client.HTTPException) as error:
        raise PermissionConfigSourceUnavailable(
            "Could not retrieve the Auth permission configuration from GitHub."
        ) from error
    finally:
        connection.close()
