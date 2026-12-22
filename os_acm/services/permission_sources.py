import http.client
import json
import re
from pathlib import Path

from os_acm.core.config import settings

_GITHUB_BLOB_URL = re.compile(
    r"\Ahttps://github\.com/"
    r"(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/blob/"
    r"(?P<ref>[A-Za-z0-9_.-]+)/"
    r"(?P<file_path>(?!.*(?:^|/)\.\.(?:/|$)).+\.py)\Z"
)
_GITHUB_RAW_URL = re.compile(
    r"\Ahttps://raw\.githubusercontent\.com/"
    r"(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/"
    r"(?P<sha>[0-9a-fA-F]{40})/"
    r"(?P<file_path>(?!.*(?:^|/)\.\.(?:/|$)).+\.py)\Z"
)
_COMMIT_SHA = re.compile(r"\A[0-9a-fA-F]{40}\Z")
_MAX_CONFIG_BYTES = 64 * 1024
_HTTP_TIMEOUT_SECONDS = 10


class PermissionConfigSourceUnavailable(RuntimeError):
    pass


def _split_setting(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _require_approved_repository(owner: str, repo: str) -> None:
    approved = {
        item.lower() for item in _split_setting(settings.permission_source_allowed_repositories)
    }
    if not {f"{owner}/{repo}".lower(), f"{owner}/*".lower()} & approved:
        raise ValueError("Permission configuration repository is not approved.")


def _require_commit_on_approved_branch(owner: str, repo: str, sha: str) -> None:
    """Reject commits that were never merged.

    GitHub serves commits from forks and unmerged pull requests under the parent
    repository's path, so the repository name alone does not prove a commit was reviewed.
    """
    for branch in _split_setting(settings.permission_source_allowed_branches):
        response = _request_github(
            "api.github.com",
            f"/repos/{owner}/{repo}/compare/{branch}...{sha}",
            {"Accept": "application/vnd.github+json", "User-Agent": "os-acm"},
        )
        try:
            payload = json.loads(response)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise PermissionConfigSourceUnavailable(
                "GitHub returned an invalid comparison response."
            ) from error
        if isinstance(payload, dict) and payload.get("status") in {"identical", "behind"}:
            return
    raise ValueError("Permission configuration commit is not on an approved branch.")


def resolve_permission_config_path(path: str) -> str:
    source = path.strip()
    if not source:
        raise ValueError("Permission configuration path cannot be empty.")

    blob_match = _GITHUB_BLOB_URL.fullmatch(source)
    if blob_match is not None:
        owner = blob_match.group("owner")
        repo = blob_match.group("repo")
        ref = blob_match.group("ref")
        file_path = blob_match.group("file_path")
        _require_approved_repository(owner, repo)
        if _COMMIT_SHA.fullmatch(ref) is not None:
            sha = ref.lower()
            _require_commit_on_approved_branch(owner, repo, sha)
        elif ref in _split_setting(settings.permission_source_allowed_branches):
            sha = _resolve_commit_sha(owner, repo, ref)
        else:
            raise ValueError("Permission configuration branch is not approved.")
        pinned_url = _raw_url(owner, repo, sha, file_path)
        _read_pinned_github_config(pinned_url)
        return pinned_url

    raw_match = _GITHUB_RAW_URL.fullmatch(source)
    if raw_match is not None:
        owner = raw_match.group("owner")
        repo = raw_match.group("repo")
        sha = raw_match.group("sha").lower()
        file_path = raw_match.group("file_path")
        _require_approved_repository(owner, repo)
        _require_commit_on_approved_branch(owner, repo, sha)
        pinned_url = _raw_url(owner, repo, sha, file_path)
        _read_pinned_github_config(pinned_url)
        return pinned_url

    if source.startswith(("https://", "http://")) or "://" in source:
        raise ValueError("Remote permission sources must be a GitHub Python file URL.")

    candidate = Path(source).expanduser().resolve()
    root = Path(settings.permission_config_root).expanduser().resolve()
    if root not in candidate.parents and candidate != root:
        raise ValueError("Permission configuration path is outside the trusted root.")
    if candidate.suffix != ".py" or not candidate.is_file():
        raise ValueError("Permission configuration path must be an existing Python file.")
    return str(candidate)


def read_permission_config_source(path: str) -> str:
    raw_match = _GITHUB_RAW_URL.fullmatch(path)
    if raw_match is not None:
        content = _read_pinned_github_config(path)
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("Remote permission configuration must be UTF-8.") from error
    return Path(path).read_text(encoding="utf-8")


def _resolve_commit_sha(owner: str, repo: str, ref: str) -> str:
    response = _request_github(
        "api.github.com",
        f"/repos/{owner}/{repo}/git/ref/heads/{ref}",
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
        raise PermissionConfigSourceUnavailable("GitHub did not return a valid commit SHA.")
    return sha.lower()


def _raw_url(owner: str, repo: str, sha: str, file_path: str) -> str:
    return f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{file_path}"


def _read_pinned_github_config(url: str) -> bytes:
    match = _GITHUB_RAW_URL.fullmatch(url)
    if match is None:
        raise ValueError("Remote permission source must use a pinned GitHub commit.")
    owner = match.group("owner")
    repo = match.group("repo")
    # Also applies to paths stored before the allowlist existed.
    _require_approved_repository(owner, repo)
    sha = match.group("sha").lower()
    file_path = match.group("file_path")
    return _request_github(
        "raw.githubusercontent.com",
        f"/{owner}/{repo}/{sha}/{file_path}",
        {"User-Agent": "os-acm"},
    )


def _request_github(host: str, path: str, headers: dict[str, str]) -> bytes:
    connection = http.client.HTTPSConnection(host, timeout=_HTTP_TIMEOUT_SECONDS)
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        if response.status == 404:
            raise ValueError("The permission file or GitHub ref was not found.")
        if response.status != 200:
            raise PermissionConfigSourceUnavailable(f"GitHub returned HTTP {response.status}.")
        content = response.read(_MAX_CONFIG_BYTES + 1)
        if len(content) > _MAX_CONFIG_BYTES:
            raise ValueError("Permission configuration exceeds the 64 KiB limit.")
        return content
    except (OSError, http.client.HTTPException) as error:
        raise PermissionConfigSourceUnavailable(
            "Could not retrieve the permission configuration from GitHub."
        ) from error
    finally:
        connection.close()
