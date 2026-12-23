"""Read-only inventory of protected system executables; never enables execution."""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess


_DIRECTORIES = (
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
)
_PACKAGE_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,79}")


def _trusted_directories() -> list[Path]:
    trusted = []
    seen = set()
    for candidate in _DIRECTORIES:
        try:
            path = Path(candidate).resolve(strict=True)
            metadata = path.stat()
        except OSError:
            continue
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_mode & 0o022
            or os.access(path, os.W_OK)
            or path in seen
        ):
            continue
        trusted.append(path)
        seen.add(path)
    return trusted


def _inventory() -> dict[str, str]:
    tools = {}
    directories = _trusted_directories()
    for directory in directories:
        try:
            entries = directory.iterdir()
            for entry in entries:
                try:
                    path = entry.resolve(strict=True)
                    metadata = path.stat()
                except OSError:
                    continue
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_mode & 0o022
                    or not metadata.st_mode & 0o111
                    or os.access(path, os.W_OK)
                    or not any(path.is_relative_to(root) for root in directories)
                ):
                    continue
                tools.setdefault(entry.name, str(path))
        except OSError:
            continue
    return tools


def discover(query: str = "", offset: int = 0, limit: int = 50) -> dict:
    if not isinstance(query, str) or len(query) > 100:
        raise ValueError("invalid query")
    if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= 20000:
        raise ValueError("invalid offset")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("invalid limit")

    tools = _inventory()
    names = sorted(
        name for name in tools if not query or query.casefold() in name.casefold()
    )
    return {
        "total": len(names),
        "offset": offset,
        "limit": limit,
        "tools": [
            {
                "name": name,
                "path": tools[name],
                "discoveryState": "discovered",
                "validationState": "inventory_only",
                "executionState": "not_executable",
            }
            for name in names[offset : offset + limit]
        ],
        "note": "Inventory metadata only; discovered executables cannot be run through this agent.",
    }


def details(name: str) -> dict:
    if not isinstance(name, str) or not name or len(name) > 100 or "/" in name or "\x00" in name:
        raise ValueError("invalid tool name")

    path = _inventory().get(name)
    if path is None:
        return {"name": name, "installed": False}

    result = {
        "name": name,
        "path": path,
        "installed": True,
        "discoveryState": "discovered",
        "validationState": "inventory_only",
        "executionState": "not_executable",
        "package": None,
        "version": None,
    }
    query = Path("/usr/bin/dpkg-query")
    try:
        metadata = query.stat()
        if (
            not query.is_file()
            or metadata.st_mode & 0o022
            or not metadata.st_mode & 0o111
            or os.access(query, os.W_OK)
        ):
            return result
        owner = subprocess.run(
            [str(query), "-S", "--", path],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=3,
            check=False,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        if owner.returncode != 0:
            return result
        package = owner.stdout.split(":", 1)[0].strip()
        if not _PACKAGE_NAME.fullmatch(package):
            return result
        version = subprocess.run(
            [str(query), "-W", "-f=${Version}", "--", package],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=3,
            check=False,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        result["package"] = package
        if version.returncode == 0:
            result["version"] = version.stdout.strip()[:100] or None
    except (OSError, subprocess.TimeoutExpired):
        pass
    return result
