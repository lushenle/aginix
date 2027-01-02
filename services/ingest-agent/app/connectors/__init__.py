from __future__ import annotations

from pathlib import PurePosixPath

MAX_FOLDER_DEPTH = 5
ALLOWED_TEXT_EXTENSIONS = frozenset({".md", ".markdown", ".txt", ".html", ".htm"})
ALLOWED_UPLOAD_EXTENSIONS = frozenset({".pdf", ".docx", ".md", ".markdown", ".html", ".htm", ".txt"})


def clamp_folder_path(raw_rel_dir: str) -> str:
    """Normalizes a relative directory path into canonical '/a/b' form clamped to max depth 5."""
    cleaned = raw_rel_dir.replace("\\", "/").strip("/")
    if not cleaned:
        return ""
    segs: list[str] = []
    for seg in cleaned.split("/"):
        part = seg.strip()
        if not part or part == ".":
            continue
        if part == "..":
            raise ValueError(f"path traversal segment not allowed: {raw_rel_dir!r}")
        segs.append(part[:80])
    if not segs:
        return ""
    return "/" + "/".join(segs[:MAX_FOLDER_DEPTH])


def folder_path_for_file(relative_file_path: str) -> str:
    p = PurePosixPath(relative_file_path.replace("\\", "/").lstrip("/"))
    parent = str(p.parent)
    if parent in {"", "."}:
        return ""
    return clamp_folder_path(parent)
