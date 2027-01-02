from __future__ import annotations

import io
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import PurePosixPath

from app.connectors import ALLOWED_UPLOAD_EXTENSIONS, folder_path_for_file

MAX_BATCH_FILES = 50
MAX_ZIP_ENTRIES = 200
MAX_SINGLE_FILE_BYTES = 10 * 1024 * 1024
MAX_ZIP_TOTAL_UNCOMPRESSED = 50 * 1024 * 1024
MAX_ZIP_COMPRESSION_RATIO = 20.0


class UnsafeArchiveError(ValueError):
    """Raised when a ZIP archive violates Zip Bomb or path-traversal safety bounds."""


@dataclass(frozen=True)
class BatchUploadItem:
    filename: str
    relative_path: str
    folder_path: str
    data: bytes


def unpack_zip_safely(zip_bytes: bytes) -> list[BatchUploadItem]:
    if len(zip_bytes) == 0:
        raise UnsafeArchiveError("empty zip archive")
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise UnsafeArchiveError("malformed zip archive") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise UnsafeArchiveError(f"zip entry count exceeds {MAX_ZIP_ENTRIES}")

        items: list[BatchUploadItem] = []
        total_uncompressed = 0
        actual_total_uncompressed = 0
        for info in infos:
            if info.is_dir():
                continue
            raw_name = info.filename.replace("\\", "/")
            if raw_name.startswith("/") or raw_name.startswith("~"):
                raise UnsafeArchiveError(f"absolute path not permitted in zip: {raw_name!r}")
            parts = [p for p in raw_name.split("/") if p]
            if any(p in {"..", "."} for p in parts):
                raise UnsafeArchiveError(f"path traversal not permitted in zip: {raw_name!r}")
            # Skip macOS resource fork metadata entries
            if parts and (parts[0] == "__MACOSX" or parts[-1].startswith("._")):
                continue
            ext = PurePosixPath(raw_name).suffix.lower()
            if ext not in ALLOWED_UPLOAD_EXTENSIONS:
                continue
            if info.file_size > MAX_SINGLE_FILE_BYTES:
                raise UnsafeArchiveError(f"zip entry {raw_name!r} exceeds {MAX_SINGLE_FILE_BYTES} bytes")
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > MAX_ZIP_COMPRESSION_RATIO and info.file_size > 64 * 1024:
                    raise UnsafeArchiveError(f"zip compression ratio {ratio:.1f}x exceeds limit")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED:
                raise UnsafeArchiveError(f"zip total uncompressed bytes exceeds {MAX_ZIP_TOTAL_UNCOMPRESSED}")
            if info.flag_bits & 0x1:
                raise UnsafeArchiveError(f"encrypted zip entry not permitted: {raw_name!r}")

            try:
                with zf.open(info, "r") as member:
                    data = member.read(MAX_SINGLE_FILE_BYTES + 1)
            except (zipfile.BadZipFile, RuntimeError, OSError, zlib.error) as exc:
                raise UnsafeArchiveError(f"corrupted or unreadable zip entry: {raw_name!r}") from exc
            if len(data) > MAX_SINGLE_FILE_BYTES:
                raise UnsafeArchiveError(f"zip entry {raw_name!r} actual size exceeds limit")
            actual_total_uncompressed += len(data)
            if actual_total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED:
                raise UnsafeArchiveError(
                    f"zip actual uncompressed bytes exceeds {MAX_ZIP_TOTAL_UNCOMPRESSED}"
                )
            if info.compress_size > 0 and len(data) > 64 * 1024:
                actual_ratio = len(data) / info.compress_size
                if actual_ratio > MAX_ZIP_COMPRESSION_RATIO:
                    raise UnsafeArchiveError(
                        f"zip actual compression ratio {actual_ratio:.1f}x exceeds limit"
                    )
            items.append(
                BatchUploadItem(
                    filename=PurePosixPath(raw_name).name,
                    relative_path=raw_name,
                    folder_path=folder_path_for_file(raw_name),
                    data=data,
                )
            )
        return items
