import io
import unittest
import zipfile

from app.connectors.zip_batch import UnsafeArchiveError, unpack_zip_safely


def _make_zip(entries: dict[str, bytes], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class TestZipBatch(unittest.TestCase):
    def test_valid_zip_maps_folders_and_clamps_depth(self) -> None:
        raw = _make_zip(
            {
                "docs/a/b/c/d/e/note.md": b"# Note\nBody",
                "ignored.exe": b"bin",
            }
        )
        items = unpack_zip_safely(raw)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].folder_path, "/docs/a/b/c/d")
        self.assertEqual(items[0].filename, "note.md")

    def test_rejects_traversal_and_zip_bomb(self) -> None:
        traversal = _make_zip({"../evil.md": b"bad"})
        with self.assertRaises(UnsafeArchiveError):
            unpack_zip_safely(traversal)

        bomb = _make_zip({"bomb.txt": b"A" * (512 * 1024)})
        with self.assertRaises(UnsafeArchiveError):
            unpack_zip_safely(bomb)

    def test_rejects_actual_uncompressed_total_when_headers_are_spoofed(self) -> None:
        from unittest import mock
        from app.connectors import zip_batch

        raw = _make_zip({f"f{i}.txt": b"hello world" * 10 for i in range(4)})
        with mock.patch.object(zip_batch, "MAX_ZIP_TOTAL_UNCOMPRESSED", 200):
            # Even if declared file_size were tiny, actual len(data) total (440 > 200) must fail.
            orig_open = zipfile.ZipFile.infolist

            def spoofed_infolist(self_zf: zipfile.ZipFile):
                infos = orig_open(self_zf)
                for info in infos:
                    info.file_size = 10
                return infos

            with mock.patch.object(zipfile.ZipFile, "infolist", spoofed_infolist):
                with self.assertRaises(UnsafeArchiveError):
                    unpack_zip_safely(raw)


if __name__ == "__main__":
    unittest.main()
