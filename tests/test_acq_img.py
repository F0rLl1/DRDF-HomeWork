import tempfile
import unittest
from pathlib import Path

from util import case_dir, truth

from dfkit.acq import imaging
from dfkit.carve import engines
from dfkit.img import forensics


class AcquisitionTest(unittest.TestCase):
    def test_block_copy_is_identical(self):
        case = case_dir()
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "copy.img"
            result = imaging.acquire(case / "source_usb.img", dst, block_size=8192)
            self.assertTrue(result.verified)
            self.assertEqual(result.src_sha256, result.img_sha256)
            self.assertEqual(len(result.blocks), result.size // 8192 + (1 if result.size % 8192 else 0))
            again = imaging.verify_copy(dst, result.img_sha256)
            self.assertTrue(again["match"])
            diff = imaging.compare_images(case / "source_usb.img", dst)
            self.assertTrue(diff["identical"])

    def test_refuses_to_overwrite(self):
        case = case_dir()
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "copy.img"
            img = case / "source_usb.img"
            dst.write_bytes(img.read_bytes())
            with self.assertRaises(FileExistsError):
                imaging.acquire(img, dst)


class ImageForensicsTest(unittest.TestCase):
    def test_quality_estimate_of_carved_object(self):
        case = case_dir()
        rows = engines.run(case / "carve_medium.img", "hf", signature="jpeg", cluster=4096)
        carved = [r for r in rows if r["valid"]]
        self.assertTrue(carved)
        path = case / "carved_test_object.jpg"
        blob = engines.Medium(case / "carve_medium.img").data
        header, size = carved[0]["header_offset"], carved[0]["bytes"]
        path.write_bytes(blob[header:header + size])
        try:
            profile = forensics.jpeg_profile(path)
            self.assertIn(abs(profile["quality_estimate"] - 90), range(0, 6))
            self.assertEqual(len(profile["quantization_tables"]), 2)
        finally:
            path.unlink()

    def test_table_fingerprint_groups_same_encoder(self):
        case = case_dir()
        files = sorted((case).glob("carve_medium.img"))
        self.assertTrue(files)
        # two objects carved from the same medium were encoded with the same settings
        rows = engines.run(case / "carve_medium.img", "rbooc", signature="jpeg", cluster=4096, outdir=case / "carved_tmp")
        paths = [case / "carved_tmp" / r["file"] for r in rows if r.get("file")]
        self.assertGreaterEqual(len(paths), 2)
        profiles = [forensics.jpeg_profile(p) for p in paths[:2]]
        self.assertEqual(profiles[0]["table_sha256"], profiles[1]["table_sha256"])

    def test_ela_writes_image(self):
        case = case_dir()
        rows = engines.run(case / "carve_medium.img", "rbooc", signature="jpeg", cluster=4096,
                           outdir=case / "carved_tmp")
        carved = [r for r in rows if r.get("file")]
        self.assertTrue(carved)
        src = case / "carved_tmp" / carved[0]["file"]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "ela.png"
            res = forensics.ela(src, out, quality=90, scale=10)
            self.assertTrue(out.exists())
            self.assertGreater(res["std_error"], 0)


if __name__ == "__main__":
    unittest.main()
