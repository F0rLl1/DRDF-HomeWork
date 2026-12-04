import tempfile
import unittest
from pathlib import Path

from util import case_dir, truth

from dfkit.fs.fat import FatVolume, recover


class FatVolumeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = case_dir() / "source_usb.img"
        cls.vol = FatVolume(cls.image)

    def test_bpb_and_type(self):
        info = self.vol.info()
        self.assertEqual(info["fat_bits"], 16)
        self.assertEqual(info["bytes_per_sector"], 512)
        self.assertEqual(info["label"], "DFKITDEMO")
        self.assertGreater(info["total_clusters"], 4085)

    def test_active_and_deleted_entries(self):
        entries = {e.name: e for e in self.vol.walk()}
        self.assertIn("NOTES.TXT", entries)
        self.assertIn("ARCHIVE.BIN", entries)
        deleted = [e for e in self.vol.walk() if e.deleted]
        self.assertEqual(len(deleted), 2)
        self.assertTrue(all(e.name.startswith("?") for e in deleted))

    def test_cluster_chain(self):
        entry = next(e for e in self.vol.walk() if e.name == "ARCHIVE.BIN")
        self.assertEqual(entry.size, 2560)
        self.assertEqual(len(self.vol.chain(entry.cluster)), 3)  # 3 x 1024 B clusters
        self.assertEqual(len(self.vol.read_file(entry)), 2560)

    def test_recovery_matches_or_differs_as_expected(self):
        expected = {f["name"]: f["sha256"] for f in truth()["fat"]["files"]}
        with tempfile.TemporaryDirectory() as tmp:
            results = recover(self.vol, tmp)
            by_path = {Path(r["recovered_as"]).name: r for r in results}
            self.assertIn("_EPORT.PDF", by_path)
            # REPORT.PDF was deleted before its clusters were reused: byte-identical recovery
            self.assertEqual(by_path["_EPORT.PDF"]["sha256"].upper(), expected["REPORT.PDF"])
            # PHOTO.JPG lost its first clusters to ARCHIVE.BIN: recovered length matches, content does not
            self.assertEqual(by_path["_HOTO.JPG"]["declared_size"], by_path["_HOTO.JPG"]["recovered_size"])
            self.assertNotEqual(by_path["_HOTO.JPG"]["sha256"].upper(), expected["PHOTO.JPG"])


if __name__ == "__main__":
    unittest.main()
