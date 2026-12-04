import unittest

from util import case_dir, truth

from dfkit.carve import engines


class CarvingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.medium = case_dir() / "carve_medium.img"
        cls.objects = {o["sha256"]: o for o in truth()["carve"]["objects"]}

    def _run(self, algo):
        rows = engines.run(self.medium, algo, signature="jpeg", cluster=4096)
        valid = [r for r in rows if r["valid"]]
        exact = [r for r in valid if r["sha256"] in self.objects]
        return rows, valid, exact

    def test_header_footer_only_finds_contiguous_object(self):
        _, valid, exact = self._run("hf")
        self.assertEqual(len(exact), 1)
        self.assertEqual(exact[0]["bytes"], self.objects[exact[0]["sha256"]]["bytes"])
        self.assertEqual(len(valid), 1)  # no false positives expected

    def test_bgc_is_cheap_but_imprecise(self):
        _, valid, exact = self._run("bgc")
        self.assertGreaterEqual(len(valid), 1)
        self.assertLessEqual(len(exact), 2)
        self.assertGreater(sum(r["attempts"] for r in valid), 100)

    def test_rbooc_recovers_out_of_order_objects(self):
        rows, valid, exact = self._run("rbooc")
        self.assertEqual(len(exact), 4)          # every object except the head-overwritten one
        self.assertEqual(len(valid), 4)          # and nothing that fails the hash
        self.assertEqual(len(rows), 4)           # one candidate per header
        self.assertLess(sum(r["valids"] for r in rows), 10)  # few validations, by design

    def test_head_overwritten_object_is_not_reported(self):
        rows, _, exact = self._run("rbooc")
        missing = [o for o in self.objects.values() if o["name"] == "IMG_0005.JPG"][0]
        self.assertNotIn(missing["sha256"], {r["sha256"] for r in exact})


if __name__ == "__main__":
    unittest.main()
