import unittest

from util import case_dir

from dfkit.log import chain
from dfkit.net import pcap
from dfkit.tl import build as tl


class PcapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = pcap.read_pcap(case_dir() / "traffic.pcap").summary()

    def test_packet_count(self):
        self.assertEqual(self.summary["packets"], 17)
        self.assertEqual(self.summary["linktype"], 1)

    def test_protocols_and_hosts(self):
        self.assertEqual(self.summary["protocols"], {"UDP": 3, "TCP": 14})
        self.assertEqual(self.summary["http_hosts"], ["files.example.net"])
        self.assertIn("update.example.com", self.summary["dns_queries"])

    def test_flows_are_ranked_by_bytes(self):
        flows = self.summary["flow_table"]
        self.assertTrue(flows)
        self.assertGreaterEqual(flows[0]["bytes"], flows[-1]["bytes"])


class LogChainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        steps = chain.load_table(case_dir() / "logs" / "incident_events.csv")
        cls.result = chain.analyse(steps)

    def test_failure_then_commit_is_not_a_change(self):
        ops = {o["op_id"]: o for o in self.result["operations_detail"]}
        self.assertEqual(ops["A2-delete"]["outcome"], "rolled_back")
        self.assertEqual(ops["J3-delete"]["outcome"], "committed")
        self.assertTrue(ops["J3-delete"]["changed_rows"] == 120)

    def test_change_is_attributed_to_the_committing_actor(self):
        findings = {f["kind"]: f for f in self.result["findings"]}
        self.assertEqual(findings["change_attributed"]["actor"], "cleanup-J3")
        self.assertEqual(findings["attempt_only"]["actor"], "agent-A2")

    def test_request_only_operations_are_not_mutations(self):
        ops = {o["op_id"]: o for o in self.result["operations_detail"]}
        self.assertEqual(ops["A2-select"]["outcome"], "observed")
        self.assertEqual(ops["A2-verify"]["outcome"], "observed")


class TimelineTest(unittest.TestCase):
    def test_merge_and_order(self):
        case = case_dir()
        events = tl.from_fat(case / "source_usb.img") + tl.from_csv(case / "logs" / "incident_events.csv")
        merged = tl.build(events)
        self.assertEqual(len(merged), 15)
        self.assertEqual(merged, sorted(merged, key=lambda e: e.when))
        self.assertTrue(any(e.tz_assumed for e in merged if e.source == "fat"))


if __name__ == "__main__":
    unittest.main()
