import unittest

from pipeline import FAULTS, TAMPERING, Pipeline


def event(event_id="e1", name="StopLogging", **extra):
    return {"eventID": event_id, "eventName": name, "actor": "role/unknown", "trail": "org-trail", **extra}


class DetectionChain(unittest.TestCase):
    def run_chain(self, *events, faults=(), **kwargs):
        p = Pipeline(**kwargs)
        p.faults = set(faults)
        for e in events:
            p.emit(e)
        p.run_rule()
        return p

    def test_healthy_chain_alerts_and_pages_once(self):
        p = self.run_chain(event(), event())
        self.assertEqual(p.pages, ["e1"])
        self.assertEqual(p.health(["e1"]), "ok")

    def test_every_tampering_operation_is_detected_and_benign_reads_are_not(self):
        events = [event(f"e{i}", name) for i, name in enumerate(sorted(TAMPERING))]
        p = self.run_chain(*events, event("x", "DescribeTrails"), event("y", "GetObject"))
        self.assertEqual(len(p.alerts), len(TAMPERING))

    def test_each_broken_stage_is_named_by_canary_reconciliation(self):
        expected = {"selector": "selector-or-delivery", "delivery": "selector-or-delivery", "ingestion": "ingestion",
                    "schema": "schema", "rule": "rule", "routing": "routing"}
        self.assertEqual(set(expected), set(FAULTS))
        for fault, stage in expected.items():
            with self.subTest(fault=fault):
                self.assertEqual(self.run_chain(event(), faults=[fault]).health(["e1"]), stage)

    def test_a_broken_pipeline_looks_exactly_like_a_quiet_one_to_the_rule(self):
        quiet = self.run_chain()
        broken = self.run_chain(event(), faults=["ingestion"])
        self.assertEqual(quiet.alerts, broken.alerts)

    def test_archive_allows_recovery_after_an_ingestion_outage_without_duplicates(self):
        p = self.run_chain(event(), faults=["ingestion"])
        p.faults.clear()
        self.assertEqual(p.reconcile(), 1)
        p.run_rule()
        self.assertEqual(p.reconcile(), 0)
        p.run_rule()
        self.assertEqual(p.pages, ["e1"])

    def test_failed_attempts_are_kept_and_never_auto_contained(self):
        p = self.run_chain(event(name="DeleteTrail", errorCode="AccessDenied"))
        self.assertTrue(p.alerts["e1"]["failed"])
        self.assertEqual(p.respond("e1"), "human-review")

    def test_approved_change_is_enriched_not_suppressed(self):
        p = self.run_chain(event(name="UpdateTrail", changeTicket="CHG-1"), approved_changes=["CHG-1"])
        self.assertIn("e1", p.alerts)
        self.assertEqual(p.respond("e1"), "enriched-only")

    def test_response_is_report_only_first_then_idempotent_and_reversible(self):
        p = self.run_chain(event())
        p.trail_logging["org-trail"] = False
        self.assertEqual(p.respond("e1", report_only=True), "would-act")
        self.assertFalse(p.trail_logging["org-trail"])
        self.assertEqual(p.respond("e1"), "contained")
        self.assertEqual(p.respond("e1"), "duplicate")
        self.assertEqual(len(p.actions), 1)
        self.assertFalse(p.rollback("e1"))
        self.assertFalse(p.trail_logging["org-trail"])

    def test_protected_targets_are_escalated_not_modified(self):
        p = self.run_chain(event(), protected=["org-trail"])
        self.assertEqual(p.respond("e1"), "escalated")
        self.assertEqual(p.actions, {})


if __name__ == "__main__":
    unittest.main()
