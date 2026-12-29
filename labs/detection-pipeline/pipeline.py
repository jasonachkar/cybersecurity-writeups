"""A model of the whole detection chain: selector, delivery, archive, ingestion, parser, rule, routing, response.

Each stage can be broken on purpose. `health()` must name the broken stage from independent evidence,
because a silent pipeline and a quiet environment look identical to the analytic alone.
"""

# The same operations as the article's illustrative analytic.
TAMPERING = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
             "DeleteEventDataStore", "StopEventDataStoreIngestion"}
FAULTS = ("selector", "delivery", "ingestion", "schema", "rule", "routing")


class Pipeline:
    def __init__(self, protected=(), approved_changes=()):
        self.faults = set()
        self.protected = set(protected)
        self.approved = set(approved_changes)
        self.sent, self.archive, self.table, self.alerts, self.pages = [], [], [], {}, []
        self.quarantine, self.actions, self.trail_logging = [], {}, {}
        self.rule_ran = False

    def emit(self, event):
        self.sent.append(event)
        if "selector" in self.faults:
            return
        if "delivery" in self.faults:
            return
        self.archive.append(dict(event))
        if "ingestion" in self.faults:
            return
        row = dict(event)
        if "schema" in self.faults:
            row["event_name"] = row.pop("eventName", None)
        (self.table if row.get("eventName") and row.get("eventID") else self.quarantine).append(row)

    def reconcile(self):
        """Replay archived events that never reached the analytics table."""
        known = {row["eventID"] for row in self.table}
        missing = [e for e in self.archive if e["eventID"] not in known]
        self.table.extend(dict(e) for e in missing)
        return len(missing)

    def run_rule(self):
        self.rule_ran = "rule" not in self.faults
        if not self.rule_ran:
            return
        for row in self.table:
            if row["eventName"] not in TAMPERING or row["eventID"] in self.alerts:
                continue  # the event id is the deduplication key
            alert = {"id": row["eventID"], "operation": row["eventName"], "actor": row.get("actor"),
                     "failed": bool(row.get("errorCode")),
                     "expected": row.get("changeTicket") in self.approved,
                     "trail": row.get("trail")}
            self.alerts[alert["id"]] = alert
            if "routing" not in self.faults:
                self.pages.append(alert["id"])

    def health(self, expected_event_ids):
        """Canary reconciliation, stage by stage; returns the first broken stage or 'ok'."""
        expected = set(expected_event_ids)
        have = lambda rows: {r.get("eventID") for r in rows}
        if not expected <= have(self.sent):
            return "generation"
        if not expected <= have(self.archive):
            return "selector-or-delivery"
        if expected & have(self.quarantine):
            return "schema"
        if not expected <= have(self.table):
            return "ingestion"
        if not self.rule_ran:
            return "rule"
        if not (expected & set(self.alerts)) <= set(self.pages):
            return "routing"
        return "ok"

    def respond(self, alert_id, report_only=False):
        """Bounded, idempotent containment: restart one trail, keeping the pre-change state."""
        alert = self.alerts[alert_id]
        key = f"restart:{alert['trail']}:{alert_id}"
        if key in self.actions:
            return "duplicate"
        if alert["expected"]:
            return "enriched-only"
        if alert["failed"] or alert["operation"] != "StopLogging":
            return "human-review"
        if alert["trail"] in self.protected:
            return "escalated"
        if report_only:
            return "would-act"
        self.actions[key] = {"before": self.trail_logging.get(alert["trail"]), "after": True, "trail": alert["trail"]}
        self.trail_logging[alert["trail"]] = True
        return "contained"

    def rollback(self, alert_id):
        key = next(k for k in self.actions if k.endswith(f":{alert_id}"))
        action = self.actions[key]
        self.trail_logging[action["trail"]] = action["before"]
        return action["before"]
