import re
import unittest
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RELAY = ROOT / "src/runtime/client_relay.cpp"
STATISTICS = ROOT / "src/control/statistics.cpp"


class MeOutputLimitSitesTest(unittest.TestCase):
    def test_queue_returns_account_for_each_limit_site(self):
        source = RELAY.read_text()
        queue = source.split("bool Runtime::Impl::queue_me_tail(", 1)[1]
        queue = queue.split("\nbool Runtime::Impl::push_client_wire(", 1)[0]
        returns = Counter(
            " ".join(expr.split()) for expr in re.findall(r"\breturn\s+([^;]+);", queue)
        )
        reasons = {
            "admission_ineligible": 2,
            "rate_paused": 1,
            "answer_too_large": 1,
            "no_progress": 1,
            "staging_headroom": 2,
            "staging_limit": 1,
            "shaping_busy": 1,
            "progress_ineligible": 1,
            "progress_expired": 1,
            "shaping_revision": 1,
            "users_revision": 1,
            "compaction": 1,
        }
        expected = Counter({
            "false": 1,  # Non-limit rejection lambda.
            "push_client_wire(client, wire, false) || reject(Event::allocation_rejected)": 1,
            "reject(Event::budget_rejected)": 2,
            "reject(Event::allocation_rejected)": 1,
            "true": 1,
        })
        expected.update({f"reject_me_output_limit(client, Reason::{reason})": count
                         for reason, count in reasons.items()})
        self.assertEqual(returns, expected)

    def test_queue_records_limit_events_through_the_reason_api(self):
        legacy_event_references = Counter()
        callers = Counter()
        for path in (ROOT / "src").rglob("*.cpp"):
            source = path.read_text()
            count = sum(
                qualifier not in {"UserEvent", "UserMeOutputEvent"}
                for qualifier in re.findall(r"\b(\w+)\s*::\s*limit_rejected\b", source)
            )
            if count:
                legacy_event_references[path] = count
            calls = len(re.findall(r"(?:\.|->)\s*me_output_limit_rejected\s*\(", source))
            if calls:
                callers[path] = calls
        self.assertEqual(legacy_event_references, Counter({STATISTICS: 1}))
        self.assertEqual(callers, Counter({RELAY: 1}))
        relay = RELAY.read_text()
        helper = relay.split("bool Runtime::Impl::reject_me_output_limit(", 1)[1]
        helper = helper.split("\nbool Runtime::Impl::queue_me_tail(", 1)[0]
        self.assertIn("stats_.me_output_limit_rejected(worker_index_, client.me->dc, reason);", helper)
