import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main


class NetCheckParsingTests(unittest.TestCase):
    def test_repository_template_uses_supported_origin_access_header(self):
        template = Path(__file__).with_name("Template_IP.xlsx")

        with tempfile.TemporaryDirectory() as output_dir:
            report, targets, origins = main.run_preflight(
                str(template),
                output_dir=output_dir,
                check_local_binaries=False,
            )

        self.assertTrue(report.ok)
        self.assertEqual(report.error_count, 0)
        self.assertEqual(report.valid_targets, len(targets))
        self.assertEqual(origins, {})

    def test_parse_port_specs_preserves_transport_hints(self):
        specs, invalid = main.parse_port_specs("443/tcp, 5060/udp")

        self.assertEqual(specs, [(443, "tcp"), (5060, "udp")])
        self.assertEqual(invalid, [])

    def test_parse_port_rejects_fractional_values(self):
        self.assertIsNone(main.parse_port("22.5"))

    def test_preflight_reports_table_errors_as_configuration_errors(self):
        template = Path(__file__).with_name("Template_IP.xlsx")

        with tempfile.TemporaryDirectory() as output_dir:
            with mock.patch.object(main, "load_template", side_effect=ValueError("missing host")):
                report, targets, origins = main.run_preflight(
                    str(template),
                    output_dir=output_dir,
                    check_local_binaries=False,
                )

        self.assertFalse(report.ok)
        self.assertEqual(targets, [])
        self.assertEqual(origins, {})
        self.assertTrue(any(issue.code == "TEMPLATE_TABLE_ERROR" for issue in report.issues))


class TraceAnalyzerTests(unittest.TestCase):
    def test_traceroute_destination_is_reached_from_hop_output(self):
        analyzer = main.TraceAnalyzer("traceroute", "203.0.113.10")

        analyzer.feed("traceroute to 203.0.113.10 (203.0.113.10), 20 hops max")
        analyzer.feed(" 1 192.0.2.1 1.000 ms")
        analyzer.feed(" 2 203.0.113.10 2.000 ms")
        ok, summary = analyzer.finish(exit_code=0)

        self.assertTrue(ok)
        self.assertEqual(analyzer.classification, main.CLASSIFICATION_REACHED)
        self.assertIn("203.0.113.10", summary)

    def test_normalized_hops_keep_report_and_baseline_fields(self):
        analyzer = main.TraceAnalyzer("traceroute", "203.0.113.10")
        analyzer.feed("traceroute to 203.0.113.10 (203.0.113.10), 20 hops max")
        analyzer.feed(" 1 192.0.2.1 1.000 ms")
        analyzer.feed(" 2 203.0.113.10 2.000 ms")
        analyzer.finish(exit_code=0)

        hops = analyzer.normalized_hops()

        self.assertEqual(hops[0]["ip"], "192.0.2.1")
        self.assertEqual(hops[1]["ip"], "203.0.113.10")
        self.assertTrue(hops[1]["is_destination"])

    def test_baseline_detects_route_changes_from_normalized_hops(self):
        target = main.TestTarget(
            row=7,
            origin_number="",
            host="203.0.113.10",
            port=None,
            protocol="traceroute",
            description="",
        )
        result = main.TestResult(
            target,
            None,
            True,
            "OK",
            "",
            10,
            classification=main.CLASSIFICATION_REACHED,
            hops=[
                {
                    "hop": 1,
                    "ips": ["192.0.2.2"],
                    "ip": "192.0.2.2",
                    "replied": True,
                }
            ],
        )
        baseline = {
            "run_id": "previous",
            "results": [
                {
                    "comparison_key": result.comparison_key(),
                    "ok": True,
                    "status": "OK",
                    "classification": main.CLASSIFICATION_REACHED,
                    "elapsed_ms": 10,
                    "target": {
                        "host": "203.0.113.10",
                        "port": None,
                        "protocol": "traceroute",
                        "transport": None,
                    },
                    "origin": None,
                    "hops": [{"hop": 1, "ips": ["192.0.2.1"], "replied": True}],
                }
            ],
        }

        comparison = main.compare_with_baseline([result], baseline)

        self.assertEqual(comparison["route_changes"], 1)
        self.assertTrue(result.baseline_diff["route_changed"])


if __name__ == "__main__":
    unittest.main()
