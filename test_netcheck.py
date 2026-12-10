import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
