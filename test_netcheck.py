import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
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
        self.assertEqual(main.parse_port("22.0"), 22)
        self.assertIsNone(main.parse_port("1" * 5000))

    def test_nonfinite_timeouts_are_configuration_errors(self):
        for flag in ("--timeout", "--trace-timeout"):
            for value in ("nan", "inf"):
                with self.subTest(flag=flag, value=value), redirect_stderr(StringIO()):
                    self.assertEqual(main.run_cli(["preflight", flag, value]), main.EXIT_CONFIG_ERROR)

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
    def test_trace_reaching_host_without_service_check_stays_unconfirmed(self):
        origin = main.Origin("1", "192.0.2.1", 22, "ssh", "user")
        pool = mock.Mock()
        pool.get.return_value = object()

        def recorded_trace(spec, analyzer, *args, **kwargs):
            analyzer.feed(" 1 203.0.113.10 2.000 ms")
            return False, None

        for transport in ("tcp", "udp"):
            with self.subTest(transport=transport), mock.patch.object(main, "run_remote_trace", recorded_trace):
                target = main.TestTarget(7, "1", "203.0.113.10", 443, "traceroute", "", transport)
                result = main.run_trace(target, origin, pool)
                self.assertEqual(result.trace_classification, main.CLASSIFICATION_REACHED)
                self.assertEqual(result.service_result, main.SERVICE_NOT_TESTED)
                self.assertEqual(result.classification, main.CLASSIFICATION_UNCONFIRMED)
                self.assertFalse(result.ok)
                self.assertFalse(result.composite["firewall_request_eligible"])
                self.assertFalse(result.diagnosis["firewall_request_eligible"])

    def test_response_order_within_one_hop_does_not_change_the_route(self):
        ips = ["192.0.2.1", "192.0.2.2"]
        first = [{"hop": 1, "ips": ips}]
        second = [{"hop": 1, "ips": ips[::-1]}]
        self.assertEqual(main._confirmed_hop_sequence(first), main._confirmed_hop_sequence(second))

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


class ProbeTests(unittest.TestCase):
    def test_ipv6_udp_endpoints_preserve_scope(self):
        address = ("fe80::1", 1234, 0, 7)
        endpoint = (main.socket.AF_INET6, main.socket.SOCK_DGRAM, 17, "", address)
        with mock.patch.object(main.socket, "getaddrinfo", return_value=[endpoint]) as resolve:
            family, sockaddr = main._udp_endpoint("[fe80::1%7]", 1234)
        resolve.assert_called_once_with("fe80::1%7", 1234, main.socket.AF_UNSPEC, main.socket.SOCK_DGRAM)
        self.assertEqual((family, sockaddr), (main.socket.AF_INET6, address))

    def test_ssh_setup_failure_closes_socket(self):
        backend = mock.Mock()
        backend.Transport.side_effect = OSError("transport setup failed")
        with mock.patch.object(main, "paramiko", backend), mock.patch.object(main.socket, "create_connection") as connect:
            with self.assertRaisesRegex(OSError, "transport setup failed"):
                main.test_ssh("localhost")
        connect.return_value.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
