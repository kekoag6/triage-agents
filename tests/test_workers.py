"""Milestone 3 worker coverage, exercised on the development set (data/heldout, formerly held-out set 1).

These alerts were written by a separate agent before the workers existed; since milestone 3 they are
development data, which is why a fresh held-out set (data/heldout2) is used for evaluation.
"""
import unittest
from datetime import datetime, timezone
from functools import lru_cache

from helpers import ROOT, TmpDirCase

from triage.fixture import ReadOnlyFixture
from triage.orchestrator import load_alerts
from triage.workers import STEPS, _image_path, _url_hosts, watchlist_active

DEV = ROOT / "data" / "heldout"


@lru_cache(maxsize=1)
def dev():
    fx = ReadOnlyFixture.load(DEV / "fixture")
    return fx, {a.alert_id: a for a in load_alerts(DEV / "alerts.json")}


def signals(aid, step):
    fx, alerts = dev()
    sigs, rows = STEPS[step].fn(alerts[aid], fx)
    return {s.name: s for s in sigs}


class NewEvidenceTest(unittest.TestCase):
    def test_impossible_travel(self):
        self.assertIn("impossible_travel", signals("H01", "user_signin_history"))

    def test_established_ips_do_not_count_as_impossible_travel(self):
        from helpers import alert, fixture
        sigs, _ = STEPS["user_signin_history"].fn(alert("A05"), fixture())  # US home + regular CA IP
        self.assertNotIn("impossible_travel", {s.name for s in sigs})

    def test_travel_notice_replaces_new_country(self):
        got = signals("H02", "user_signin_history")
        self.assertIn("travel_notice_match", got)
        self.assertNotIn("new_country_for_user", got)

    def test_travel_notice_does_not_hide_impossible_travel(self):
        got = signals("H03", "user_signin_history")
        self.assertIn("travel_notice_match", got)
        self.assertIn("impossible_travel", got)

    def test_pentest_window(self):
        self.assertIn("ip_authorised_pentest", signals("H08", "ip_reputation"))
        outside = signals("H09", "ip_reputation")
        self.assertIn("pentest_ip_outside_window", outside)
        self.assertNotIn("ip_authorised_pentest", outside)

    def test_masquerading_binary(self):
        self.assertIn("masquerading_binary", signals("H15", "host_process_tree"))

    def test_persistence(self):
        self.assertIn("persistence_created", signals("H13", "host_process_tree"))

    def test_remote_payload_and_ti_domain(self):
        self.assertIn("lolbin_remote_payload", signals("H18", "host_process_tree"))
        self.assertIn("cmdline_ti_indicator", signals("H18", "host_process_tree"))
        self.assertIn("conn_to_ti_domain", signals("H18", "host_network"))

    def test_phish_simulation_is_trusted_only_for_its_own_domain(self):
        self.assertIn("approved_phish_simulation", signals("H19", "email_context"))
        # H20 imitates the simulation vendor by theme (phish-sim.example.net), not by spelling: not trusted,
        # and not a typo-squat either (that is a known detection gap, not something to paper over here).
        self.assertNotIn("approved_phish_simulation", signals("H20", "email_context"))

    def test_lookalikes_of_any_trusted_domain(self):
        from triage.workers import is_lookalike
        self.assertTrue(is_lookalike("phlshtest.example.org", "phishtest.example.org"))
        self.assertTrue(is_lookalike("news.vend0r.example", "news.vendor.example"))
        self.assertFalse(is_lookalike("phish-sim.example.net", "phishtest.example.org"))


class CoverageTest(unittest.TestCase):
    """Milestone 4 evidence, each with a benign counterpart that must stay quiet (development cases H25-H36)."""

    def test_session_theft_after_click(self):
        got = signals("H25", "user_signin_history")
        self.assertIn("signin_after_click", got)
        self.assertIn("scripted_client_signin", got)
        self.assertIn("suspicious_inbox_rule", signals("H25", "user_cloud_activity"))

    def test_mfa_change_flagged_only_from_a_new_ip(self):
        self.assertIn("mfa_method_changed", signals("H26", "user_cloud_activity"))
        self.assertIn("mfa_method_changed", signals("H35", "user_cloud_activity"))
        self.assertNotIn("mfa_method_changed", signals("H36", "user_cloud_activity"))  # from the user's home IP

    def test_oauth_consent(self):
        self.assertIn("risky_oauth_consent", signals("H27", "user_cloud_activity"))
        approved = signals("H28", "user_cloud_activity")
        self.assertIn("approved_oauth_consent", approved)
        self.assertNotIn("risky_oauth_consent", approved)

    def test_mass_outbound_email(self):
        self.assertIn("mass_outbound_email", signals("H35", "user_cloud_activity"))

    def test_archive_staging_and_exfil(self):
        got = signals("H29", "host_process_tree")
        self.assertIn("archive_staging", got)
        self.assertIn("exfil_tool", got)
        benign = signals("H30", "host_process_tree")  # plain log compression
        self.assertNotIn("archive_staging", benign)
        self.assertNotIn("exfil_tool", benign)

    def test_registry_hive_dump(self):
        self.assertIn("credential_access_tool", signals("H31", "host_process_tree"))

    def test_dns_over_https(self):
        got = signals("H32", "host_network")
        self.assertIn("doh_from_non_browser", got)
        self.assertIn("dns_tunnel_pattern", got)
        browser = signals("H33", "host_network")  # Firefox to the policy resolver, normal-length queries
        self.assertNotIn("doh_from_non_browser", browser)
        self.assertNotIn("dns_tunnel_pattern", browser)

    def test_slow_spray_replaces_single_user_view(self):
        got = signals("H34", "ip_signin_activity")
        self.assertIn("slow_spray_pattern", got)
        self.assertNotIn("single_user_failures", got)

    def test_main_set_single_user_failures_still_benign(self):
        from helpers import alert, fixture
        sigs, _ = STEPS["ip_signin_activity"].fn(alert("P02"), fixture())
        names = {s.name for s in sigs}
        self.assertIn("single_user_failures", names)
        self.assertNotIn("slow_spray_pattern", names)

    def test_new_evidence_is_quiet_on_the_main_set(self):
        from helpers import alerts, fixture
        new = {"signin_after_click", "mfa_method_changed", "risky_oauth_consent", "suspicious_inbox_rule",
               "mass_outbound_email", "archive_staging", "exfil_tool", "doh_from_non_browser",
               "dns_tunnel_pattern", "slow_spray_pattern"}
        for a in alerts():
            for name, spec in STEPS.items():
                if spec.requires and spec.requires not in a.entities:
                    continue
                sigs, _ = spec.fn(a, fixture())
                self.assertFalse({s.name for s in sigs} & new, f"{a.alert_id}/{name}")


class CoverageM5Test(unittest.TestCase):
    """Milestone 5 evidence on development cases H37-H44, each with a benign counterpart."""

    def test_distributed_slow_spray(self):
        got = signals("H37", "ip_signin_activity")
        self.assertIn("distributed_spray_pattern", got)
        self.assertNotIn("single_user_failures", got)

    def test_home_ip_typos_in_a_shared_range_are_not_a_spray(self):
        got = signals("H38", "ip_signin_activity")
        self.assertNotIn("distributed_spray_pattern", got)
        self.assertNotIn("slow_spray_pattern", got)

    def test_lolbin_network_connection(self):
        self.assertIn("lolbin_network_connection", signals("H39", "host_network"))
        self.assertNotIn("lolbin_network_connection", signals("H40", "host_network"))  # Edge, other host

    def test_takeover_then_internal_lure_from_both_sides(self):
        self.assertIn("internal_lure_after_new_signin", signals("H41", "user_cloud_activity"))
        self.assertIn("internal_sender_new_signin", signals("H43", "email_context"))

    def test_vpn_routed_internal_mail_is_quiet(self):
        self.assertNotIn("internal_lure_after_new_signin", signals("H42", "user_cloud_activity"))
        self.assertNotIn("internal_sender_new_signin", signals("H44", "email_context"))

    def test_corporate_vpn_location_is_not_a_new_country(self):
        self.assertNotIn("new_country_for_user", signals("H42", "user_signin_history"))

    def test_m5_evidence_is_quiet_on_the_main_set(self):
        from helpers import alerts, fixture
        new = {"distributed_spray_pattern", "internal_lure_after_new_signin", "internal_sender_new_signin"}
        for a in alerts():
            for name, spec in STEPS.items():
                if spec.requires and spec.requires not in a.entities:
                    continue
                sigs, _ = spec.fn(a, fixture())
                self.assertFalse({s.name for s in sigs} & new, f"{a.alert_id}/{name}")


class CoverageM6Test(unittest.TestCase):
    """Milestone 6 evidence on development cases H45-H52, each with a benign counterpart."""

    def test_msiexec_from_a_url(self):
        self.assertIn("lolbin_remote_payload", signals("H45", "host_process_tree"))
        self.assertNotIn("lolbin_remote_payload", signals("H46", "host_process_tree"))  # internal share

    def test_signed_proxy_execution(self):
        self.assertIn("proxy_execution", signals("H47", "host_process_tree"))
        self.assertNotIn("proxy_execution", signals("H48", "host_process_tree"))  # Visual Studio, C:\src

    def test_dns_tunnelling_from_the_command_line(self):
        self.assertIn("dns_tunnel_cmdline", signals("H49", "host_process_tree"))
        self.assertNotIn("dns_tunnel_cmdline", signals("H50", "host_process_tree"))  # one SPF lookup

    def test_recurring_job_turns_a_one_off_alarm_into_a_conflict(self):
        nightly = signals("H51", "host_process_tree")
        self.assertIn("exfil_tool", nightly)
        self.assertIn("recurring_job", nightly)
        one_off = signals("H52", "host_process_tree")
        self.assertIn("exfil_tool", one_off)
        self.assertNotIn("recurring_job", one_off)

    def test_recurring_context_only_attaches_to_flagged_commands(self):
        from helpers import alerts, fixture
        for a in alerts():  # main set: daily background processes recur, but none of them is flagged
            if "host" in a.entities:
                sigs, _ = STEPS["host_process_tree"].fn(a, fixture())
                self.assertNotIn("recurring_job", {s.name for s in sigs}, a.alert_id)


class CoverageM7Test(unittest.TestCase):
    """Milestone 7 evidence on development cases H53-H60, each with a benign counterpart."""

    def test_dns_leak_without_txt(self):
        self.assertIn("dns_tunnel_cmdline", signals("H53", "host_process_tree"))
        self.assertNotIn("dns_tunnel_cmdline", signals("H54", "host_process_tree"))  # one internal lookup

    def test_dns_beacon_from_an_unusual_process(self):
        self.assertIn("dns_beacon_unusual_process", signals("H55", "host_network"))
        forwarder = signals("H56", "host_network")  # dns.exe forwarding upstream
        self.assertNotIn("dns_beacon_unusual_process", forwarder)
        self.assertIn("recurring_connection_pattern", forwarder)

    def test_dns_through_the_fleet_resolver_is_not_a_beacon(self):
        agent = signals("H61", "host_network")  # endpoint agent -> internal resolver, every host, every day
        self.assertNotIn("dns_beacon_unusual_process", agent)
        # Since milestone 9, a shared resolver gives no recurring-pattern context either way (see H76).
        self.assertNotIn("recurring_connection_pattern", agent)

    def test_tampered_scheduled_task(self):
        self.assertIn("scheduled_task_tampered", signals("H57", "host_process_tree"))
        created = signals("H58", "host_process_tree")  # a new task, not a rewritten one
        self.assertNotIn("scheduled_task_tampered", created)

    def test_app_installer_link_click(self):
        self.assertIn("clicked_app_installer_link", signals("H59", "email_context"))
        self.assertNotIn("clicked_app_installer_link", signals("H60", "email_context"))

    def test_password_used_after_click_even_if_mfa_blocked(self):
        self.assertIn("signin_after_click", signals("H60", "user_signin_history"))

    def test_m7_evidence_is_quiet_on_the_main_set(self):
        from helpers import alerts, fixture
        new = {"scheduled_task_tampered", "appinstaller_web_package", "dns_beacon_unusual_process",
               "recurring_connection_pattern", "clicked_app_installer_link", "dns_tunnel_cmdline"}
        for a in alerts():
            for name, spec in STEPS.items():
                if spec.requires and spec.requires not in a.entities:
                    continue
                sigs, _ = spec.fn(a, fixture())
                self.assertFalse({s.name for s in sigs} & new, f"{a.alert_id}/{name}")


class CoverageM8Test(unittest.TestCase):
    """Milestone 8 evidence on development cases H62-H68, each with a counterpart."""

    def test_correct_passwords_and_lure_clickers_targeted(self):
        got = signals("H62", "ip_signin_activity")
        self.assertIn("correct_password_from_ip", got)
        self.assertIn("targets_recent_clickers", got)
        self.assertNotIn("single_user_failures", got)

    def test_mfa_typo_on_own_home_ip_is_not_a_stolen_password(self):
        got = signals("H63", "ip_signin_activity")
        self.assertNotIn("correct_password_from_ip", got)

    def test_traveller_who_then_passes_mfa_is_not_a_stolen_password(self):
        self.assertNotIn("correct_password_from_ip", signals("H69", "ip_signin_activity"))

    def test_dns_tunnel_in_query_names(self):
        self.assertIn("dns_tunnel_pattern", signals("H64", "host_network"))
        self.assertNotIn("dns_tunnel_pattern", signals("H65", "host_network"))  # ordinary names

    def test_users_home_ips_are_not_distributed_spray_infrastructure(self):
        self.assertNotIn("distributed_spray_pattern", signals("H66", "ip_signin_activity"))

    def test_pentest_source_outside_window_is_a_conflict(self):
        got = signals("H67", "ip_reputation")
        self.assertIn("known_pentest_source", got)
        self.assertIn("pentest_ip_outside_window", got)
        self.assertNotIn("ip_authorised_pentest", got)

    def test_management_agent_context_for_any_child(self):
        self.assertIn("management_agent_parent", signals("H68", "host_process_tree"))


class CoverageM9Test(unittest.TestCase):
    """Milestone 9 evidence on development cases H70-H76, each with a counterpart."""

    def test_dga(self):
        self.assertIn("dga_pattern", signals("H72", "host_network"))
        self.assertNotIn("dga_pattern", signals("H73", "host_network"))  # browser single-label probes
        self.assertNotIn("dga_pattern", signals("H76", "host_network"))  # one tunnel domain, many labels

    def test_service_from_user_path(self):
        self.assertIn("service_from_user_path", signals("H74", "host_process_tree"))
        self.assertNotIn("service_from_user_path", signals("H75", "host_process_tree"))  # Program Files

    def test_shared_resolver_gives_no_recurring_context(self):
        self.assertNotIn("recurring_connection_pattern", signals("H76", "host_network"))
        self.assertIn("masquerading_binary", signals("H76", "host_process_tree"))


class RecurringPatternPerProcessTest(unittest.TestCase):
    """An established process's history must not vouch for a new process using the same destination."""

    def test_new_process_on_a_recurring_destination_gets_no_recurring_context(self):
        from triage.fixture import ReadOnlyFixture
        fx, alerts = dev()
        a = alerts["H56"]  # dns.exe -> upstream resolver, every two hours for two weeks
        tables = fx.to_plain()
        last = max(r["RowId"] for r in tables["DeviceNetworkEvents"])
        for i in range(12):  # a new process polls the same address inside the alert window
            tables["DeviceNetworkEvents"].append({
                "RowId": f"NE-9{i:04d}", "Timestamp": a.time.strftime("%Y-%m-%dT%H:") + f"{i * 4:02d}:00Z",
                "DeviceName": "DNS01", "ActionType": "ConnectionSuccess", "RemoteIP": "198.51.100.53",
                "RemotePort": 53, "RemoteUrl": "", "InitiatingProcessFileName": "powershell.exe"})
        self.assertTrue(last)
        sigs, _ = STEPS["host_network"].fn(a, ReadOnlyFixture(tables))
        self.assertNotIn("recurring_connection_pattern", {x.name for x in sigs})

    def test_established_process_alone_keeps_its_context(self):
        self.assertIn("recurring_connection_pattern", signals("H56", "host_network"))


class ApprovedSenderClickTest(unittest.TestCase):
    def test_click_on_the_simulation_platform_is_neutral(self):
        got = signals("H19", "email_context")
        self.assertIn("clicked_approved_sender_link", got)
        self.assertNotIn("url_clicked", got)

    def test_click_away_from_an_allow_listed_sender_still_counts(self):
        from helpers import alert, fixture

        from triage.fixture import ReadOnlyFixture
        tables = fixture().to_plain()
        mid = alert("E06").entities["message_id"]
        for row in tables["UrlClickEvents"]:
            if row["NetworkMessageId"] == mid:
                row["Url"] = "https://login-offers-shop.example.net/verify"
        sigs, _ = STEPS["email_context"].fn(alert("E06"), ReadOnlyFixture(tables))
        names = {x.name for x in sigs}
        self.assertIn("url_clicked", names)
        self.assertNotIn("clicked_approved_sender_link", names)


class OutOfWindowTesterTest(TmpDirCase):
    """An authorised tester active outside the window never auto-closes (held-out Y13 lesson)."""

    def _run(self, aid):
        from triage.model import StubModel
        from triage.orchestrator import RunConfig, run_batch
        fx, alerts = dev()
        [r] = run_batch([alerts[aid]], fx, StubModel(), self.tmp / aid, RunConfig())
        return r

    def test_outside_window_goes_to_a_human(self):
        r = self._run("H70")
        self.assertEqual(r.model_verdict, "benign")  # the evidence alone would close it
        self.assertEqual(r.final_verdict, "needs_human_review")
        self.assertTrue(any("confirm with the testers" in o for o in r.overrides))

    def test_inside_window_can_close(self):
        self.assertEqual(self._run("H71").final_verdict, "benign")


class ProcessAwareAllowListTest(unittest.TestCase):
    """An allow-listed destination only vouches for the process it expects (main set, alert C02)."""

    def _c02(self, process):
        from helpers import alert, fixture

        from triage.fixture import ReadOnlyFixture
        tables = fixture().to_plain()
        for row in tables["DeviceNetworkEvents"]:
            if row["DeviceName"] == "WS-HENRY01" and row["RemoteIP"] == "192.0.2.200":
                row["InitiatingProcessFileName"] = process
        fx = ReadOnlyFixture(tables)
        sigs, _ = STEPS["host_network"].fn(alert("C02"), fx)
        return {s.name: s for s in sigs}, fx

    def test_expected_process_is_trusted(self):
        got, _ = self._c02("VendorUpdate.exe")
        self.assertIn("conn_to_known_cdn", got)
        self.assertNotIn("allowlisted_dest_unexpected_process", got)

    def test_unexpected_process_is_counter_evidence(self):
        got, fx = self._c02("powershell.exe")
        self.assertNotIn("conn_to_known_cdn", got)
        sig = got["allowlisted_dest_unexpected_process"]
        self.assertEqual((sig.polarity, sig.severity), ("malicious", "medium"))
        self.assertIn("powershell.exe", sig.detail)
        self.assertIn("Watchlist", {fx.table_of(r) for r in sig.rows})

    def test_unexpected_process_keeps_the_alert_open_end_to_end(self):
        import shutil
        import tempfile
        from pathlib import Path

        from helpers import alert

        from triage.model import StubModel
        from triage.orchestrator import RunConfig, run_batch
        _, fx = self._c02("powershell.exe")
        tmp = Path(tempfile.mkdtemp(prefix="triage-allowlist-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        [r] = run_batch([alert("C02")], fx, StubModel(), tmp / "run", RunConfig())
        self.assertNotEqual(r.final_verdict, "benign")
        self.assertIn("allowlisted_dest_unexpected_process", r.handoff_note)

    def test_rows_without_expected_processes_trust_the_destination(self):
        from helpers import alert, fixture

        from triage.fixture import ReadOnlyFixture
        tables = fixture().to_plain()
        for row in tables["Watchlist"]:
            row.pop("ExpectedProcesses", None)
        sigs, _ = STEPS["host_network"].fn(alert("C02"), ReadOnlyFixture(tables))
        self.assertIn("conn_to_known_cdn", {s.name for s in sigs})


class HelperTest(unittest.TestCase):
    def test_watchlist_window(self):
        row = {"ValidFrom": "2026-11-16T00:00:00Z", "ValidTo": "2026-11-18T23:59:59Z", "DailyHoursUTC": "08-18"}
        at = lambda d, h: datetime(2026, 11, d, h, tzinfo=timezone.utc)  # noqa: E731
        self.assertTrue(watchlist_active(row, at(17, 10)))
        self.assertFalse(watchlist_active(row, at(17, 2)))   # outside daily hours
        self.assertFalse(watchlist_active(row, at(20, 10)))  # after ValidTo
        self.assertFalse(watchlist_active(row, at(15, 10)))  # before ValidFrom
        self.assertTrue(watchlist_active({}, at(1, 0)))      # no window = always

    def test_image_path_and_url_hosts(self):
        self.assertEqual(_image_path('"C:\\Users\\Public\\svchost.exe" -k x'), "C:\\Users\\Public\\svchost.exe")
        self.assertEqual(_image_path("svchost.exe -k netsvcs"), "svchost.exe")
        self.assertEqual(_url_hosts("x https://user@Evil.example.net:8443/p y http://203.0.113.5/a"),
                         {"evil.example.net", "203.0.113.5"})

    def test_bare_system_names_are_not_masquerading(self):
        from helpers import alerts, fixture
        for a in alerts():
            if "host" in a.entities:
                sigs, _ = STEPS["host_process_tree"].fn(a, fixture())
                self.assertNotIn("masquerading_binary", {s.name for s in sigs}, a.alert_id)


if __name__ == "__main__":
    unittest.main()
