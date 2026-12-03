"""Investigation steps. Each worker is a read-only query against the fixture.

A worker gets the alert and a ReadOnlyFixture and returns (signals, rows_read).
Every signal carries the RowIds it is based on, so an analyst (or a test) can
check the evidence. Workers are deterministic code, not model calls: the model
decides *which* steps to run (planner) and weighs the result (judge), but never
touches the data directly.
"""
from __future__ import annotations

import re
import statistics
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Callable, Mapping

from .fixture import ReadOnlyFixture, Row
from .schema import Alert, Signal, parse_time

WorkerFn = Callable[[Alert, ReadOnlyFixture], "tuple[list[Signal], list[str]]"]

ORG_DOMAIN = "corp.example"
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
MGMT_PARENTS = {"ccmexec.exe", "agentexecutor.exe", "intunemanagementextension.exe"}
LOLBINS = {"rundll32.exe", "regsvr32.exe", "certutil.exe", "mshta.exe"}
ENCODED_RE = re.compile(r"\s-(e|ec|en|enc|encodedcommand)\s", re.I)
CRED_ACCESS_RE = re.compile(r"ntdsutil.*\bifm\b|procdump.*lsass|comsvcs(\.dll)?.*minidump|mimikatz|sekurlsa|"
                            r"\breg(\.exe)?\s+save\s+hklm\\(sam|system|security)\b|esentutl.*ntds\.dit", re.I)
USER_WRITABLE_RE = re.compile(r"\\appdata\\|\\temp\\|%temp%", re.I)
URL_RE = re.compile(r"https?://[^\s\"']+", re.I)
URL_HOST_RE = re.compile(r"https?://(?:[^@/\s\"']*@)?([^/:?#\s\"']+)", re.I)
SERVICE_USER_PATH_RE = re.compile(
    r"(\bsc(\.exe)?\s+(create|config)\b.*binpath=|new-service\b.*-binarypathname)\s*\"?[^\"]*"
    r"(\\programdata\\|\\users\\|\\appdata\\|\\temp\\|%temp%|%appdata%)", re.I)
TASK_TAMPER_RE = re.compile(r"schtasks(\.exe)?\s+/change\b.*\s/tr\s|set-scheduledtask\b.*-action", re.I)
APPINSTALLER_RE = re.compile(r"ms-appinstaller:\?source=https?://", re.I)
PERSISTENCE_RE = re.compile(
    r"schtasks(\.exe)?\s+/create|register-scheduledtask|new-scheduledtask|"
    r"reg(\.exe)?\s+add\s+\S*\\currentversion\\run|\bsc(\.exe)?\s+create\b|new-service\b", re.I)
SYSTEM_IMAGE_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "winlogon.exe",
                      "explorer.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "spoolsv.exe", "wininit.exe"}
REMOTE_LOLBINS = LOLBINS | {"bitsadmin.exe", "msiexec.exe"}
PROXY_EXEC = {"msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe"}
PROXY_PATH_RE = re.compile(r"\\users\\public\\|\\appdata\\|\\temp\\|%temp%|\\downloads\\|\\programdata\\", re.I)
DNS_TOOL_RE = re.compile(r"\b(nslookup|resolve-dnsname|dig)\b", re.I)
DNS_TXT_RE = re.compile(r"-(type|q|querytype|t)[=\s]+txt\b|\s-type\s+txt\b|\btxt\b", re.I)
DNS_LONG_LABEL_RE = re.compile(r"\b[a-z0-9]{30,}\.", re.I)
RECURRING_MIN_DAYS = 7  # identical command on this many earlier days = an established scheduled job
IMPOSSIBLE_TRAVEL_GAP = timedelta(hours=2)
SCRIPTED_UA_RE = re.compile(r"python-requests|python-urllib|axios|curl/|wget/|go-http-client|okhttp|"
                            r"headlesschrome|powershell/|libwww|java/", re.I)
ARCHIVE_TOOLS = {"rar.exe", "winrar.exe", "7z.exe", "7za.exe", "7zr.exe", "makecab.exe", "tar.exe"}
ARCHIVE_PROTECT_RE = re.compile(r"\s-(p\S*|hp\S*|mhe=on|v\d+[kmg]?)(\s|$)|--password|-password\s", re.I)
EXFIL_TOOLS = {"rclone.exe", "megacmd.exe", "megaclient.exe", "restic.exe"}
EXFIL_CMD_RE = re.compile(r"\brclone(\.exe)?\s+(copy|sync|move)\b|curl(\.exe)?\s.*(-T\s|--upload-file|-F\s)", re.I)
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe"}
DOH_RE = re.compile(r"/dns-query\b|/resolve\?name=", re.I)
DOH_NAME_RE = re.compile(r"[?&]name=([^&\s]+)", re.I)
DOH_WIRE_RE = re.compile(r"[?&]dns=([A-Za-z0-9_-]+)")
MFA_OPS = {"user registered security info", "user changed default security info", "user deleted security info"}
RISKY_SCOPES = {"mail.read", "mail.readwrite", "mail.send", "mailboxsettings.readwrite", "files.read.all",
                "files.readwrite.all", "sites.read.all", "full_access_as_user"}
HIDE_FOLDERS_RE = re.compile(r"movetofolder:\s*(rss|rss feeds|conversation history|archive|junk)", re.I)
CLOUD_WINDOW = timedelta(hours=2)
NETWORK_LOLBINS = {"rundll32.exe", "regsvr32.exe", "mshta.exe"}
SYSTEM_DNS_PROCS = {"svchost.exe", "dns.exe", "lsass.exe", "dnscache.exe"}
SPRAY_MAX_TRIES = 3  # per account in 24 h; above typical lockout-avoiding spray rates counts as brute force

SIGNIN_HISTORY = timedelta(days=14)
HOST_WINDOW_BEFORE = timedelta(hours=24)
HOST_WINDOW_AFTER = timedelta(hours=1)
RELATED_WINDOW = timedelta(days=14)


@dataclass(frozen=True)
class StepSpec:
    """A worker plus its evidence contract.

    `emits` lists every signal the worker may return, with its fixed polarity
    and severity; `tables` lists the only tables its evidence may cite. The
    orchestrator rejects output outside the contract as a worker error, so one
    faulty or compromised worker cannot invent new kinds of claims.
    """
    name: str
    requires: str | None      # entity key the alert must carry for this step to make sense
    empty_is_failure: bool    # True: reading zero rows means the step failed
    description: str
    emits: Mapping[str, tuple[str, str]]
    tables: frozenset[str]
    fn: WorkerFn


STEPS: dict[str, StepSpec] = {}


def step(name: str, requires: str | None, empty_is_failure: bool, description: str,
         emits: Mapping[str, tuple[str, str]], tables: tuple[str, ...]):
    def register(fn: WorkerFn) -> WorkerFn:
        STEPS[name] = StepSpec(name, requires, empty_is_failure, description, MappingProxyType(dict(emits)),
                               frozenset(tables), fn)
        return fn
    return register


M, B, N = "malicious", "benign", "neutral"

# Allow-list facts that can explain an alert on their own. Each must cite the Watchlist row it rests on, of this
# category, for this entity; the orchestrator verifies that, so a worker cannot simply assert one.
# match: "entity" = row Item equals the signal's entity; "domain" = row Item equals the domain of the entity
# (an email address); None = category only.
AUTHORITATIVE_BENIGN: dict[str, tuple[str, str | None]] = {
    "travel_notice_match": ("travel_notice", "entity"),
    "ip_corp_vpn": ("corp_vpn", "entity"),
    "ip_authorised_pentest": ("pentest", "entity"),
    "ip_known_cdn": ("known_cdn", "entity"),
    "approved_phish_simulation": ("phish_sim", "domain"),
    "bulk_marketing_sender": ("bulk_sender", "domain"),
    "approved_oauth_consent": ("approved_oauth_app", None),
}


def _ids(rows) -> tuple[str, ...]:
    return tuple(r["RowId"] for r in rows)


def watchlist_active(row, when: datetime) -> bool:
    """Whether a Watchlist row applies at `when` (ValidFrom / ValidTo / DailyHoursUTC, see data/SCHEMA.md)."""
    if row.get("ValidFrom") and when < parse_time(row["ValidFrom"]):
        return False
    if row.get("ValidTo") and when > parse_time(row["ValidTo"]):
        return False
    hours = row.get("DailyHoursUTC")
    if hours:
        start, _, end = hours.partition("-")
        if not int(start) <= when.hour < int(end):
            return False
    return True


def _watchlist(fx: ReadOnlyFixture, item_type: str, item: str, categories: set[str] | None = None):
    item = item.lower()
    return fx.select("Watchlist", lambda r: r["ItemType"] == item_type and str(r["Item"]).lower() == item
                     and (categories is None or r["Category"] in categories))


def _image_path(cmd: str) -> str:
    cmd = cmd.strip()
    if cmd.startswith('"'):
        return cmd[1:].split('"', 1)[0]
    return cmd.split(" ", 1)[0]


def _url_hosts(text: str) -> set[str]:
    return {h.lower() for h in URL_HOST_RE.findall(text or "")}


class _Signals:
    """Collects one signal per name, merging row pointers."""

    def __init__(self) -> None:
        self._by_name: dict[str, list] = {}

    def add(self, name, polarity, severity, entity, detail, rows) -> None:
        if name in self._by_name:
            self._by_name[name][4].extend(r for r in _ids(rows) if r not in self._by_name[name][4])
        else:
            self._by_name[name] = [polarity, severity, entity.lower(), detail, list(_ids(rows))]

    def out(self) -> list[Signal]:
        return [Signal(n, p, s, e, d, tuple(r)) for n, (p, s, e, d, r) in self._by_name.items()]


# --- identity ------------------------------------------------------------------------------------

@step("user_signin_history", requires="user", empty_is_failure=True,
      description="14-day sign-in baseline for the user: known IPs and countries, impossible travel, approved "
                  "travel, MFA denials, account role",
      emits={"new_country_for_user": (M, "medium"), "ip_seen_before_for_user": (B, "medium"),
             "mfa_denied_burst": (M, "high"), "impossible_travel": (M, "high"),
             "travel_notice_match": (B, "medium"), "privileged_account": (N, "low"), "vip_account": (N, "low"),
             "scripted_client_signin": (M, "medium"), "signin_after_click": (M, "high")},
      tables=("SigninLogs", "IdentityInfo", "Watchlist", "UrlClickEvents"))
def user_signin_history(alert: Alert, fx: ReadOnlyFixture):
    upn = alert.entities["user"].lower()
    ip = alert.entities.get("ip")
    t = alert.time
    rows = fx.select("SigninLogs", lambda r: r["UserPrincipalName"].lower() == upn,
                     start=t - SIGNIN_HISTORY, end=t + timedelta(seconds=1))
    recent_start = t - (timedelta(hours=2) if ip else timedelta(hours=24))
    history = [r for r in rows if fx.time_of(r) < recent_start]
    recent = [r for r in rows if fx.time_of(r) >= recent_start]
    identity = fx.select("IdentityInfo", lambda r: r["AccountUPN"].lower() == upn)
    sig = _Signals()

    vpn = {r["Item"] for r in fx.select("Watchlist", lambda r: r["Category"] == "corp_vpn")}
    known = {r["Location"] for r in history if r["ResultType"] == "0"}
    if identity:
        known.add(identity[0]["HomeCountry"])
    # A corporate VPN egress location says nothing about where the user is.
    candidates = [r for r in recent if r["ResultType"] == "0" and (ip is None or r["IPAddress"] == ip)
                  and r["IPAddress"] not in vpn]
    new = [r for r in candidates if r["Location"] not in known]
    notices = _watchlist(fx, "user", upn, {"travel_notice"})
    travel = [r for r in new if any(n.get("Country") == r["Location"] and watchlist_active(n, fx.time_of(r))
                                    for n in notices)]
    if travel:
        sig.add("travel_notice_match", "benign", "medium", upn,
                f"sign-in country {sorted({r['Location'] for r in travel})} matches an approved travel notice",
                travel + [n for n in notices if any(n.get("Country") == r["Location"] for r in travel)])
        new = [r for r in new if r not in travel]
    if new:
        sig.add("new_country_for_user", "malicious", "medium", upn,
                f"successful sign-in from {sorted({r['Location'] for r in new})}; 14-day baseline is {sorted(known)}",
                new)
    if ip:
        seen = [r for r in history if r["IPAddress"] == ip and r["ResultType"] == "0"]
        if seen:
            sig.add("ip_seen_before_for_user", "benign", "medium", ip,
                    f"{len(seen)} successful sign-ins from {ip} in the prior 14 days", seen[:5])
    # Impossible travel: successes from two countries within 2 h, ignoring the corporate VPN and IPs the user
    # has already used successfully in the baseline.
    established = {r["IPAddress"] for r in history if r["ResultType"] == "0"}
    wins = sorted((r for r in rows if r["ResultType"] == "0" and fx.time_of(r) >= t - timedelta(hours=24)
                   and r["IPAddress"] not in vpn), key=fx.time_of)
    pairs = [(a, b) for i, a in enumerate(wins) for b in wins[i + 1:]
             if a["Location"] != b["Location"] and fx.time_of(b) - fx.time_of(a) <= IMPOSSIBLE_TRAVEL_GAP
             and not (a["IPAddress"] in established and b["IPAddress"] in established)
             and (ip is None or ip in (a["IPAddress"], b["IPAddress"]))]
    if pairs:
        a, b = pairs[0]
        gap = int((fx.time_of(b) - fx.time_of(a)).total_seconds() // 60)
        sig.add("impossible_travel", "malicious", "high", upn,
                f"successful sign-ins from {a['Location']} and {b['Location']} {gap} min apart",
                [r for pair in pairs for r in pair])
    # Session-theft patterns look a little past the alert time: the token is used right after the click.
    # Password accepted from a new IP: a success, or an MFA failure (500121) after the password was right.
    around = fx.select("SigninLogs", lambda r: r["UserPrincipalName"].lower() == upn
                       and r["ResultType"] in ("0", "500121")
                       and r["IPAddress"] not in established and r["IPAddress"] not in vpn,
                       start=t - timedelta(hours=24), end=t + timedelta(hours=2))
    scripted = [r for r in around if r["ResultType"] == "0" and SCRIPTED_UA_RE.search(r.get("UserAgent", ""))
                and (ip is None or r["IPAddress"] == ip)]
    if scripted:
        sig.add("scripted_client_signin", "malicious", "medium", upn,
                f"successful sign-in by a scripted client ({scripted[0]['UserAgent'][:40]}) from a new IP", scripted)
    clicks = fx.select("UrlClickEvents", lambda r: str(r["AccountUpn"]).lower() == upn
                       and r["ActionType"] == "ClickAllowed", start=t - timedelta(hours=26), end=t + timedelta(hours=2))
    followed = [(c, r) for c in clicks for r in around
                if timedelta(0) <= fx.time_of(r) - fx.time_of(c) <= timedelta(minutes=60)]
    if followed:
        c, r = followed[0]
        mins = int((fx.time_of(r) - fx.time_of(c)).total_seconds() // 60)
        what = "sign-in" if r["ResultType"] == "0" else "correct password (stopped by MFA)"
        sig.add("signin_after_click", "malicious", "high", upn,
                f"{what} from new IP {r['IPAddress']} ({r['Location']}) {mins} min after the user clicked a link",
                [c, r])
    denials = [r for r in recent if r["ResultType"] == "500121"]
    if len(denials) >= 3:
        sig.add("mfa_denied_burst", "malicious", "high", upn,
                f"{len(denials)} MFA denials shortly before the alert (MFA fatigue pattern)", denials)
    if identity and identity[0]["IsPrivileged"]:
        sig.add("privileged_account", "neutral", "low", upn, "account holds privileged roles", identity)
    if identity and identity[0]["IsVIP"]:
        sig.add("vip_account", "neutral", "low", upn, "account is on the VIP list", identity)
    return sig.out(), list(dict.fromkeys(_ids(rows) + _ids(identity) + _ids(notices) + _ids(around) + _ids(clicks)))


@step("ip_signin_activity", requires="ip", empty_is_failure=True,
      description="all sign-ins from the IP around the alert: how many accounts failed / succeeded",
      emits={"spray_pattern": (M, "high"), "spray_success": (M, "high"), "single_user_failures": (B, "low"),
             "slow_spray_pattern": (M, "high"), "distributed_spray_pattern": (M, "high"),
             "correct_password_from_ip": (M, "high"), "targets_recent_clickers": (M, "high")},
      tables=("SigninLogs", "Watchlist", "UrlClickEvents"))
def ip_signin_activity(alert: Alert, fx: ReadOnlyFixture):
    ip = alert.entities["ip"]
    t = alert.time
    rows = fx.select("SigninLogs", lambda r: r["IPAddress"] == ip, start=t - timedelta(hours=2),
                     end=t + timedelta(seconds=1))
    failures = [r for r in rows if r["ResultType"] == "50126"]
    failed_users = {r["UserPrincipalName"].lower() for r in failures}
    sig = _Signals()
    if len(failed_users) >= 5:
        sig.add("spray_pattern", "malicious", "high", ip,
                f"{len(failed_users)} distinct accounts failed from {ip} within 2 hours", failures)
        wins = [r for r in rows if r["ResultType"] == "0"]
        if wins:
            sig.add("spray_success", "malicious", "high", ip,
                    f"{len({r['UserPrincipalName'] for r in wins})} account(s) then signed in successfully", wins)
    # Low and slow: many accounts, one or two tries each, spread over a day.
    day_rows = fx.select("SigninLogs", lambda r: r["IPAddress"] == ip, start=t - timedelta(hours=24),
                         end=t + timedelta(seconds=1))
    day_fail = [r for r in day_rows if r["ResultType"] == "50126"]
    per_user: dict[str, int] = defaultdict(int)
    for r in day_fail:
        per_user[r["UserPrincipalName"].lower()] += 1
    slow = len(per_user) >= 8 and max(per_user.values()) <= SPRAY_MAX_TRIES and len(failed_users) < 5
    if slow:
        sig.add("slow_spray_pattern", "malicious", "high", ip,
                f"{len(per_user)} accounts each tried at most {SPRAY_MAX_TRIES} times from {ip} over 24 h", day_fail)
    # Distributed: the same pattern across sibling addresses in the alert IP's /24. Failures from an address the
    # account has already signed in from successfully (its own home or office IP) don't count, and neither do
    # corporate VPN egresses, so typos behind a shared ISP range or NAT are not summed into a spray.
    prefix = ip.rsplit(".", 1)[0] + "."
    vpn = {r["Item"] for r in fx.select("Watchlist", lambda r: r["Category"] == "corp_vpn")}
    sib_fail = fx.select("SigninLogs", lambda r: r["IPAddress"].startswith(prefix) and r["IPAddress"] not in vpn
                         and r["ResultType"] == "50126", start=t - timedelta(hours=24), end=t + timedelta(seconds=1))
    accts = {r["UserPrincipalName"].lower() for r in sib_fail}
    own = fx.select("SigninLogs", lambda r: r["UserPrincipalName"].lower() in accts and r["ResultType"] == "0"
                    and r["IPAddress"].startswith(prefix), start=t - SIGNIN_HISTORY, end=t - timedelta(hours=24))
    own_pairs = {(r["UserPrincipalName"].lower(), r["IPAddress"]) for r in own}
    # An address any of our users regularly signs in from (a home or office IP) is not attacker infrastructure,
    # even when someone else's account fails from it.
    known_good = {r["IPAddress"] for r in fx.select(
        "SigninLogs", lambda r: r["ResultType"] == "0" and r["IPAddress"].startswith(prefix),
        start=t - SIGNIN_HISTORY, end=t - timedelta(hours=24))}
    foreign = [r for r in sib_fail if (r["UserPrincipalName"].lower(), r["IPAddress"]) not in own_pairs
               and r["IPAddress"] not in known_good]
    dist_users: dict[str, int] = defaultdict(int)
    for r in foreign:
        dist_users[r["UserPrincipalName"].lower()] += 1
    dist_ips = {r["IPAddress"] for r in foreign}
    if (not slow and len(dist_ips) >= 2 and len(dist_users) >= 8
            and max(dist_users.values()) <= SPRAY_MAX_TRIES and len(failed_users) < 5):
        sig.add("distributed_spray_pattern", "malicious", "high", ip,
                f"{len(dist_users)} accounts tried from {len(dist_ips)} addresses in {prefix}0/24 over 24 h, "
                f"at most {max(dist_users.values())} times each", foreign[:20])
    accts_tried = {r["UserPrincipalName"].lower() for r in day_rows if r["ResultType"] in ("50126", "500121")}
    if not slow and not dist_ips_hit(sig) and len(failed_users) == 1 and len(per_user) <= 1 and len(accts_tried) <= 1:
        sig.add("single_user_failures", "benign", "low", ip,
                f"{len(failures)} failures, all for one account", failures)
    # Correct passwords from this address (MFA stopped them) for accounts that have never used it.
    mfa_stopped = [r for r in day_rows if r["ResultType"] == "500121"]
    used_before = {(r["UserPrincipalName"].lower(), r["IPAddress"]) for r in fx.select(
        "SigninLogs", lambda r: r["UserPrincipalName"].lower() in accts_tried and r["IPAddress"] == ip
        and r["ResultType"] == "0", start=t - SIGNIN_HISTORY, end=t - timedelta(hours=24))}
    # A later successful sign-in from the same address means the user passed MFA there: the user, not a thief.
    # (MFA-fatigue attacks are covered separately by mfa_denied_burst.)
    passed_later = {r["UserPrincipalName"].lower() for r in fx.select(
        "SigninLogs", lambda r: r["IPAddress"] == ip and r["ResultType"] == "0",
        start=t - timedelta(hours=24), end=t + timedelta(hours=2))}
    stolen = [r for r in mfa_stopped if (r["UserPrincipalName"].lower(), ip) not in used_before
              and r["UserPrincipalName"].lower() not in passed_later]
    if stolen:
        sig.add("correct_password_from_ip", "malicious", "high", ip,
                f"correct password for {len({r['UserPrincipalName'] for r in stolen})} account(s) that never used "
                f"{ip}; only MFA stopped the sign-in", stolen)
    # Only the accounts that recently clicked a link were tried: credentials harvested by a lure.
    clicks = fx.select("UrlClickEvents", lambda r: str(r["AccountUpn"]).lower() in accts_tried
                       and r["ActionType"] == "ClickAllowed", start=t - timedelta(hours=48), end=t)
    clickers = {str(c["AccountUpn"]).lower() for c in clicks}
    if len(clickers) >= 2 and len(clickers) >= len(accts_tried) / 2:
        sig.add("targets_recent_clickers", "malicious", "high", ip,
                f"{len(clickers)} of the {len(accts_tried)} accounts tried clicked a link in the last 48 h", clicks[:3])
    return sig.out(), list(dict.fromkeys(_ids(rows) + _ids(day_rows) + _ids(sib_fail) + _ids(own) + _ids(clicks)))


# --- reputation ----------------------------------------------------------------------------------

@step("ip_reputation", requires="ip", empty_is_failure=False,
      description="look the IP up in the local threat-intel fixture and the allow-list watchlist",
      emits={"ip_ti_malicious": (M, "high"), "ip_corp_vpn": (B, "high"), "ip_known_cdn": (B, "high"),
             "ip_authorised_pentest": (B, "high"), "pentest_ip_outside_window": (M, "medium"),
             "known_pentest_source": (B, "high"),
             "ip_unknown": (N, "low")},
      tables=("ThreatIntelIndicators", "Watchlist"))
def ip_reputation(alert: Alert, fx: ReadOnlyFixture):
    ip = alert.entities["ip"]
    ti = fx.select("ThreatIntelIndicators", lambda r: r["IndicatorType"] == "ip" and r["Indicator"] == ip)
    wl = fx.select("Watchlist", lambda r: r["ItemType"] == "ip" and r["Item"] == ip)
    sig = _Signals()
    for r in ti:
        sig.add("ip_ti_malicious", "malicious", "high", ip,
                f"threat intel: {r['ThreatType']} (confidence {r['Confidence']}): {r['Description']}", [r])
    for r in wl:
        active = watchlist_active(r, alert.time)
        if r["Category"] == "corp_vpn" and active:
            sig.add("ip_corp_vpn", "benign", "high", ip, f"watchlist: {r['Note']}", [r])
        elif r["Category"] == "known_cdn" and active:
            sig.add("ip_known_cdn", "benign", "high", ip, f"watchlist: {r['Note']}", [r])
        elif r["Category"] == "pentest" and active:
            sig.add("ip_authorised_pentest", "benign", "high", ip, f"authorised testing window: {r['Note']}", [r])
        elif r["Category"] == "pentest":
            # A known tester's address outside its window is neither cleared nor a stranger: report both facts, so
            # strong malicious evidence on this address becomes a conflict for a human to resolve with the testers.
            sig.add("known_pentest_source", "benign", "high", ip,
                    f"address belongs to the authorised testers: {r['Note']}", [r])
            sig.add("pentest_ip_outside_window", "malicious", "medium", ip,
                    f"pen-test source used outside its authorised window ({r.get('ValidFrom')} to "
                    f"{r.get('ValidTo')}, hours {r.get('DailyHoursUTC') or 'any'})", [r])
    if not ti and not wl:
        sig.add("ip_unknown", "neutral", "low", ip, "no threat-intel or watchlist entry", [])
    return sig.out(), list(_ids(ti) + _ids(wl))


# --- endpoint ------------------------------------------------------------------------------------

def _fleet_resolvers(fx: ReadOnlyFixture, alert: Alert) -> set[str]:
    """Addresses that at least 3 hosts sent DNS traffic to in the 14 days before the alert: the network's own
    resolvers, not an outside server a beacon talks to directly."""
    hosts: dict[str, set[str]] = defaultdict(set)
    for r in fx.select("DeviceNetworkEvents", lambda r: int(r.get("RemotePort") or 0) == 53,
                       start=alert.time - SIGNIN_HISTORY, end=alert.time - HOST_WINDOW_BEFORE):
        hosts[r["RemoteIP"]].add(r["DeviceName"].lower())
    return {ip for ip, hs in hosts.items() if len(hs) >= 3}


def dist_ips_hit(sig: "_Signals") -> bool:
    return "distributed_spray_pattern" in sig._by_name


def _host_rows(alert: Alert, fx: ReadOnlyFixture, table: str) -> list[Row]:
    host = alert.entities["host"].lower()
    return fx.select(table, lambda r: r["DeviceName"].lower() == host,
                     start=alert.time - HOST_WINDOW_BEFORE, end=alert.time + HOST_WINDOW_AFTER)


@step("host_process_tree", requires="host", empty_is_failure=True,
      description="process creations on the host in the 24 h before the alert, with parent/child patterns",
      emits={"office_spawned_script": (M, "high"), "encoded_powershell": (M, "medium"),
             "credential_access_tool": (M, "high"), "lolbin_execution": (M, "low"),
             "management_agent_parent": (B, "medium"), "known_bad_hash": (M, "high"),
             "masquerading_binary": (M, "high"), "persistence_created": (M, "medium"),
             "lolbin_remote_payload": (M, "high"), "cmdline_ti_indicator": (M, "high"),
             "archive_staging": (M, "medium"), "exfil_tool": (M, "high"),
             "proxy_execution": (M, "high"), "dns_tunnel_cmdline": (M, "high"), "recurring_job": (B, "high"),
             "scheduled_task_tampered": (M, "high"), "appinstaller_web_package": (M, "high"),
             "service_from_user_path": (M, "high")},
      tables=("DeviceProcessEvents", "ThreatIntelIndicators"))
def host_process_tree(alert: Alert, fx: ReadOnlyFixture):
    host = alert.entities["host"]
    rows = _host_rows(alert, fx, "DeviceProcessEvents")
    bad_hashes = {r["Indicator"].lower() for r in fx.select("ThreatIntelIndicators",
                                                            lambda r: r["IndicatorType"] == "sha256")}
    ti_net = {r["Indicator"].lower(): r for r in fx.select("ThreatIntelIndicators",
                                                           lambda r: r["IndicatorType"] in ("ip", "domain"))}
    ti_rows = []
    sig = _Signals()
    for r in rows:
        exe, parent, cmd = r["FileName"].lower(), r["InitiatingProcessFileName"].lower(), r["ProcessCommandLine"]
        if parent in OFFICE and exe in SCRIPT_HOSTS:
            sig.add("office_spawned_script", "malicious", "high", host, f"{parent} started {exe}", [r])
        if exe in ("powershell.exe", "pwsh.exe") and ENCODED_RE.search(cmd + " "):
            sig.add("encoded_powershell", "malicious", "medium", host, "PowerShell with an encoded command", [r])
        if CRED_ACCESS_RE.search(cmd):
            sig.add("credential_access_tool", "malicious", "high", host, f"credential-access command line ({exe})", [r])
        if exe in LOLBINS and (USER_WRITABLE_RE.search(cmd) or "urlcache" in cmd.lower()):
            sig.add("lolbin_execution", "malicious", "low", host, f"{exe} used on a user-writable path or URL", [r])
        if parent in MGMT_PARENTS:
            sig.add("management_agent_parent", "benign", "medium", host, f"{exe} launched by {parent}", [r])
        path = _image_path(cmd)
        if exe in SYSTEM_IMAGE_NAMES and "\\" in path and not path.lower().startswith("c:\\windows\\"):
            sig.add("masquerading_binary", "malicious", "high", host, f"{exe} running from {path}", [r])
        if SERVICE_USER_PATH_RE.search(cmd):
            sig.add("service_from_user_path", "malicious", "high", host,
                    "a service was installed to run a binary from a user-writable or ProgramData path", [r])
        if TASK_TAMPER_RE.search(cmd):
            sig.add("scheduled_task_tampered", "malicious", "high", host,
                    f"an existing scheduled task's action was replaced (by {parent})", [r])
        if APPINSTALLER_RE.search(cmd):
            sig.add("appinstaller_web_package", "malicious", "high", host,
                    "App Installer installing a package straight from a web address", [r])
        if PERSISTENCE_RE.search(cmd):
            sig.add("persistence_created", "malicious", "medium", host, f"{exe} created a persistence mechanism", [r])
        if (exe in ARCHIVE_TOOLS or "compress-archive" in cmd.lower()) and ARCHIVE_PROTECT_RE.search(cmd + " "):
            sig.add("archive_staging", "malicious", "medium", host,
                    f"{exe} built a password-protected or split archive", [r])
        if exe in EXFIL_TOOLS or EXFIL_CMD_RE.search(cmd):
            sig.add("exfil_tool", "malicious", "high", host, f"{exe} used to move files off the host", [r])
        if exe in PROXY_EXEC and PROXY_PATH_RE.search(cmd.split(" ", 1)[1] if " " in cmd else ""):
            sig.add("proxy_execution", "malicious", "high", host,
                    f"{exe} running code from a user-writable path", [r])
        if DNS_TOOL_RE.search(cmd) and DNS_LONG_LABEL_RE.search(cmd):
            kind = "TXT lookups" if DNS_TXT_RE.search(cmd) else "lookups"
            sig.add("dns_tunnel_cmdline", "malicious", "high", host,
                    f"DNS {kind} with long encoded labels (DNS tunnelling or exfiltration)", [r])
        if exe in REMOTE_LOLBINS and URL_RE.search(cmd):
            sig.add("lolbin_remote_payload", "malicious", "high", host, f"{exe} fetching a remote payload", [r])
        hits = [ti_net[k] for k in ti_net if k in cmd.lower()]
        if hits:
            ti_rows += hits
            sig.add("cmdline_ti_indicator", "malicious", "high", host,
                    f"command line references threat-intel indicator(s) {sorted(h['Indicator'] for h in hits)}",
                    [r] + hits)
        if r["SHA256"].lower() in bad_hashes:
            hit = fx.select("ThreatIntelIndicators", lambda t, h=r["SHA256"].lower(): t["Indicator"].lower() == h)
            ti_rows += hit
            sig.add("known_bad_hash", "malicious", "high", host, f"{exe} hash is on the threat-intel list", [r] + hit)
    # Established scheduled job: a command that raised malicious evidence has run identically (digits ignored) on
    # this host on many earlier days. That is strong benign context; with strong malicious evidence on the same
    # host it becomes a conflict for a human rather than an automatic containment proposal.
    flagged = {rid for name, v in sig._by_name.items() if v[0] == "malicious" for rid in v[4]}
    flagged_rows = [r for r in rows if r["RowId"] in flagged]
    history = fx.select("DeviceProcessEvents", lambda r: r["DeviceName"].lower() == host.lower(),
                        start=alert.time - SIGNIN_HISTORY, end=alert.time - timedelta(hours=12))
    norm = lambda c: re.sub(r"\d+", "#", c.lower())  # noqa: E731
    for r in flagged_rows:
        same = [h for h in history if norm(h["ProcessCommandLine"]) == norm(r["ProcessCommandLine"])]
        days = {fx.time_of(h).date() for h in same}
        if len(days) >= RECURRING_MIN_DAYS:
            sig.add("recurring_job", "benign", "high", host,
                    f"{r['FileName']} has run with the same command line on {len(days)} earlier days", same[-3:])
            break
    return sig.out(), list(dict.fromkeys(_ids(rows) + _ids(ti_rows) + _ids(history)))


@step("host_network", requires="host", empty_is_failure=True,
      description="outbound connections from the host: threat-intel hits, regular (beacon-like) timing, and "
                  "whether allow-listed destinations are called by the expected process",
      emits={"conn_to_ti_ip": (M, "high"), "conn_to_ti_domain": (M, "high"), "beacon_periodicity": (M, "medium"),
             "conn_to_known_cdn": (B, "medium"), "allowlisted_dest_unexpected_process": (M, "medium"),
             "doh_from_non_browser": (M, "medium"), "dns_tunnel_pattern": (M, "high"),
             "lolbin_network_connection": (M, "high"), "dns_beacon_unusual_process": (M, "high"),
             "recurring_connection_pattern": (B, "high"), "dga_pattern": (M, "high")},
      tables=("DeviceNetworkEvents", "ThreatIntelIndicators", "Watchlist"))
def host_network(alert: Alert, fx: ReadOnlyFixture):
    host = alert.entities["host"]
    rows = _host_rows(alert, fx, "DeviceNetworkEvents")
    ti = {r["Indicator"]: r for r in fx.select("ThreatIntelIndicators", lambda r: r["IndicatorType"] == "ip")}
    cdn = {r["Item"]: r for r in fx.select("Watchlist", lambda r: r["Category"] == "known_cdn")
           if watchlist_active(r, alert.time)}
    ti_dom = {r["Indicator"].lower(): r for r in fx.select("ThreatIntelIndicators",
                                                           lambda r: r["IndicatorType"] == "domain")}
    sig = _Signals()
    by_ip: dict[str, list[Row]] = defaultdict(list)
    for r in rows:
        by_ip[r["RemoteIP"]].append(r)
    for r in rows:
        for hostname in _url_hosts(r.get("RemoteUrl", "")):
            if hostname in ti_dom:
                sig.add("conn_to_ti_domain", "malicious", "high", hostname,
                        f"connection to {hostname} ({ti_dom[hostname]['ThreatType']})", [r, ti_dom[hostname]])
    lolbin_conns = [r for r in rows if r["InitiatingProcessFileName"].lower() in NETWORK_LOLBINS]
    if lolbin_conns:
        sig.add("lolbin_network_connection", "malicious", "high", host,
                f"{sorted({r['InitiatingProcessFileName'] for r in lolbin_conns})} made "
                f"{len(lolbin_conns)} outbound connection(s)", lolbin_conns[:3])
    for r in rows:
        url = r.get("RemoteUrl") or ""
        if not DOH_RE.search(url):
            continue
        if r["InitiatingProcessFileName"].lower() not in BROWSERS:
            sig.add("doh_from_non_browser", "malicious", "medium", r["RemoteIP"],
                    f"{r['InitiatingProcessFileName']} sends DNS-over-HTTPS queries", [r])
        names = DOH_NAME_RE.findall(url)
        long_label = any(len(lbl) >= 30 for n in names for lbl in n.split("."))
        long_wire = any(len(w) >= 120 for w in DOH_WIRE_RE.findall(url))
        if long_label or long_wire:
            sig.add("dns_tunnel_pattern", "malicious", "high", r["RemoteIP"],
                    "DNS-over-HTTPS queries carry long encoded names (DNS tunnelling)", [r])
    history = None
    long_q = [r for r in rows if int(r.get("RemotePort") or 0) == 53
              and any(len(lbl) >= 30 and lbl.isalnum() for lbl in str(r.get("RemoteUrl") or "").split("."))]
    if long_q:
        sig.add("dns_tunnel_pattern", "malicious", "high", long_q[0]["RemoteIP"],
                f"{len(long_q)} DNS queries with long encoded labels from "
                f"{sorted({r['InitiatingProcessFileName'] for r in long_q})} (DNS tunnelling)", long_q[:3])
    # Domain generation: one process looking up many distinct, random-looking registrable domains.
    by_proc: dict[str, set[str]] = defaultdict(set)
    dga_rows: dict[str, list[Row]] = defaultdict(list)
    for r in rows:
        name = str(r.get("RemoteUrl") or "").lower().strip(".")
        parts = name.split(".")
        if int(r.get("RemotePort") or 0) != 53 or len(parts) < 2 or "/" in name:
            continue
        keep = 3 if name.endswith((".example.net", ".example.org", ".co.uk")) else 2
        registrable = ".".join(parts[-keep:])
        first = parts[-keep]
        if len(first) >= 12 and first.isalnum():
            by_proc[r["InitiatingProcessFileName"].lower()].add(registrable)
            dga_rows[r["InitiatingProcessFileName"].lower()].append(r)
    for proc, domains in sorted(by_proc.items()):
        if len(domains) >= 20:
            sig.add("dga_pattern", "malicious", "high", host,
                    f"{proc} looked up {len(domains)} distinct random-looking domains (domain generation)",
                    dga_rows[proc][:3])
    for ip, conns in sorted(by_ip.items()):
        if len(conns) >= 10:
            procs = {c["InitiatingProcessFileName"].lower() for c in conns}
            dns = [c for c in conns if int(c.get("RemotePort") or 0) == 53]
            if dns and len(dns) >= 10 and not procs <= SYSTEM_DNS_PROCS and ip not in _fleet_resolvers(fx, alert):
                sig.add("dns_beacon_unusual_process", "malicious", "high", ip,
                        f"{sorted(procs - SYSTEM_DNS_PROCS)} sent {len(dns)} DNS connections straight to {ip}", dns[:3])
            # The same process talking to the alert's own destination on many earlier days is an established
            # pattern. Only the destination being judged counts: unrelated regular traffic on the host (agents,
            # updaters) must not cancel evidence about something else.
            # A shared resolver is contacted by everything every day; that says nothing about this process.
            if ip == alert.entities.get("ip") and ip not in _fleet_resolvers(fx, alert):
                history = fx.select("DeviceNetworkEvents", lambda r: r["DeviceName"].lower() == host.lower(),
                                    start=alert.time - SIGNIN_HISTORY, end=alert.time - HOST_WINDOW_BEFORE)
                # Every process talking to it now must have its own history there: an established updater's
                # past must not vouch for a new process that started using the same destination.
                past, days_per_proc = [], {}
                for proc in procs:
                    mine = [h for h in history if h["RemoteIP"] == ip and h["InitiatingProcessFileName"].lower() == proc]
                    days_per_proc[proc] = len({fx.time_of(h).date() for h in mine})
                    past += mine
                if procs and min(days_per_proc.values()) >= RECURRING_MIN_DAYS:
                    sig.add("recurring_connection_pattern", "benign", "high", ip,
                            f"{sorted(procs)} each connected to {ip} on at least "
                            f"{min(days_per_proc.values())} earlier days", past[-3:])
        if ip in ti:
            sig.add("conn_to_ti_ip", "malicious", "high", ip,
                    f"{len(conns)} connection(s) to {ip} ({ti[ip]['ThreatType']})", conns[:3] + [ti[ip]])
        if len(conns) >= 10:
            times = sorted(fx.time_of(c) for c in conns)
            gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
            mean = statistics.mean(gaps)
            if mean > 0 and statistics.pstdev(gaps) / mean < 0.2:
                sig.add("beacon_periodicity", "malicious", "medium", ip,
                        f"{len(conns)} connections to {ip}, every ~{mean:.0f}s", conns[:3])
    # Process-aware allow-list: an allow-listed destination only vouches for the process expected to call it.
    alert_ip = alert.entities.get("ip")
    for ip, wl in sorted(cdn.items()):
        if ip not in by_ip:
            continue
        expected = {p.lower() for p in wl.get("ExpectedProcesses") or ()}
        callers = by_ip[ip]
        good = [c for c in callers if not expected or c["InitiatingProcessFileName"].lower() in expected]
        bad = [c for c in callers if expected and c["InitiatingProcessFileName"].lower() not in expected]
        if bad:
            procs = sorted({c["InitiatingProcessFileName"] for c in bad})
            sig.add("allowlisted_dest_unexpected_process", "malicious", "medium", ip,
                    f"{procs} connected to allow-listed {ip}, which expects {sorted(expected)}", bad[:3] + [wl])
        if good and ip == alert_ip:
            sig.add("conn_to_known_cdn", "benign", "medium", ip,
                    f"destination is allow-listed and called by the expected process: {wl['Note']}", good[:1] + [wl])
    return sig.out(), list(dict.fromkeys(_ids(rows) + _ids(history or [])))


# --- email ---------------------------------------------------------------------------------------

def _skeleton(s: str) -> str:
    s = s.lower()
    for a, b in (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s")):
        s = s.replace(a, b)
    return s


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_lookalike(domain: str, org: str = ORG_DOMAIN) -> bool:
    domain = domain.lower()
    return domain != org and (_skeleton(domain) == _skeleton(org) or _edit_distance(domain, org) <= 1)


@step("email_context", requires="message_id", empty_is_failure=True,
      description="the message itself, sender reputation and look-alike checks, and whether anyone clicked",
      emits={"sender_domain_ti": (M, "high"), "lookalike_sender_domain": (M, "medium"),
             "bulk_marketing_sender": (B, "medium"), "approved_phish_simulation": (B, "high"),
             "url_clicked": (M, "medium"), "internal_sender_new_signin": (M, "high"),
             "clicked_app_installer_link": (M, "high"), "clicked_approved_sender_link": (N, "low")},
      tables=("EmailEvents", "UrlClickEvents", "ThreatIntelIndicators", "Watchlist", "SigninLogs"))
def email_context(alert: Alert, fx: ReadOnlyFixture):
    mid = alert.entities["message_id"]
    emails = fx.select("EmailEvents", lambda r: r["NetworkMessageId"] == mid)
    clicks = fx.select("UrlClickEvents", lambda r: r["NetworkMessageId"] == mid)
    lookups = []
    sig = _Signals()
    for e in emails:
        sender = e["SenderFromAddress"]
        dom = e["SenderFromDomain"].lower()
        ti = fx.select("ThreatIntelIndicators", lambda r: r["IndicatorType"] == "domain" and r["Indicator"] == dom)
        bulk = fx.select("Watchlist", lambda r: r["Category"] == "bulk_sender" and r["Item"] == dom)
        sim = [r for r in fx.select("Watchlist", lambda r: r["Category"] == "phish_sim" and r["Item"] == dom)
               if watchlist_active(r, fx.time_of(e))]
        trusted = [r for r in fx.select("Watchlist", lambda r: r["ItemType"] == "domain"
                                        and r["Category"] in ("bulk_sender", "phish_sim"))]
        lookups += ti + bulk + sim
        if ti:
            sig.add("sender_domain_ti", "malicious", "high", sender, f"sender domain {dom} is on the threat-intel list",
                    [e] + ti)
        imitated = [ORG_DOMAIN] if is_lookalike(dom) else []
        imitated += [r["Item"] for r in trusted if is_lookalike(dom, r["Item"])]
        if imitated:
            sig.add("lookalike_sender_domain", "malicious", "medium", sender,
                    f"sender domain {dom} imitates {imitated[0]}",
                    [e] + [r for r in trusted if r["Item"] in imitated])
        if sim:
            sig.add("approved_phish_simulation", "benign", "high", sender,
                    f"{dom} is the approved phishing-simulation platform", [e] + sim)
        if dom == ORG_DOMAIN:
            # Internal sender: did that account just sign in from somewhere it never has?
            sent_at = fx.time_of(e)
            s_upn = sender.lower()
            vpn = {r["Item"] for r in fx.select("Watchlist", lambda r: r["Category"] == "corp_vpn")}
            hist = fx.select("SigninLogs", lambda r: r["UserPrincipalName"].lower() == s_upn and r["ResultType"] == "0",
                             start=sent_at - SIGNIN_HISTORY, end=sent_at - CLOUD_WINDOW)
            known_ips = {r["IPAddress"] for r in hist}
            risky = fx.select("SigninLogs", lambda r: r["UserPrincipalName"].lower() == s_upn
                              and r["ResultType"] == "0" and r["IPAddress"] not in known_ips
                              and r["IPAddress"] not in vpn, start=sent_at - CLOUD_WINDOW,
                              end=sent_at + timedelta(seconds=1))
            lookups += hist + risky
            if risky:
                sig.add("internal_sender_new_signin", "malicious", "high", sender,
                        f"sender account signed in from new IP {risky[0]['IPAddress']} ({risky[0]['Location']}) "
                        f"shortly before sending", [e] + risky[:1])
        if bulk:
            sig.add("bulk_marketing_sender", "benign", "medium", sender, f"{dom} is an allow-listed bulk sender",
                    [e] + bulk)
    allowed = [c for c in clicks if c["ActionType"] == "ClickAllowed"]
    # A click that stays on an approved sender's own domain (simulation platform, allow-listed bulk sender) is
    # expected behaviour, not evidence of compromise.
    trusted_domains = {e["SenderFromDomain"].lower() for e in emails if fx.select(
        "Watchlist", lambda r, d=e["SenderFromDomain"].lower(): r["Category"] in ("phish_sim", "bulk_sender")
        and str(r["Item"]).lower() == d)}

    def on_trusted(c) -> bool:
        hosts = _url_hosts(str(c.get("Url", "")))
        return bool(hosts) and all(any(h == d or h.endswith("." + d) for d in trusted_domains) for h in hosts)

    benign_clicks = [c for c in allowed if trusted_domains and on_trusted(c)]
    if benign_clicks:
        sig.add("clicked_approved_sender_link", "neutral", "low", benign_clicks[0]["AccountUpn"],
                "the click stayed on the approved sender's own domain", benign_clicks)
    allowed = [c for c in allowed if c not in benign_clicks]
    installer = [c for c in allowed if APPINSTALLER_RE.search(str(c.get("Url", "")))]
    if installer:
        sig.add("clicked_app_installer_link", "malicious", "high", installer[0]["AccountUpn"],
                "recipient clicked an ms-appinstaller link that installs a package straight from the web", installer)
    if allowed:
        sig.add("url_clicked", "malicious", "medium", allowed[0]["AccountUpn"],
                f"recipient clicked {len(allowed)} link(s) in the message", allowed)
    return sig.out(), list(dict.fromkeys(_ids(emails) + _ids(clicks) + _ids(lookups)))


# --- identity and mailbox changes ----------------------------------------------------------------

@step("user_cloud_activity", requires="user", empty_is_failure=False,
      description="identity and mailbox changes around the alert: MFA methods, OAuth consents, inbox rules, "
                  "mass outbound mail",
      emits={"mfa_method_changed": (M, "medium"), "risky_oauth_consent": (M, "high"),
             "approved_oauth_consent": (B, "medium"), "suspicious_inbox_rule": (M, "high"),
             "mass_outbound_email": (M, "high"), "internal_lure_after_new_signin": (M, "high")},
      tables=("AuditLogs", "EmailEvents", "SigninLogs", "Watchlist"))
def user_cloud_activity(alert: Alert, fx: ReadOnlyFixture):
    upn = alert.entities["user"].lower()
    t = alert.time
    audit = fx.select("AuditLogs", lambda r: str(r["InitiatedBy"]).lower() == upn,
                      start=t - CLOUD_WINDOW, end=t + CLOUD_WINDOW)
    baseline = fx.select("SigninLogs", lambda r: r["UserPrincipalName"].lower() == upn and r["ResultType"] == "0",
                         start=t - SIGNIN_HISTORY, end=t - CLOUD_WINDOW)
    established = {r["IPAddress"] for r in baseline}
    approved = {str(r["Item"]).lower(): r for r in fx.select("Watchlist", lambda r: r["Category"] == "approved_oauth_app")}
    sig = _Signals()
    lookups = []
    for r in audit:
        op = r["OperationName"].lower()
        if op in MFA_OPS and r["IPAddress"] not in established:
            sig.add("mfa_method_changed", "malicious", "medium", upn,
                    f"{r['OperationName']} from {r['IPAddress']}, an IP the user has not signed in from before", [r])
        elif op == "consent to application":
            app = str(r["AppDisplayName"]).lower()
            scopes = {p.lower() for p in str(r["Permissions"]).split()}
            if app in approved:
                lookups.append(approved[app])
                sig.add("approved_oauth_consent", "benign", "medium", upn,
                        f"consent to the approved app {r['AppDisplayName']}", [r, approved[app]])
            elif scopes & RISKY_SCOPES:
                sig.add("risky_oauth_consent", "malicious", "high", upn,
                        f"consent to unapproved app {r['AppDisplayName']} with {sorted(scopes & RISKY_SCOPES)}", [r])
        elif op in ("new-inboxrule", "set-inboxrule"):
            action = str(r["RuleAction"])
            fwd = [a.split(":", 1)[1] for a in action.split(";") if a.lower().startswith(("forwardto:", "redirectto:"))]
            external = [a for a in fwd if not a.lower().strip().endswith("@" + ORG_DOMAIN)]
            if external or "deletemessage" in action.lower() or HIDE_FOLDERS_RE.search(action):
                sig.add("suspicious_inbox_rule", "malicious", "high", upn,
                        f"inbox rule: {action[:80]}", [r])
    sent = fx.select("EmailEvents", lambda r: str(r["SenderFromAddress"]).lower() == upn,
                     start=t - CLOUD_WINDOW, end=t + CLOUD_WINDOW)
    external_rcpts = {str(r["RecipientEmailAddress"]).lower() for r in sent
                      if not str(r["RecipientEmailAddress"]).lower().endswith("@" + ORG_DOMAIN)}
    if len(sent) >= 10 and len(external_rcpts) >= 5:
        sig.add("mass_outbound_email", "malicious", "high", upn,
                f"{len(sent)} messages sent to {len(external_rcpts)} external recipients within 2 h", sent[:5])
    # Account takeover used for internal phishing: a burst of link/attachment mail to colleagues shortly after a
    # sign-in from an IP the account has never used (corporate VPN excluded).
    vpn = {r["Item"] for r in fx.select("Watchlist", lambda r: r["Category"] == "corp_vpn")}
    internal = [r for r in sent if str(r["RecipientEmailAddress"]).lower().endswith("@" + ORG_DOMAIN)
                and (int(r.get("UrlCount") or 0) > 0 or int(r.get("AttachmentCount") or 0) > 0)]
    if len({str(r["RecipientEmailAddress"]).lower() for r in internal}) >= 8:
        first = min(fx.time_of(r) for r in internal)
        risky = fx.select("SigninLogs", lambda r: r["UserPrincipalName"].lower() == upn and r["ResultType"] == "0"
                          and r["IPAddress"] not in established and r["IPAddress"] not in vpn,
                          start=first - CLOUD_WINDOW, end=first + timedelta(seconds=1))
        if risky:
            sig.add("internal_lure_after_new_signin", "malicious", "high", upn,
                    f"{len(internal)} link/attachment messages to colleagues within "
                    f"{int((first - fx.time_of(risky[0])).total_seconds() // 60)} min of a sign-in from new IP "
                    f"{risky[0]['IPAddress']}", risky[:1] + internal[:3])
    return sig.out(), list(dict.fromkeys(_ids(audit) + _ids(baseline) + _ids(sent) + _ids(lookups)))


# --- correlation ---------------------------------------------------------------------------------

@step("related_alerts", requires=None, empty_is_failure=False,
      description="earlier alerts (last 14 days, before this one) sharing any entity, with their outcome",
      emits={"related_true_positive": (M, "high"), "prior_benign_same_pattern": (B, "low")},
      tables=("SecurityAlert",))
def related_alerts(alert: Alert, fx: ReadOnlyFixture):
    values = alert.entity_values()
    rows = fx.select("SecurityAlert", lambda r: any(str(e).lower() in values for e in r["Entities"]),
                     start=alert.time - RELATED_WINDOW, end=alert.time)
    sig = _Signals()
    for r in rows:
        shared = next(str(e).lower() for e in r["Entities"] if str(e).lower() in values)
        if r["Classification"] == "TruePositive":
            sig.add("related_true_positive", "malicious", "high", shared,
                    f"earlier alert '{r['AlertName']}' on {shared} was a confirmed true positive", [r])
        elif r["Classification"] in ("BenignPositive", "FalsePositive") and r["AlertName"] == alert.name:
            sig.add("prior_benign_same_pattern", "benign", "low", shared,
                    f"the same alert on {shared} was closed as {r['Classification']} before", [r])
    return sig.out(), list(_ids(rows))
