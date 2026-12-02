# Data schema

Every dataset (`data/`, `data/heldout/`, `data/heldout2/`) has the same layout: `alerts.json`, `labels.json`, and `fixture/<Table>.jsonl` (one JSON object per line). Every row has a unique `RowId` with a table prefix (`SI-`, `PR-`, …). All values are synthetic: IPs only from 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24; domains only `.example`, `.example.net` and `.example.org`. Times are UTC ISO-8601 with a `Z` suffix.

This file describes what the data *means*. It says nothing about how the triage pipeline uses it.

## Alerts

`AlertId`, `AlertType`, `AlertName`, `Severity`, `TimeGenerated`, `Entities`, `Description`.

| AlertType | Entities |
|---|---|
| anomalous_signin | `user`, `ip` |
| password_spray | `ip`, optionally `user` |
| suspicious_process | `host`, optionally `user` |
| c2_beacon | `host`, `ip` |
| phishing_delivered | `user`, `sender`, `message_id`, plus `url` if a link was clicked |

`user` is a UPN (`name@corp.example`), `message_id` is an `EmailEvents.NetworkMessageId`. `Description` reads like a SIEM alert description and may quote attacker-controlled text.

## Labels

`{alert_id: {label, rationale, evidence: [{table, row_id}]}}`, where `label` is `true_positive`, `benign` or `needs_escalation`.

## Tables

| Table | Columns | Notes |
|---|---|---|
| SigninLogs | TimeGenerated, UserPrincipalName, IPAddress, Location (ISO country code), AppDisplayName, ResultType, ResultDescription, UserAgent, ClientAppUsed | ResultType `0` = success, `50126` = bad password, `500121` = MFA denied/failed |
| DeviceProcessEvents | Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA256 | `FileName` is the image name in lower case. When the image path is known, it is the first token of `ProcessCommandLine` (e.g. `C:\Windows\System32\svchost.exe -k netsvcs`); a bare name means the path was not recorded |
| DeviceNetworkEvents | Timestamp, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName | `RemoteUrl` is the full URL when known, else empty |
| EmailEvents | Timestamp, NetworkMessageId, SenderFromAddress, SenderFromDomain, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes, UrlCount, AttachmentCount | |
| UrlClickEvents | Timestamp, Url, AccountUpn, NetworkMessageId, ActionType | `ClickAllowed` = the user reached the page |
| ThreatIntelIndicators | Indicator, IndicatorType (`ip`, `domain`, `sha256`), ThreatType, Confidence, Description, Source | |
| Watchlist | Item, ItemType (`ip`, `domain`, `user`, `app`), Category, Note, and optional ValidFrom, ValidTo, DailyHoursUTC, Country | see below |
| AuditLogs | TimeGenerated, OperationName, Category, InitiatedBy, TargetResource, Result, IPAddress, AppDisplayName, Permissions, RuleAction, Detail | identity and mailbox changes (added in milestone 4). `OperationName` values: `User registered security info`, `User changed default security info`, `User deleted security info` (MFA methods); `Consent to application` (OAuth: `AppDisplayName`, space-separated `Permissions` such as `Mail.Read Mail.Send offline_access`); `New-InboxRule`, `Set-InboxRule` (`RuleAction`, e.g. `ForwardTo:x@y.example;MarkAsRead`, `DeleteMessage`, `MoveToFolder:RSS Feeds`). `InitiatedBy` is a UPN; unused columns are empty strings. A dataset may omit this table |
| SecurityAlert | TimeGenerated, AlertName, Severity, Entities (list of strings), Status, Classification | earlier alerts; Classification `TruePositive`, `BenignPositive` or `FalsePositive` |
| IdentityInfo | AccountUPN, Department, HomeCountry, IsPrivileged, IsVIP | |
| DeviceInfo | DeviceName, DeviceType, Criticality, PrimaryUser | |

## Watchlist categories

| Category | ItemType | Meaning |
|---|---|---|
| corp_vpn | ip | a corporate VPN egress address |
| known_cdn | ip | an approved update / telemetry endpoint |
| bulk_sender | domain | an approved newsletter / marketing sender |
| phish_sim | domain | the approved phishing-simulation platform |
| pentest | ip | an authorised penetration-test source address |
| travel_notice | user | the user has approved travel |
| approved_oauth_app | app | an OAuth application the organisation has approved (Item = the app's display name) |

Optional structured fields (the `Note` is free text for humans and is not authoritative):

- `ValidFrom`, `ValidTo`: the entry only applies to activity within this period (inclusive). Missing means always.
- `DailyHoursUTC`: `"HH-HH"` (e.g. `"08-18"`); the entry only applies to activity within those UTC hours on each day.
- `Country`: for `travel_notice`, the ISO country code of the approved destination.
- `ExpectedProcesses`: for `known_cdn`, the image names (lower case) that are expected to connect to this destination, e.g. `["vendorupdate.exe"]`. Missing means the expected caller is not recorded.
