# Perception agent hunting queries

KQL queries for the blog post [What Microsoft Perception Agents Hunt For](https://pisinger.github.io/posts/microsoft-perception-agents-hunting-queries-audit/). They read the Microsoft 365 unified audit log in `CloudAppEvents` (`SentinelAIToolRun*` records, where `InputParameters` holds each agent's KQL) and `GraphAPIAuditEvents`. Each query is followed by a generalized sample result: user and app names, IDs, and free text are replaced or shortened, and long results are excerpts. Agent names are Microsoft's product names and are kept.

The agents' KQL contains the values they investigated, such as UPNs, object IDs, device names, and IP addresses. Treat these results as sensitive as the incidents themselves, and generalize them before sharing.

## Where agent tool runs are recorded

### Perception agents in AgentsInfo

Lists every Perception agent (`Platform == "Microsoft Perception"`) with its latest record. `EntraAgentID` is the agent identity (service principal), not the `SecurityCopilotAgentUser-` agent user; use it to match Graph calls (`ServicePrincipalId`) and sign-ins (`ApplicationId`). Display names can differ from `IdentityInfo`: the Triage Agent is `Global.Microsoft.Defender.TriageAgent` here.

```kql
AgentsInfo
| where Timestamp > ago(30d)
| where Platform == "Microsoft Perception"
| summarize arg_max(Timestamp, *) by AgentId
// EntraAgentID is the agent identity (service principal), not the SecurityCopilotAgentUser- agent user
| project Name, EntraAgentID, LifecycleStatus, CreatedDateTime, LastUpdatedDateTime,
    Description = substring(Description, 0, 100)
| order by CreatedDateTime asc
```

Sample result (generalized):

```text
Name                                  | EntraAgentID     | LifecycleStatus | CreatedDateTime | Description
--------------------------------------|------------------|-----------------|-----------------|--------------------------------------------------------------
Global.Microsoft.Defender.TriageAgent | <agent-identity> | Active          | 2026-11-04      | Triage Agent hybrid variant - deterministic Security Copilot…
Main Agent                            | <agent-identity> | Active          | 2026-11-04      | Perception entry point. Routes user input to an agentic play…
Posture Prioritization Agent          | <agent-identity> | Active          | 2026-11-04      | The single Defender posture agent — maps a threat/exposure i…
Attack Investigation Agent            | <agent-identity> | Active          | 2026-11-04      | Security Attack Investigation Agent - Runs a full investigat…
Recon Agent                           | <agent-identity> | Active          | 2026-11-04      | Reconnaissance Agent - Discovers bounded Azure and Entra foo…
Detection Authoring Agent             | <agent-identity> | Active          | 2026-11-04      | Assesses detection coverage against a given threat context (…
Threat Intelligence Agent             | <agent-identity> | Active          | 2026-11-04      | Threat intelligence agent — dispatches to specialized skills…
Identity Risk Reduction Agent         | <agent-identity> | Active          | 2026-11-20      | Production executor for explicitly routed, registered identi…
Web App Pen Test Agent                | <agent-identity> | Active          | 2026-12-16      | Engagement-scoped web application penetration testing orches…
Web App Risk Reduction Agent          | <agent-identity> | Active          | 2026-12-16      | Submits already-authored Simple plans unchanged for approval…
Risk Reduction Agent                  | <agent-identity> | Active          | 2026-12-16      | Risk reduction agent. Enriches prioritized posture actions o…
```

### Sentinel AI tool runs by agents and users

One `Started` and one `Completed` record per tool run, for example an agent calling `RunAdvancedHuntingQuery` through the Sentinel MCP server. `UserId` holds the calling identity (agents appear as `SecurityCopilotAgentUser-<id>`), and `InputParameters` holds the tool input, such as the KQL the agent ran.

```kql
let lookback = 7d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType in ("SentinelAIToolRunCompleted", "SentinelAIToolCreated")
| extend R = RawEventData
| project Timestamp, ActionType, Caller = tostring(R.UserId), Tool = tostring(R.ToolName),
    ToolId = tostring(R.ToolID), Interface = tostring(R.Interface),
    DurationMs = tolong(R.ExecutionDuration), Failure = tostring(R.FailureReason),
    ApisCalled = tostring(R.APIsCalled), Input = tostring(R.InputParameters)
| order by Timestamp desc
```

Sample result (generalized):

```text
Timestamp           | ActionType                 | Caller                                         | Tool                    | ToolId | Interface                    | DurationMs | Failure | ApisCalled                                       | Input
--------------------|----------------------------|------------------------------------------------|-------------------------|--------|------------------------------|------------|---------|--------------------------------------------------|-----------------------------------------------
2026-12-17 12:44:02 | SentinelAIToolRunCompleted | john.doe@contoso.com                           | list_agent_runs         | <guid> | HttpMcpToolExecutorComponent | 611        |         | https://sentinel.microsoft.com/perception/sessi… | {"sessionId":"<guid>"}
2026-12-17 12:44:02 | SentinelAIToolRunCompleted | john.doe@contoso.com                           | get_session             | <guid> | HttpMcpToolExecutorComponent | 118        |         | https://sentinel.microsoft.com/perception/sessi… | {"sessionId":"<guid>"}
2026-12-17 12:43:53 | SentinelAIToolRunCompleted | john.doe@contoso.com                           | read_output             | <guid> | HttpMcpToolExecutorComponent | 433        |         | https://sentinel.microsoft.com/perception/sessi… | {"outputId":"<id>"}
2026-12-17 12:43:45 | SentinelAIToolRunCompleted | john.doe@contoso.com                           | list_outputs            | <guid> | HttpMcpToolExecutorComponent | 288        |         | https://sentinel.microsoft.com/perception/sessi… | {"sessionId":"<guid>"}
2026-12-17 12:43:40 | SentinelAIToolRunCompleted | john.doe@contoso.com                           | list_sessions           | <guid> | HttpMcpToolExecutorComponent | 284        |         | https://sentinel.microsoft.com/perception/sessi… | {"pageSize":25}
2026-12-16 15:13:52 | SentinelAIToolRunCompleted | john.doe@contoso.com                           | list_playbooks          | <guid> | HttpMcpToolExecutorComponent | 182        |         | https://sentinel.microsoft.com/perception/playb… | {}
2026-12-03 08:27:06 | SentinelAIToolRunCompleted | SecurityCopilotAgentUser-<agent-a>@contoso.com | RunAdvancedHuntingQuery | <guid> | HttpMcpToolExecutorComponent | 6824       |         | https://graph.microsoft.com/v1.0/security/runHu… | {"kqlQuery":"let _bucketSize = 1h;\nlet _cand…
```

### Summarize AI tool use per caller and tool

```kql
let lookback = 30d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| extend Caller = tostring(R.UserId), Tool = tostring(R.ToolName), Failure = tostring(R.FailureReason)
| summarize Runs = count(), Failed = countif(isnotempty(Failure)),
    AvgDurationSec = round(avg(tolong(R.ExecutionDuration)) / 1000.0, 1),
    FirstRun = min(Timestamp), LastRun = max(Timestamp)
    by Caller, AccountDisplayName, ActionType, Tool, ActivityType
| order by Runs desc
```

Sample result (generalized):

```text
Caller                                         | AccountDisplayName                       | ActionType                 | Tool                                         | ActivityType | Runs | Failed | AvgDurationSec | FirstRun            | LastRun
-----------------------------------------------|------------------------------------------|----------------------------|----------------------------------------------|--------------|------|--------|----------------|---------------------|--------------------
SecurityCopilotAgentUser-<agent-a>@contoso.com | Detection Authoring Agent                | SentinelAIToolRunCompleted | RunAdvancedHuntingQuery                      | Basic        | 447  | 53     | 3.6            | 2026-12-03 07:52:53 | 2026-12-16 13:58:09
SecurityCopilotAgentUser-<agent-b>@contoso.com | Attack Investigation Agent               | SentinelAIToolRunCompleted | RunAdvancedHuntingQuery                      | Basic        | 189  | 102    | 3.8            | 2026-12-03 07:15:09 | 2026-12-04 12:08:21
SecurityCopilotAgentUser-<agent-c>@contoso.com | Posture Prioritization Agent             | SentinelAIToolRunCompleted | RunAdvancedHuntingQuery                      | Basic        | 120  | 14     | 2.9            | 2026-12-03 08:06:20 | 2026-12-16 13:12:25
SecurityCopilotAgentUser-<agent-a>@contoso.com | Detection Authoring Agent                | SentinelAIToolRunCompleted | FetchAdvancedHuntingTablesDetailedSchema     | Basic        | 48   | 0      | 1.4            | 2026-12-03 07:51:56 | 2026-12-16 13:44:31
SecurityCopilotAgentUser-<agent-b>@contoso.com | Attack Investigation Agent               | SentinelAIToolRunCompleted | GetDefenderIpStatistics                      | Basic        | 31   | 0      | 0.2            | 2026-12-04 11:34:22 | 2026-12-04 12:07:36
SecurityCopilotAgentUser-<agent-b>@contoso.com | Attack Investigation Agent               | SentinelAIToolRunCompleted | GetAlertById                                 | Basic        | 22   | 0      | 0.7            | 2026-12-03 07:14:40 | 2026-12-04 11:27:19
john.doe@contoso.com                           | John Doe                                 | SentinelAIToolRunCompleted | query_lake                                   | Basic        | 18   | 0      | 6.8            | 2026-12-02 13:45:39 | 2026-12-02 13:56:15
SecurityCopilotAgentUser-<agent-e>@contoso.com | Phishing Triage Agent (Security Copilot) | SentinelAIToolRunCompleted | threatintelligence_get_reputation_by_queries | Basic        | 17   | 0      | 0.2            | 2026-11-30 16:48:58 | 2026-12-01 18:29:31
```

### Which callers have their KQL recorded

Covers both hunting tools: Advanced Hunting through the Defender triage tools (`RunAdvancedHuntingQuery`, query in `kqlQuery`) and the Sentinel data lake (`query_lake`, query in `query`, plus `workspaceId`). Counts the runs that carry a query per user, agent, and tool. `RunAdvancedHuntingQuery` rows come from the Perception agent users (`SecurityCopilotAgentUser-<id>`). `query_lake` rows come from people and custom agents that query the data lake, so they appear only if your tenant is onboarded to the Sentinel data lake, not on ISOC. Advanced Hunting queries you run yourself through the Defender triage MCP are not recorded here; they appear only as `POST /v1.0/security/runHuntingQuery` in `GraphAPIAuditEvents`, without the KQL. Drop the final `summarize` to read the queries.

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| extend ToolName = tostring(R.ToolName)
| where ToolName in ("RunAdvancedHuntingQuery", "query_lake")
| extend Input = parse_json(tostring(R.InputParameters))
| project Timestamp, ToolName,
    Source = iff(ToolName == "query_lake", "Sentinel data lake", "Advanced Hunting"),
    User = tostring(R.UserId), Agent = AccountDisplayName,
    Workspace = tostring(Input.workspaceId),
    Query = coalesce(tostring(Input.query), tostring(Input.kqlQuery)),
    TablesRead = R.TablesRead, DurationMs = toint(R.ExecutionDuration),
    Failure = tostring(R.FailureReason)
| order by Timestamp desc
| where isnotempty(Query)
| summarize count() by User, Agent, ToolName
```

Sample result (generalized):

```text
User                                           | Agent                        | ToolName                | count_
-----------------------------------------------|------------------------------|-------------------------|-------
SecurityCopilotAgentUser-<agent-a>@contoso.com | Detection Authoring Agent    | RunAdvancedHuntingQuery | 447
SecurityCopilotAgentUser-<agent-b>@contoso.com | Attack Investigation Agent   | RunAdvancedHuntingQuery | 189
SecurityCopilotAgentUser-<agent-c>@contoso.com | Posture Prioritization Agent | RunAdvancedHuntingQuery | 120
john.doe@contoso.com                           | John Doe                     | query_lake              | 18
SecurityCopilotAgentUser-<agent-d>@contoso.com | Threat Intelligence Agent    | RunAdvancedHuntingQuery | 5
```

## How much each agent hunts

### Advanced hunting runs per agent

Counts `RunAdvancedHuntingQuery` tool runs by agents only (their agent users, `SecurityCopilotAgentUser-<id>`), leaving out human callers. The agent's display name and Entra object ID come from `AccountDisplayName` and `AccountObjectId`; the GUID in the `SecurityCopilotAgentUser-<id>` UPN is not the object ID. `DistinctQueries` counts unique KQL texts, so a value close to `Runs` means the agent writes a new query almost every time.

```kql
let lookback = 30d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| where tostring(R.ToolName) == "RunAdvancedHuntingQuery"
| extend Caller = tostring(R.UserId)
| where Caller startswith "SecurityCopilotAgentUser-"
| extend AgentUserId = extract(@"^SecurityCopilotAgentUser-([0-9a-fA-F-]{36})", 1, Caller),
    DurationMs = tolong(R.ExecutionDuration), Kql = tostring(parse_json(tostring(R.InputParameters)).kqlQuery)
| summarize Runs = count(), DistinctQueries = dcount(hash_sha256(Kql)), ActiveDays = dcount(bin(Timestamp, 1d)),
    AvgDurationSec = round(avg(DurationMs) / 1000.0, 1), P95DurationSec = round(percentile(DurationMs, 95) / 1000.0, 1),
    FirstRun = min(Timestamp), LastRun = max(Timestamp)
    by AgentName = AccountDisplayName, AgentUserId, AgentObjectId = AccountObjectId
| order by Runs desc
```

Sample result (generalized):

```text
AgentName                    | AgentUserId | AgentObjectId | Runs | DistinctQueries | ActiveDays | AvgDurationSec | P95DurationSec | FirstRun            | LastRun
-----------------------------|-------------|---------------|------|-----------------|------------|----------------|----------------|---------------------|--------------------
Detection Authoring Agent    | <agent-a>   | <guid>        | 447  | 399             | 3          | 3.6            | 8.4            | 2026-12-03 07:52:53 | 2026-12-16 13:58:09
Attack Investigation Agent   | <agent-b>   | <guid>        | 189  | 185             | 2          | 3.8            | 9.1            | 2026-12-03 07:15:09 | 2026-12-04 12:08:21
Posture Prioritization Agent | <agent-c>   | <guid>        | 120  | 87              | 3          | 2.9            | 7.7            | 2026-12-03 08:06:20 | 2026-12-16 13:12:25
Threat Intelligence Agent    | <agent-d>   | <guid>        | 5    | 5               | 3          | 7.7            | 14.9           | 2026-12-03 07:43:31 | 2026-12-16 12:34:14
```

## Query failures and quota limits

### Failed hunting runs by cause

Splits each agent's `RunAdvancedHuntingQuery` runs by the error in `FailureReason`. Two different quotas return HTTP 429: `CpuQuotaExceeded` (processing resources) and `API calls quota exceeded` (45 calls per minute, keyed on `Destination+TenantID`). `MaxWaitSec` is the longest wait time the API asked for. The other columns are mostly KQL errors in the agent's own queries.

A high `QuotaPct` means an investigation may have evidence gaps, so review its output before relying on it. In testing, the Attack Investigation Agent kept sending queries during the wait time, and only 3 of its 84 CPU-blocked queries later succeeded with identical text (others may have been reworded).

```kql
let lookback = 30d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| where tostring(R.ToolName) == "RunAdvancedHuntingQuery"
| where tostring(R.UserId) startswith "SecurityCopilotAgentUser-"
| extend Failure = tostring(R.FailureReason)
| extend Cause = case(
    isempty(Failure), "ok",
    Failure has "CpuQuotaExceeded", "cpu quota",
    Failure has "API calls quota exceeded", "rate limit",
    Failure has "TooManyRequests", "other 429",
    Failure has "Fix syntax errors", "syntax",
    Failure has "Failed to resolve", "unresolved name",
    Failure has "HttpClient.Timeout", "timeout",
    "other"),
    WaitSec = toint(extract(@"again in (\d+) seconds", 1, Failure))
| summarize Runs = count(), Ok = countif(Cause == "ok"),
    CpuQuota = countif(Cause == "cpu quota"), RateLimit = countif(Cause == "rate limit"), Other429 = countif(Cause == "other 429"),
    Syntax = countif(Cause == "syntax"), Unresolved = countif(Cause == "unresolved name"),
    Timeout = countif(Cause == "timeout"), Other = countif(Cause == "other"),
    MaxWaitSec = max(WaitSec),
    FirstQuotaHit = minif(Timestamp, Cause in ("cpu quota", "rate limit", "other 429")),
    LastQuotaHit = maxif(Timestamp, Cause in ("cpu quota", "rate limit", "other 429"))
    by Agent = AccountDisplayName
| extend QuotaPct = round(100.0 * (CpuQuota + RateLimit + Other429) / Runs, 1)
| order by QuotaPct desc
```

Sample result (generalized):

```text
Agent                        | Runs | Ok  | CpuQuota | RateLimit | Other429 | Syntax | Unresolved | Timeout | Other | MaxWaitSec | FirstQuotaHit       | LastQuotaHit        | QuotaPct
-----------------------------|------|-----|----------|-----------|----------|--------|------------|---------|-------|------------|---------------------|---------------------|---------
Attack Investigation Agent   | 189  | 87  | 84       | 6         | 0        | 0      | 9          | 2       | 1     | 546        | 2026-12-03 07:19:58 | 2026-12-04 12:08:21 | 47.6
Posture Prioritization Agent | 120  | 106 | 0        | 9         | 0        | 0      | 1          | 0       | 4     | 42         | 2026-12-03 08:08:46 | 2026-12-03 08:10:27 | 7.5
Detection Authoring Agent    | 447  | 394 | 0        | 5         | 0        | 30     | 9          | 2       | 7     | 4          | 2026-12-16 12:55:28 | 2026-12-16 12:55:31 | 1.1
Threat Intelligence Agent    | 5    | 5   | 0        | 0         | 0        | 0      | 0          | 0       | 0     |            |                     |                     | 0
```

### Which apps are throttled on the hunting API

Counts Graph `runHuntingQuery` calls and 429 responses per app, to find heavy callers that may compete with the agents for the per-minute limit. The status code does not tell the two quotas apart; use the previous query for that. `ResponseStatusCode` is a string in this table. In testing, other apps' calls kept succeeding while the agents were blocked by the CPU quota, although the error text says the resources are allocated to the tenant.

```kql
let lookback = 30d;
GraphAPIAuditEvents
| where Timestamp > ago(lookback)
| where RequestUri has "runHuntingQuery"
| summarize Calls = count(), Throttled = countif(ResponseStatusCode == "429"),
    DaysThrottled = dcountif(startofday(Timestamp), ResponseStatusCode == "429"),
    LastThrottled = maxif(Timestamp, ResponseStatusCode == "429")
    by ApplicationId
| extend ThrottledPct = round(100.0 * Throttled / Calls, 1)
| order by Throttled desc
```

Sample result (excerpt, generalized):

```text
ApplicationId    | Calls  | Throttled | DaysThrottled | LastThrottled       | ThrottledPct
-----------------|--------|-----------|---------------|---------------------|-------------
<custom-app-a>   | 227996 | 2923      | 29            | 2026-12-21 23:55:11 | 1.3
<custom-app-b>   | 32781  | 498       | 17            | 2026-12-21 12:34:34 | 1.5
<custom-app-c>   | 6523   | 380       | 18            | 2026-12-21 21:34:05 | 5.8
<perception-app> | 781    | 105       | 3             | 2026-12-16 12:55:31 | 13.4
```

## What the agents hunt for

### Tables per agent

Lists the tables each agent's hunting queries touched. Table names are extracted with a heuristic: identifiers that start a pipeline (at an unindented line start, or after `union`, `join`, `let`, or an opening parenthesis), minus names defined with `let`. In testing, this returned only real table names, but treat it as a heuristic.

```kql
let lookback = 30d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| where tostring(R.ToolName) == "RunAdvancedHuntingQuery"
| where tostring(R.UserId) startswith "SecurityCopilotAgentUser-"
| extend RunId = tostring(R.Id), Kql = tostring(parse_json(tostring(R.InputParameters)).kqlQuery)
// heuristic: identifiers that start a pipeline (unindented line start, after union/join/let/open parenthesis), minus names defined with let
| extend Candidates = extract_all(@"(?m)(?:^|\bunion\s+(?:kind\s*=\s*\w+\s+)?(?:withsource\s*=\s*\w+\s+)?|\bjoin\s+(?:kind\s*=\s*\w+\s+)?\(?\s*|\blet\s+\w+\s*=\s*(?:materialize\s*\(\s*)?|\(\s*)([A-Z][A-Za-z0-9_]+)\s*(?:\r?\n\s*\||\|)", Kql),
    LetNames = extract_all(@"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", Kql)
| mv-expand Table = set_difference(Candidates, LetNames) to typeof(string)
| where isnotempty(Table)
| summarize Queries = dcount(RunId), FirstUsed = min(Timestamp), LastUsed = max(Timestamp)
    by Agent = AccountDisplayName, Table
| order by Agent asc, Queries desc
```

Sample result (excerpt):

```text
Agent                        | Table                                  | Queries | FirstUsed           | LastUsed
-----------------------------|----------------------------------------|---------|---------------------|--------------------
Attack Investigation Agent   | CloudAppEvents                         | 76      | 2026-12-03 07:15:18 | 2026-12-04 12:07:46
Attack Investigation Agent   | EntraIdSignInEvents                    | 31      | 2026-12-03 07:15:17 | 2026-12-04 12:08:21
Attack Investigation Agent   | AlertInfo                              | 15      | 2026-12-03 07:17:16 | 2026-12-04 12:08:03
Attack Investigation Agent   | AlertEvidence                          | 14      | 2026-12-03 07:17:16 | 2026-12-04 12:07:47
Attack Investigation Agent   | AADSignInEventsBeta                    | 12      | 2026-12-03 07:17:23 | 2026-12-04 12:02:51
Attack Investigation Agent   | CloudAuditEvents                       | 10      | 2026-12-04 11:42:13 | 2026-12-04 12:07:47
Detection Authoring Agent    | DeviceProcessEvents                    | 129     | 2026-12-03 07:52:58 | 2026-12-16 13:58:09
Detection Authoring Agent    | DeviceNetworkEvents                    | 34      | 2026-12-03 07:53:00 | 2026-12-16 13:57:57
Detection Authoring Agent    | EmailEvents                            | 34      | 2026-12-15 10:14:56 | 2026-12-15 10:32:24
Detection Authoring Agent    | AlertInfo                              | 28      | 2026-12-03 08:25:17 | 2026-12-16 13:44:10
Detection Authoring Agent    | DeviceFileEvents                       | 21      | 2026-12-03 07:53:01 | 2026-12-16 13:56:24
Detection Authoring Agent    | W3CIISLog                              | 18      | 2026-12-16 09:21:11 | 2026-12-16 13:57:46
Posture Prioritization Agent | ExposureGraphNodes                     | 62      | 2026-12-03 08:06:21 | 2026-12-16 13:12:25
Posture Prioritization Agent | ExposureGraphEdges                     | 58      | 2026-12-03 08:06:36 | 2026-12-16 13:12:20
Posture Prioritization Agent | DeviceInfo                             | 22      | 2026-12-03 08:06:20 | 2026-12-16 13:00:33
Posture Prioritization Agent | AgentsInfo                             | 17      | 2026-12-03 08:06:20 | 2026-12-16 12:57:41
Posture Prioritization Agent | DeviceTvmSoftwareVulnerabilitiesKB     | 15      | 2026-12-03 08:06:35 | 2026-12-16 12:57:26
Posture Prioritization Agent | DeviceTvmSecureConfigurationAssessment | 13      | 2026-12-03 08:06:47 | 2026-12-16 12:57:26
Threat Intelligence Agent    | ThreatIntelIndicators                  | 5       | 2026-12-03 07:43:31 | 2026-12-16 12:34:14
```

### Tables an agent used for the first time

The same extraction, keeping only tables an agent first queried in the last seven days of the lookback. Useful to notice when an agent's scope changes, for example after a new data source is connected or an agent is reconfigured.

```kql
let lookback = 30d;
let recent = 7d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| where tostring(R.ToolName) == "RunAdvancedHuntingQuery"
| where tostring(R.UserId) startswith "SecurityCopilotAgentUser-"
| extend Kql = tostring(parse_json(tostring(R.InputParameters)).kqlQuery)
| extend Candidates = extract_all(@"(?m)(?:^|\bunion\s+(?:kind\s*=\s*\w+\s+)?(?:withsource\s*=\s*\w+\s+)?|\bjoin\s+(?:kind\s*=\s*\w+\s+)?\(?\s*|\blet\s+\w+\s*=\s*(?:materialize\s*\(\s*)?|\(\s*)([A-Z][A-Za-z0-9_]+)\s*(?:\r?\n\s*\||\|)", Kql),
    LetNames = extract_all(@"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", Kql)
| mv-expand Table = set_difference(Candidates, LetNames) to typeof(string)
| where isnotempty(Table)
| summarize FirstUsed = min(Timestamp), LastUsed = max(Timestamp), Queries = count() by Agent = AccountDisplayName, Table
| where FirstUsed > ago(recent)
| order by FirstUsed asc
```

Sample result (excerpt):

```text
Agent                        | Table                     | FirstUsed           | LastUsed            | Queries
-----------------------------|---------------------------|---------------------|---------------------|--------
Detection Authoring Agent    | UrlClickEvents            | 2026-12-15 10:14:56 | 2026-12-15 10:32:18 | 9
Detection Authoring Agent    | MessageEvents             | 2026-12-15 10:14:56 | 2026-12-15 10:14:57 | 4
Detection Authoring Agent    | EmailEvents               | 2026-12-15 10:14:56 | 2026-12-15 10:32:24 | 34
Detection Authoring Agent    | EmailAttachmentInfo       | 2026-12-15 10:15:03 | 2026-12-15 10:15:03 | 2
Detection Authoring Agent    | MessagePostDeliveryEvents | 2026-12-15 10:15:35 | 2026-12-15 10:32:10 | 7
Posture Prioritization Agent | IdentityAccountInfo       | 2026-12-15 10:21:03 | 2026-12-15 10:21:03 | 1
Posture Prioritization Agent | IdentityInfo              | 2026-12-15 10:21:03 | 2026-12-15 10:21:03 | 1
Detection Authoring Agent    | StorageBlobLogs           | 2026-12-16 09:21:10 | 2026-12-16 09:22:09 | 2
Detection Authoring Agent    | W3CIISLog                 | 2026-12-16 09:21:11 | 2026-12-16 13:57:46 | 18
```

### Query library

Groups the agents' hunting queries by shape: datetimes, string literals, numbers, and whitespace are normalized, so reruns with new values fall into one row. `SampleKql` holds one full query per shape, which makes this a reading list of hunts and detection drafts written by the agents.

```kql
let lookback = 30d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| where tostring(R.ToolName) == "RunAdvancedHuntingQuery"
| where tostring(R.UserId) startswith "SecurityCopilotAgentUser-"
| extend Kql = tostring(parse_json(tostring(R.InputParameters)).kqlQuery)
// query shape: datetimes, string literals, numbers and whitespace normalized so reruns with new values group together
| extend Shape = replace_regex(Kql, @"datetime\([^)]*\)", "datetime(<t>)")
| extend Shape = replace_regex(Shape, @"""[^""]*""|'[^']*'", "<s>")
| extend Shape = replace_regex(Shape, @"\b\d+(\.\d+)?[dhms]?\b", "<n>")
| extend Shape = replace_regex(Shape, @"\s+", " ")
| summarize Runs = count(),
    FirstRun = min(Timestamp), LastRun = max(Timestamp), SampleKql = take_any(Kql)
    by Agent = AccountDisplayName, ShapeId = substring(hash_sha256(Shape), 0, 12)
| extend Preview = substring(replace_regex(SampleKql, @"\s+", " "), 0, 120)
| project Agent, ShapeId, Runs, FirstRun, LastRun, Preview, SampleKql
| order by Runs desc
```

Sample result (excerpt, `SampleKql` omitted, `|` inside previews shown as `¦`):

```text
Agent                        | ShapeId | Runs | FirstRun            | LastRun             | Preview
-----------------------------|---------|------|---------------------|---------------------|--------------------------------------------------------------------------------------
Detection Authoring Agent    | <id>    | 15   | 2026-12-03 08:25:17 | 2026-12-16 13:44:10 | AlertInfo ¦ where Timestamp > ago(14d) ¦ summarize Count=count() by Title ¦ summariz…
Detection Authoring Agent    | <id>    | 7    | 2026-12-16 13:48:32 | 2026-12-16 13:50:50 | DeviceProcessEvents ¦ where Timestamp > ago(1d) ¦ summarize dailyRows=count()
Detection Authoring Agent    | <id>    | 3    | 2026-12-16 09:23:12 | 2026-12-16 09:26:52 | AuditLogs ¦ where TimeGenerated > ago(6d) and OperationName == "Update application" …
Detection Authoring Agent    | <id>    | 2    | 2026-12-03 07:54:30 | 2026-12-03 07:55:46 | CloudAuditEvents ¦ where Timestamp > ago(30d) ¦ distinct ActionType ¦ take 2000
Detection Authoring Agent    | <id>    | 2    | 2026-12-16 09:51:15 | 2026-12-16 10:23:26 | let MinimumFailures = 10; let SequenceWindow = 15m; let Events = IdentityLogonEvents…
Posture Prioritization Agent | <id>    | 3    | 2026-12-03 08:07:28 | 2026-12-16 12:57:30 | let DeviceScoringSource = () { // Device impact v2: critical asset 15 + business imp…
Posture Prioritization Agent | <id>    | 3    | 2026-12-03 08:07:40 | 2026-12-16 12:57:38 | // local_agent_asset_impact: provider-owned active indicators; no graph fallback. le…
Attack Investigation Agent   | <id>    | 2    | 2026-12-04 11:29:58 | 2026-12-04 11:30:04 | let acct='<guid>'; CloudAppEvents ¦ where Timestamp between (datetime(2026-11-30T00:…
```

### KQL technique survey

Flags KQL patterns in each agent's queries, as a quick way to find queries worth reading in the query library. For example, `percentile` together with an `Approved…` allowlist points to the Detection Authoring Agent backtesting a draft detection, and `set options` points to the Posture Prioritization Agent's exposure graph queries. The flags are simple `has` and regex checks, so treat counts as approximate.

```kql
let lookback = 30d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| where tostring(R.ToolName) == "RunAdvancedHuntingQuery"
| where tostring(R.UserId) startswith "SecurityCopilotAgentUser-"
| extend Kql = tostring(parse_json(tostring(R.InputParameters)).kqlQuery)
| extend F = pack_array(
    iff(Kql has "ingestion_time()", "ingestion_time()", ""),
    iff(Kql has "materialize(", "materialize()", ""),
    iff(Kql matches regex @"(?m)(^|\s)//\s", "comments", ""),
    iff(Kql has "set truncationmaxsize" or Kql has "set deferpartialqueryfailures", "set options", ""),
    iff(Kql has "make-series" or Kql has "series_", "time series", ""),
    iff(Kql has "percentile", "percentile", ""),
    iff(Kql has "arg_max", "arg_max", ""),
    iff(Kql has "row_window_session" or Kql has "scan " or Kql has "sequence", "sequence logic", ""),
    iff(Kql has "dcount", "dcount", ""),
    iff(Kql has "take 2000" or Kql has "limit 2000", "take 2000", ""),
    iff(Kql has "join kind", "join", ""),
    iff(Kql has "union", "union", ""),
    iff(Kql has "graph-match" or Kql has "make-graph", "graph", ""),
    iff(Kql has "parse_json" or Kql has "todynamic", "json parsing", ""),
    iff(Kql has "ipv4_is_private" or Kql has "ipv4_is_in_range", "ip functions", ""),
    iff(Kql has "dynamic([])", "empty allowlist", ""),
    iff(Kql matches regex @"let\s+Approved\w*", "approved list", ""),
    iff(Kql has "bin(", "bin()", ""),
    iff(Kql has "prev(" or Kql has "next(", "prev/next", ""),
    iff(Kql has "hint." , "query hints", ""))
| mv-expand Feature = F to typeof(string)
| where isnotempty(Feature)
| summarize Queries = dcount(tostring(R.Id)) by Agent = AccountDisplayName, Feature
| order by Agent asc, Queries desc
```

Sample result (excerpt):

```text
Agent                        | Feature          | Queries
-----------------------------|------------------|--------
Attack Investigation Agent   | json parsing     | 38
Attack Investigation Agent   | union            | 20
Attack Investigation Agent   | join             | 17
Detection Authoring Agent    | ingestion_time() | 188
Detection Authoring Agent    | empty allowlist  | 169
Detection Authoring Agent    | percentile       | 151
Detection Authoring Agent    | comments         | 76
Detection Authoring Agent    | approved list    | 77
Posture Prioritization Agent | join             | 74
Posture Prioritization Agent | materialize()    | 63
Posture Prioritization Agent | set options      | 43
Posture Prioritization Agent | comments         | 24
Threat Intelligence Agent    | arg_max          | 5
```

### Agent hunts on one topic

Pulls every agent hunting query that touches a topic, here NemesIIS and IIS web server compromise, by terms in the KQL. It extracts the `// Question:` comments the Detection Authoring Agent writes into exploration queries and labels each query as exploration, detection form (last hour of `ingestion_time()`), or backtest (14 days in one-hour buckets). Change `terms` for other topics.

```kql
let lookback = 30d;
// topic terms: here NemesIIS and IIS web server compromise
let terms = dynamic(["IISNemes", "IISMemLeak", "IISAuthBypass", "w3wp.exe", "W3CIISLog", "App_Web_", "AsrWebShellOnServerAudited"]);
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| where tostring(R.ToolName) == "RunAdvancedHuntingQuery"
| where tostring(R.UserId) startswith "SecurityCopilotAgentUser-"
| extend Kql = tostring(parse_json(tostring(R.InputParameters)).kqlQuery)
| where Kql has_any (terms)
// the Detection Authoring Agent states its intent in comments: // Question: ... Consequence: ...
| extend Question = extract(@"//\s*Question:\s*([^\r\n]+)", 1, Kql),
    Mode = case(Kql has "ingestion_time() > ago(1h)" or Kql has "ingestion_time()>ago(1h)", "detection (1h)",
        Kql has "_bucketHits", "backtest (14d)", "exploration")
| summarize Runs = count(), FirstRun = min(Timestamp), LastRun = max(Timestamp), Modes = make_set(Mode),
    Question = take_any(Question), SampleKql = take_any(Kql)
    by Agent = AccountDisplayName, Preview = substring(replace_regex(Kql, @"\s+", " "), 0, 90)
| order by FirstRun asc
```

Sample result (excerpt):

```text
FirstRun            | Runs | Modes                         | Question or preview
--------------------|------|-------------------------------|--------------------------------------------------------------------------------
2026-12-16 12:54:45 | 1    | exploration                   | Q: Is request-shape telemetry present? Consequence: confirm compound probing/b…
2026-12-16 12:55:28 | 1    | exploration                   | Q: Does worker-associated web fanout justify a 50-destination default? Consequ…
2026-12-16 12:55:33 | 1    | exploration                   | Q: How prevalent are broad encoded/traversal requests? Consequence: retain com…
2026-12-16 13:18:57 | 4    | detection (1h),backtest (14d) | let FollowWindow = 10s; let BenignChildren = dynamic(["vbc.exe","csc.exe","cvt…
2026-12-16 13:37:00 | 1    | detection (1h)                | let ApprovedTestDevices=dynamic([]);DeviceEvents ¦ where ingestion_time()>ago(…
2026-12-16 13:38:07 | 1    | detection (1h)                | let MinRequests=5;let MinPaths=3;let ProbeWindow=10m;let ApprovedClients=dynam…
2026-12-16 13:51:12 | 2    | backtest (14d)                | let ApprovedAccounts=dynamic([]); DeviceEvents ¦ where Timestamp > ago(14d) ¦ …
2026-12-16 13:52:03 | 2    | backtest (14d)                | let MinRequests=5; let MinPaths=3; let ProbeWindow=10m; let ApprovedClients=dy…
```

## What the agents touch beyond the tool layer

### Agent footprint in Graph, the unified audit log, and Azure

The `SentinelAIToolRun*` records cover tool calls made through the Sentinel tool layer. This query lists everything else recorded for the agents: Microsoft Graph calls in `GraphAPIAuditEvents` (IDs, UPNs, and site paths collapsed to `<id>` so calls group by endpoint), other unified audit operations in `CloudAppEvents`, service principal sign-ins, and Azure control plane writes and actions in `CloudAuditEvents`.

Every agent has two identities in `IdentityInfo`, usually with the same display name: an **agent user** (Type `User`, `SecurityCopilotAgentUser-<guid>`), which Defender URBAC authorizes and which hunting, Defender API reads, and incident actions run under, and an **agent identity** (Type `ServiceAccount`, a service principal), which direct Graph and Azure calls run under. Graph calls by an agent identity appear only in `ServicePrincipalId`, and its sign-ins carry its object ID in `ApplicationId`, so the query matches those columns and labels which identity acted.

The Activity log doesn't typically capture read operations, so for an agent with read access to subscriptions, such as the Recon Agent, plain `GET` requests leave only the Azure Resource Manager sign-ins. Secret-returning `list*` actions (`listKeys`, `listCallbackUrl`, and similar) are logged as `CloudAuditEventGet` and appear in the `CloudAuditEvents` part of the query. Agent identity sign-ins come from `EntraIdSpnSignInEvents`, with the agent identity's object ID in `ApplicationId`. Expected noise is excluded: `CopilotInteraction` (model turns), Purview `Search` and `Authorize`, adaptive scope membership updates, and the `Started` half of each tool run. `CloudAuditEvents` uses a 7-day window because 30 days timed out through the API.

```kql
let lookback = 30d;
let cloudLookback = 7d;  // CloudAuditEvents is large; 30 days timed out over the API
// every agent has two identities: an agent user (SecurityCopilotAgentUser-<guid>, used for Defender URBAC,
// for example hunting through the Sentinel tools) and an agent identity (a service principal, used for
// direct Graph and Azure calls). Agent identities are matched to their agent by display name.
let agentNames = IdentityInfo
    | where Timestamp > ago(lookback)
    | where AccountUpn startswith "SecurityCopilotAgentUser-"
    | distinct AccountDisplayName;
let agents = IdentityInfo
    | where Timestamp > ago(lookback)
    | where AccountDisplayName in (agentNames)
    | summarize arg_max(Timestamp, AccountUpn) by AccountObjectId, Agent = AccountDisplayName
    | extend Identity = iff(AccountUpn startswith "SecurityCopilotAgentUser-", "agent user", "agent identity")
    | project AccountObjectId, Agent, Identity;
union
(
    GraphAPIAuditEvents
    | where Timestamp > ago(lookback)
    // agent users call Graph as AccountObjectId, agent identities as ServicePrincipalId
    | extend AccountObjectId = iff(isnotempty(AccountObjectId), AccountObjectId, ServicePrincipalId)
    | where AccountObjectId in ((agents | project AccountObjectId))
    | extend Path = tostring(split(RequestUri, "?")[0])
    // collapse IDs (path segments with 4+ digits) and names (UPNs, site paths, encoded values) so calls group by endpoint
    | extend Path = replace_regex(Path, @"/[^/]*[@:%][^/]*(?:/(?:sites|personal)/[^/]+)?", "/<id>")
    | extend Path = trim_end("/", replace_regex(Path, @"/(?:[\w-]*\d){4}[\w-]*", "/<id>"))
    | extend Path = replace_regex(Path, @"\(roleTemplateId='[^']*'\)", "(<id>)")
    | summarize Calls = count() by AccountObjectId, Source = "GraphAPIAuditEvents", Activity = strcat(RequestMethod, " ", Path)
),
(
    CloudAppEvents
    | where Timestamp > ago(lookback)
    | where AccountObjectId in ((agents | project AccountObjectId))
    // expected noise: model turns, Purview search and authorization, adaptive scope membership updates,
    // and the Started half of each tool run
    | where ActionType !in ("CopilotInteraction", "Search", "Authorize", "SentinelAIToolRunStarted",
        "ApplicableAdaptivePolicyChange", "ApplicableAdaptiveScopeChange")
    | summarize Calls = count() by AccountObjectId, Source = "CloudAppEvents", Activity = ActionType
),
(
    // sign-ins of agent identities, the only trace of plain Azure reads (the Activity log doesn't typically capture reads;
    // secret-returning list* actions do land in CloudAuditEvents as CloudAuditEventGet);
    EntraIdSpnSignInEvents
    | where Timestamp > ago(lookback)
    // an agent identity's object ID shows up as ApplicationId here
    | extend AccountObjectId = iff(ApplicationId in ((agents | project AccountObjectId)), ApplicationId, ServicePrincipalId)
    | where AccountObjectId in ((agents | project AccountObjectId))
    | summarize Calls = count() by AccountObjectId, Source = "EntraIdSpnSignInEvents",
        Activity = strcat("sign-in: ", ResourceDisplayName, iff(ErrorCode == 0, "", strcat(" (error ", ErrorCode, ")")))
),
(
    // Azure control plane writes and actions, for agents with subscription permissions such as the Recon Agent
    CloudAuditEvents
    | where Timestamp > ago(cloudLookback)
    | where Account in ((agents | project AccountObjectId))
    | summarize Calls = count() by AccountObjectId = Account, Source = "CloudAuditEvents", Activity = OperationName
)
| join kind=inner agents on AccountObjectId
| project Agent, Identity, Source, Activity, Calls
| order by Agent asc, Calls desc
```

Sample result (excerpt):

```text
Agent                                                         | Identity       | Source                 | Activity                                                             | Calls
--------------------------------------------------------------|----------------|------------------------|----------------------------------------------------------------------|------
Attack Investigation Agent                                    | agent user     | CloudAppEvents         | SentinelAIToolRunCompleted                                           | 312
Attack Investigation Agent                                    | agent user     | GraphAPIAuditEvents    | POST /v1.0/security/runHuntingQuery                                  | 234
Attack Investigation Agent                                    | agent user     | GraphAPIAuditEvents    | GET /v1.0/security/alerts_v2/<id>                                    | 173
Attack Investigation Agent                                    | agent user     | GraphAPIAuditEvents    | GET /v1.0/security/incidents/<id>                                    | 168
Detection Authoring Agent                                     | agent user     | CloudAppEvents         | SentinelAIToolRunCompleted                                           | 503
Detection Authoring Agent                                     | agent user     | GraphAPIAuditEvents    | POST /v1.0/security/runHuntingQuery                                  | 458
Detection Authoring Agent                                     | agent user     | GraphAPIAuditEvents    | GET /beta/security/getHuntingSchema                                  | 36
Phishing Triage Agent (Security Copilot)                      | agent user     | GraphAPIAuditEvents    | GET /v1.0/users/<id>                                                 | 51331
Phishing Triage Agent (Security Copilot)                      | agent user     | CloudAppEvents         | AddTagsToIncident                                                    | 6
Phishing Triage Agent (Security Copilot)                      | agent user     | CloudAppEvents         | AdminMailAccess                                                      | 2
Recon Agent                                                   | agent identity | GraphAPIAuditEvents    | GET /v1.0/reports/authenticationMethods/userRegistrationDetails/<id> | 181
Recon Agent                                                   | agent identity | GraphAPIAuditEvents    | GET /v1.0/directoryRoles(<id>)/members                               | 60
Recon Agent                                                   | agent identity | GraphAPIAuditEvents    | GET /v1.0/roleManagement/directory/roleDefinitions/<id>              | 56
Recon Agent                                                   | agent identity | GraphAPIAuditEvents    | GET /v1.0/identity/conditionalAccess/policies                        | 6
Recon Agent                                                   | agent identity | EntraIdSpnSignInEvents | sign-in: Azure Resource Manager                                      | 8
Recon Agent                                                   | agent identity | EntraIdSpnSignInEvents | sign-in: Microsoft Authorization Service Dataplane                   | 5
Identity Protection Risk Remediation Agent (Security Copilot) | agent identity | GraphAPIAuditEvents    | GET /beta/riskyUsers                                                 | 31
```

### Who looked at this entity

Given a UPN, Entra object ID, agent user ID, device name, or IP address, lists the agents, people, and apps whose AI tool input or Graph request referenced it. Accounts are referenced by UPN in some records and by object ID in others, so the query first expands an account to all its forms: UPN and object ID from `IdentityInfo` for users, and for agents the object ID, the `SecurityCopilotAgentUser-<guid>` UPN, and its GUID from `CloudAppEvents`. Any other value is searched as given. `MatchedOn` shows which forms matched. Callers resolve to display names where an audit record carries one; apps without a name appear as `app:<ApplicationId>`. The checks use `contains`, because `has` did not match UPNs inside the JSON-encoded tool input in testing.

```kql
let entity = "user@contoso.com";  // UPN, Entra object ID, agent user ID, device name, or IP address
let lookback = 30d;
// expand an account to every form it is referenced by: UPN, object ID, and for agents
// the SecurityCopilotAgentUser-<guid> UPN and its GUID; other values are searched as given
let terms = toscalar(
    union
        (print F = pack_array(entity)),
        (IdentityInfo
        | where Timestamp > ago(lookback)
        | where AccountUpn =~ entity or AccountObjectId =~ entity
        | project F = pack_array(AccountUpn, AccountObjectId)),
        (CloudAppEvents
        | where Timestamp > ago(lookback)
        | extend U = tostring(RawEventData.UserId)
        | where AccountObjectId =~ entity or U =~ entity or (U startswith "SecurityCopilotAgentUser-" and U contains entity)
        | distinct AccountObjectId, U
        | project F = pack_array(AccountObjectId, U, extract(@"(?i)^SecurityCopilotAgentUser-([0-9a-f-]{36})", 1, U)))
    | mv-expand F to typeof(string)
    | where isnotempty(F)
    | summarize make_set(tolower(F)));
let identities = CloudAppEvents
    | where Timestamp > ago(lookback)
    | where isnotempty(AccountObjectId)
    | summarize arg_max(Timestamp, AccountDisplayName) by AccountObjectId;
union
(
    CloudAppEvents
    | where Timestamp > ago(lookback)
    | where ActionType == "SentinelAIToolRunCompleted"
    | extend R = RawEventData
    | extend Input = tostring(R.InputParameters)
    // contains, not has: has did not match UPNs inside the JSON-encoded tool input
    | mv-apply Term = terms to typeof(string) on (where Input contains Term | take 1)
    | project Timestamp, AccountObjectId, Source = "AI tool run", Activity = tostring(R.ToolName), Term,
        Detail = substring(Input, 0, 300)
),
(
    GraphAPIAuditEvents
    | where Timestamp > ago(lookback)
    | mv-apply Term = terms to typeof(string) on (where RequestUri contains Term | take 1)
    | project Timestamp, AccountObjectId, ApplicationId, Source = "Graph API", Activity = RequestMethod, Term,
        Detail = substring(RequestUri, 0, 300)
)
| join kind=leftouter identities on AccountObjectId
| summarize Calls = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), MatchedOn = make_set(Term, 5),
    SampleDetail = take_any(Detail)
    by Caller = coalesce(AccountDisplayName, AccountObjectId, strcat("app:", ApplicationId)), Source, Activity
| order by Calls desc
```

Sample result (excerpt, generalized; the input was a user's UPN):

```text
Caller                     | Source      | Activity                | Calls | FirstSeen           | LastSeen            | MatchedOn
---------------------------|-------------|-------------------------|-------|---------------------|---------------------|------------------------
app:<app-a>                | Graph API   | POST                    | 2997  | 2026-11-22 15:21:40 | 2026-12-21 12:39:19 | ["<object-id>"]
app:<app-b>                | Graph API   | POST                    | 2299  | 2026-11-22 15:21:39 | 2026-12-21 12:39:18 | ["<object-id>"]
app:<app-c>                | Graph API   | POST                    | 1801  | 2026-11-26 18:19:14 | 2026-12-21 12:40:41 | ["<object-id>"]
app:<app-d>                | Graph API   | POST                    | 1297  | 2026-11-26 18:04:20 | 2026-12-21 12:06:49 | ["<object-id>"]
John Doe                   | Graph API   | GET                     | 573   | 2026-11-22 18:19:59 | 2026-12-21 12:38:09 | ["<object-id>","<upn>"]
app:<app-e>                | Graph API   | GET                     | 361   | 2026-11-22 18:19:13 | 2026-12-21 08:50:34 | ["<object-id>"]
Attack Investigation Agent | AI tool run | RunAdvancedHuntingQuery | 113   | 2026-12-04 11:27:38 | 2026-12-04 12:07:58 | ["<object-id>","<upn>"]
John Doe                   | AI tool run | query_lake              | 12    | 2026-12-02 13:54:08 | 2026-12-02 13:56:15 | ["<upn>"]
```

### Agents investigating other agents

Finds AI tool runs whose input references another agent's identity, either by the GUID in its `SecurityCopilotAgentUser-<id>` UPN or by its Entra object ID. In testing, the Attack Investigation Agent investigated the sign-ins of a Purview agent identity.

```kql
let lookback = 30d;
// every agent identity, keyed by both the GUID in its SecurityCopilotAgentUser-<guid> UPN and its Entra object ID
let agentNames = CloudAppEvents
    | where Timestamp > ago(lookback)
    | extend AgentUserId = tolower(extract(@"(?i)^SecurityCopilotAgentUser-([0-9a-f-]{36})", 1, tostring(RawEventData.UserId)))
    | where isnotempty(AgentUserId)
    | summarize arg_max(Timestamp, AccountDisplayName, AccountObjectId) by AgentUserId;
let agentIds = union
    (agentNames | project Id = AgentUserId, MentionedAgent = AccountDisplayName),
    (agentNames | where isnotempty(AccountObjectId) | project Id = tolower(AccountObjectId), MentionedAgent = AccountDisplayName);
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| extend RunId = tostring(R.Id), Tool = tostring(R.ToolName)
| mv-expand MentionedId = extract_all(@"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", tostring(R.InputParameters)) to typeof(string)
| extend MentionedId = tolower(MentionedId)
| join kind=inner agentIds on $left.MentionedId == $right.Id
| where MentionedAgent != AccountDisplayName
| summarize Runs = dcount(RunId), FirstRun = min(Timestamp), LastRun = max(Timestamp)
    by Investigator = AccountDisplayName, Tool, MentionedAgent
| order by Runs desc
```

Sample result:

```text
Investigator               | Tool                    | MentionedAgent                                                 | Runs | FirstRun            | LastRun
---------------------------|-------------------------|----------------------------------------------------------------|------|---------------------|--------------------
Attack Investigation Agent | RunAdvancedHuntingQuery | Data Security Triage Agent in IRM (Purview) (Security Copilot) | 37   | 2026-12-03 07:15:09 | 2026-12-03 07:20:54
```

### Who reviewed agent sessions and outputs

Perception sessions, agent runs, and outputs can be read through Sentinel AI tools such as `list_sessions`, `get_session`, `list_outputs`, and `read_output`. This lists the human callers of those tools, as one piece of evidence that someone reviewed what an agent produced. Reviews done in the Defender portal may not create these records; I have not verified that.

```kql
let lookback = 30d;
CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| where tostring(R.APIsCalled) has "perception"
| where tostring(R.UserId) !startswith "SecurityCopilotAgentUser-"
| extend Input = parse_json(tostring(R.InputParameters))
| summarize Runs = count(), Sessions = dcountif(tostring(Input.sessionId), isnotempty(tostring(Input.sessionId))), Outputs = dcountif(tostring(Input.outputId), isnotempty(tostring(Input.outputId))),
    FirstRun = min(Timestamp), LastRun = max(Timestamp)
    by Reviewer = AccountDisplayName, Tool = tostring(R.ToolName)
| order by Reviewer asc, Runs desc
```

Sample result (generalized):

```text
Reviewer | Tool                   | Runs | Sessions | Outputs | FirstRun            | LastRun
---------|------------------------|------|----------|---------|---------------------|--------------------
John Doe | read_output            | 15   | 9        | 7       | 2026-12-04 11:19:26 | 2026-12-17 12:43:53
John Doe | get_agent_run_messages | 15   | 5        | 0       | 2026-12-04 11:19:40 | 2026-12-04 11:51:43
John Doe | list_agent_runs        | 15   | 10       | 0       | 2026-12-04 11:19:15 | 2026-12-17 12:44:02
John Doe | list_outputs           | 11   | 9        | 0       | 2026-12-04 11:19:14 | 2026-12-17 12:43:45
John Doe | get_session            | 11   | 5        | 0       | 2026-12-04 11:41:02 | 2026-12-17 12:44:02
John Doe | get_session_summary    | 9    | 8        | 0       | 2026-12-04 11:19:14 | 2026-12-17 12:43:45
John Doe | list_sessions          | 6    | 0        | 0       | 2026-11-29 15:06:13 | 2026-12-17 12:43:40
John Doe | list_playbooks         | 4    | 0        | 0       | 2026-11-29 15:06:11 | 2026-12-16 15:13:52
John Doe | start_session          | 2    | 0        | 0       | 2026-12-04 11:25:11 | 2026-12-16 12:37:00
```

## Correlation and related records

### Perception sessions with their agent chain

Lists each Perception session with the user who started it and the agents it called, in order of first call. The session ID is `SessionIdentity` in the Agent 365 records (`InvokeAgent`) in `CloudAppEvents`. `AgentChain` shows what kind of session it was, and lists each agent once even if it was called again.

`PlaybookId` and `PlaybookInputs` are filled only for sessions started through the MCP tool `start_session`. That record does not contain the new session ID, so it is matched on the same user and a session start during the call (2 seconds tolerance).

```kql
let lookback = 30d;
// one scan of CloudAppEvents, reused below; the has_any filter runs before the JSON is parsed
let events = materialize(CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType in ("InvokeAgent", "SentinelAIToolRunCompleted")
| where RawEventData has_any ("PerceptionPlatform", "start_session")
| project Timestamp, ActionType, R = RawEventData
| extend User = tostring(R.UserId));
let sessions = events
| where ActionType == "InvokeAgent" and tostring(R.ChannelName) == "PerceptionPlatform"
| summarize FirstCall = min(Timestamp), User = take_anyif(User, User != "N/A")
    by SessionId = tostring(R.SessionIdentity), Target = replace_string(tostring(R.TargetAgentName), "Global.Microsoft.Defender.", "")
// agents in the order they were first called
| order by SessionId asc, FirstCall asc
| summarize SessionStart = min(FirstCall), User = max(User), AgentChain = strcat_array(make_list(Target), " > ") by SessionId;
// sessions started through MCP: start_session records the playbook ID and its inputs, but not the new session ID
let starts = events
| where ActionType == "SentinelAIToolRunCompleted"
| where tostring(R.ToolName) == "start_session" and isempty(tostring(R.FailureReason))
| extend Input = parse_json(tostring(R.InputParameters))
| project User, CallEnd = Timestamp, CallStart = Timestamp - tolong(R.ExecutionDuration) * 1ms,
    PlaybookId = tostring(Input.playbookId), PlaybookInputs = tostring(Input.inputs);
let matched = starts
| join kind=inner (sessions | project SessionId, SessionStart, User) on User
| where SessionStart between ((CallStart - 2s) .. (CallEnd + 2s))
| project SessionId, PlaybookId, PlaybookInputs;
sessions
| join kind=leftouter matched on SessionId
| project SessionStart, SessionId, StartedBy = User, AgentChain, PlaybookId, PlaybookInputs
| order by SessionStart asc
```

Sample result (excerpt, generalized):

```text
SessionStart        | SessionId   | StartedBy            | AgentChain                                                                                              | PlaybookId | PlaybookInputs
--------------------|-------------|----------------------|---------------------------------------------------------------------------------------------------------|------------|--------------------------------------------------------------------------
2026-12-04 11:25:11 | <session-a> | john.doe@contoso.com | MainAgent > InvestigationAgent                                                                          | <guid>     | [{"key":"incidentOrAlert","type":"defenderIncidentId","values":["<id>"]}]
2026-12-16 09:00:40 | <session-b> | john.doe@contoso.com | MainAgent > ThreatIntelligenceAgent > ReconAgent > DetectionAuthoringAgent                              |            |
2026-12-16 12:21:51 | <session-c> | john.doe@contoso.com | WebAppRedAgent                                                                                          |            |
2026-12-16 12:31:52 | <session-d> | john.doe@contoso.com | MainAgent > ThreatIntelligenceAgent > ReconAgent > DetectionAuthoringAgent > PosturePrioritizationAgent |            |
2026-12-16 12:37:00 | <session-e> | john.doe@contoso.com | MainAgent > TriageAgent                                                                                 | <guid>     | [{"key":"triage-alert","type":"defenderTriageAlertId","values":["<id>"]}]
2026-12-17 12:43:06 | <session-f> | john.doe@contoso.com | MainAgent > WebAppRedAgent > DefenderActionAgent                                                        |            |
```

### Link agent hunts on a topic to their session

Finds agent hunts by topic terms and links them to the Perception session they ran in. The tool run records hold the KQL but no session ID, and the Agent 365 records hold the session ID but no KQL. They share no common ID, so the query joins on the same agent and an overlapping hunting call (3 seconds tolerance).

In testing, 722 of 761 agent hunts matched exactly one session. The other 39, all from the Posture Prioritization Agent, had no matching hunting call and show an empty `SessionId`. `Ambiguous` counts hunts that match more than one session, which can happen when the same agent hunts in parallel sessions; `SessionId` is then only one of the candidates.

```kql
// topic terms: here NemesIIS and IIS web server compromise
let terms = dynamic(["IISNemes", "IISMemLeak", "IISAuthBypass", "w3wp.exe", "W3CIISLog", "App_Web_", "AsrWebShellOnServerAudited"]);
let lookback = 30d;
let slack = 3s;
// one scan of CloudAppEvents, reused below; the has filters run before the JSON is parsed
let events = materialize(CloudAppEvents
| where Timestamp > ago(lookback)
| where ActionType in ("InvokeAgent", "ExecuteToolBySDK", "SentinelAIToolRunCompleted")
| where (ActionType == "InvokeAgent" and RawEventData has "PerceptionPlatform")
    or (ActionType != "InvokeAgent" and RawEventData has "RunAdvancedHuntingQuery")
| project Timestamp, ActionType, AccountDisplayName, R = RawEventData);
// Agent 365 records: these carry the Perception session ID, but not the KQL
let sessions = events
| where ActionType == "InvokeAgent" and tostring(R.ChannelName) == "PerceptionPlatform"
| extend User = tostring(R.UserId)
| summarize FirstCall = min(Timestamp), User = take_anyif(User, User != "N/A")
    by SessionId = tostring(R.SessionIdentity), Target = replace_string(tostring(R.TargetAgentName), "Global.Microsoft.Defender.", "")
// agents in the order they were first called
| order by SessionId asc, FirstCall asc
| summarize SessionStart = min(FirstCall), StartedBy = max(User), AgentChain = strcat_array(make_list(Target), " > ") by SessionId;
// agent identity (session records) to display name (tool run records)
let agents = AgentsInfo
| where Timestamp > ago(lookback)
| where Platform == "Microsoft Perception"
| summarize arg_max(Timestamp, Name) by AgentIdentity = tostring(EntraAgentID)
| project AgentIdentity, Agent = Name;
let huntCalls = events
| where ActionType == "ExecuteToolBySDK" and tostring(R.ChannelName) == "PerceptionPlatform"
| where tostring(R.ToolName) endswith "RunAdvancedHuntingQuery"
| project AgentIdentity = tostring(R.AgentId), SessionId = tostring(R.SessionIdentity), CallStart = Timestamp, CallEnd = todatetime(R.CompletionTime)
| lookup kind=inner agents on AgentIdentity
| project Agent, SessionId, CallStart, CallEnd;
// Sentinel tool runs: these carry the KQL, but not the session ID
let hunts = events
| where ActionType == "SentinelAIToolRunCompleted"
| where tostring(R.ToolName) == "RunAdvancedHuntingQuery"
| where tostring(R.UserId) startswith "SecurityCopilotAgentUser-"
| extend Kql = tostring(parse_json(tostring(R.InputParameters)).kqlQuery)
| where Kql has_any (terms)
| project RunId = tostring(R.Id), Agent = AccountDisplayName, RunEnd = Timestamp;
hunts
| join kind=leftouter huntCalls on Agent
| extend Hit = RunEnd between ((CallStart - slack) .. (CallEnd + slack))
| summarize SessionIds = make_set_if(SessionId, Hit) by RunId, Agent, RunEnd
// more than one candidate means the same agent hunted in parallel sessions
| extend Candidates = array_length(SessionIds), SessionId = tostring(SessionIds[0])
| summarize Hunts = count(), Ambiguous = countif(Candidates > 1), FirstHunt = min(RunEnd), LastHunt = max(RunEnd) by SessionId, Agent
| join kind=leftouter sessions on SessionId
| project SessionId, SessionStart, StartedBy, Agent, Hunts, Ambiguous, FirstHunt, LastHunt, AgentChain
| order by FirstHunt asc
```

Sample result (excerpt, generalized):

```text
SessionId   | SessionStart        | StartedBy            | Agent                     | Hunts | Ambiguous | FirstHunt           | LastHunt            | AgentChain
------------|---------------------|----------------------|---------------------------|-------|-----------|---------------------|---------------------|--------------------------------------------------------------------------------------------------------
<session-b> | 2026-12-16 09:00:40 | john.doe@contoso.com | Detection Authoring Agent | 37    | 0         | 2026-12-16 09:21:11 | 2026-12-16 10:23:59 | MainAgent > ThreatIntelligenceAgent > ReconAgent > DetectionAuthoringAgent
<session-d> | 2026-12-16 12:31:52 | john.doe@contoso.com | Detection Authoring Agent | 94    | 0         | 2026-12-16 12:54:45 | 2026-12-16 13:58:09 | MainAgent > ThreatIntelligenceAgent > ReconAgent > DetectionAuthoringAgent > PosturePrioritizationAgent
```

### AI tool runs around one incident (correlation only)

Lists tool runs that completed while the incident had snapshots in the lookback window, and flags runs whose input mentions the incident ID or case ID. Treat matches as leads: a tool run in the same window was not necessarily about this incident.

```kql
let defenderIncidentId = "6828";
let caseId = "2021";
let lookback = 6d;
let incident = SecurityIncident
    | where TimeGenerated > ago(lookback)
    | where ProviderIncidentId == defenderIncidentId;
let windowStart = toscalar(incident | summarize min(TimeGenerated));
let windowEnd = toscalar(incident | summarize max(TimeGenerated));
CloudAppEvents
| where Timestamp between (windowStart .. windowEnd)
| where ActionType == "SentinelAIToolRunCompleted"
| extend R = RawEventData
| extend Input = tostring(R.InputParameters)
| extend MentionsIncident = Input has defenderIncidentId or Input has caseId
| project Timestamp, Caller = tostring(R.UserId), Tool = tostring(R.ToolName),
    MentionsIncident, DurationMs = tolong(R.ExecutionDuration), Input
| order by MentionsIncident desc, Timestamp asc
```

Sample result (generalized):

```text
Timestamp           | Caller                                         | Tool                                                   | MentionsIncident | DurationMs | Input
--------------------|------------------------------------------------|--------------------------------------------------------|------------------|------------|---------------------------------------------------------
2026-12-15 10:02:02 | SecurityCopilotAgentUser-<agent-d>@contoso.com | threatintelligence_get_articles_by_query_or_indicators | false            | 180        | {"query":"Email threat landscape, November 2026","page"…
2026-12-15 10:03:10 | SecurityCopilotAgentUser-<agent-d>@contoso.com | RunAdvancedHuntingQuery                                | false            | 14883      | {"kqlQuery":"ThreatIntelIndicators …
2026-12-15 10:14:09 | SecurityCopilotAgentUser-<agent-c>@contoso.com | RunAdvancedHuntingQuery                                | false            | 4559       | {"kqlQuery":"AgentsInfo …
2026-12-15 10:14:11 | SecurityCopilotAgentUser-<agent-c>@contoso.com | RunAdvancedHuntingQuery                                | false            | 6201       | {"kqlQuery":"let FindingTypes = dynamic([\n    \u0022Cv…
2026-12-15 10:14:14 | SecurityCopilotAgentUser-<agent-c>@contoso.com | RunAdvancedHuntingQuery                                | false            | 9273       | {"kqlQuery":"DeviceInfo …
2026-12-15 10:14:14 | SecurityCopilotAgentUser-<agent-c>@contoso.com | RunAdvancedHuntingQuery                                | false            | 2992       | {"kqlQuery":"let DeviceCves = materialize(\n    DeviceT…
```
