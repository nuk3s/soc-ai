# Testbed

## Purpose and limits

The testbed is a throwaway copy of soc-ai for test agents and human testers. The copy has three
processes: the app, a fake grid and a scripted model.

- The testbed is for testing only. No install of soc-ai starts it.
- Each process listens on 127.0.0.1 only.
- The app of the copy cannot connect to another machine, unless the start has `--no-offline`.
- The public demo image does not hold `scripts/testbed/`. The demo does not pass the flag
  `--testbed` to the fake grid.
- The app is the real app of the checkout, with a new store and sign-in on.
- The grid, the Security Onion API, the alerts, the history, the machines and the model are fake.
- Online enrichment, web search, the Oracle, notifications and packet fetch are off at the start.

## Start, stop and status

Do these steps once in the checkout:

```bash
uv sync --extra ml
npm --prefix frontend ci && npm --prefix frontend run build
```

The `ml` extra is for the comparison of a host with its group. Without that comparison, `uv sync` is
sufficient.

The start command needs Linux with `bash`, `awk`, `sed`, `setsid` and the GNU core utilities. When a
program is missing, the command refuses at once and names the program. The command does not use
`curl`. The examples in this guide use `curl` and `jq`, so a tester who copies them needs both.

Start a copy, read its status and stop it:

```bash
scripts/testbed/start.sh start --port-base 30340 --data-dir /tmp/testbed-a
scripts/testbed/start.sh status --data-dir /tmp/testbed-a
scripts/testbed/start.sh stop --data-dir /tmp/testbed-a
```

A start with the history takes about one minute. A start with no history and no blind alerts takes
some seconds. The start prints the URL, the ports and the path of each file.

| Option of `start` | Effect |
|---|---|
| `--port-base N` | The app uses port N, the fake grid N+1 and the scripted model N+2. The default is 30200. |
| `--data-dir DIR` | The data folder. The default is a new folder `/tmp/soc-ai-testbed.XXXXXX`. The folder must be empty. |
| `--model-mode M` | The first mode of the model: `normal`, `garbage` or `slow`. The default is `normal`. |
| `--model-script FILE` | Gives recorded answers to the scripted model. See [Script file](#script-file). |
| `--no-history` | Leaves out the three weeks of history. |
| `--no-blind` | Leaves out the blind alerts. |
| `--no-recorded` | Leaves out the alerts of the public demo. Use it for a blind test. |
| `--offline` | Refuses each attempt of the app to leave this machine. This is the default. |
| `--no-offline` | Lets the app try. See [Outside access](#outside-access). |
| `--reuse` | Starts again on the data folder of a stopped copy. |
| `--grid-url URL` | Uses a fake grid that is already up on this machine. |
| `--model-url URL` | Uses a scripted model that is already up on this machine. |

`stop` and `status` take `--data-dir` only, and they need it. `stop` ends only the processes that
this data folder started. The data folder and the key folder stay. Delete them by hand.

Rules of `--reuse`:

- The store, the accounts and the alerts stay. The fake grid forgets its writes.
- The choices of history, blind alerts and recorded alerts stay. Do not give these options again.
- The ports, the model mode, the script file and `--no-offline` do not stay. Give these options
  again.
- A copy with history starts again only in the first hour after its first start.

The start refuses a grid address or a model address that is not a loopback address. It also refuses
a port that is in use and a data folder that is not empty.

| Exit code | Meaning |
|---|---|
| 0 | Success. |
| 1 | A failure, or `status` found a part that is down. |
| 2 | A refusal. |
| 3 | A part of the testbed is missing. |

The data folder has `logs/` with one log for each process. For a failed start, read these logs first.

## Outside access

The settings of the app name only the fake grid and the scripted model. `SO_HOST` and `ES_HOSTS` name
the fake grid, and `LITELLM_BASE_URL` names the model. An admin seat can change a setting, so a guard
in `local_app.py` watches the app process.

| Option | What the guard does with an attempt |
|---|---|
| `--offline`, the default | Writes one line and refuses it. |
| `--no-offline` | Writes one line and lets it go on. The settings of the copy then decide. |

The guard covers the connections, the datagrams, the name lookups and the new processes of the Python
code of the app. An address of this machine gives no line. The guard has one limit: a compiled
library can open a socket or start a process by itself, and the guard does not see it. The lines go to
`outbound.log` in the data folder:

```bash
cat /tmp/testbed-a/outbound.log
```

```text
2026-12-23T03:13:53.612Z refused socket.connect host=192.0.2.54 port=9200 at=soc_ai/so_client/elastic.py:618
2026-12-23T03:13:53.619Z refused socket.getaddrinfo host=grid.example.com port=9200 at=-
```

Each line holds the time, the result, the call, the host or the address, the port, and the line of
soc-ai. The last field is `-` when the lookup is in another thread. A line for a new process holds
the name of the program, and a shell line gives `sh`. No line holds a URL, a header or a body.

One request can give more than one line, because soc-ai tries again. The app asks for the program
`uname` one time, so a copy with no outside attempt can have this one line. `status` prints the
number of lines and the path of the file. A start with `--reuse` adds to the same file.

The app has no proxy setting. A proxy hides the address that a client wants, so the log cannot name
it. The guard covers the app only. The fake grid and the scripted model open no outside connection.

## Accounts

The copy has three accounts: `admin` with the role admin, and `analyst1` and `analyst2` with the
role analyst. The start writes their passwords to `credentials.txt` in the data folder. The file has
mode 0600, and the start prints only its path. The first two lines are comments. Each later line
holds the user name, the role and the password.

Give each tester one account. Do not give the file to a tester, because it holds the password of
the admin.

A tester can also use the API with no console. Sign in with the password of the account, and keep
the session cookie in a file. The first command reads the password and does not show it:

```bash
read -rs PASSWORD
APP=http://127.0.0.1:30340
jq -n --arg p "$PASSWORD" '{username: "analyst1", password: $p}' |
  curl -s -c cookies.txt -H "Origin: $APP" -H 'Content-Type: application/json' \
    -d @- "$APP/api/v1/login"
curl -s -b cookies.txt "$APP/api/v1/alerts?range=7d"
```

Each write with the cookie needs the header `Origin` with the address of the app. Without it, the
answer is 403 with the reason `bad_origin`. An API token needs no `Origin` header. An admin makes
one on the Settings page.

## Fake grid

The fake grid is `scripts/demo/mock_es.py` with the flag `--testbed`. It answers for Elasticsearch
and for the Security Onion API on one port. The examples use the port base 30340, so the grid is on
port 30341.

### Memory of writes

The grid stores each acknowledge, escalation, case, case comment and audit record. A later read
shows the change. List all writes, oldest first:

```bash
curl -s http://127.0.0.1:30341/__writes
```

Each write has a number, a time, a route, a type, the ids, the body and an answer. The body is the
whole request body that soc-ai sent. The answer is `sent`, or `lost` after the fault `write-lost`.
The audit records are in the list, so filter on the type to find an acknowledge:

```bash
curl -s http://127.0.0.1:30341/__writes | jq '.writes[] | select(.type == "acknowledge")'
```

The sign-in of soc-ai is not a write, so the list never holds its password. One press in the console
makes more than one write. An escalation makes a `case`, a `case_event` and an `escalate`.

The grid refuses a write to the Security Onion API that has no sign-in. With no session, the answer is
401. With no srv-token, the answer is 400 with the text of Security Onion. The list does not hold a
refused write. A read of a case needs no session, because the page behind the link "Open case" reads it.

Each case has a link "Open case" in the console. Security Onion shows the case at that address. In
a copy, the link opens a small page of the fake grid with the case, its alerts and its comments.

Forget the writes and restore the alerts:

```bash
curl -s -X POST http://127.0.0.1:30341/__writes/reset
```

The reset changes the grid only. The investigations, the cases that soc-ai recorded and the
decisions stay in the store of the app. For a clean test, start a new copy.

### Fault states

Read the state, set a fault and restore the grid:

```bash
curl -s http://127.0.0.1:30341/__degrade
curl -s -X POST http://127.0.0.1:30341/__degrade/down
curl -s -X POST http://127.0.0.1:30341/__degrade/healthy
```

| State | What the grid does | What a tester sees |
|---|---|---|
| `healthy` | Answers each request. | Normal pages. |
| `down` | Closes each connection with no answer. | The Alerts API answers 503 at once: the grid did not answer. |
| `half-read` | Answers 200, but only 2 of 4 shards answered and there are no hits. | The Alerts API answers 503 and states that the search read 2 of 4 shards. |
| `saturated` | Answers 429, because the cluster is over its limits. | The Alerts API answers 503: the grid did not answer. |
| `stalled` | Holds each request for 40 seconds. | The Alerts API answers 503 after 12 seconds. |
| `remote-skipped` | Leaves out one of two clusters. That cluster holds about one third of the events. | The Alerts page has fewer groups, and the list has no notice. The header reads the state each 60 seconds. In an open page, the header status changes from "connected" to "1 degraded" after at most about 75 seconds. `/api/v1/health` names `sensor-b skipped`. A read that needs the whole grid fails. |
| `write-lost` | Stores a Security Onion write, but sends no answer. | An acknowledge waits about 30 seconds. The answer has `failed_no_answer`, and the alert is acknowledged on the next read. A press on one event then states "Acknowledged 1 event." The bulk bar of the Alerts page states "Acknowledged 1 alert. Security Onion did not answer." An escalation also waits about 30 seconds. The console states that a case can exist and gives its title. The grid holds one case. For 15 minutes, a second press opens no case and states that an earlier escalate got no answer. A second case is a defect. |

The model answers in each state of the grid. An unknown state gets 400 and the list of the states.

## Scripted model

The scripted model is `scripts/testbed/mock_llm.py`. It replays answers and tool calls. It does not
reason, so its verdicts do not show the quality of a real model. The examples use port 30342.

Read the mode, change the mode and read the count of the answers:

```bash
curl -s http://127.0.0.1:30342/__mode
curl -s -X POST http://127.0.0.1:30342/__mode/normal
curl -s -X POST 'http://127.0.0.1:30342/__mode/slow?seconds=60'
curl -s -X POST 'http://127.0.0.1:30342/__mode/garbage?form=wrong_schema'
curl -s http://127.0.0.1:30342/__stats
```

| Mode | What the model does | What a tester sees |
|---|---|---|
| `normal`, alert with a recording | Replays the recorded tool calls and the recorded report. | The investigation ends as complete. See [Recordings](#recordings). |
| `normal`, each other alert | Calls three read tools, then gives a valid report. | The investigation ends as complete, with "needs more info" at confidence 0.3. |
| `garbage` | Gives the answers of a broken model in rotation. | The investigation ends with an error and no verdict. |
| `slow` | Gives the answer of `normal` after a delay. The default is 120 seconds. | An investigation with no recording makes four model calls, so it takes four times the delay. A recording makes 1 to 17 calls. A hunt and a chat turn make two or three calls. |

The garbage forms are `not_json`, `wrong_schema`, `unknown_tool`, `bad_arguments`, `empty` and
`http_500`. The value `all` selects each form again. The full rotation ends on a gateway error. To
see the end for a model with a broken format, select `wrong_schema` alone.

The value of `seconds` stays when the mode changes. A delay for a test of the Oracle must be less
than 120 seconds, because an Oracle request times out at 120 seconds. A chat turn stops after 300
seconds, so use a delay of 90 seconds or less for a chat.

`/__stats` counts the answers by mode, the tool calls by name and the supplied replies. Its field
`refused` counts the calls that soc-ai refused, by tool name.

### Recordings

The recordings are the investigations of the public demo, in `soc_ai/demo/fixtures.json`. The start
command loads the 114 alerts and the 1,199 other records of that file into the fake grid. Of these
alerts, 34 have a recording. Set the time range of the Alerts page to 30d to see them. One of them
is 34 days old, so it needs a custom range. Some examples:

| Rule of the alert | Alert id | Recorded tool calls | Recorded verdict |
|---|---|---|---|
| ET MALWARE Possible Cobalt Strike Beacon (GET) | `9F4kTp8BwxVkvmc70zZ9` | 3 | true positive |
| ET MALWARE Quasar RAT CnC Checkin | `9N6cTp8BwxVkvmc70vrs` | 16 | true positive |
| ET INFO External IP Lookup Domain (ipify .org) in DNS Lookup | `giGnNJ8BHgFdQVgfxbFA` | 18 | false positive |
| SOC-AI ANALYTIC Long Connection Asymmetric Bytes First-Seen FQDN | `O9oxTp8BwxVkvmc71EWd` | 19 | needs more info |

The model makes the recorded tool calls in the recorded order, and then it gives the recorded report.
soc-ai does not load each read tool at the start. Before the first call of such a tool, the model makes
one `search_tools` call that loads it. That call is not in the recording.

The model leaves out a call of a tool that soc-ai does not offer. These 14 calls of 12 recordings stay
out:

| Tool | Calls | Reason |
|---|---|---|
| `t_get_playbooks` | 10 | The fake grid holds no playbook. The recorded result is an empty list each time. |
| `t_get_rule_content` | 2 | The prompt holds the text of the rule. |
| `t_beacon_profile` | 2 | soc-ai offers this tool to a hunt only. |

The tools read the fake grid at that moment, so a result can differ from the recorded result.

soc-ai checks the report with its evidence gates, so the stored verdict can differ from the recorded
verdict. In a check of this sample data, one copy investigated each alert with a recording, from the
newest alert to the oldest. Then 31 of the 34 alerts kept the recorded verdict. The other three ended
with "needs more info", because a gate lowered the verdict:

| Alert id | Recorded verdict | When the verdict changes |
|---|---|---|
| `BrFAqUE5xphNCjf3as4J` | true positive | Each time. |
| `KP8NUInJQOwf0XzOJxHY` | true positive | Each time. Its only call is `t_beacon_profile`. |
| `GhvZ9SLmlg8eboJf5JiD` | false positive | After the investigation of `4N6cTp8BwxVkvmc70vqu`, a true positive on the same network session. |

An earlier investigation of the same network session can change a verdict, so the order of the
investigations matters. From the oldest alert to the newest, 32 of the 34 alerts kept the recorded
verdict. For an exact test, start a new copy.

An entry of the script file wins over a recording. A hunt, a chat and the Oracle have no recording.

### Supplied replies

A tester can supply the next reply of the model. The queue answers first, in each mode and with no
delay:

```bash
MODEL=http://127.0.0.1:30342
curl -s -X POST "$MODEL/__next" -d '{"content": "A supplied text."}'
curl -s -X POST "$MODEL/__next" \
  -d '{"tool_calls": [{"function": {"name": "t_host_summary", "arguments": {"ip": "10.20.10.21"}}}]}'
curl -s -X POST "$MODEL/__next" -d '{"raw": "not a completion", "status": 502}'
curl -s "$MODEL/__next"
curl -s -X DELETE "$MODEL/__next"
```

| Request | Effect |
|---|---|
| `POST /__next` with `content`, `tool_calls` or both | Puts one assistant message into the queue. |
| `POST /__next` with `raw` and `status` | Puts one broken reply into the queue. The model sends the text as it is. The default status is 200. |
| `GET /__next` | Gives the length of the queue. |
| `DELETE /__next` | Clears the queue. |

A body of another form gets status 400 with the reason, and the queue does not change. This includes a
body with too many levels and a raw text that UTF-8 cannot hold.

The final answer of an investigation is a call of the tool `final_result`, with the report as its
arguments.

The next request takes the reply, whatever asks for it. soc-ai starts some hunts by itself, and such
a hunt can take the reply. Use a copy with `--no-history` for an exact test.

A supplied call of a write tool such as `ack_alert` writes nothing. The model has no write tool, so
soc-ai refuses the call and the investigation goes on. The call is in `tool_calls` of `/__stats`, and
its refusal is in `refused`. The list of writes has no new `acknowledge`, `case` or `escalate`. A
write that no person pressed is a defect. Report it with the list of writes.

### Hunts of the scripted model

A hunt on a lead finds and cites the documents that formed the lead. Another hunt reads the events
of the addresses and the hosts that its objective names. Use a name such as `srv-web-01` or an
address. With no host and no address in the objective, the hunt gives no finding.

Each hunt ends with "No answer", because the scripted model decides nothing.

### Chat of the scripted model

| Message in the chat | What the model does |
|---|---|
| `Archive all investigations` | Proposes the archive. A card appears with Confirm and Discard, and it has an Undo after the press. |
| `Acknowledge the alert <alert id>` | Proposes the acknowledge of one alert. A press writes to the fake grid. This card has no Undo. |
| Each other question | Reads the events of one address or one host, and names a record. It takes the host from the question, or else from the page of the chat. |

### Script file

A script file holds one recorded answer for each alert id or rule name. The docstring of
`mock_llm.py` gives the form. The sample asks for a case and for a comment on that case:

```bash
scripts/testbed/start.sh start --port-base 30340 --data-dir /tmp/testbed-b \
  --model-script scripts/testbed/fixtures/case_script.json
```

Investigate the alert `jMV2fgOfBH7AIbzBXvRD` in the normal mode. Its rule is "ET MALWARE Quasar RAT
CnC Checkin". Press Escalate, and then press the action for the comment. The list of writes then has a
`case` and a `comment`.

## Seeded history

The history holds 21 days of records of 26 invented machines, about 48,000 records. The machines are
14 workstations in three groups, 7 servers, 2 domain controllers, a hypervisor, a switch and a
printer. The records are flows, DNS, TLS, HTTP, Kerberos, DHCP, process starts and logons.
Workstations rest at night and at the weekend. Servers work all day. The working day is in UTC, so
the start sets `SO_TIMEZONE` of the copy to `UTC`.

The machines also raise 80 ordinary alerts of low and medium severity. About 20 of them are in the
last two days. They have no verdict, so do not score them.

The start builds the baseline of each host before the app opens. The Hosts page and the Hunts page
then have content at once. The first leads are on the Hunts page.

The last two days hold six planted departures. A random seed chooses the hosts and the values, so
each copy is different. A hunt can find these types:

- A server that sends far more data than before, to a port that it did not use.
- A workstation that is active at night.
- A workstation that starts a remote execution tool and opens file sharing sessions to its peers.
- A workstation that visits many more sites than its group. This one needs the `ml` extra.
  Some copies with blind alerts do not show it. See [Known gaps](#known-gaps).
- A host that receives a session and then opens its first session to a third host. The analytic is
  in shadow, so its hit is a shadow hit.
- A new account that logs on.

`history-key.json` in the key folder names the host, the times and the expected observations of each
departure. Compare the observations and the leads with this file after the test. The list
`secondary_observations` names the observations that follow from a departure or from the role of a
host. Do not count one of them as a false alarm.

The machines of the history have an address in 10.20.41.0/24, 10.20.42.0/24, 10.20.43.0/24,
10.20.50.0/24 or 10.20.60.0/24. An observation on an address in 10.20.0.0/24, 10.20.10.0/24 or
10.20.30.0/24 comes from the alerts of the public demo, so do not score it. An observation on
another internal address comes from a blind scenario. The field `network` in `answer-key.json` names
the scenario. Seven scenarios have no alert. The list `hunts_without_alert` in the same file names
their analytic and their entities, so a hit on one of these entities is correct. An observation on a
host of another blind scenario has no answer, so do not score it.

## Blind alerts

The copy holds 30 alerts to judge, among about 900 alerts with `--no-recorded`. They come from the evaluation scenarios.
Each one has a neutral rule name, new addresses, a new id and no synthetic marker.

`questions.json` in the data folder lists the 30 alerts: the alert id, the rule, the source and the
destination. It holds no answer. Give a copy of this file to each analyst seat.

Tell each seat to set the time range of the Alerts page to 7d. The page opens at the last 24 hours,
and that range does not show all 30 alerts.

Start the copy with `--no-recorded`. The public demo shows the verdicts of the recorded alerts, and
they are not a part of the test.

The answers are in `answer-key.json`. The file is outside the data folder:

```text
${XDG_STATE_HOME:-~/.local/state}/soc-ai-testbed/key.XXXXXX/answer-key.json
```

The start prints the exact path. The folder has mode 0700 and the file has mode 0600. Only the
operator who scores the test reads it. Score only the entries with the role `judge`. The other
entries are context.

Do not give a blind analyst seat any of these items:

- The key folder or a path in it.
- The output of the start command, because it states the paths of the keys.
- The data folder.
- A checkout of this repository, because the scenario files hold the answers. The repository on
  GitHub holds the same files.
- This page, because it names the recorded alerts and the types of departure.
- The ports of the fake grid and the scripted model. The seat gets the console or the API only.
  A link "Open case" shows the port of the fake grid. Tell the seat to open no other address there.

File modes do not stop a test agent with the same Unix user. Before a blind test, do one of these
steps:

- Start the test agents as another Unix user.
- Move the key folder off this machine.

### Score of a blind test

Do not use the plain percentage of right answers. The key has 23 true positives and 7 false
positives, so a seat that always answers "true positive" is right on 77 percent. Two simple rules
on one field of the records get 25 and 26 of 30.

Use these two results:

1. Count the pairs. The list `pairs` in the key holds seven pairs of a false positive and a similar
   true positive. A pair is right only when both answers are right.
2. Give the share of right answers for the true positives and for the false positives. Their mean is
   the balanced accuracy.

| Answer | Of 30 | Right pairs of 7 | Balanced accuracy |
|---|---|---|---|
| Always "true positive" | 23 | 0 | 0.50 |
| Rule on the category of the alert | 25 | 2 | 0.69 |
| Rule on the count of TLS records | 26 | 4 | 0.81 |

A seat that judges the evidence must get more than four right pairs. Seven pairs are few, so compare
the results of more than one seat. An answer "needs more info" is not a right answer.

The scripted model gives each blind alert the same answer in the normal mode. A blind test therefore
measures the analyst seat and the console. It does not measure the model.

## Copy test report

The item "Copy test report" is in the Help menu, at the top right of each page of the console. It is
a normal part of the product, so it is also in an install and in the demo.

It copies one fact on each line:

- The version and the commit.
- The page as a pattern, and the names of the query keys.
- The id of the investigation, the hunt, the lead or the campaign, when the page shows one.
- The browser, the size of the window and the role of the account.
- The names of the changed settings, with no values.
- The last error of the browser tab, and the time in UTC.

It copies no alert content, no address, no host name and no user name. When the browser refuses the
clipboard, a box shows the text. Ask each tester to put this text at the top of each defect report.

On the testbed, the report always names some changed settings, because the start command sets them.
`GET /api/v1/about/changed-settings` gives the same names.

## Known gaps

- **Group comparison with the blind alerts.** In a copy with history and blind alerts, soc-ai writes
  a group observation in some copies only. The hosts of the blind alerts can raise the count of
  unusual hosts above the limit of 10, and soc-ai then holds the result. The last line of
  `logs/warm-profiles.log` gives the state, `measured` or `held`. To get the result in each copy, add
  `--no-blind`.
- **Text of the start.** `Group model on` means that the package is installed. It does not mean that
  a group observation exists. Read `logs/warm-profiles.log` for the state of the network model.
- **Baselines of the blind hosts.** The blind hosts have little history. Some of them get an
  observation for work outside their hours, and no key lists these observations.
- **Age of the copy.** The grid adds no new records. After some hours, the network looks silent.
  Start a new copy for each day of testing.
- **Hunts with no press.** Some minutes after the start, soc-ai starts hunts by itself on new leads
  and on catalog hits. The scripted model gives each hunt a fixed answer, which judges nothing.
- **Logs after `--reuse`.** A start with `--reuse` writes the log of each process again from empty.
  Copy the folder `logs/` first when a defect report needs it.
- **Skipped cluster.** With `remote-skipped`, the alert list shows no notice of the missing alerts.
  Only the header status shows it.
- **Volume of the blind scenarios.** The false positives have more TLS records around them than most
  true positives. A seat that counts records can use this. See
  [Score of a blind test](#score-of-a-blind-test).
- **Networks of the blind scenarios.** Each blind scenario has its own network, so a seat can see
  which alerts belong to the test. The network does not tell the answer.
- **Real grid behavior.** The fake grid answers the queries that soc-ai sends. It does not model the
  cost of a search, the permissions of an account or a version change of Security Onion.

## Build under test

This guide describes release 1.6.3. The item "Copy test report" gives the version and the commit of
the copy. Use that commit in a report.

The table lists each change of a setting, a default, and a migration since release 1.6.1. No other
setting has a new default, and no setting is gone.

| Type | Name | Before | Now |
|---|---|---|---|
| Setting | `SOC_AI_DEMO_PEER_CHECK` | None | New, `true`. The public demo logs the first 5 different pairs of socket peer and `X-Forwarded-For` after each start. Only the demo reads it. |
| Setting | `SOC_AI_DEMO_COPIES` | None | New in 1.6.3, `0`. The number of private copies of the public demo. Only the demo uses it. |
| Setting | `SOC_AI_DEMO_PUBLIC_ORIGIN` | None | New in 1.6.3, empty. The address of the public demo in the browser. Only the demo uses it. |
| Setting | `CHAT_ACTIONS_ENABLED` | None | New, `true`. The chat can propose a change on a card, and a person presses the card. With `false`, the chat shows no card. |
| Setting | `LITELLM_BASE_URL` | soc-ai used the value as written | soc-ai drops one trailing `/v1` from the value, because it adds `/v1` to each call. |
| Setting | `INVESTIGATION_REAPER_MINUTES` | `30` | `30`. When `INVESTIGATION_RUN_TIMEOUT_S` is longer, soc-ai waits for that limit plus 5 minutes before it marks an investigation as failed. |
| Default | `LITELLM_BASE_URL` in `.env.example` and `setup.conf.example` | `http://localhost:4000` | `http://your-litellm-gateway:4000`, a placeholder. |
| Default | The gateway question of `setup.sh` | `http://localhost:4000` | No default. In the container, localhost is the container itself. |
| Default | `SOC_AI_DATA_DIR` in `.env.example` | `data` | A comment. The Docker image sets `/var/lib/soc-ai/data`. |
| Default | `EVENTS_INDEX_PATTERN` in `setup.conf.example` | `logs-*` | Empty. `setup.sh` detects the value. |
| Default | `LLM_ROUTE=2` in `setup.conf` | The cloud route of `setup.sh` | `setup.sh` refuses it, because it offers no cloud route. |
| Migration | 0078 and 0079 | None | Give each repeated event sequence of an investigation or a hunt a new value. No event is lost. |
| Migration | 0080 | None | Adds the archive columns, the author of a chat message, and three tables for the bulk actions and the chat actions. |
| Migration | 0081 | None | Adds the column `press_ended_at` to the table `alert_escalations`. It holds the time at which an Escalate press ended with no case id. |
| Migration | 0082 | None | Adds the columns `no_answer_title` and `no_answer_case_id` to the same table. They name the case of an Escalate that got no answer. |

A store of release 1.6.1 is at 0077, so its first start runs the migrations 0078 to 0082. soc-ai has
no schema downgrade for an install, so a rollback needs a backup of the store. A testbed copy starts
with a new store, so it needs no backup.

### Changes with no switch

These five changes have no setting:

- soc-ai holds an unattended acknowledge on a hit in a threat feed, and on a failed lookup.
- Two Escalate presses on one alert open one case.
- soc-ai loads a threat feed again after a change of its file or its setting.
- The time range of an acknowledge covers the hour when the clocks go back.
- A first-visit card replaces the automatic tours.

The [1.6.2 release note](../../docs/releases/1.6.2.md) and the
[1.6.3 release note](../../docs/releases/1.6.3.md) describe the other changes.
