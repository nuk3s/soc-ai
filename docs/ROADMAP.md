# Roadmap

soc-ai is developed in public, and the project releases often. This page says what
shipped, what the operator can turn on today, and what comes next.

![The soc-ai roadmap. Releases 1.0 to 1.6 shipped, and 1.6 is the current release. 1.7 measures the lead thresholds and runs the hunting layer on a production deployment.](img/roadmap.svg)

## Release history

**Release 1.0 shipped the core function in June 2026.** An agent reads an
alert on a Security Onion grid. The agent calls tools to investigate the alert.
The agent writes a verdict and attaches the evidence.

Each verdict needs evidence, and the model has read-only tools.
With a local model and each egress setting at its default, no alert data leaves the
network. The console shipped in release 1.0, and the console
runs all the time.

**The 1.0.x releases added tools for daily work.** The Hunt Console took a
plain-English objective and hunted across the whole network. Backtests replayed the agent
against alerts that the analyst had already dispositioned. The analyst could measure
trust in the agent first and then rely on the agent. Runbooks gave the agent the
procedures of the SOC team to cite. Grid discovery let the agent learn what data the
deployment holds.

**Release 1.1 was the measurement release.** The release added a nightly quality
eval with a trend line and a regression alarm. The release added redaction previews
that the operator can inspect span by span. The release added a runbooks workspace.
If the agent gets worse, a chart shows the drop.

**Release 1.2 came from a full analyst shift on a live deployment.** The shift
recorded 14 findings, and the release fixed all 14. The release added
notifications, entity search, a maintenance panel, pipeline-error visibility with a one-click dismiss, group
acknowledge, and a deep re-run. The console can also schedule the quality eval.

**Release 1.2.6 rebuilt the Config page as a master-detail screen.** A section
nav now drives a single-section pane. The old page was a scroll about 36 screens
long.
Settings search works on the page and in the command palette. An Apply bar names
each staged change. The identifier lists support paging, filters and bulk
edit. An About page shows the running version, with an opt-in GitHub update check that sends
nothing by default.

**Release 1.2.7 adapted the pipeline to any model behind the gateway.** The
release added a fitness battery and a standalone probe. With these tools, the
operator can judge a candidate backend before production depends on the backend.
The pipeline also records exactly why a model failed. The pipeline recovers
automatically from the most common failure. Hunts gained a telemetry-first
scope. A generic sweep now hunts the telemetry for beacons, first-seen
destinations and odd cadences. The reason is that triage already owns the alert
queue.

The next patch fixed four problems that an operator meets. A paused scheduled
hunt now says that the hunt is paused. Before, the hunt showed a switched-on pill
that never fired. Triage now retries a transient grid error. Before, triage
dropped the investigation. The nightly regression alarm no longer pages on one
flipped verdict at a small sample size.
The config console groups the switch for each integration with the key that the
integration needs.

A later patch refreshed the alert workspace. The patch added design-token theming
and a filter bar that becomes bulk actions without shifting the table below the
bar. The patch also added toast notifications with a one-click clear, and freshness markers for a
stalled poll.
The patch also included fixes from a code review and from in-house use.

**Release 1.2.8 was the degraded-grid release.** The release set what soc-ai says
when Security Onion is down, saturated or stalled, or reads only some of the
shards. A partial read now raises an error. Before, a partial read passed for a
whole read. A sweep that could not read the backlog now shows as degraded.
Before, such a sweep showed as empty. Every screen that an analyst depends on
shows only the numbers that the screen obtained. The health pill in the topbar and the audit chain
follow the same rule. soc-ai treats a false all-clear as worse than any visible
error.

**Release 1.2.9 was the first-run release.** The release covered the first 30
minutes after an install. The installer asked how the operator reaches a model. A
local endpoint was the primary route. A cloud key got redacted egress by default
and a printed disclosure. The installer now offers no cloud route. The
[safety model](SAFETY_MODEL.md#egress-redaction-for-a-cloud-model) states why.

The doctor checks for the setup faults that used to take an afternoon to find.
The faults are the audit write grant, a narrowed index pattern, and DNS and TLS inside the container. The
doctor names the fix on every failing line. The console opens as an analyst tool. The config
page shows 10 day-1 decisions, and each section hides the rest behind a reveal.
An Operate hub holds the tools that measure trust. A setup-health card says
what is broken.

**Release 1.3 made soc-ai a hunting tool.** An analyst can promote a finding from
a hunt to a full investigation on the finding's own evidence. "This looks odd"
then reaches a verdict with no retyping. Four behavioral analytics sweep the network traffic
directly: beaconing cadence, DNS entropy, DCE-RPC operation histograms, and
first-seen external destinations. soc-ai can also draft a confirmed true
positive into a Sigma rule and export the rule. The operator reviews and deploys
the rule. soc-ai writes nothing to the detection store.

**Release 1.3.2 was an adversarial security audit of the project's own work.** The
audit planted 18 attacks against the redaction boundary, the citation grounding
and the route guards. Every finding is fixed or refuted on the record. 2 of the
defects that the audit found were in earlier fixes.

**Release 1.4 was the trust release.** The subject of the release is whether an
analyst can check the judgement of soc-ai independently.

The evaluation could plant an attack and score the verdict on one alert. The
evaluation could not score the main work of the product. That work is a
plain-English hunt across the network that produces a finding, promotes the
finding, and reaches a verdict.
The evaluation now scores that full path. If the path fails, the evaluation
names the failed step. Either the hunt found nothing, the finding cited no usable
evidence, or the investigation reached the wrong verdict.

A verdict must now rest on evidence that soc-ai retrieved. The old checks
confirmed that the run had gathered evidence. The old checks did not confirm that
the evidence supported the conclusion. One successful lookup was therefore enough to
let a confidently wrong true positive stand. One such verdict came from text
planted in the network traffic under analysis.

The Oracle second opinion can now check the Oracle's own claims with read-only
tools. The Oracle used to reason from whatever the local investigation wrote down.
That work showed that the outbound privacy gate was a blocklist. The gate blocked
the field names that the developers had thought of, and a bare internal hostname
has no shape that a filter can catch.
The gate is now an allowlist. soc-ai masks any value from a field that the
sanitizer does not recognise. The mask applies before the model can see the
value. No value from an unknown field can therefore cross the boundary.

Release 1.4 holds one more change. The evaluation can run each scenario several
times and report a confidence interval. A test-retest on code that provably could not affect the
outcome moved a headline recall number by 0.235. The test-retest also flipped 6
of 25 scenarios between pass and fail. A single batch cannot tell an improvement
from chance. The evaluation no longer claims that a single batch can.

**In release 1.5, soc-ai started to hunt automatically.**

In every earlier release, soc-ai waited for a person. One measurement shows the
reason for the change. On 2026-09-04, the grid that soc-ai is developed against
held about 3.4 million documents from the sensors. Of those, 3,940
carried an alert tag. That is about a tenth of one percent, from 2 datasets out
of about 70.

The grid holds about 19 million more documents that arrived as imports. Most of
those documents came from one Windows event-log import. The 3.4 million count
leaves the imports out. No sensor saw those documents.

An analyst who works the alert queue sees only that tenth of one percent. A hunt
that starts from the alert queue has the same limit. A full credential-abuse chain against a real domain
controller produced nothing that anyone could have seen at the time. The rule for
that chain had been enabled for months. A rule engine reads each event on arrival,
and the cursor of the engine had already passed those events. A query has no
cursor, so a query can read past events at any time.

An analytic can now be a document. The document is a YAML spec that compiles to
a single query and runs with no model call. That makes a spec cheap enough to
leave running. soc-ai ships 18 specs. Seven are query specs. These query specs
cover the credential-abuse techniques that leave evidence and raise no alert, and
the interactions with a decoy host. Nine specs test a host against the profile of
the host or the peer group of the host. Two specs are learned detectors.

The spec path has three properties. A finding from that path cannot be invented.
No generative step runs on that path. The words come from the spec, and a person
writes and reviews the spec. A condition that soc-ai has already shown the
analyst does not come back. The tenth sweep therefore repeats nothing that an
earlier sweep showed. soc-ai can also tell "nothing happened" from "the sweep
could not see". Every spec declares the telemetry that the spec depends on. An
absent data source therefore shows as a coverage gap in the findings. A sweep
with a coverage gap does not report an all-clear.

The analyst can watch a spec before the spec is trusted. A shadow mode reports
what every spec would have reported, and the shadow mode records nothing. The
shadow mode also spends none of the once-only budget. After a week in shadow
mode, each detection still fires on the day that the spec is switched on.

soc-ai also reports on the sweeps. Every sweep leaves a record, and a clean sweep
leaves one too. The Operate hub shows the last sweep and the last firing of each
spec. The hub also shows whether the spec is blind, errored or overdue. The panel
shows "switched on" and "running" as separate facts.

Two weeks of use followed. One deployment ran against the deployment's own grid,
and the attack range ran against the range's exploit chain. Both exercised every
read and write the way an analyst does. Two of the fixes from that use changed
the numbers that the analyst sees.

Every prevalence, novelty and baseline figure used to count everything on disk.
On the development grid most of that was imported packet captures. Those figures
now count the grid's own sensors only, and the figures say so. The catalog rules
now also apply in triage. A detection that the catalog says has no benign
population cannot be closed benign on how often the detection fires. Two such
detections are directory
replication by a non-machine account, and an account without Kerberos
pre-authentication.

A spec can also name alternative telemetry that satisfies one requirement. A spec can report that a data source is present only as
imported history.

**Release 1.5 then joined the parts into one pipeline.** The word hunt had done
three jobs. The word now
names one thing, and four other nouns name the rest. An analytic is one
written detection. A hit is one match of one analytic on one entity. A lead is
the observations on one entity that are worth one decision. A hunt is one run
against one objective. An investigation is one run of the model that ends in a
verdict.

Every source writes into one observations table: a profile departure, a catalog
hit, a triaged alert and a promoted hunt finding. Each observation carries a
weight, and the weight decays with a 48 h half-life. A lead forms at a live
weight of 0.85 across two or more types. A finding with no benign baseline forms
a lead alone, and so does one type that repeats. The lead is the one join in the system.

A new analytic runs in shadow before the analytic counts. The hits of the analytic
show the evidence: the matched documents, the baseline, a 30-day dry run and the
overlap with a live analytic. The analyst approves the analytic from the
analytic's own hit card. Nothing in shadow starts a hunt.

A lead starts a dedicated hunt. A loop picks up each open lead within 60 s and runs
the hunt that the Hunt button runs. The hunt reads the lead's own documents
before the hunt queries the grid. The hunt then investigates the hunt's findings. The subject
of each investigation is the hunt. The subject holds the objective, every finding,
and every document those findings cite, up to 40.

A lead also names the open leads that relate to the lead over the last 7 days. A
related lead shares an analytic, an alert rule, an external network or an ATT&CK
technique. A coordinated attack across several machines is then visible from any
one of those machines.

The Hunts page holds that pipeline in order. The Needs you strip at the top
counts the two things that wait on an analyst. The two things are the unread
shadow hits and the leads that need a decision. Everything else runs without the
analyst.

**Release 1.5 also measured the verdicts of soc-ai.** A turn audit read 41 stored
investigations. The correct verdict was reachable at 2 s and stated at 17 s. The
58 s after that first statement were 79% of the wall time, and no turn in that
span changed a verdict. An accuracy test then ran eleven attack-range alerts with a
known answer. Each alert ran three times, and the two hardest ran twice, so each
arm made 31 runs. The verdict report now comes from the investigation
loop, and that path went from 29 of 31 correct to 31 of 31. The first-pass
synthesis call runs only when the call can close the alert. That removes
about 18 s and 8,000 tokens from each affected run.

**Security Onion 3.3 needed a new login.** Security Onion 3.3 stopped accepting
a Kratos API-flow session token. Every write then failed with HTTP 401, and reads
kept working. soc-ai now logs in the way the Security Onion web interface does,
with the browser flow and a session cookie. The `so_login_flow` setting takes
`auto`, `browser` or `api`, and `auto` picks the flow that the grid accepts.

**Release 1.6 is the current release. soc-ai shows the operator each grid gap.**
The sensor of the attack range was down from 2026-10-15 to 2026-10-19. Before
release 1.6, a baseline learned that outage as a count of zero. The Alerts page
said that the grid was quiet.

soc-ai now keeps a ledger of grid gaps. A gap opens when the grid does not
answer for 3 minutes. A gap also opens when most hosts of a plane send no
documents in the same hours. The sweeps do not score the hours of a gap. The
home page, Alerts, Hunts and host pages show each gap in the window of the page. The
operator can mark the hits of a gap benign with one confirm.

Release 1.6 also reduces the steps of daily work. The operator acts on waiting
actions from the Investigations list. One press dismisses, reopens or hunts many
leads. One action rule decides whether a write to Security Onion can run, and
each refusal states the reason for the refusal. An Alerts group names the other
groups on the same network flow.

**Release 1.6.1 ships the campaign object.** A campaign joins the investigations
of one activity by proven links, and the analyst decides once on the campaign. A
lead whose investigations one campaign holds waits on that campaign. Release
1.6.1 also gives the console one design system. A decision leaves a receipt with
an undo in its row, and a list returns to its place after Back.

**Release 1.6.2 does more with one press.** The bulk bar takes many records at
once, and a chat can propose a change as a card. The operator makes the change
with one press. A threat feed hit now holds the automatic acknowledge, and two
Escalate presses on one alert open one case.

**Release 1.6.3 gives the public demo private copies.** A visitor of the demo can
investigate an alert and act on it. The actions change only the copy of that
visitor. A script takes the place of the model. The copies are off by default.

## Options that ship off

Many parts of soc-ai ship off. Each part is built and tested, and each part is
off by default. The operator decides what runs on the network. The list today
holds semantic runbook search and reranking, chat memory, and the Oracle second
opinion with the tool loop of the Oracle. The list holds scheduled auto-triage,
recurring hunts, catalog sweeps and scheduled identifier discovery. The list also
holds outbound notifications, PCAP fetch and decode, Sigma rule drafting, web
search and online enrichment.

Turn an option on when the network is ready for that option. Semantic runbook
search and reranking need an embeddings model on the gateway. Each option is a
config toggle, and the admin page hot-applies most of the toggles.

## Release 1.7

Release 1.7 holds four items. Each item comes from a limit that the 1.5 work
recorded.

- **An API key login for Security Onion:** Security Onion 3.3 takes a browser
  session cookie or an API key. soc-ai uses the cookie. An API key needs no
  password on disk, and a login throttle does not affect an API key. An API key
  is therefore the better credential for an unattended service.
- **A separate group key for a hunt-subject investigation:** the record still
  stores the first cited document as `alert_es_id`. soc-ai keeps the run out of
  that alert's group on every surface. A separate key removes that special
  case.
- **Threshold validation from the quality report:** soc-ai has not yet tested
  the lead threshold of 0.85, the single-type threshold of 1.5 or the hub limit
  of 8 against a miss. The lead quality report exists to measure those
  thresholds. A threshold moves only on a week of data.
- **A production trial of the hunting layer:** the layer was built and tested
  against an attack range over six rounds. The layer has not run on a production
  deployment for a week.

**After release 1.7: hunts that start automatically.** A hunt must start when a
cluster of activity moves from reconnaissance towards command-and-control. The
next visit to the console is too late. The baselines also need seasonality
beyond the hour of the week. soc-ai must raise an alarm when an analytic
that used to fire stops.

**Further out:**

- multi-tenant deployments with role-based access for MSSPs and multi-team SOCs
- deployment of a drafted detection into Security Onion, if a supported path
  arrives
- specialty copilots on the same audited core, for detection engineering and for
  incident-response playbooks

The plan changes when the evidence gives a reason. This page tracks the current
state. The
[1.5.0 release notes](releases/1.5.0.md) hold the measured numbers and the
upgrade steps. The [1.5.1 release notes](releases/1.5.1.md) list the review
fixes made after 1.5.0. The [1.5.2 release notes](releases/1.5.2.md) describe the two TLS
paths. The [1.5.3 release notes](releases/1.5.3.md) describe the detection ladder. The
[1.6.0 release notes](releases/1.6.0.md) describe the grid gaps and the operator workflow. The
[1.6.1 release notes](releases/1.6.1.md) describe the console design system and the fixes. The
[1.6.2 release notes](releases/1.6.2.md) describe the bulk actions and the chat actions. The
[1.6.3 release notes](releases/1.6.3.md) describe the demo with private copies. The
[hunting guide](HUNTING.md) covers the pipeline. The
[changelog](project/changelog.md) holds the full version-by-version record.
