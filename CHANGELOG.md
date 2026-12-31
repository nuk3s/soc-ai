# Changelog

For a short account of each release, read the release pages in
[docs/releases/](docs/releases/). This file lists each change of the Unreleased work and of
the last 3 releases.

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and the project aims to follow
[Semantic Versioning](https://semver.org/) from 1.0 onward.

## [Unreleased]

### Added

- **Investigation page.** The event timeline shows one cited record alone when the event lasted some
  time, or when another cited event has no time. Else the line under Cited evidence states it. Each
  entry of the answer names the citations that it answers.
- **Investigation page.** Cited evidence shows each cited record as one line: the time, the source
  type, both ends and what happened. The line opens the record.
- **Investigation page.** The page states that soc-ai did not check the reputation of the addresses
  when no malware feed was loaded. A match on the Tor exit list alone does not remove the line.
  `GET /api/v1/investigations/{id}` gives it as `reputationUnchecked`.
- **Notifications.** The bell shows a write to Security Onion whose result is not known, for 24 hours.
  The row states what to check, and it opens Status. A write that soc-ai sends again gets no row.
- **Status.** Status shows a row for automatic acknowledge and a row for automatic hunts. An analyst
  can read both rows.
- **Status.** The row for automatic hunts shows failed when the last automatic hunt of the past 24
  hours failed.
- **Install and update.** `docs/DOCKER.md` has the section "Install on a host with no internet".
- **Install and update.** The quickstart has the section "Update". It links the steps for each type
  of install.
- **Install and update.** The README links the update steps.
- **Store.** Migration 0083 adds the table `audit_outbox`.
- **Store.** Migration 0084 adds the table `rule_marks`.
- **Needs you.** One line on Needs you names a dependency that is down, or states that the console
  could not read the system state. "Open Status" opens Status.
- **Needs you.** The alert groups row of Needs you states how many investigations failed.
- **Needs you.** Needs you shows three or more investigations with the same result in one line. The
  line states the count and the rules.
- **Needs you.** `GET /api/v1/by-itself` lists the work that soc-ai did with no person in a time
  range. It counts investigations, acknowledged alerts, campaigns, hunts, and leads.
  The link of each type opens the page that lists the work.
- **Needs you.** Each row of `GET /api/v1/by-itself` states in `archived` how many of its items are in
  the archive. The list `unknown` names each type of work that the counts leave out.
- **Copy test report.** The report names a failed request for the work that soc-ai did by itself. It
  called that route unknown.
- **Needs you.** A line at the top of Needs you states the alert groups of the range, their events, and
  their verdicts. Each number opens Alerts with the filter that gives the number.
- **Needs you.** The same line states what soc-ai did by itself in the range. A press opens the list
  of that work under the line.
- **Needs you.** The end of that list names each type of work that the list leaves out.
- **Needs you.** A row of that list states how many of its items are in the archive now.
- **Incomplete reads of the grid.** Alerts says when a cluster of the grid did not answer. A line
  names the cluster, and the counts are minimums.
- **Incomplete reads of the grid.** The verdict card states the reads of the grid that failed and
  each cluster that did not answer.
- **Incomplete reads of the grid.** The hunt page states the reads of the grid that failed and each
  cluster that did not answer.
- **Alerts.** An Alerts row and its event show an escalation that Security Onion did not confirm.
- **Alerts.** An Alerts row with no verdict names its failed investigation and opens it.
- **Alerts.** The confirm and the progress line of Bulk Investigate name the cap of one sweep.
- **Alerts.** `GET /api/v1/alerts?links=true` names the person of the last acknowledge press, of a
  deleted investigation and of each case.
- **Alerts.** Alerts asks before it releases or takes the alert group of a colleague. The question
  names the owner and the time. "Assign to me" of a selection states how many alert groups belong to
  a colleague and asks one time.
- **Alerts.** Each event of an open alert group names the person who set its verdict, with the time.
  It read "analyst".
- **Alerts.** "Review" and "Done" change nothing when another person took the alert group in the
  meantime. Alerts then asks, and the question names that person and the time.
- **Alerts.** The drawer names each person who acted on the alert group, with the time: the owner, the
  person who set a verdict, the last acknowledge, and each case. The lines also show when a filter
  hides the row of the alert group. When the list does not hold the alert group, the drawer says so.
- **Alerts.** The drawer states the verdict of a person one time, in the report.
- **Investigation page.** The line about a verdict that a person set on another investigation states
  the time.
- **Alerts.** `GET /api/v1/alerts` gives the reason of each row in one whole sentence, in
  `reasonShort` and `reasonShortLabel`.
- **Alerts.** `GET /api/v1/alerts` and `GET /api/v1/alerts/events` give a time beside each name: the
  owner, the acknowledge, the verdict of a person and the case.
- **Alerts.** The drawer of an alert group with no investigation shows the events of the group,
  with the port and the acknowledged state.
- **Alerts.** That drawer has an Acknowledge button with its count. The key a does the same.
- **Alerts.** An Alerts row names who made the last acknowledge press in soc-ai, who opened the
  case and who deleted the investigation.
- **Alerts.** A row of Alerts states how many citations of the verdict are not in the evidence.
- **Alerts.** A row of Alerts has a chip that links to the open lead that holds the alert.
- **Closed site and feeds.** The `blocklists` row of the doctor states the number of entries that
  soc-ai cannot use, for each feed file.
- **Closed site and feeds.** The doctor has the row `time zone`. It is a warning when `SO_TIMEZONE`
  is not a known name.
- **Closed site and feeds.** `docs/BLOCKLISTS.md` gives the steps to copy the feeds to a host with
  no internet access, and the format of `internal_seed.yaml`.
- **Closed site and feeds.** The page of an external address or a domain names the loaded feed that
  lists it now, and states the age of a stale feed file.
- **Bulk bar.** The line of a bulk Dismiss states how many of the investigations are true
  positives.
- **Bulk bar.** The fold of the bulk presses lists the alerts of each rule of an Acknowledge.
- **Writes of an investigation.** The Acknowledge button of the card "No automatic action" states
  how many alerts one press writes. When the count changed, the press writes nothing and the button
  states the new count.
- **Writes of an investigation.** `GET /api/v1/alerts/ack-group/scope` gives the count of a group
  acknowledge. `POST /api/v1/alerts/ack-group` takes the optional field `expected` and sends the
  new field `recorded`.
- **Records of who decided.** The changes of a campaign name each person who set a verdict or
  executed an action on its investigations. They name a person for an acknowledge only when that
  press wrote the alert.
- **Records of who decided.** The lines under a verdict that an analyst set name each person who
  acknowledged the alert, opened a case or added a comment before it.
- **Records of who decided.** An investigation of a campaign with a decision names the person who
  decided. The action card, the answer of Escalate and the note of a closed lead state the name.
- **Audit trail.** The safety page says where to read the audit records and which values stay in
  them.
- **Cases.** The confirm of an escalate names the case of another alert of the same rule on the
  same machines.
- **Cases.** A later escalate of the group adds alerts to the case of the same pair while that case
  is open. When soc-ai cannot read the state of that case, it opens no new case and says so.
- **Cases.** When Security Onion did not confirm the case of an earlier escalate, a new alert of
  the same pair waits. The answer gives the title of the case to look for and the time of the next
  press.
- **Cases.** When only the title of an open case matches an earlier escalate, soc-ai attaches no
  alert to that case and opens no new case. The answer names the case and asks the analyst to check
  its machines.
- **Cases.** The confirm of an escalate card counts the other open alerts of the rule on the same
  machines. The press attaches them to the case. When the count changed, the press attaches none of
  them and says so.
- **Cases.** The confirm of an escalate card states an earlier escalate on the same machines that
  Security Onion did not confirm. It gives the case or the title to look for.
- **Menu and help.** The header of Needs you, Hunts and Campaigns has the button "What the words
  mean". It opens the glossary.
- **Menu and help.** The glossary defines 15 more terms, such as Dismiss, Escalate, Blind, Waits
  and Impact unknown.
- **Checks of a verdict.** The investigation timeline lists each machine name that soc-ai
  corrected.
- **Checks of a verdict.** On a false positive, Cited evidence labels the fields whose text the
  sender of the traffic sets.
- **Rule decisions.** The page of a rule warns when a true positive of another rule stands on one
  of its internal machines.
- **Alerts.** The volume chart states the count of its highest bar.
- **Alerts.** A row names the person who set its triage state, when that person is not the owner.
- **Alerts.** A waiting acknowledge of one alert states the alerts that soc-ai leaves open.
- **Investigations.** The text of a case comment shows before the press, also on the row of a
  waiting comment. The receipt keeps the text. soc-ai removes credentials from the text before the
  write.
- **Investigations.** A row of the Investigations list states, under the confidence, how many
  citations of the verdict are not in the evidence.
- **Investigations.** A failed investigation shows the alert details on its page and in the
  drawer.
- **Investigations.** A cut list of the Host context states how many alert types it shows and how
  many there are.
- **Investigations.** The override dialog names each case that the investigation has on record,
  and says that the override does not change the case. This includes a case that the Alerts page
  opened.
- **Hunts.** The hunt page names the person who set the verdict of a finding, with the time.
- **Hunts.** The hunt map shows each address that the title of a finding names, and the header
  counts these addresses.
- **Hunts.** After an approval or a rejection of an analytic, one line states the result, and the
  focus moves to the line. The line leaves the page when the status changes again.
- **Leads.** The row of a hunted lead names one observation that the hunt read.
- **Leads.** The lead timeline names the analytic of an observation by its title.
- **Campaigns.** A campaign with a case states the verdicts that a person set after the case
  opened on the alerts of the case.
- **Campaigns.** The changes of a campaign state the reason of an include and of an exclude.
- **Campaigns.** An included investigation has an Undo under "Verdicts that differ".
- **Campaigns.** The Alerts table states how many rules have a verdict from an investigation that
  is in no list on the page.
- **Status.** An analyst reads on Status if continuous Auto-Investigate and the dossier sweep are
  on, and how often they start. An analyst saw both rows as unknown.
- **Settings.** The unsaved edits stay when you open another page and come back. They stay in the
  browser tab, for the same user only. soc-ai never keeps a value of Connections there.
- **Bell.** The bell marks a failed investigation that is after the first 200 notifications.
- **Store.** Migration 0085 adds a column for the person who set the triage state of an alert
  group.
- **API.** `GET /needs-you` has the field `alert_incomplete`. The field is true when the grid left
  a part out of the alert count.
- **API.** `GET /api/v1/hunts/observations` sends `event_start` and `event_end` for each
  observation. Both are null when the observation has no event time.
- **API.** `GET /api/v1/entity/{value}` gives `newestObservation` and `newestLead` in `summary`.
- **Test bench.** `scripts/testbed/start.sh start --seed N` gives two copies the same alerts,
  history, departures and blind alerts.
- **Test bench.** `start.sh start --colleague` adds a changed verdict, an owner mark, a closed
  campaign and an opened case of a second analyst.
- **Test bench.** `start.sh start --varied-answers` gives each alert with no recording its own
  scripted answer. The hunts end with a finding, with nothing found or with no answer. A later
  start with `--reuse` keeps the answers.
- **Test bench.** `start.sh start --night HOURS` adds alerts for 1 to 24 hours and switches on the
  automatic work of the copy. `--night-rate N` sets the number of alerts in each hour.
- **Test bench.** `start.sh status` shows the mode of the scripted model and the type of its
  answers.
- **Alerts.** A row shows the campaign of the investigation whose verdict it shows. The question
  before an escalate names that campaign.
- **Alerts.** The row states when a person deleted the investigation.
- **Alerts.** A row has the mark "Opening cases" while an escalate is in progress.
- **Campaigns.** The campaign page states the note of the person who opened a campaign again. After
  a revoke, it states the person and the reason. Changes and Needs you state the same.
- **Campaigns.** Changes has a row when the stage of a campaign goes down. The row starts no hunt,
  no bell line and no case comment.
- **Campaigns.** The row of an authorization in Changes states the label and the expiry.
- **API.** `GET /leads` and `GET /hunts/leads/{id}` send `true_positive_alerts`.
- **API.** Each related lead of `GET /hunts/leads/{id}` sends the facts of its pill.
- **Hosts.** Below 480 px, a list of the peers stands under the peer map.
- **API.** `GET /needs-you/items` sends `alerts`: the alert groups, the alert events and the
  verdicts of the range of the page, for the counts line.
- **API.** Each row of `GET /needs-you/items` sends `reasonShort`, one whole sentence.
- **API.** A row of `GET /needs-you/items` sends the severity `info` for an Info item. It sent no
  severity.
- **API.** An investigation row of `GET /needs-you/items` names the owner of its alert group and
  the last person who changed the verdict.
- **API.** The field `ownerSince` of such a row keeps its time after a change of the triage state.
- **API.** Each machine of `GET /needs-you/items` sends `machineKey`, the key of its host page.

### Changed

- **Alerts.** Each row states one short reason. It starts with "Why:", or with "Open:" for an open
  question. The open row states the whole reason.
- **Alerts.** The key a, the drawer and the bulk bar also ask before an acknowledge when a person set
  true positive and another investigation gives another verdict.
- **Alerts.** The density, the sort and Save view are in one menu, "View".
- **Alerts.** The detector and the sensor moved from the closed row to the open row. The detector
  stays on a closed row when two types of detection have the same rule name.
- **Alerts.** The note of a verdict on another investigation names the person. It read "analyst".
- **Investigation page.** The panels "Investigation" and "Alert details" are closed at the load. The
  investigation timeline is closed too after the investigation ended. A fold that the analyst
  opened stays open for the visit.
- **Investigation page.** The receipt of a verdict that a person applied in chat states the name, the
  time and the verdict before it.
- **Campaigns.** The investigation page and the lead page name the person who decided on the campaign,
  with the time.
- **Alerts.** A take or a release of an alert group no longer changes the mark of another person by
  accident. `POST /api/v1/alerts/assign` takes the field `expected_owner`. When another person owns
  the group, the answer is 409 `owner_differs` with the name and the time, and nothing changes.
- **Alerts.** A take from an old page gets the same refusal when the caller owns the group already.
  The page showed another owner, and the take set the triage state back.
- **Chat.** The card that takes a rule or clears its owner names the colleague who owns the rule. The
  press confirms that name. When the owner changed after the card, the card says so and changes
  nothing.
- **Campaigns.** The bottom line of a campaign that closed as a false positive names the person who
  closed it. It said "The analyst".
- **Audit trail.** The record of a take or a release holds the earlier owner.
- **Checks of a verdict.** The Checks line says that a verdict passed the citation check only when
  each citation is in the evidence.
- **Checks of a verdict.** A verdict ends in Needs more info when each sentence of its summary
  names a machine that no record holds.
- **Checks of a verdict.** The cited evidence names the citations that are not in the evidence of
  the investigation in a group of their own.
- **Checks of a verdict.** The citation step of the timeline states how many citations are in the
  evidence and how many the check did not find.
- **Checks of a verdict.** The note on citations that are not in the evidence has the size of the
  body text and a warning icon.
- **Checks of a verdict.** The investigation page does not print "High confidence" when a citation
  is not in the evidence.
- **Alerts.** The header of Alerts states one count, the number of alert groups in the list.
  With a view or a filter, it states how many alert groups match. The number of untriaged
  groups, the event total and the counts on the view chips are gone.
- **Alerts.** The link to the page of a rule moved from each Alerts row to the open row. The arrow
  of a row is now a button, so the keyboard can open a row.
- **Alerts.** A group on Alerts shows the highest severity of its alerts in the time range. It showed
  the severity of its newest alert. A group can move in the sort and can leave the filter Low.
- **Alerts.** A second press of the key a on an acknowledged group states that soc-ai already
  acknowledged it.
- **Alerts.** The panel "Volume and outcomes" on Alerts starts folded to its title and a share bar
  of the verdicts. The browser keeps the state of a press. The list starts 132 px higher at 1440 by
  900.
- **Alerts.** The result of Bulk Investigate stays on Alerts until you dismiss it.
- **Alerts.** The Bulk Investigate button of a selection is off while Alerts shows a sweep in
  progress.
- **Alerts.** An Alerts row states the name of its owner. The Owner column with initials is gone.
  "Assign to me" and "Release" are in the open row.
- **Alerts.** On Alerts, an acknowledge of a true positive or of more than 20 groups asks first.
  The focus starts on Cancel.
- **Alerts.** A rule name over 140 characters prints whole on a row of Alerts, one text size
  smaller.
- **Needs you.** With no filter, the bulk bar of Needs you names what it selects, for example
  "Select all 31: 29 threat decisions and 2 rules".
- **Needs you.** The summary of the rules with open false positives stands once, at the head of
  Housekeeping. It stood above the threat decisions and again at the rules.
- **Needs you.** The link of an investigation row on Needs you reads "Decide on the verdict". It
  read "Override verdict", which is a button of the investigation page.
- **Needs you.** The grid gap line on Needs you reads "The alert counts of that time can be
  incomplete."
- **Needs you.** The alert groups row of Needs you names the severity and two rules of its Critical
  and High groups.
- **Needs you.** Needs you, the Untriaged filter, the verdict chart of Alerts and the command
  palette count a group whose investigation ended in a pipeline error as untriaged.
- **Needs you.** The reason chip on Needs you reads "Automatic acknowledge was off". It states a
  fact of the time when the investigation ended.
- **Needs you.** Each investigation row of Needs you shows the rule name in normal text.
- **Needs you.** The row Dismiss of a true positive on Needs you asks for a confirm first.
- **Hunts.** A lead hunt row in the hunt list states an observation that the hunt started on. With 2
  to 11 observations, the row also states their count.
- **Campaigns and hosts.** The stage ladder reads "Not proven" for a stage that no investigation
  proves. It read "Not seen".
- **Campaigns and hosts.** The page of a campaign with one alert shows the attack graph only. The
  fold Investigations starts open there.
- **Campaigns and hosts.** The folds Alerts, Machines and Changes come first on the campaign page.
  Activity beyond the authorization stays above them.
- **API of an investigation.** `GET /api/v1/investigations/{id}` gives an empty `meta.eventAt` for
  an investigation that is not complete and has no stored event time. `kind` is then the stored
  type.
- **Writes with no answer.** A 502 or a 504 to an acknowledge counts as no answer. soc-ai then reads
  the alert again.
- **Writes with no answer.** The pause of automatic acknowledge names both causes. Security Onion
  did not accept an acknowledge or did not answer it.
- **Writes with no answer.** `GET /health` sends the kinds `writes_unconfirmed` and `writes_paused`
  for the Security Onion leg.
- **Status.** On Status, the rows of the Analytics panel are in a closed fold. The line of the fold
  counts the analytics that failed, were blind or scored no host.
- **Status.** The pause of automatic acknowledge is on its own row in Scheduled jobs.
- **Status.** Each text about "blind" states first that soc-ai had no data to measure with.
- **Settings and egress.** Config opens on ten decisions. Automatic acknowledge and the redaction
  for a cloud model are now visible with no press on Advanced.
- **Settings and egress.** The Oracle count of the Egress policy panel counts each review once. The
  number is about half of the earlier number, also for past days.
- **Settings and egress.** `zero_egress` of `GET /api/v1/config/egress-policy` no longer changes
  with the redaction switch. Each destination has the new fields `always_on` and `via_gateway`.
- **Settings and egress.** The doctor line `egress` starts with "each optional egress destination is
  off" or "at least one optional egress destination is on". It no longer starts with "zero egress:".
- **Settings and egress.** The Egress policy panel no longer says "Zero egress." It says "Each
  optional destination is off." It also says that soc-ai cannot see whether the gateway sends data
  to a cloud provider.
- **Install and update.** `./setup.sh --auto` stops before it writes `.env` when `CERT_HOST`,
  `HTTPS_DOMAIN` or `HTTPS_CA` is not valid. An interactive install asks again.
- **Install and update.** After a failed pull, Enter no longer starts a build from source.
  `./setup.sh --auto` still builds.
- **Install and update.** A second `setup.sh` on the proxy path keeps the certificate source of your
  own ACME CA or your own files. It replaced the source with the CA of Caddy.
- **Install and update.** A new `.env` assigns each key of the `setup.sh` block one time. An
  existing `.env` keeps its lines.
- **Install and update.** The nightly backup script keeps the archives of the last two days in the
  data volume. After a backup by hand, remove old archives by hand.
- **Contributor checks.** CONTRIBUTING.md and the pull request template name each check command of
  CI. A test compares them with the workflow.
- **Contributor checks.** The browser tests run in CI as two jobs at the same time. CONTRIBUTING.md
  gives the command for one job.
- **Console.** The first script of the console is about 103 kB smaller. The words of single pages
  now load with those pages.
- **Console.** A fault line or a grid gap line that appears later keeps each row in place, and the
  part of the page above the line moves up by its height.
- **Menu and help.** The menu and the command palette show Settings to an admin only. The public
  demo keeps the entry.
- **Menu and help.** For an analyst, the number on the Operator entry counts dependencies only. An
  admin still sees the setup checks in the number.
- **Menu and help.** Each menu entry with a number is one link. A press on the number opens the
  page of the entry. The number was a second link. On Campaigns, Alerts, Investigations and Hunts it
  opened the Needs you page with a filter.
- **Menu and help.** The hover text of a menu entry states what its number covers.
- **Menu and help.** The Help menu and the command palette say "Open the guide on the docs site".
- **State of the system.** The console reads the health state each 15 seconds during a fault. The
  top bar and Status share one read.
- **Audit trail.** The log line of a failed audit write says that soc-ai keeps the record and
  writes it later.
- **Audit trail.** Audit records from before this release keep their text and the user "unknown". A
  change breaks the hash chain.
- **Investigations.** After a failed read of the grid, a running investigation states its time
  limit and not the usual time.
- **Investigations.** In the investigation drawer, the action stands above the whole summary.
- **Investigations.** The time column of the Investigations list has the name "Event".
- **Incomplete reads of the grid.** A list that the console keeps after a failed read is the "last
  read". It was the "last good read".
- **Closed site and feeds.** An entry in `internal_seed.yaml` that soc-ai cannot use gives a
  warning. Examples are a range, a URL in `domains`, a word in `hashes` and a value under an
  unknown key. Before, a range or a URL counted as an entry and never matched.
- **Bulk bar.** A bulk Dismiss of investigations asks for a reason, in the bulk bar and on the chat
  card. The bar no longer fills that Dismiss button.
- **Bulk bar.** The result message of a bulk press closes after 10 seconds. The pointer or the
  focus on it keeps it open. A message with a failure or with records left stays.
- **Bulk bar.** The line under a bulk Acknowledge of rules states that the count includes the
  alerts that inherit a verdict.
- **Writes of an investigation.** The acknowledge of the card "No automatic action" also covers the
  alert of the investigation when it is older than 24 hours.
- **Writes of an investigation.** When Security Onion already holds the alerts, the button of the
  card "No automatic action" reads "Record as done". The press records the decision and writes
  nothing to Security Onion. With nothing to do, the button is off.
- **Verdict and name of a Zeek notice.** "Acknowledge rule" on the action card of a Zeek notice
  covers the open notices with the same name from the last 7 days. It covered one alert, so one
  press now writes more.
- **Cloud redaction.** Cloud redaction keeps some short machine names readable. The name is a
  program name, a malware name, a field name or a common word, and only a TLS server name or a
  similar field names the machine. Example: `fleet` of `fleet.corp.example`. The full name is still
  replaced.
- **Cloud redaction.** Cloud redaction replaces a program name such as `powershell` in the path
  only, when a web request holds `/home/powershell/`.
- **Records of who decided.** The confirm of a delete names the verdict, the person who set it and
  the Security Onion case that stays.
- **Cases.** The message of a group escalate says that soc-ai found the case of an alert that is
  already on a case.
- **Cases.** A recommended comment names the case of the alert when the investigation holds no
  record of that case.
- **Cases.** The escalate of an alert group opens one Security Onion case for each rule and machine
  pair, with the alerts attached. It opened one case for each alert.
- **Cases.** An escalate on Alerts takes no more alerts than the confirm stated. The answer counts
  the other alerts as left.
- **Cases.** The description of the case of a group escalate names its alerts.
- **Ask soc-ai.** In a chat, a bulk request that names "automatic acknowledge was off" must hold
  that filter.
- **Keyboard and screen reader.** Each button of a list row on Alerts, Investigations, Needs you,
  Hunts, Notifications and Runbooks has the name of its row for a screen reader. This includes the
  undo and the confirm. A name that can repeat also has a time, a host or an age.
- **Keyboard and screen reader.** The fold of the decided rows on Needs you reads "Decided from
  this list".
- **Keyboard and screen reader.** The name of a sort button on Investigations states the direction
  of the sort.
- **Keyboard and screen reader.** The labels of the first block on the page of an investigation, a
  hunt, a lead and a campaign are headings for a screen reader.
- **Alerts.** A row has one name on the page and in the key help: alert group.
- **Alerts.** The verdict column has the title "Verdict". It read "soc-ai verdict", also for the
  verdict of a person. A row names the person who set its verdict, and prints "analyst" for the
  confidence. The events of an open row do the same.
- **Alerts.** Below 720 px, a row is one column. The confidence and the action stay inside the
  card.
- **Alerts.** The counts of the verdicts have the label "Investigated alerts". The time of a
  verdict of soc-ai has the label "verdict". For a verdict of a person, the label is
  "investigated", because the time is the time of the investigation.
- **Alerts.** A later investigation with another verdict shows with an amber mark, above the line
  of the hidden event.
- **Alerts.** The hover of an acknowledged count says why it names no person.
- **Alerts.** The chip and the panel "Same flow" have the name "Same two machines". The chip
  states the number of true positives or false positives between the same two machines at about
  the same time. A chip with no such verdict states the number of the other alert groups.
- **Alerts.** The chart draws Inconclusive in a grey pattern. The earlier gold was almost equal to
  the amber of Needs more info. The chip of the verdict stays.
- **Alerts.** The bulk bar fills no button when the selection holds a true positive or an alert
  group with no verdict. "Escalate to cases" is no longer red in the bar. Before, the first verb
  that applied had the fill.
- **Alerts.** The question before an escalate has the title "Escalate to cases" and states one
  fact on each line. It counts the alert groups with a false positive verdict or no verdict.
  "Details" holds the rest.
- **Alerts.** The question before an acknowledge names the other owners of the alert groups, also
  for one true positive.
- **Alerts.** The key help says that a true positive asks first. Its note is one instruction.
- **Alerts.** The message after an escalate names each case one time.
- **Alerts.** The band names a sweep and the rule of now. It states no count of tool calls.
- **Alerts.** The drawer of a group states the age with "ago" and counts the other sources. Its
  button reads "Open one case for each pair of machines".
- **Alerts.** On a group of another person, the button reads "Release from" and the name of the
  owner.
- **Alerts and Investigations.** On a phone, the lead chip and the campaign chip are 28 px high.
- **Cases.** The card of an escalate names the alerts of the rule on the same machines before the
  press. The confirm states the count. The hint in Needs you names the same alerts.
- **Cases.** Each sentence of an escalate uses the verb "opened" for the case. It said "created". A
  stored receipt keeps its words.
- **Cases.** The confirm and the receipt of an escalate of one alert say that Security Onion also
  marks the alert acknowledged. The write did not change.
- **Cases.** The last button of the escalate question on Alerts is blue, as on each other page.
- **Campaigns and hunts.** The campaign page, the attack graph and the hunt map count events. They
  said documents.
- **Campaigns.** Needs you and the legend of the campaign timeline count alerts, as the Campaigns
  list does. They said alert events.
- **Investigations.** A community id reads "Connection". It read "Flow".
- **Hunts.** The card of a finding that needs more info says "The verdict waits on you". It said "No
  action waits".
- **Leads.** The open leads have the scope "at any age" in the bell and on the host page.
- **Cases.** An escalate also looks for an open case among the cases that soc-ai opened in the
  last 30 days.
- **Investigations.** When a check changes a verdict, the headline is a sentence of soc-ai.
  Before, the headline kept the text of the model, which could state a threat that the verdict
  does not hold. The text of the model shows under "The model wrote". Older investigations with a
  recorded verdict change show it too.
- **Investigations.** When a check changes a verdict, the reason of a recommended action names the
  model as its author.
- **Investigations.** After an analyst verdict, "soc-ai said before the override" shows the text
  of soc-ai and the text of the model.
- **Investigations.** After an analyst sets a verdict, the citations stand under "Evidence that
  soc-ai cited".
- **Investigations.** The control that starts a new investigation has the one name "Investigate
  again". This applies to the page, the drawer, the bulk bar and the chat. "Deep re-run" has the
  name "Investigate again with the read tools".
- **Investigations.** The page names who started an investigation in words, for example "started
  by the automatic sweep". It printed the internal account name.
- **Investigations.** The texts of a verdict change and of the timeline say "investigation" and
  "connection". A live step names soc-ai as the actor, and each tool and the host record have one
  name on the page.
- **Investigations.** The field of the override dialog has the name "Reason".
- **Investigations.** An action that needs the analyst "waits on you" in each text of the console.
- **Investigations.** The chip of a verdict with no tool call reads "No tool call".
- **Investigations.** On a failed investigation with no verdict, the button to set a verdict reads
  "Set a verdict". The Dismiss reads "Dismiss this investigation". After a verdict of an analyst,
  the page shows the verdict, its reason, who set it and its actions.
- **Investigations.** The page and a campaign row say "The scan got answers" or "The target
  answered" when the campaign is below the stage Access.
- **Investigations.** The entity scope of an internal flow reads "internal to internal". It read
  "lateral movement", which soc-ai did not measure.
- **Investigations.** Under 640 pixels, the buttons of an investigation stand below the verdict.
- **Investigations.** The flow strip marks a complete investigation with a tick. The fold of the
  actions that a campaign covers names the campaign.
- **Investigations.** The button of an action card reads "Dismiss this action", and its question
  names a true positive. A card with nothing to write has no button.
- **Investigations.** The card "Acknowledge alert" shows one button when the press writes only the
  alert of the investigation.
- **Investigations.** The card "No automatic action" says "alert group". It said "detection".
- **Investigations.** The side panel names the source hunt by its objective. It printed the
  internal id.
- **Investigations.** The notes of a held acknowledge name the automatic acknowledge and "the
  records of the connection".
- **Investigations.** The refusal of a close or a mark that a colleague made first asks for no put
  back.
- **Investigations and hunts.** The Event timeline counts events. It said "documents". A row
  prints the dataset one time.
- **Needs you.** With housekeeping only, the header names the part and states that no threat
  decision waits. It stated the total only.
- **Needs you.** A waiting row names the time beside the wait: "Event" for an investigation and
  "Newest event" for a rule. The time had no label.
- **Needs you.** The links "How this flows" and "What the words mean" stand in the title row.
- **Needs you.** The evidence states the known results of a tool in words, for example "No
  baseline in the window".
- **Needs you.** A campaign row states an older alert count with the words "counted at" and the
  time.
- **Needs you.** A decided investigation keeps its verdict in a neutral tone. A decided row showed
  no verdict before.
- **Needs you.** "Decide on the verdict" has the frame of a button. "Close with no verdict" is a
  quiet button.
- **Needs you.** The receipt of a decision and the fold "Decided from this list" name the person
  who decided, also when a colleague decided first. The headings count the decided rows as "1
  decided".
- **Needs you.** The highlighted row has a frame and a rail, as on Alerts. The Leads tab has the
  same look.
- **Needs you.** At a small width, the marks of a row stand on one line that wraps, and the wait
  stands beside the time. The headline has at most 80 characters on a line.
- **Needs you.** The Acknowledge button of a rule states the number of alerts when the pointer or
  the focus reaches it. One press then writes.
- **Needs you.** A rule with nothing to acknowledge states the reason in place of the button. The
  button was off, with the reason in its hover. The bulk bar shows the plain verb when it takes
  nothing.
- **Needs you.** The confirm of a Dismiss states "The investigation leaves Needs you."
- **Bulk bar.** The bulk bar asks for a reason to archive a set that holds a true positive, and
  states their count.
- **Bulk bar.** A bulk acknowledge of investigations makes no extra grid read for each alert.
- **Audit trail.** Each refused press and each bulk result states "soc-ai cannot write the audit
  trail." when an audit write fails.
- **Audit trail.** The degraded state after a failed audit write states the time when it ends.
- **Hunts.** A hunt whose threat findings are all false positives reads "No threat confirmed".
  Before, the chip read "Malicious" when the hunt stated it. The hunt page states the hunt answer
  under the chip, and the hover of the list states an opposite hunt answer.
- **Hunts.** A hunt that did not confirm a threat states the verdict first and the hunt answer
  below it.
- **Hunts.** The confidence on the hunt page has the label "confidence of the hunt". It does not
  show when a person set the verdict of a threat finding.
- **Hunts.** The Actions step of a hunt reads "1 action waits on you" and names "View
  investigation".
- **Hunts.** The hint of a graph is below the drawing. A touch device shows "Drag to move. Pinch
  to zoom."
- **Hunts.** The visual summary shows while soc-ai investigates the findings of a hunt.
- **Hunts.** The comparison of two hunts reads "Compared with the last hunt", "New in this hunt"
  and "Not reported by this hunt".
- **Hunts.** A finding card reads "Investigation in progress" and "The investigation failed. Open
  an investigation to investigate again."
- **Hunts.** The column Hosts counts the hosts that the hunt page lists under "Hosts named".
- **Hunts.** The column Started by names soc-ai or the analyst, and the reason, for example
  "soc-ai, from lead 1".
- **Hunts.** The row of a lead hunt shows the first sentence of its observation. A quoted threat,
  action or group stays in the row. The hover text of the title holds the whole objective.
- **Hunts.** Only an admin sees the controls of a schedule. An analyst reads the state of each
  schedule. The state is a switch, and the row in edit reads "In edit".
- **Hunts.** The panel "Scheduled hunts" says that a schedule starts a hunt on its interval.
- **Hunts and Status.** The console calls one pass of an analytic a sweep on each page.
  Examples are "last sweep" and "25 of 25 sweeps failed in 24 h".
- **Hunts and Status.** The coverage of an analytic and a baseline row name the unit of the blind
  count, for example "25 blind hosts".
- **Analytics.** The approve form, the refusals and the chat card say "daily hit limit" and count
  hits. The form says that the definition of the analytic sets the lowest limit.
- **Analytics.** The drawer of an analytic calls its history "Status changes". The old name was
  "Versions".
- **Leads.** The filled button of a hunted lead opens the campaign that holds it, while the
  campaign waits on a decision. Before, the button was always "Read hunt".
- **Leads.** A lead whose hunt stopped reads "Hunt stopped". It read "Hunt failed". The row states
  the steps and the cause.
- **Leads.** The note of a dismissal is a text area with a label. It grows to four lines.
- **Leads.** The close rule names a machine, an address, a user or a domain in place of an entity.
- **Leads and hosts.** An observation counts events. It said "documents" and "member" before.
  Stored observations read the new words too.
- **Campaigns.** The state chip of a campaign stands beside its stage in each state. After a
  decision, it stood in "Decision in force" only.
- **Campaigns.** The bottom line says "soc-ai has no proof of activity beyond the target." It said
  "No activity beyond the target.", which claimed more than soc-ai knows. The page, the API and
  the text of a case use the same sentence.
- **Campaigns.** The dialog "Open one case" describes the case that soc-ai sends.
- **Campaigns.** The texts of a campaign say "counted at" for the time of an alert count. They
  say "connection" for a shared connection, and "8.6 days" for the end rule.
- **Campaigns.** The colors of the stages are lighter. Each color has a contrast of 3 to 1 or
  more. The darkest color had 2.4 to 1.
- **Campaigns.** The row of an included investigation names the analyst and the time. The confirm
  of Include names the list that then shows the investigation.
- **Campaigns.** "Verdicts that differ" states one time that the verdicts stand. The strip and the
  chip of such an investigation say "Listed in the campaign".
- **Campaigns.** In a phone window, each investigation of a campaign is a block with the verdict
  under the name. On a narrow window, the timeline opens on its first mark.
- **Campaigns.** The verdict column of the Alerts table of a campaign has the title "Verdict".
- **Hosts.** The host page says "The machine behaves as usual." only when the machine has no true
  positive, no lead and no campaign. It said so each time that soc-ai measured no departure.
- **Hosts.** The Agent column says "installed" when the agent has the name of the host. The detail
  of a role is always on the second line.
- **Hosts.** The note beside the time filter of Hosts names the window of the Events column.
- **Hosts.** The peer graph of a host page shows the name of the machine in its center.
- **Hosts.** The text under the Volume chart counts each departure of the window. It also counts a
  departure that ended before the chart starts.
- **Addresses, users and domains.** The page states the newest observation, the newest lead and
  the verdict on the newest hunt finding first. It puts an observation that an analyst marked
  benign last.
- **Addresses, users and domains.** The count line of the page names the time window one time and
  shows only the counts above zero. Each count named the window before.
- **Ask soc-ai.** A chat card shows its effect and its warning above the button. They stood under
  the button.
- **Ask soc-ai.** The reason of an Archive starts empty when the set holds a true positive. The
  card picked the first reason before.
- **Ask soc-ai.** A finished chat card has the result as its title. The person, the time, the
  reason and Undo are under it.
- **Ask soc-ai.** The chat card of an acknowledge by id names the rule, the host and the verdict
  of each alert. The verdict of a person comes first. The warning counts the true positives and
  the high alerts.
- **Ask soc-ai.** Each sample investigation of a bulk card states the host and the current
  verdict. An open card counts the investigations that changed after the card.
- **Ask soc-ai.** Clear conversation asks one time before it deletes the messages and the cards.
- **Ask soc-ai.** The line under an answer with a card tells the analyst to press the button of
  the card.
- **Bell.** The bell shows no number. It counted the threat decisions, and the Needs you entry of
  the menu still does. A red "!" marks a fault, such as a dependency that is down. When the fault
  is lower in the list, the panel says so.
- **Bell.** The titles of Auto-Investigate name investigations and scheduled sweeps.
- **Notifications.** The page does not show the counts of Needs you. The menu, the bell panel and
  Needs you show them.
- **Notifications.** The label of "Dismiss all" names the window, and the label of the second
  button names the shadow hits.
- **Notifications.** The type "Hunting" has the name "Hunts".
- **Menu and help.** On the rail, the mark of the system warnings is "!". The hover text states
  the number. The mark was the number.
- **Menu and help.** While a dependency is down, the Operator mark counts only the dependencies.
  It added the setup checks before. Setup health still lists each check.
- **Menu and help.** The state of a person has the name "Your status" in the account menu.
- **Menu and help.** In the glossary, "Same two machines" replaces "Same flow", and "Started by"
  replaces "Run by". "Finding" also names a domain.
- **State of the system.** The health panel of the top bar has the title "Dependencies" and shows
  the names, the order, the states and the sentences of Status. The error text is a second line.
- **State of the system.** A page that did not load shows a heading, one sentence and a button.
  The health pill has a red dot after two failed reads. It says "soc-ai does not answer", or
  "health check failed" when an error came back.
- **Status.** The time filter of Status stands in the panel "Escalations awaiting an answer". It
  stood in the page header and also set the window of the failed investigations. That line now
  keeps a window of 30 days.
- **Status.** Status uses the word "sweep" for one pass of Auto-Investigate. Status and Alerts
  state in plain words which alerts a sweep left out.
- **Status.** The row Automatic acknowledge is shorter. The fold "About these jobs" names the
  alerts that wait for an analyst.
- **Status.** The Model gateway row states what stops while the gateway is down.
- **Settings.** A section with no day-1 setting shows its rows with no Advanced line. It showed an
  open Advanced fold.
- **Settings.** A value that you saved in the console shows the line "Saved in the console." and
  no db badge.
- **Settings.** The two actions of the model battery have the border of the other buttons.
- **Settings.** A change of a user to the admin role asks first.
- **Settings.** The label of the alerts query is "Alerts query of the console (OQL)". The hint of
  the doctor uses the same name.
- **Settings.** Diagnostics uses the words of Status: Setup health, Failing, Warning, and
  Re-check. The connection tests are "Test Elasticsearch" and "Test the model gateway".
- **Settings.** The section "Scheduled maintenance" is now "Feed files and backups". Links to it
  still work.
- **Settings.** Triage automation uses the word "sweep" for one pass of Auto-Investigate. The
  switch is "Automatic acknowledge of false positives".
- **Settings.** Egress policy states the bottom line first. A row with no count prints the reason,
  and "off" is grey.
- **Settings.** The buttons "Set the URL" and "Set the key" name what they set.
- **Settings.** The help of the rule prior, the retry limit and the response cap says
  "investigation".
- **Demo.** The hint, the confirm and the recorded result of an escalate state the same scope.
- **Demo.** One investigation of the demo shows a verdict that an analyst changed, with the reason.
  Needs you names the analyst and the time.
- **Demo.** The demo with private copies uses about 30 MB less memory. The app drops the compiled
  database statements of the start, because no visitor uses them.
- **Test bench.** Each tool that sends a request refuses an address outside this machine before
  any connection. It also refuses an address that holds a user name, and it states the true
  reason.
- **Test bench.** The new options are off by default. The start refuses them when `SOC_AI_DEMO` is
  on, in each letter case of the name.
- **Alerts.** The column "Detection" has the name "Alert group", and the drawer of the group lists
  "The alerts".
- **Alerts.** The open row says "Sensor" over the sensor of a network alert. A host log alert keeps
  "Host".
- **Alerts.** The mark "In review" is grey.
- **Alerts.** The count after the flow has a noun, for example "1 more source".
- **Alerts and Investigations.** Each sentence about the same two machines states the time limit "at
  about the same time". The box and the panel give the exact limits.
- **Investigations.** A failed or a cancelled investigation has the heading "Result" and one button
  "Investigate again".
- **Investigations.** The block with the facts of the alert has the heading "The alert".
- **Investigations.** The verdict step of the timeline states the verdict one time.
- **Investigations.** The timeline of an investigation in progress states the step count only.
- **Investigations and hunts.** The event timeline states the wave count only for two or more waves.
- **Investigations.** Host context counts rules. The alert details count the alerts of this rule.
- **Investigations.** On a phone, the campaign strip stands after the brief.
- **Investigations.** The back link between two investigations reads "Previous investigation".
- **Alerts and Investigations.** The column title "Conf" is "Confidence".
- **Alerts.** Below 820 px, each row has one column. The limit was 720 px.
- **Alerts.** The title of the chart states that the chart covers every view, severity, and verdict
  while a filter narrows the list.
- **Investigations.** The button "Show backtest replays" is "Show replays".
- **Investigations.** The list shows the steps of an investigation in progress and no count of steps
  and tool calls.
- **Campaigns.** The button that opens a campaign with a case again says "Open the campaign again".
  It said "Reopen the decision".
- **Campaigns.** The campaign chip of a row shows the stage dot only while the campaign waits on a
  decision.
- **Campaigns.** A campaign with one alert keeps the attack graph alone after "Open again" and after
  a revoke, when no new activity exists.
- **Cases.** After an escalate that Security Onion did not answer, the action card offers no write
  until the hold ends. The card states the time and links Status. A comment then offers no step to
  that escalate.
- **Needs you.** Escalate to case is off on the row of a waiting action while soc-ai cannot write to
  Security Onion.
- **Investigations.** The button of a waiting action on the list reads "Dismiss this action".
- **Cases.** The questions of the action card have neutral text and an amber icon.
- **Needs you.** Under a time range the header states the sum of the type chips, for example "2
  items, older than 30 days."
- **Needs you.** A row whose verdict a check of soc-ai lowered leads with its rule. The sentence of
  soc-ai stands under the rule.
- **Needs you.** With no High or Critical group, the row of the alert groups leads with the count of
  the groups.
- **Needs you.** The fold line of equal results shows "Longest wait" beside the time.
- **State of the system.** Needs you, the mark of the menu, the chat and the bell name
  "Elasticsearch" and "Security Onion" in an outage, as Status does.
- **Menu and help.** While a dependency is degraded, the mark of the entry Operations counts the
  dependencies only. It then equals the health pill.
- **Bulk bar.** On a phone, the bar hides a verb that takes no selected record. An empty reason list
  shows its name in the list.
- **Bulk bar.** The key b moves the focus to the bar. The next Tab goes to the first control of the
  bar.
- **Bulk bar.** The fold on Needs you has the title "Presses of the last 7 days".
- **Rule decisions.** The page of a rule with weak evidence only shows no filled button. The warning
  stands above the acknowledge and links to the samples.
- **Menu and help.** The chart "How this flows", its definitions and the glossary name a machine, an
  address, a user or a domain as the subject of a hit and of a lead.
- **Keyboard and screen reader.** The keys j and k have one sentence on Alerts, on Needs you and on
  the lead list.
- **Status.** During a sweep, the Auto-Investigate panel states the investigated alerts, the reason
  for each skipped alert, and the rule in progress.
- **Status.** During a sweep, the row of Continuous Auto-Investigate gives no count. The
  Auto-Investigate panel gives it.
- **Status.** For an analyst, one line names the jobs that only an admin can read.
- **Status.** The Backup row says "Not found" when soc-ai finds no backup archive.
- **Status.** The rows Elasticsearch and Security Onion say what stops while they are down.
- **Status.** The Audit trail row names a failed audit write of the last hour in its first line.
- **Status.** The texts of an outage say Elasticsearch, the name of the row.
- **Status.** Setup health and Diagnostics show the product names of the checks.
- **Settings.** The fold arrow of each section stands before its title.
- **Settings.** The badge of a setting says "applies at once" or "needs a restart".
- **Settings.** Data sources names the MISP server as a third type of source.
- **Settings.** The Egress policy table states one time that soc-ai does not count a path. A failed
  count keeps its reason in the row.
- **Settings.** The role lists and the button Reset password on the Users page have the look of the
  other controls.
- **Leads.** A lead with a true positive alert reads "Hunt found no threat" in the neutral tone when
  its hunt found no threat. It reads "No threat confirmed" in that tone when each threat finding of
  its hunt is a false positive. The lead page states the count of such alerts.
- **Leads.** Each lead tab has the scope "at any age".
- **Leads.** The line of a hunted lead reads "One of the 2 observations that the hunt read".
- **Hunts.** The header of the host and finding map reads "1 more internal address in a title".
- **API.** `hunted` of a campaign lead is false while the hunt of the lead is in progress.
- **Hunts.** The count sentence of a hunt uses commas: "1 confirmed, 0 need more info, of 1 threat
  finding".
- **Hunts.** The schedule form states the interval in the words of the row, for example "the same as
  every 1h".
- **Analytics.** The Analytics tab counts events and event ids.
- **Analytics.** The analytic drawer names its list "Recent hits by entity".
- **Analytics.** Mark read has a border, like Mark benign.
- **Hosts.** The attention order puts a campaign that waits on a decision before a departure from
  the baseline.
- **Hosts.** The address table of a host names its count "Network events".
- **Settings.** The crawl4ai row of API keys says "Set the token".
- **Settings.** The help of the automatic acknowledge does not repeat the default.
- **Investigations.** A refused step and two help texts name the model.
- **Investigations.** The title of a Zeek search names the connection.
- **Settings and egress.** The command `soc-ai usage` names two rows "Analyst, investigated again"
  and "Analyst, investigated again with the read tools".
- **Notifications.** The count line says how many notifications the list shows, and counts each type
  as its tab does.
- **Notifications.** On a phone, Dismiss all stands under the count sentence.
- **Menu and help.** The menu group of Status has the name Operations. The name was Operator.
- **State of the system.** The outage texts of the alert sweep and of Backtest name Elasticsearch.
- **Chat.** The line under an answer with a card stays true after the press. It says that the card
  makes the change.
- **Chat.** A card with no limit of time says "The filter reads items at any age." The line of a top
  of rules then names no window.
- **Needs you.** Threat decisions sort by severity, then impact. A true positive then comes before a
  verdict that needs more info. A campaign no longer comes first, and leads come last.
- **Needs you.** The threat decisions stand under the headings Critical, High, Medium, Low, Info, No
  severity, and Leads. Each heading states its count.
- **Needs you.** One line of investigations with the same result holds one severity.
- **Needs you.** A row has two lines. Line 1 holds the rule or the campaign, the machines, the wait,
  and the event time. Line 2 holds one short reason after "Why" or "Open", and the buttons.
- **Needs you and Alerts.** The reason of a row is a whole sentence of the report: the first sentence of
  the reason or the first sentence of the summary. The first of the two with 160 characters or less
  stands. When both are longer, the first sentence of the reason stands whole. With no whole sentence,
  the row names the rule and the machines. The open row keeps the full reason. No row states how many
  records or lookups the verdict cites.
- **Needs you and Alerts.** When soc-ai lowered the verdict of the model, the reason of the row names the
  rule and the machines, and then states that the evidence does not settle the verdict. When a person
  then set the verdict with no reason, the row names the rule, the machines, and that person.
- **Needs you and Alerts.** After a person set a verdict with no reason, the row names the person and
  repeats the whole sentence that soc-ai wrote before.
- **Needs you and Alerts.** A reason that names the rule and the machines has 160 characters or less. When
  the rule name is too long for that, the reason names the machines alone. When a host name is too long
  for that, the address stands.
- **Needs you.** The reason of a campaign has 160 characters or less when soc-ai writes it. When the names
  of the machines are too long for that, the reason states their addresses.
- **Needs you and Alerts.** The first question of the model in a verdict that needs more info stands
  on the row after "Open", when it has 160 characters or less. The evidence that a check found missing
  is no question, so only the open row states it.
- **Needs you.** The reason of a campaign states what the machines did at the stage that the campaign
  reached. With no stage, it is the first sentence of the most severe investigation. It holds no time,
  because the row states the time.
- **Needs you.** The reason of a lead states what soc-ai observed and why that is unusual, in one or
  two sentences. The chip states the hunt.
- **Demo.** The reason of a replay names the machine and what it did.
- **Demo.** The reason of each false positive that the demo story adds names the machine and what it did.
- **Test bench.** The reason of each true positive of `--night` states what the machine did.
- **Investigation page and hunt page.** The line of a cited SMB record names the share, the file, and
  the action. The line of a DCE-RPC record names the operation and the endpoint.
- **Needs you.** The open row states the full reason, one line for each cited record, the detector,
  and the sensor. A campaign and a lead have "Show the full reason".
- **Needs you.** A lead that waits on its campaign shows the button "Open campaign" and no sentence.
  The open row states the campaign.
- **Needs you.** The count on a campaign row names what it counts, for example "4 alerts".
- **Needs you.** The name and the address of a machine on a row open the page of the machine. The
  press opened the item before.
- **Needs you.** A row names the person who owns the alert group or changed the verdict, with the time.
- **Needs you and Campaigns.** The wait is amber only when it is longer than 30 days.
- **Needs you.** The fold "What the buttons do" lists each button of the page with one sentence. The
  sentence stood under each row. A screen reader still reads it with the button.
- **Needs you.** The event time of today shows the clock alone. Its hover holds the date.
- **Hosts.** The Work box of a host page and its Alerts card use the same words for the same alerts:
  "1 investigated alert with the verdict True positive".
- **Tours.** The tour of Needs you has a step for the line of the counts. The tour of an investigation
  says that the timeline and the alert details start closed.
- **Alerts.** The list has no Tags column when no row has a tag. The name takes the width.
- **Needs you.** The same fold lists the buttons of the selection bar, with "Select all" and "Stop". It
  also lists the undo of a decision and of a press, and the buttons of the failed automatic
  acknowledges. It names the place of each.
- **Needs you.** An event time of the present year shows no year. Its hover holds the whole date.
- **Needs you.** The verdict and the impact of a row stand on one line. The confidence and the mark of
  the authorization stand on the next line. The marks read "Succeeded", "Attempted", and "Not
  authorized".
- **Test bench.** A true positive of the varied answers starts with one fact from the records that the
  model read. The rationale of its case states the same fact.
- **Test bench.** The severity and the class of the rule weigh the verdict of the varied answers.
  An ET INFO rule of low or medium severity never gets a true positive, also when its name or its
  class holds a hostile word.
- **Test bench.** The hunt of a lead ends as the verdicts of its alerts state. Each third hunt of a
  lead with a true positive finds nothing, and its text states the difference.
- **Needs you.** The page, the menu, the bell and the Needs you view of Investigations state a count
  as a minimum when more investigations can wait than soc-ai read. They showed 500 as a whole number.
- **Needs you.** The fold "What the buttons do" also lists "Show them." and "Show the rules", with
  the label that the page shows.
- **Needs you.** The reason of a lead row states what soc-ai observed. The chip and the open row state
  the result of the hunt.

### Removed

- **Hunts.** The line "2 leads wait on their campaign" above the list of leads. The All tab lists the
  leads, and each row names its campaign.
- **Needs you.** The two counts at the right of the title of Needs you. The sentence under the title
  states the same counts.
- **Needs you.** The sentence about the sweeps in the header. The line at the top states what soc-ai
  did by itself.
- **Needs you.** The chart "Items that wait, by event time" on Needs you. Each row states its age
  and its event time.
- **Needs you.** The strip of the last 24 hours on Needs you. The line at the top of the page obeys
  the time filter, and it takes the place of the strip.
- **Campaigns.** The fold "Activity and order of events" shows no row "State" when it shows when
  the activity ends. The row read "Open" beside a closed campaign.
- **Settings.** The API keys panel has no row for the MaxMind license key, because soc-ai does not
  use the key. An old `.env` still loads.
- **Notifications.** The page has no button for the shadow hits. The bell panel keeps the button.

### Fixed

- **Campaigns.** The title of a campaign names the attacker first when a hunt finding names only the
  attacker of an attack between two internal hosts. The title named the target as the attacker.
  The first line of a new investigation of such a finding has the same correction.
  The correction includes an attack on a high port of a Windows remote service. It also includes the
  answer of an attacked server from its service port.
- **Investigation page.** `promotedFinding` of `GET /api/v1/investigations/{id}` gives the `attacker`
  and the `victim` that the investigation stored for its first line. The two fields named an attacker
  as the victim when the finding named only that attacker. An investigation with no stored ends keeps
  the earlier rule.
- **Investigations.** The first line of a new investigation names the external attacker first when a
  hunt finding names only that attacker and the attack is on an internal host. The first line named
  the attacked server first. The campaign could then show activity beyond the target that did not occur.
- **Server.** A stop of soc-ai during the investigations of a hunt ends. The stop could wait with no
  end for the connection of a store read that was cancelled two times.
- **Status.** Status names a case or an escalation that got the general answer 400 of Security
  Onion. The case can exist, and the card sent the analyst to Status, which showed nothing.
- **Audit trail.** `docs/AUDIT-CHAIN.md` states which writes with no clear answer keep a row in the
  journal: an acknowledge and a campaign comment. It said that each write keeps one.
- **Needs you.** The first read after a start of the server states the alert count of each campaign.
  A later read had the count, and the first read did not.
- **Investigation page.** Cited evidence shows a cited Zeek record of the community ID pivot as one
  line with its time and both ends. It showed the ID alone, or left the record out.
- **Investigation page.** Cited evidence shows a raw event that the verdict cites by its Zeek uid as
  one line with its time and both ends. It showed the uid alone, or left the event out.
- **Notifications.** A write to Security Onion with no known result comes before the decisions, and
  the list keeps a place for it. Twelve open verdicts pushed it out of the bell.
- **Needs you.** `GET /api/v1/needs-you/items` says in `total_floor` and `matching_floor` when more
  investigations can wait than soc-ai read. It stated a total of 500 when 1,000 investigations
  waited. `GET /api/v1/needs-you` says the same in `investigations_floor`.
- **Needs you.** The list of Needs you holds each investigation that it counts, up to 1,000. It
  stopped at 500.
- **Chat.** The Undo of a card that takes a rule gives the rule back to its earlier owner, with the
  triage state and the time. When a person changed the owner or the state after the press, the Undo
  changes nothing and the card says so. The Undo left the rule with no owner.
- **Investigations.** When soc-ai changed the verdict of the model, the headline no longer stops at
  an initial, an abbreviation or a full stop inside quotes. The same applies to a row whose analyst
  set the verdict and gave no reason. The headline states the whole sentence.
- **Investigations.** The headline of an investigation with no recommended action follows the same
  rule for the end of a sentence. An investigation stored before this release keeps its headline.
- **Alerts.** `POST /api/v1/alerts/assign` refuses a change of the triage state that names the owner
  in `expected_owner` when a colleague takes the alert group at the same moment. A change that names
  no owner applies to the present owner.
- **Needs you.** Enter opens the highlighted row after the link "Skip to the page". It did
  nothing there.
- **Related objects.** A hunt of a lead with no threat no longer reads "No threat found" beside a
  true positive alert of the same activity. The row says "Hunt found no threat" and states that the
  hunt answers the question of the lead.
- **Checks of a verdict.** The evidence check counts only a tool call that returned data. The report
  of the model and a call that did not run no longer count. An uncited verdict with no such call now
  ends in Needs more info.
- **Checks of a verdict.** The Checks line no longer says that a verdict passed the evidence check
  when no tool call returned data. It states what the verdict rests on.
- **Checks of a verdict.** When the model worked with tool calls, a citation that names a tool
  resolves only when the tool answered. A refused call, a failed call and a tool that the model did
  not call resolve no such citation. A citation that also names a field of the alert can resolve on
  that field.
- **Checks of a verdict.** A search step states one count. The title and the line above the rows
  gave two counts.
- **Checks of a verdict.** Open questions no longer lists a condition of the citation check.
- **Checks of a verdict.** A match on the Tor exit list alone no longer reads as malicious on the
  investigation page. The page names the Tor exit list, and the graph shows no C2 node and no
  beacon.
- **Checks of a verdict.** The investigation page states that a match comes from a stale feed file,
  and names the feed and the address.
- **Checks of a verdict.** The scope note of an investigation no longer counts a Tor exit as
  checked when no malware feed answered.
- **Checks of a verdict.** The summary, the action reasons and the case text of a report no longer
  name a machine that no record holds. The address takes the place of the name, or the sentence
  goes. The rule covers a name with a number beside an address, and a name such as scan01 alone.
- **Checks of a verdict.** A citation of a document that a targeted follow-up check returned counts
  as resolved. It lowered a correct confidence.
- **Checks of a verdict.** The chip on a verdict with no tool call does not show on a verdict that
  an analyst set.
- **Alerts.** An alert no longer shows the verdict of another machine. It takes a verdict from its
  own investigation, or from one with the same rule, source and destination. Each other alert shows
  "Untriaged" and Investigate.
- **Alerts.** The key a writes a group again after somebody opened its alerts again in Security
  Onion.
- **Alerts.** The answer of a bulk start no longer says that alerts wait for automatic acknowledge
  while automatic acknowledge is off.
- **Alerts.** After a write in the drawer of Alerts, the row and its events show the new verdict
  while the drawer is open.
- **Alerts.** After the key a on Alerts, j goes to the next row. It went to row 1. One press of the
  key writes a group one time.
- **Alerts.** The keys g and then a open Alerts after any pause. After 1.5 seconds, the key a
  acknowledged the highlighted group.
- **Alerts.** The keys x, o and i work on Alerts while a button has the focus. The keys j and k move
  the focus to the row. In another row than the highlighted row, only j and k act.
- **Alerts.** After a decision on a rule, the focus goes to the result. It stayed on a button that
  could write the alerts with weak evidence.
- **Alerts.** The closed share bar of the panel "Volume and outcomes" draws untriaged as a hatch,
  and a screen reader reads its counts.
- **Alerts.** The hovers of the bars of the panel "Volume and outcomes" show "+" when the grid
  stopped at its limit.
- **Alerts.** The progress of Bulk Investigate counts the investigated alerts of the total. Skipped
  alerts stand apart, also on Status.
- **Alerts.** Bulk Investigate of more than 50 selected alerts sends nothing and keeps the
  selection.
- **Alerts.** Alerts shows a sweep that was in progress when the page opened. One failed status
  check no longer ends the progress line.
- **Alerts.** Alerts and Status no longer show the counts of the last sweep while the next sweep
  reads the alerts.
- **Alerts.** The result of Bulk Investigate no longer shows the counts of a later sweep.
- **Alerts.** Two acknowledge presses that overlap write each alert one time. The second press
  counts the alert as already acknowledged.
- **Alerts.** The drawer of a group no longer opens by itself when the group returns to the list.
- **Alerts.** Escape closes a document over a drawer on Alerts and keeps the drawer open. The keys
  j and k do not change the group behind the document.
- **Alerts.** The escalate box and the list of keys on Alerts take the keyboard focus and give it
  back.
- **Alerts.** With two acknowledges on their way on Alerts, the first answer no longer removes the
  band of the second.
- **Needs you.** The sentence, the type filters and the bulk offer of Needs you take their counts
  from one read. They stated different numbers for up to 60 seconds.
- **Needs you.** When the menu and the Needs you page state different counts, the page reads the
  older count again.
- **Needs you.** "Show the rules" on Needs you goes to the first rule. The rows opened far below the
  button.
- **Needs you.** The back link to a rule page reads "Rule". It read "Needs you".
- **Needs you.** The wait of a campaign starts when the campaign forms or opens again. It counted
  from the first event.
- **Needs you.** The wait of a rule on Needs you starts when its oldest open investigation ends. It
  counted from the oldest event.
- **Needs you.** Needs you counts a Critical or High alert group that the group limit of the grid
  cut from the list.
- **Needs you.** The alert groups row of Needs you says when a cluster of the grid did not answer.
- **Needs you.** Needs you no longer lists the escalate of an alert that soc-ai already put on a
  case.
- **Needs you.** Needs you stays beside the open Ask soc-ai panel from a window width of 1380 px.
  The panel covered the Dismiss form of a lead.
- **Needs you.** The link of a lead has a space before its number and names a machine once.
- **Needs you.** A row of Needs you shows no list of document ids after "citations".
- **Needs you.** After a write on Needs you, the keyboard focus stays on the row.
- **Needs you.** The row of Needs you, its detail and the investigation page state the same gap of
  a verdict.
- **Hunts.** The lead decision on a hunt with no answer claims a data gap only when a finding names
  one. The line gives the number of that finding.
- **Hunts.** The hunt page draws the host and finding map only when the hunt names a host. A hunt
  with no host and no chart shows no Visual summary.
- **Hunts.** The list of leads and the page of a lead state the same span of the events.
- **Hunts.** The headline and the report step of a hunt print no Markdown marks.
- **Campaigns and hosts.** The bottom line of a campaign at the stage Attempt says when soc-ai does
  not know if the attack worked.
- **Campaigns and hosts.** The campaign page lists a hunt with no answer as "no answer". It read "no
  threat finding".
- **Campaigns and hosts.** The host page no longer says that a machine holds no alert verdict when
  its alerts are false positives.
- **Campaigns and hosts.** A second acknowledge of a closed campaign no longer records 0 alerts over
  the count of the close.
- **Campaigns and hosts.** The campaign page says when soc-ai could not read the alerts to
  acknowledge after a close.
- **Campaigns and hosts.** "Related, not proven" on a campaign names its time "Investigated". The
  time had no label.
- **Campaigns and hosts.** On Hosts, each role is one link for a screen reader and for the Tab key.
  A count of 0 host records is no link.
- **Campaigns and hosts.** The confirm of Include on a campaign says that the verdict, the stage
  and the Needs you item stay.
- **Verdict and name of a Zeek notice.** An investigation of an ATTACK notice now has the name of
  the notice, for example `ATTACK::Discovery`. Before, an investigation that an analyst started had
  the name `zeek.notice`, and the row on the Alerts page stayed Untriaged. An old investigation
  keeps its name. To repair its row, press Investigate on that one row, or open the investigation
  and press Investigate again. Bulk Investigate and automatic triage skip an alert that has a
  verdict.
- **Acknowledge and Escalate of a Zeek notice.** When an investigation of an ATTACK notice has no
  recommended action, these buttons matched no alert. They now write to the alerts with the same
  notice name from the last 24 hours. One press acknowledges at most 199 alerts or escalates at
  most 25 alerts.
- **Rule decisions.** The true positive checks of a decision on `zeek.notice` also count a true
  positive under the name of an ATTACK notice. The decision then leaves the alerts between the
  same machines open, and a standing decision ends.
- **Escalate of a failed investigation of a Zeek notice.** The question said that no alert fired
  when the investigation failed before its alert was loaded. A new investigation has the type of a
  Zeek notice from its start.
- **End of an investigation.** A store that is locked for a moment no longer loses the verdict. The
  investigation stayed in work until soc-ai closed it as failed.
- **Ask soc-ai.** A bulk card with the severity High, Medium, Low or unknown has no link to the
  list. The Alerts page filters by the highest severity of a group, so the list left out some groups
  of the card.
- **Event time and type of an investigation in progress.** The page showed the start time as the
  event time, and it called each alert a Suricata alert until the alert was loaded. It now shows no
  event time and the words "Investigation of an alert" until then. An investigation that failed
  before that point shows the same. An investigation of a Zeek notice shows "Investigation of a Zeek
  notice" from its start.
- **Writes with no answer.** Status lists an escalation at once when Security Onion does not answer
  it. The row names the case number or the title.
- **Writes with no answer.** Status says that Security Onion did not confirm a write when the write
  got no answer. A later read that finds the result clears that write.
- **Writes with no answer.** "Check Security Onion now" names the lost case in the first 15 minutes.
  It releases no claim in that time.
- **Writes with no answer.** The Security Onion row of Status states no pause of automatic
  acknowledge while automatic acknowledge is off.
- **Writes with no answer.** A bulk press after a restore gets a new id. The ids of bulk presses and
  of proposals now start near 220 million.
- **Writes with no answer.** On PostgreSQL, four or more bulk presses at one time no longer lose a
  press.
- **Status.** A link from a host page to the Analytics panel of Status now scrolls to the panel.
- **Status.** Scheduled jobs no longer repeats the path of the backup directory.
- **Status.** Status shows the age of the newest backup archive and states no schedule. The row
  reads recent up to 48 hours and old after that.
- **Status.** The section "Feed files and backups" no longer states a nightly job or 14 days of
  archives. soc-ai cannot see the schedule of a host job.
- **Settings and egress.** A change of an egress setting runs the setup checks again. Diagnostics
  kept the old answer for up to 10 minutes.
- **Settings and egress.** The Egress policy panel shows the investigation model and the runbook
  models as "in use" or "leaves this network". The address of the gateway decides.
- **Settings and egress.** The panel shows "no count" with the reason, and it names the five paths
  that have no row.
- **Settings and egress.** The help of nine settings says what data leaves this network. The
  settings are the Oracle, the investigation model, web search, page read, online enrichment, the
  notifications, the two runbook models, and the MISP base URL. The webhook help says that the
  notice has no redaction.
- **Settings and egress.** Settings says that a standing rule decision lifts the hold on critical,
  malware and exploit alerts for one rule.
- **Settings and egress.** The Agent tools panel says that the model cannot call a write tool.
- **Settings and egress.** The bar of the unsaved changes no longer covers the setting that you
  changed.
- **Settings and egress.** A model request no longer carries the OS, the CPU type, the Python
  version or a library version of the soc-ai host in its headers. The User-Agent of each gateway
  request is `soc-ai`. If a gateway rule or a log filter uses the old User-Agent, change it to
  `soc-ai`.
- **Install and update.** `setup.sh` writes a DNS name into the self-signed certificate. Before, a
  DNS name gave a certificate with no name. An openssl failure now stops the install and shows its
  error.
- **Install and update.** `setup.sh` warns when it uses a certificate again that holds no host name.
  It does not replace the certificate.
- **Install and update.** `./setup.sh --prebuilt` uses a pinned image that is already on the host.
  It does not pull that image.
- **Install and update.** `setup.sh` asks about the TLS certificate of the gateway only for an
  `https://` address.
- **Install and update.** The backup pages state that the archive does not hold `.env`. `soc-ai
  backup` prints the same limit.
- **Install and update.** The backup steps in `docs/DOCKER.md` and `setup.sh` write a dated archive
  to the `backups` directory of the data volume. Status, Settings and the doctor read that
  directory. Replace an old nightly script with the new one, or the warning about a missing archive
  stays.
- **Install and update.** `soc-ai restore` stops with an error on a cut or damaged archive, before
  it changes the store. Before, a cut archive ended in a traceback, and a damaged archive could
  restore with no message.
- **Install and update.** The install pages name `SO_TIMEZONE` and the optional privilege
  `manage_index_templates`.
- **Contributor checks.** The commit message hook rejects an em dash and an en dash in each locale.
  An error of `grep` also rejects the message.
- **Contributor checks.** Three groups of tests give the same result on each machine. They no longer
  depend on the minute of the clock, the internet or IPv6.
- **Menu and help.** An analyst who opens a Settings link reads "Only an admin can open Settings."
  The page showed "Could not load this view".
- **Menu and help.** An analyst can open About from the version line and from the command palette.
- **Menu and help.** The initials of an account differ for two names that end in different digits.
  "analyst1" shows A1 and "analyst2" shows A2. Both showed AN.
- **State of the system.** The health pill leaves "connected" about 5 seconds after soc-ai refuses
  a call. It took up to 65 seconds. When the grid stalls, the pill can still say "connected" for
  more than 20 seconds.
- **State of the system.** The health pill changes from "connected" to "checking" in less than 20
  seconds when soc-ai accepts a call and does not answer. It took up to 105 seconds. An open page
  reads the health check each 10 seconds. It read it each 60 seconds. While the
  pill says "checking", the Dependencies panel of Status shows no row as up.
- **State of the system.** A menu press while soc-ai is down keeps the console on the screen. The
  error page of the browser replaced it.
- **State of the system.** The health panel lists no dependency while soc-ai does not answer.
- **State of the system.** Status shows no "updated" time for a failed health read, and a recovery
  shows in 15 seconds.
- **State of the system.** The line of an open grid gap is read again each 60 seconds. It could
  stay for 5 minutes after the grid came back.
- **Audit trail.** soc-ai keeps the audit records of a grid stall in its store. It writes them in
  order when the grid takes an audit write.
- **Audit trail.** Status states the number of audit records that wait and the number that soc-ai
  wrote late.
- **Audit trail.** The audit trail holds a result for each write that soc-ai refuses, for example
  for a short alert id.
- **Audit trail.** An intent that got no answer from the grid gets a result that says that soc-ai
  sent nothing.
- **Audit trail.** soc-ai keeps the audit record of a decision that the store did not save, also in
  a grid stall.
- **Audit trail.** The audit records of an investigation name the person or the sweep that started
  it. They named "unknown".
- **Audit trail.** soc-ai removes the credentials of captured traffic from an audit record.
  Examples are a Basic header, a cookie, a token header, and a URL key. It also opens base64 and
  hex payloads.
- **Incomplete reads of the grid.** The Host context panel claims no absence when soc-ai could not
  read all alerts on the host.
- **Incomplete reads of the grid.** The confirm of an escalate claims no absence when a cluster did
  not answer.
- **Incomplete reads of the grid.** After an incomplete read, an empty Alerts list claims no
  absence. It states what soc-ai found in the part of the grid that answered.
- **Incomplete reads of the grid.** When soc-ai does not answer, the line on Alerts names soc-ai.
  It named the grid.
- **Investigations.** A step that failed or still waits has no green tick on the page of a running
  investigation.
- **Investigations.** An investigation that a restart stopped no longer says that it hit its time
  limit.
- **Investigations.** A cancel that comes after the final report keeps the verdict. The
  investigation ends as complete.
- **Investigations.** Two calls of `POST /api/v1/hunt` for one alert at the same moment start one
  investigation. The second call gets the answer 409. Investigate again and a request for more
  info have the same check.
- **Investigations.** The flow strip of the investigation page names only the buttons that the page
  offers.
- **Investigations.** A timeline step that failed or that soc-ai refused has a warning mark, and a
  closed row of follow-up queries counts them.
- **Investigations.** A row summary no longer ends in "(citations:)".
- **Investigations.** The investigation timeline prints each confidence with two decimals.
- **Closed site and feeds.** The hints for a missing feed and for missing cloud prefixes also give
  a step for a host with no internet access.
- **Bulk bar.** The investigation page prints the words of a bulk Dismiss reason. It printed the
  code of the reason.
- **Bulk bar.** In a bulk Dismiss of mixed types, the note for the leads no longer becomes the
  reason of the investigations.
- **Bulk bar.** An Undo in "Presses of the last 7 days" shows the dismissed notifications
  again with no reload.
- **Bulk bar.** The result of a bulk Acknowledge names a rule whose open false positives are on the
  machines of a true positive. It said that the rule had no open false positive.
- **Bulk bar.** The result of a bulk Acknowledge states weak evidence only for the false positives
  that the press can take. It said that each open false positive of the rule had weak evidence.
- **Writes of an investigation.** A confirm on the investigation page and in the drawer takes the
  keyboard focus. Escape closes the confirm and keeps the drawer open.
- **Writes of an investigation.** After a write, the focus stays on the card or the row. It went to
  the top of the page.
- **Writes of an investigation.** The form of "Close with no verdict" takes the focus. The letters
  of a reason started shortcuts and could leave the page.
- **Writes of an investigation.** An escalate from Alerts counts as the decision on the card "No
  automatic action". The card does not ask for "Record as done" again.
- **Cloud redaction.** Cloud redaction replaces a computer name, a logon name, a realm or a private
  IPv6 address before a full stop.
- **Cloud redaction.** Cloud redaction replaces a user name with dots in a home path, and a user
  name in a macOS home path.
- **Cloud redaction.** Cloud redaction replaces the user name in a Windows profile path with
  doubled backslashes. The folder `Users` stays readable.
- **Cloud redaction.** Cloud redaction replaces the first label of an internal host name when the
  text repeats it alone. A DNS query for a tool name does not remove that word from a command line,
  a file path, a user agent or a rule text.
- **Cloud redaction.** Cloud redaction keeps both counts when the full name and the short name of
  one host are two keys.
- **Cloud redaction.** The strict mode of the redaction blocks a payload that holds one of the
  names in the lines above. It does not check realms.
- **Cloud redaction.** The evaluation harness replaces the same home paths and IPv6 addresses
  before it sends events to the cloud oracle.
- **Cloud redaction.** With cloud redaction on, a name in a question or an objective gets its label
  in each later model request, after a tool result names it in a field.
- **Cloud redaction.** With cloud redaction on, an earlier tool result in the message log gets the
  label of a name that soc-ai learns later.
- **Cloud redaction.** With cloud redaction on, the preview of a decoded payload no longer shows
  the credential of a header.
- **Records of who decided.** An analyst no longer sees Delete on an investigation, a hunt, a hunt
  schedule or a starter. Only an admin can delete.
- **Records of who decided.** The record of a campaign acknowledge names the person who pressed.
- **Records of who decided.** A campaign with a decision no longer says that an open lead waits.
  Its lead pages state the decision.
- **Records of who decided.** After an override with no reason, a list row, the rule page and the
  campaign page state what soc-ai wrote before it. They said only who set the verdict.
- **Records of who decided.** After an analyst sets the verdict of an investigation whose claim a
  check refuted, the lists and the investigation page state the reason of the analyst. They stated
  the sentence of the check.
- **Cases.** An escalate of an alert group opens no case for an alert that a campaign holds. The
  message names the campaign.
- **Cases.** The chat card of a group escalate names the campaign that holds the alerts.
- **Cases.** The investigation page names the case of its alert, or the campaign that holds it, in
  place of "Escalate to case".
- **Cases.** The chat makes no escalate card for an investigation whose alert is on a case.
- **Cases.** After an escalate with no answer, a case that soc-ai finds holds back each alert of
  its own pair. A later press opened a second case for the other alerts.
- **Cases.** The answer of an escalate counts the alerts whose attach got no answer. The chat card
  named one alert for more than one.
- **Keyboard and screen reader.** PageDown, PageUp, Space, Home and End scroll the page after a
  load and after a press on the menu. They did nothing before a press in the page.
- **Keyboard and screen reader.** The name of a fold button on a campaign, on a hunt, on Hunts and
  on Needs you is its heading. A screen reader said the state two times, for example "Expand
  Alerts, collapsed".
- **Keyboard and screen reader.** The name of the fold button of each of 11 Settings panels is its
  heading, for example "TLS". The name was "Toggle TLS".
- **Keyboard and screen reader.** The reason forms of a campaign and the revoke form take the
  keyboard focus. The letters of a reason were shortcuts of the page.
- **Keyboard and screen reader.** The confirm of a delete puts the focus on Cancel. Cancel gives it
  back to Delete. Cancel of the Dismiss form of a lead gives it back to Dismiss.
- **Keyboard and screen reader.** A held key on Needs you takes one step. A held d dismissed each
  waiting action of the row.
- **Keyboard and screen reader.** The Delete button of an Investigations row shows when it has the
  keyboard focus. Its name states the rule and the time of the investigation.
- **Keyboard and screen reader.** A timeline row shows its whole focus ring. The search field of
  the command palette and two selects show a focus ring.
- **Keyboard and screen reader.** The hint under a graph, the column counts of the attack graph and
  the mark of an unknown value have a contrast of at least 4.5 to 1. Earlier investigations, read
  hits, dismissed action cards, the starters of a new hunt and the Hosts cards during a search are
  not dimmed.
- **Keyboard and screen reader.** The Hosts table says that it scrolls sideways when the window is
  too narrow for it.
- **Keyboard and screen reader.** A decided row on Needs you names its two times, "Decided" and
  "Event".
- **Keyboard and screen reader.** After "Export decision record", a message names the file. A
  failed export shows an error.
- **Alerts.** After the acknowledge of the one open alert of a rule, the row leaves the list at
  once.
- **Alerts.** An alert group stays on the list when an acknowledge leaves alerts of it open, or
  when a part of the grid did not answer. The list reads again after such a press on a card.
- **Alerts.** The drawer starts with the focus on the dialog. Enter no longer leaves the alert.
- **Alerts.** The highlight moves to the row whose investigation the analyst opens. A new
  investigation keeps its place in the list, so Previous and Next work.
- **Alerts.** After a bulk acknowledge, each written group shows "Acknowledged" and leaves the
  selection. The key a then sends no second request for the group.
- **Alerts.** A refused acknowledge states its cause. It has the button "Open Status" when
  Security Onion does not answer.
- **Alerts.** "Acknowledging" is no longer green before Security Onion answers.
- **Alerts.** A failed read states its cause under the title.
- **Alerts.** A note of the first minute reads "investigation failed now". The hover of a failed
  investigation states how the investigation ended.
- **Alerts.** An empty view claims only the open alert groups while the list hides the others.
- **Alerts.** The band names the severities of a sweep that the page, the schedule or another
  person started. For a selection, it names none. The Stop button keeps its place during a sweep.
- **Alerts.** A flow with one end shows no arrow and no dash. All rule names start at one left
  edge.
- **Alerts.** The box of the chip "Same two machines" stays whole in the window. Its text wraps in
  a narrow window.
- **Alerts.** A keyboard can scroll the table sideways, and the density switch shows its whole
  focus ring.
- **Alerts.** On a phone, Close is inside the window of the drawer and "Full page" has one line.
- **Alerts.** The selection bar and a message that stays no longer hide the highlighted row.
- **Alerts.** On Alerts, the names of the hosts come with the rows and the events, so no row moves
  under the pointer after the list shows.
- **Alerts.** On Alerts, the row that a key highlights stays in view when the page grows after the
  list shows.
- **Alerts.** The rows of Alerts and Investigations appear together with the names of their machines
  when the names load in 2 seconds or less.
- **Cases.** Presses at the same time open one case for a rule and a pair of machines. This
  applies to group escalates and to the escalate of one alert. A press right after another press
  opens no second case for the same machines.
- **Cases.** A group escalate that waits for another escalate reads the case of that escalate
  first. If a person closed the case, the alerts go on a new case.
- **Cases.** When Security Onion refuses a case, another press can escalate the same alerts at
  once.
- **Cases.** An escalate tries again when the store is busy. If the store stays busy, soc-ai opens
  no case and asks for a new press.
- **Cases.** A press at the edge of 15 minutes no longer deletes the claim of another press.
- **Cases.** The case of an investigation whose verdict a check lowered names the investigation.
  It held only a general sentence.
- **Cases.** A waiting comment is not sent while its text is not known. A link opens the
  investigation.
- **Cases.** An Escalate press that waits for another press on the same alert names the case of that
  press when the case opens during the wait. Before, the press could say that no case opened.
- **Cases.** A group Escalate press counts an alert of a campaign as on a case when another press
  opens that case at the same time. Before, the answer could count the alert as held by the campaign
  with no case.
- **Cases.** On a PostgreSQL store, two Escalate presses on the same alerts at the same time both
  get an answer. Before, one press could fail with a server error.
- **Investigations.** A row in Needs you, Alerts, Investigations and Campaigns no longer shows "No
  sentence of the reason is left" as its headline.
- **Investigations.** The timeline states in words which machine names soc-ai corrected. The
  summary of the checks names the impact check.
- **Investigations.** The machine name check counts an address in INTERNAL_CIDRS as internal.
- **Investigations.** The machine name check puts an address in the place of a name only when a record
  holds that address. A sentence with such a name and an address that no record holds goes. Before, an
  address that the model invented could stay in the report and support its verdict.
- **Investigations.** When an authorization covers an investigation, its open questions do not
  state that the authorization is missing. This applies to the page and to Needs you. A question
  of the model and a gap about a login, a session or a key stay.
- **Investigations.** With no recorded question, the page shows no heading "Open questions" and no
  button that names questions.
- **Investigations.** A replaced investigation has the heading "This page is a record". Its open
  questions are in a closed fold, and the page does not say that nothing waits.
- **Investigations.** When a campaign holds the decision, the page and the drawer name the
  campaign and link it. They said "Nothing waits on you."
- **Investigations.** The count of the actions also states each comment that follows the case.
- **Investigations.** After a verdict of an analyst, the page names the case of the campaign and
  the person who opened it.
- **Investigations.** After a verdict write or a press of a chat card, the page shows the new
  state of the campaign. When the investigation left the campaign, the page says so.
- **Investigations.** After "Investigate again", the keyboard focus is on the new investigation.
- **Investigations.** An investigation that failed after its report states the verdict of the
  report.
- **Investigations.** A failed investigation offers "Close with no verdict" one time.
- **Investigations.** The hover of a newer investigation that failed states that it did not
  finish. It makes no statement about its verdict.
- **Investigations.** A repeated call no longer shows an instruction for the model.
- **Investigations.** Each citation that the checks line counts as found has a chip. A document id
  that is not in the evidence is dim in the headline and in the summary.
- **Investigations.** The note under the headline states when no citation of the verdict is in the
  evidence. A high confidence with no word states how many citations are not in the evidence.
- **Investigations.** An investigation in progress states its elapsed time one time in its first
  block. A new one says that soc-ai reads the facts of the alert until the facts are present.
- **Investigations.** On a phone, the menu of an investigation opens in the window.
- **Investigations.** An action card names the person who wrote, when soc-ai has the record. It
  named a person whose press wrote nothing.
- **Investigations.** An action card keeps its height after "Confirm dismiss". No other button
  moves under the pointer. The escalate card promises no count while that question is open.
- **Needs you.** Investigations with the general sentence of a changed verdict fold in one line
  only when they have the same rule.
- **Needs you.** When a colleague closes or marks an item first, the row shows the receipt of the
  colleague. The row then offers "Put back in Needs you".
- **Needs you.** A campaign row shows its machines in the order of its title. An arrow shows the
  direction when the campaign has one actor and one target.
- **Needs you.** The count of the alert groups does not go back to its old value after
  a bulk press. The page reads the new count at the end of a press.
- **Needs you.** One sentence states that the grid and the Security Onion API are not reachable.
- **Needs you.** The chip of a type that soc-ai could not read shows "?".
- **Needs you.** The row of a failed hunt states the failure one time, and the open rules show
  their title one time.
- **Needs you.** The line of the investigations with the same result states the longest wait.
- **Needs you.** The headline and the open evidence show no list of document ids in parentheses.
  The chips hold the ids. The headline keeps the id of an event when the sentence needs it.
- **Needs you.** The open evidence and the decided items start in the column of the headline. A
  closed row keeps no empty space from its form.
- **Needs you.** The key o opens the highlighted item when the focus is on a button of the row. An
  open form in the row keeps the page.
- **Needs you.** The reason chip of the rules reads "High, critical, malware or exploit". It
  listed rules of Low severity as "High or critical".
- **Needs you.** The rule strip names the open false positives as the object of its percent. The
  option for weak evidence counts alerts.
- **Needs you.** The focus goes back to the Acknowledge button of a rule after the server refuses
  the press. The error stays until the next press.
- **Needs you.** A copy of the header text has a space between two sentences.
- **Bulk bar.** The line of a bulk Dismiss states the rules that it leaves out. Its result on
  Notifications names notifications.
- **Bulk bar.** The focus goes to the page after a bulk press, and back to the row after the key
  b.
- **Bulk bar.** On a phone, the count and the buttons of the bulk bar share one left edge.
- **Console.** The text of a row keeps the space in a rule name such as "for .click TLD". A list
  of citations at a line end does not stay in the reason of a row.
- **Console.** A role with no machine name stands after the address.
- **Console.** The outline of a clear check box has a contrast of 3 to 1 or more. The focus ring
  of a time segment has round corners.
- **Console.** After a dialog removes the button that opened it, the focus goes to the part of the
  page that held the button.
- **Console.** The path of a machine in the top bar does not show the word "machine" when the name
  does not fit.
- **Console.** The rows of Needs you, Alerts and Hunts appear together with the fault line and the
  grid gap line above them.
- **Console.** A grid gap line stays on the page while the gaps of a new time window load.
- **Hunts.** The hunt page shows the answer of the model first. Other true positives of the time
  range follow in a small line, also on the page of a stopped hunt.
- **Hunts.** "What waits on you" states the work that waits before the closed lead. The page no
  longer asks for Acknowledge on the investigation of a hunt finding.
- **Hunts.** The next step of an older hunt links the newer hunt of the lead, and "Hunt again" is
  then a secondary button.
- **Hunts.** A hunt and its lead keep their result when a new investigation of a finding fails
  with no verdict. The finding card says so and links the newer investigation.
- **Hunts.** A verdict that an analyst sets on a failed investigation of a finding shows on
  the finding card and in the outcome of the hunt. The page of the entity and the campaign page show
  it too.
- **Hunts.** A finding that waits for a free slot shows no "Open an investigation" button. A
  visibility gap with no evidence shows none.
- **Hunts.** The finding card offers "Draft detection" only when the newest investigation of the
  finding is complete. The server refused the draft before.
- **Hunts.** A hunt that could not read the grid counts its queries in words, for example "Both
  grid queries failed." The page of a stopped hunt states the cause one time on the finding card.
- **Hunts.** The first step of the hunt timeline shows the objective.
- **Hunts.** The graph panels show the whole graph on each open. On a phone, the zoom buttons of a
  map have their own row and cover no label.
- **Hunts.** The legend of the hunt map explains the line from the title of a finding.
- **Hunts.** After "Hunt again", the keyboard focus goes to the heading of the new hunt.
- **Hunts.** The status of a hunt that did not confirm a threat shows its counts on a second line.
  The Hosts cell is empty when the findings are not counted.
- **Hunts.** The delete of a schedule asks "Delete this schedule?" with the buttons Delete and
  Cancel. The keyboard focus stays in the panel after each change.
- **Hunts.** The header reads "in the last hour" for a window of one hour.
- **Analytics.** A hit card states its entity one time, and it states the number of events that
  the analytic matched. It said the number of stored documents before.
- **Analytics.** The outcome ledger says that the time filter does not change it, and its captions
  read in the order of the words. The hits cell has no loose separator.
- **Analytics.** The list of the hits follows a change of a status in the Analytics table at once.
- **Leads.** The row of a closed lead starts with the result of the hunt. It started with
  "Malicious:" when no verdict confirmed a threat.
- **Leads.** The receipt of a decision names the colleague when a colleague decided on the lead
  first. The refusal of a press on a closed lead names the person and the reason in words.
- **Leads.** A reopened lead that closed with its campaign offers no "Dismiss again". The server
  refused that press.
- **Leads.** The title of the Promoted pill is true for a lead that an analyst closed on a
  verdict.
- **Leads.** The evidence of an observation has its own line on the lead timeline. The timeline
  counts a finding one time after a new investigation of it.
- **Leads.** The Scoring control stands on the fact line of the lead page, and no line there ends
  with a separator. The box that selects all leads stays beside the title at each width.
- **Leads and hosts.** An observation states its event count, its host count or its rate one time.
- **Campaigns.** One press of "Open one case" gives one row in the changes.
- **Campaigns.** After two campaigns merge, the Undo of an include works, and the row still names
  the analyst and the time.
- **Campaigns.** Include, Exclude, Close and Revoke show that the reason is required. The first
  focus of a campaign dialog is no longer on its X button.
- **Campaigns.** In a phone window, the attack graph shows an actor and its target whole. A wider
  graph states that it scrolls. A keyboard can scroll the timeline, the attack graph and the
  tables.
- **Campaigns.** In the attack graph, each count stands on its own arrow only. An arrow between
  two machines of one column no longer crosses the machine boxes.
- **Campaigns.** The legend of the timeline names each mark, the period of an authorization and
  the time since an earlier decision. The row with a hunt has the name "Decisions and hunts".
- **Campaigns.** The filter button of a machine is easier to see when the filter removes no row.
  So is the outline of the reasons in the close dialog.
- **Hosts.** The Alerts card of a host page counts "investigated alerts" beside the verdicts. It said
  "1 alert" beside a group of four alerts on the Alerts page.
- **Hosts.** Each count word on the cards of a host page agrees with its number, for example "1
  connection record".
- **Hosts.** The mark of a rate departure on the Volume chart stands at the start of its events.
  It stood at the time of the sweep.
- **Hosts.** In a narrow window, Hosts shows the work of a machine under its name. The Work column
  was out of view. On a phone, the chip of a Work line stands above its text.
- **Hosts.** A link to the primary address of a machine opens the host page at the top.
- **Addresses, users and domains.** The page counts and shows a hunt finding whose title names the
  value.
- **Addresses, users and domains.** The page counts each investigation that waits on you. This
  includes one that needs more info and one that only a lead or a hunt finding connects to the
  value. The links open all of them.
- **Ask soc-ai.** The chat refuses the press of an acknowledge card when an alert became a true
  positive after the card. The open card shows the new verdict.
- **Ask soc-ai.** The chat makes no acknowledge card for an alert id that the grid does not hold.
- **Ask soc-ai.** The effect line of an Archive counts the true positives that it takes.
- **Ask soc-ai.** A press on a replaced chat card says that a newer card replaced it. An open card
  reads its state again when a newer card replaces it.
- **Ask soc-ai.** A bulk card and a card on leads or on an observation ask for a note when the
  reason is "Other". The store keeps the note.
- **Ask soc-ai.** The finished card of a Dismiss of leads and other items states the reason of the
  leads.
- **Ask soc-ai.** A chat answer states when the grid did not answer one of its queries. It also
  states each query that the grid rejected and that no later query repaired.
- **Ask soc-ai.** The chat scrolls to a card that arrives. After a quick question, the focus goes
  to the question box. After a press on a card, the focus goes to the result line.
- **Bell.** The Alerts entry of the menu and the bell mark an alert count from an incomplete read
  with a "+".
- **Notifications.** The tab "All" states the loaded notifications and the notifications of the
  window. A "+" marks a minimum.
- **Notifications.** One press of "Dismiss all" takes 200 notifications at most. The label then
  has no "all", the others stay in the list, and a second press takes them.
- **Notifications.** "Show more" goes when nothing more can load. The page then says that more
  notifications can exist, and names the custom time window.
- **Notifications.** The page does not call a window empty when the server left notifications out.
  The empty page states "Checked at".
- **Notifications.** The focus stays in the bell panel or on the page after a press. The page
  shows the rows again at once after an Undo in the bell.
- **State of the system.** The health pill reads the state again when a page or a part of a page
  does not load.
- **Status.** An overloaded or partly read grid is "Degraded" in its row, as on the health pill.
  Status names the console as the reader of a health check that failed.
- **Status.** Status names each missing local feed.
- **Status.** Status, the list pages, the bell, a hunt and an investigation show an analyst no
  link to Settings. Most of these places name the admin. Status shows an analyst no panel that
  only an admin can read.
- **Audit trail.** A write to Security Onion that a stop of soc-ai cuts gets one result in the
  audit trail. The result says that the outcome is not known.
- **Audit trail.** Status names a write that a stop of soc-ai cut, and states what to check in
  Security Onion.
- **Audit trail.** After a restart, soc-ai does not repeat an automatic acknowledge or a campaign
  comment whose result is not known.
- **Audit trail.** soc-ai sends no automatic acknowledge and no campaign comment when its store
  cannot save the open write.
- **Campaigns.** soc-ai does not repeat a comment on the case that Security Onion did not confirm,
  because the case can hold it. Status names the comment and states what to check.
- **Campaigns.** soc-ai sends the request of a case comment one time. The general answer 400 of
  Security Onion brings no second request, because the case can hold the comment.
- **Bulk bar.** The result of a bulk Acknowledge that a restart cut no longer says that the cut
  record got no write. It says that Security Onion did not confirm the writes of that record.
- **Audit trail.** After a restart, soc-ai does not repeat an automatic acknowledge that got no
  answer from Security Onion.
- **Audit trail.** After a restart, soc-ai does not repeat an automatic acknowledge that got an
  answer of 5xx or the general answer 400. Status names it and states what to check.
- **Campaigns.** A stop of soc-ai after a comment on the case, and before the campaign records it,
  sends no second comment.
- **Audit trail.** The count of failed audit writes leaves out the retries of waiting records.
- **Audit trail.** soc-ai masks more forms of a credential in an audit record. Examples are a
  value of a cut JSON text, and a value after a line break as a code, a Python prefix or a quote.
- **Setup health.** A login error with no text names its type. The hint of the alerts filter names
  Apply changes.
- **Settings.** The field of the alerts query shows the whole default query.
- **Settings.** The forms of a new user and of a new API token have labels, and the user form
  states the password rule.
- **Settings.** The confirm field of a connection edit is empty until you type. The focus goes
  into the edit form and back to Edit.
- **Settings.** Three rows of Behavioural profiles show no setting key. The search still finds
  them by the key.
- **Settings.** When you come back during an open Apply, the page shows the answer. After a
  refusal of one change, the other rows show their saved values. An edit that you type during or
  directly after an Apply stays.
- **Settings.** The section list shows the active section after a link, and its last entry is
  inside the window. A link to another section opens it at the top, below the top bar.
- **Settings.** At a small width, no button covers the control that removes one unsaved change. A
  command of a setup check stands on one line that scrolls.
- **Settings.** The redaction preview counts identifiers, so the sentence agrees with the counts
  above it. Internal identifiers states "always on" one time in each row.
- **Detection tuning.** The intro fits each rule in the list, and the reasons name the verdicts in
  full. A reason says "an analyst changed 2 verdicts to false positive". It said "FP-overrides". A reason does not say "all false positive" when a verdict is needs more info.
- **Leads.** A lead counts the verdict that its hunt counts. After an analyst sets the verdict of a
  failed investigation, the lead closes on it. When a newer investigation fails, the earlier verdict
  stands. The lead page said that the finding had no verdict.
- **Leads.** The refusal of a press on a lead that a hunt closed makes no claim on the result of the
  hunt.
- **Investigations.** On a phone, a row shows its verdict, its status and its time under the name.
  The list cut each verdict. A list that is wider than its panel says that it scrolls.
- **Investigations.** The page of a false positive states the decision on its rule one time.
- **Investigations.** The cause of a failed investigation names no internal field.
- **Investigations.** The rows of the Needs you view of Investigations keep their place when the
  count of decisions loads.
- **Host page.** A verdict of the day before no longer reads "today".
- **Chat.** The effect of an open bulk card says that its counts are of the time of the card, when an
  investigation changed after it.
- **Chat.** The chat panel keeps a question that the analyst sends while the panel reads the stored
  thread, and shows its answer.
- **Chat.** The chat panel shows the starter questions after it reads the stored thread, so a press
  on a question is not lost.
- **Chat.** Text in the question box stays when the analyst presses a starter question or when the
  server refuses a question.
- **Chat.** The question of Resolve in chat goes in the box when the analyst closes the chat panel
  before the panel reads the stored thread.
- **Chat.** A question that did not reach the server goes back in the question box when the chat
  panel reads the thread again.
- **Test bench.** The planted outbound copy shows its lead at each start hour of a copy with
  `--seed`.
- **Test bench.** The network model of a copy starts no program to count the processors.
- **Test bench.** The local test bench moves the time of each campaign record of the second analyst,
  also on a busy machine.
- **Alerts.** The question before an escalate of more than one alert group states how many alerts a
  campaign holds.
- **Alerts.** The line of the verdict counts says "Investigations", because one investigation can
  cover more alerts.
- **Alerts.** Bulk Investigate of selected alerts says "soc-ai investigates 1 selected alert." It
  also states the alerts that soc-ai skipped.
- **Alerts.** A compact row keeps its two addresses on one line. A long chip goes to a line of its
  own, and the shield stays beside the rule name.
- **Alerts.** A verdict of a person with no reason names the person one time.
- **Alerts.** An acknowledge says when a part of the grid did not answer the read. The row then has
  an amber mark until the next read of the list. The message of the bulk bar and the action card of
  the chat say it too.
- **Chat.** The card of a group escalate says when soc-ai did not read every alert of the alert
  group. The card then states that the change is partial.
- **Investigations.** A cancelled investigation says that a person cancelled it.
- **Investigations.** A line of the head and a line of the step bar no longer start with a
  separator.
- **Alerts.** The progress line of a sweep gives the reasons of the skipped alerts.
- **Alerts.** Previous and Next in the drawer go on after an acknowledge takes the alert group out
  of the list.
- **Alerts.** A link to an older investigation shows the place of its alert group in the list.
- **Alerts.** Next in the drawer no longer opens one alert group again.
- **Investigations.** A phone shows the delete button of each row.
- **Investigations.** The rows of the view Needs you stay in place when the count of the decisions
  arrives.
- **Investigations.** A scan in a campaign that got answers says "The scan got answers" on the list,
  on its own page, and on the campaign page. The list said "Attack succeeded".
- **Investigations.** The impact words follow the stage of the investigation. A scan in a campaign
  at the stage Access said "Attack succeeded" on its page.
- **Campaigns.** The key of the timeline has one sample for each color of the chart. The marks at an
  edge stand side by side. The period of an authorization and the time since the earlier decision no
  longer cover each other.
- **Campaigns.** One alert on the timeline stands at the time of its event.
- **Campaigns.** The dialog "Record authorized activity" says that the label is required. It shows
  no warning when no investigation is outside.
- **Cases.** The reason of an action shows no field name, tool name or document id.
- **Cases.** A second escalate of an investigation names the case of the first one.
- **Cases.** The question of an escalate says when soc-ai cannot count the alerts.
- **Cases.** The question of a comment names its case one time.
- **Console.** Each headline on a list row ends with a period.
- **Console.** The question after the key d stays inside the window.
- **Needs you.** An investigation of a hunt finding with no alert shows the severity of the finding.
- **Needs you.** The fold "Decided from this list" names the rule and the machines of each item.
- **Needs you.** The check box and the buttons of a pressed row are off until the page reads the
  list again. A change of the selection during the press does not free them.
- **Needs you.** The line of a row keeps an account name of three words, such as svc_sql_prod.
- **Needs you.** Under 24 hours, the header states "in the last 24 hours" one time.
- **Needs you.** At 390 px a long rule name in the line of the same activity shows whole.
- **Needs you.** The name and the time of a decision stay on one line in a wide window.
- **Needs you.** The link "Open Status" starts in the column of the fault text.
- **Console.** The sentence of a receipt uses up to 100 characters of a wide column.
- **Bulk bar.** The line of an Archive says that the records leave the lists. It says that those
  that wait leave Needs you too. The glossary says the same.
- **Bulk bar.** The line of a Restore says that the records go back to the lists. It says that those
  that wait come back to Needs you too.
- **Chat.** An action card states how many investigations the press takes after a change.
- **Bulk bar.** With no reason picked, the line of the bar names the Dismiss and the Archive.
- **Bulk bar.** On a phone, a shade shows that the text of the bar continues below.
- **Bulk bar.** The bar, the fold of presses and the action card of the chat say "Undid the
  dismissal of 2 items."
- **Needs you.** A Low or Medium rule that soc-ai holds as malware or an exploit states that cause.
- **Menu and help.** The chart "How this flows" states that the sidebar counts the threat decisions
  and that the page counts the housekeeping decisions too.
- **Menu and help.** The glossary and the help menu promise plain words for each term. They promised
  one sentence, and most terms have two.
- **Keyboard and screen reader.** The sheet of the shortcuts states that Escape clears the
  selection.
- **Keyboard and screen reader.** The line of the key c says "Open Ask soc-ai". On a list page the
  chat has the scope General.
- **Status.** Local feeds names a partial feed and a stale feed.
- **Status.** Verdict quality states one time that no eval has run.
- **Settings.** The backups row of Diagnostics shows the backup command one time.
- **Status.** Setup health no longer repeats the class name of a connection error.
- **Settings.** The bar of the unsaved changes stands 16 px above the page edge.
- **Settings.** The search marks no section, and it writes a group as the section list does.
- **Settings.** A Connections field shows its focus in blue. The red ring looked like an error.
- **Settings.** A check box takes a press up to 6 px outside its edge on a phone.
- **Leads.** Related objects state the result of the hunt of an open lead. They read "Hunting" after
  the hunt ended.
- **Leads.** A row of the lead timeline starts with the time that the rows sort on.
- **Leads.** A lead reads "In progress" while its hunt investigates the findings. It read "Hunted".
  The host page says the same.
- **Leads.** The panel Related leads names each lead with the words of its own page.
- **Leads.** The hover of a lead that soc-ai closed on false positive verdicts reads "Closed. The
  lead hunt confirmed no threat."
- **Campaigns.** "Related, not proven" reads "Hunted" for a lead whose hunt ended.
- **Hunts.** The map draws a finding with the verdict false positive in the neutral tone.
- **Hunts.** "Why soc-ai hunted" counts only the observations that the hunt read, and states how
  many are newer.
- **Hunts.** The next step of a hunt that could not read the grid says to hunt again when the grid
  is reachable.
- **Hunts.** The brief states the answer of the hunt one time, except when the finding is a false
  positive.
- **Hunts.** The step "Findings synthesis" reads "done" while soc-ai investigates the findings.
- **Hunts.** No line of the facts of a hunt ends with a separator.
- **Hunts.** Below 768 px, each row of the list shows its status under the objective.
- **Hunts.** The chip of a hunt with a confirmed threat reads "1 threat finding confirmed". The list
  shows the counts on a second line when the hunt has more threat findings.
- **Hunts.** The headline of a hunt that read nothing states the outage and the failed queries only.
- **Analytics.** The approve form and the reject form hide the effects of the other buttons.
- **Hosts.** The Hosts list and the host page read their rows and their work again after a press or
  an Undo in the chat.
- **Hosts.** The host page and the Investigations list write "No true positive waits on you." for
  the count 0.
- **Hosts.** The Hosts table keeps the host name in view when you scroll it sideways.
- **Hosts.** The Work box of a host states the last 24 hours one time, and one true positive in one
  line.
- **Hosts.** The note on quiet machines shows only when the Hosts list hides a machine.
- **Hosts.** A weak Addressing fact reads "static" or "DHCP".
- **Addresses, users and domains.** An entity page with an investigation that waits no longer ends
  with a sentence that no alert names the entity.
- **Addresses, users and domains.** An entity page reads its answer again after a decision that
  changes what waits.
- **Investigations.** A verdict that an analyst sets on a failed investigation replaces the older
  investigation of the same alert. Needs you, the entity page, the Investigations list, and the
  investigation page then agree.
- **Checks of a verdict.** When a check removes the summary of the model, the verdict block shows
  the reason that the model wrote. The action card does not repeat it.
- **Checks of a verdict.** In the drawer, the verdict block states the reason of a check that
  changed the verdict.
- **Checks of a verdict.** Under an authorization that holds, "Open questions" no longer shows a
  sentence such as "No authorized login explains this session."
- **Bell.** The bell panel shows the faults of the last 24 hours above its list, three at most, with
  their links.
- **Bell.** The red mark of the bell goes with the next read after a fault ends or after its
  dismissal.
- **Menu and help.** The menu shows a question mark and the bell shows no mark while soc-ai does not
  answer.
- **Menu and help.** The menu counts the alert groups again at once when Elasticsearch answers
  again.
- **Chat.** The last line of the conversation stays whole when the state line, the first step of an
  answer or a card shows.
- **Chat.** An answer with no card does not count a proposed change under it.
- **Chat.** A card that ended has no warning border and no warning. A finished acknowledge card does
  not repeat the title of the proposal.
- **Chat.** The suggested questions show after the panel read the stored conversation.
- **Chat.** The reason of a refused card press stands under the button and stays in view.
- **Needs you.** "Select all" states the exact number of items that the press takes when more
  investigations can wait than soc-ai read. The line after the press then states "More investigations
  can wait." The page stated "At least" before the exact number.
- **Needs you.** "Select all" states a minimum when soc-ai could not read one type of item. The page
  stated the number as the whole number.
- **Needs you.** After "Select all", the bar states "1 rule is selected." when one rule stays in the
  list. The bar stated "All 1 rule are selected."
- **Needs you.** A High investigation stays in the list when more than 200 investigations wait. The
  read kept the 200 investigations with the worst impact.
- **Demo.** Each cited record of a demo investigation shows as a readable line. Three investigations
  showed the ids of their records.
- **Demo.** The list of work that soc-ai did by itself holds the investigations and the acknowledged
  alerts of the demo. Their stored actor was not the actor of the automatic triage.
- **Demo.** The interactive demo finds the process of the demo grid when a file handle closes during
  the search. The memory check could leave the grid out until the next start.
- **Chat.** A chat turn that reaches its time limit while a tool returns its result states the time
  limit and names its tools. When an earlier tool result exists, the chat answers from it. The turn
  ended as a general failure.
- **Hunts.** A hunt that reaches its time limit while a tool returns its result writes its partial
  report. The hunt ended with an error and no report.
- **Console.** A page that opens from the menu or from a link starts at the top. When the analyst
  pressed the menu while Space, Page Down or End still moved the page, the next page opened up to one
  screen down. A new section of Settings had the same fault. Back and Forward return to the place that
  the analyst left.
- **Console.** After a refused write in a confirm with no field, the focus goes to Cancel each time.
  Before, the focus could stay on the page when the browser drew a frame before the console showed
  the end of the write. The next letter was then a shortcut of the page. An example is Undo on an
  included investigation of a campaign.

## [1.6.3] - 2026-12-24

### Upgrade

- **Migrations.** The release has no migration. The store stays at migration 0082. An update from
  1.6.1 or earlier also needs the steps of the section "Upgrade" of 1.6.2.
- **Data directory of a manual Docker install.** Before the update, run
  `docker exec soc-ai printenv SOC_AI_DATA_DIR`. If the command prints a value other than
  `/var/lib/soc-ai/data`, do the steps of the section "Data directory" in `docs/DOCKER.md` first.
- **Backup of the store.** Run `soc-ai backup` before the update.
- **Prebuilt image.** Run `git pull`. Set the new release in the line `SOC_AI_IMAGE_TAG` of `.env`. Run
  `docker compose pull soc-ai`, then `docker compose up -d`. Check that `/healthz` reports the new
  release.
- **Docker image from source.** Run `git pull && docker compose up -d --build`.
- **Systemd install.** Copy the new tree to the host, run `uv sync`, build the console, and restart
  the `soc-ai` unit.
- **Local demo.** `docker-compose.demo.yml` now starts the demo with 5 private copies. Set
  `SOC_AI_DEMO_COPIES=0` to keep the replay demo.

### Added

- **Public demo with private copies.** A visitor of the demo can act on the sample data. The first
  action makes a private copy, and each later action changes only that copy. The visitor can
  acknowledge, escalate, dismiss, change a verdict, decide on a rule, a lead, or a campaign, and
  press a bulk action. An action that the product refuses makes no copy. A scripted model takes the
  place of the model in a new investigation. The code is off by default. With `SOC_AI_DEMO` off,
  soc-ai makes no copy.
- **`SOC_AI_DEMO_COPIES`.** The number of private copies of the demo, from 0 to 100. The default is
  0, which keeps the replay demo. `docker-compose.demo.yml` sets 5, and `render.yaml` sets 0. Only
  an environment variable sets it.
- **`SOC_AI_DEMO_PUBLIC_ORIGIN`.** The address of the demo in the browser. The demo with private
  copies accepts an action from this address only. The default is empty, which permits a loopback
  address only. Only an environment variable sets it.
- **Check of the demo settings at the start.** soc-ai checks `SOC_AI_DEMO_COPIES` and
  `SOC_AI_DEMO_PUBLIC_ORIGIN` at each start, also with `SOC_AI_DEMO` off. A value that is not valid
  stops the start. `SOC_AI_DEMO_COPIES` accepts a whole number from 0 to 100, and an empty value
  means 0. `SOC_AI_DEMO_PUBLIC_ORIGIN` accepts an empty value, or one http or https origin with no
  path.
- **History file in the image.** The image holds the generated history of the demo, which adds about
  49 MB, or 10 MB compressed. A build stage writes the file. Only the demo with private copies reads
  it.
- **Scripted model of the public demo.** With `SOC_AI_DEMO_COPIES` above 0, a visitor can
  investigate each alert of the demo. A script takes the place of the model. The searches, the
  citations, and the evidence gates run on the sample data. "Investigate again" on a backtest replay
  starts an investigation of an alert that the sample data holds.
- **Hunt questions of the public demo.** With `SOC_AI_DEMO_COPIES` above 0, a listed question opens
  the sample hunt of that question. The demo refuses each other question. "Hunt with this" states
  that the demo has no sample hunt for the analytic. "Hunt this entity" leaves a hit unread, because
  no new hunt starts.
- **Chat of the public demo.** With `SOC_AI_DEMO_COPIES` above 0, the suggested questions of a new
  investigation get an answer from its report. "Resolve in chat" on a new investigation has an
  answer too. When the demo refuses a question, the chat shows the reason and keeps the question in
  the box.
- **Case page of the public demo.** With `SOC_AI_DEMO_COPIES` above 0, the link of a case opens a
  page of the demo. The page shows the case, its alerts, and its comments. Only the visitor who
  opened the case can read it. The page of a case of the sample data is open to each visitor. The
  dialog "Open one case" of a campaign and the line of its decision name the sample case.
- **Copy and origin in the console of the public demo.** With `SOC_AI_DEMO_COPIES` above 0, the
  banner states what an action changes, and it holds "About this demo" and "Reset my copy". A chip
  names each investigation and each hunt as recorded, sample, or scripted. A page that the demo
  refuses shows the reason. A reset does not start the counts of writes, investigations, and cases
  again.
- **End of a private copy.** A copy ends after 30 minutes with no action, after 2 hours, or when the
  demo restarts or sleeps. A full demo can end a copy after 5 minutes with no action. The idle time
  counts from the last action of the visitor. The reads that an open page repeats do not set it back.
  A page that a visitor leaves open thus holds no place in a full demo.
- **End of a copy in the banner.** The banner of the public demo shows the end of a private copy on
  an open page. The visitor does not have to open another page. A visible page reads the state of
  the copy one time in each minute. It also reads the state when the window gets the focus and when
  the network comes back. A press after the end of a copy gets the message that the copy ended, also
  when the request waited in the queue. The page then sends no action on a record until the
  visitor loads it again.
- **Address limits of the public demo.** In the demo with private copies, the limits of one address use
  the /56 prefix of an IPv6 address. A provider gives a home a network of this size or smaller, so
  one home has one share. Behind a proxy, these limits need `PROXY_TRUSTED_IPS`. One address then
  holds at most 3 copies and a part of the request queue. It holds 1 of the 3 investigation places
  while visitors of other addresses use the demo.
- **Shared address in the public demo.** All visitors can have one address when no setting names the
  proxy. The limits on new cookies and on requests with no cookie then do not hold for that address.
  A new visitor can thus still open the demo. One client with many cookies can then use all copies.
- **Files of the console in the public demo.** In the demo with private copies, the files of the
  console have 72 places of their own. One address can use 24 of them. A file above that number waits
  for 30 seconds at most. A flood of other requests does not take these places.
- **Limits of a connection in the public demo.** In the demo with private copies, each wait of a
  connection has a time limit. The demo holds at most 700 open connections. At this limit, a
  connection in its first 2 seconds does not end first, unless most connections have no request.
  A client that is gone loses its places in a few seconds. These limits need Linux and
  `docker/demo-entrypoint.sh`. When the demo with private copies starts without them, the app writes
  one warning at its first request.
- **Waiting connections in the public demo.** In the demo with private copies, the system holds at most
  128 connections that wait before the app accepts them. A connection above that number tries again
  after 1 second. The limit is the option `--backlog 128` in `docker/demo-entrypoint.sh`.
- **Body of a write in the public demo.** In the demo with private copies, the app reads the whole body of
  a write before its other layers work. A client that sends a body slowly thus uses less CPU.
- **Time limit of an investigation in the public demo.** In the demo with private copies, an
  investigation can take 180 seconds. A longer one ends with an error.
- **Slow downloads in the public demo.** In the demo with private copies, a slow download can end while
  another file waits for a place. The rule starts when a file waits for more than 1 second. Each
  download then has 3 seconds with no demand, or 1 second when more than 72 files wait. After that
  time, it needs a mean speed of 16 KB in one second. The slowest download ends first. When more than
  72 files wait, each download below this speed can end.
- **Refusals of the public demo at the connection.** The demo with private copies refuses a request
  that has both a Content-Length header and a Transfer-Encoding header. A busy demo gives a browser
  that loads a page a short page with the time to wait. A malformed request leaves one line in the
  log.
- **Reader of the sample data.** In the demo with private copies, a visitor with no copy reads the
  sample data from a read-only file. A connection holds no copy of the data in memory.
- **Proxy variables of the host.** The demo with private copies ignores the proxy variables of the
  host for its grid client.
- **Free memory of the public demo.** The demo with private copies gives free memory back to the
  system after a load and after the end of a copy. New copies can then start again. The memory check
  for a new copy does not count the pages of files.

### Changed

- **Stop of the local demo.** The quickstart gives the commands that stop and remove the local demo. It
  also names the address to open and the setting for another port.
- **Start of the demo container.** `docker/demo-entrypoint.sh` starts `scripts/demo/demo_grid.py` as
  the fake grid when `SOC_AI_DEMO_COPIES` is above 0. With 0, it starts `scripts/demo/mock_es.py` as
  before.
- **Bytecode in the image.** The image holds the bytecode of Python, which adds about 95 MB. Before, each
  start compiled the source files again. With 0.1 CPU, the demo with 10 copies gave its first answer
  after 93 to 158 seconds in 12 starts on a test machine, with a median of 97 seconds. Before, a
  start took 136 seconds. The bytecode serves a real deployment too.
- **Health check of the image.** The health check of the `Dockerfile` also asks the port of the demo when
  `SOC_AI_DEMO` is on. The check of a real deployment asks the same addresses as before.
- **Time zone of the demo.** The start files of the demo set `SO_TIMEZONE` to UTC, because the
  baselines of the sample data use UTC hours.
- **Baselines of the public demo.** The baselines come from 28 days of generated history. soc-ai
  computed them when the demo was built. The volume of the host page follows the measured hours of
  that history.
- **Addresses of the public demo.** The public addresses in the sample data are documentation
  addresses. They belong to no other party.
- **Community ids of the sample data.** Each community id of the demo data is calculated from the
  addresses, the ports, and the protocol of its record. The data gate refuses an id that no flow of
  the same file explains.
- **Departures of the public demo.** Each departure with more activity than its baseline names
  records that a search finds. The sample data also holds the DNS record of each alert that shows
  its question.
- **Names in the public demo.** The host names in the sample data are reserved names or well-known
  services. The cloud provider in the sample data is invented.
- **Gate of the demo data.** The gate also checks host names, IPv6 addresses, and the values inside
  base64 and hex text. It finds a public IPv6 address after a field name and a real domain in the form
  of a field or a mail address. It also reads the demo programs.
- **Proxy settings of the demo container.** `docker-compose.demo.yml` passes `PROXY_TRUSTED_IPS` and
  `SOC_AI_DEMO_PEER_CHECK` to the demo. An operator with a proxy sets them with no edit of the file.
- **Gate of the public tree.** The leak gate finds a given name of a person in each letter case.
- **Nightly quality check in the demo.** The schedule of the nightly quality check starts no check
  when `SOC_AI_DEMO` is on. This includes the replay demo, where `SOC_AI_DEMO_COPIES` is 0. The demo
  has no model, so a check there measures nothing.

### Fixed

- **Fresh sample data at each start of the demo.** A start of the same container kept the store of the
  last start. The sample hunt in progress then showed "Hunt failed", and the times of the alerts did
  not agree with the times of their investigations. The demo now deletes its store at each start and
  makes a new one. It deletes only a store that it made itself. It keeps a store that holds an
  investigation, a hunt, a user, a token, a setting, a saved view, or a chat message of another use. It
  does not check other records, such as a runbook. It keeps each store that it did not make and logs
  one line. This change applies to both forms of the demo. With `SOC_AI_DEMO` off, soc-ai deletes no
  store.
- **Origin and event time of a new investigation in the demo.** In the demo with private copies, a new
  investigation showed "recorded investigation" and the time of its start as the event time until its
  verdict. It now shows the scripted model from its start, and it shows the event time when the
  investigation ends.
- **Certificate error at the start of the local demo.** Each start of the demo logged an error about a
  certificate file that the container does not have. `docker-compose.demo.yml` now leaves
  `SOC_AI_TLS_CERT` and `SOC_AI_TLS_KEY` empty, because the demo serves plain HTTP. The hosted demo
  still logs the line.
- **Campaigns after a verdict that changes during a rebuild.** A rebuild read the investigations
  before its record of the state. A verdict that changed between the two reads was missing from the
  campaigns until the next change or the next start of the app. The rebuild now reads the record of
  the state first.
- **Action state after an override.** After Dismiss and Override verdict on one page, the new action
  showed the dismissal of the old action and hid its buttons until a reload. The new action now
  shows its own state.
- **Reload of the console after a refused part.** When the server refused one part of the console, the
  page could load again without end. The console now loads the page again at most one time in
  5 minutes. It does not load the page again when the server answers with status 429 or 503. The
  place of the part then states that the part did not load, and it has a button that loads the page
  again. This change applies to a real deployment too.
- **Verdict in the Alerts drawer on a slow server.** The drawer of an investigation in progress sent a
  new read each 2.5 seconds, also when the last read had no answer. It then dropped the older answer.
  When each answer took more than 2.5 seconds, the drawer never showed the verdict. The drawer now
  waits for the answer, and sends the next read 2.5 seconds later. This change applies to a real
  deployment too.
- **Entity graph of the public demo.** The graph marks a documentation address as external when
  enrichment does not describe it. The sample data gives these addresses to external hosts. The
  graph of a deployment with `SOC_AI_DEMO` off does not change.
- **Raw messages of the public demo.** The raw message of each sample alert names the source address
  and the source port of that alert.
- **Beacons in the public demo.** The sample data holds each connection of the two beacons that the
  investigations and the hunt describe.
- **Chat answers of the public demo.** The recorded answers of the chat state only what the sample
  data proves. The answer about the peers of a host gives no daily rate, and it names each port of a
  peer that it lists. The answer about the scope of a hunt names the datasets and the host filters of
  its searches. The answer about an investigation with no verdict says that it has none.
- **Texts of the investigations and the hunts in the public demo.** The texts state only what a sample
  record shows. The counts, the periods, and the times agree with the sample data. The demo corrects
  the summary and the report of a recording where the sample data contradicts them. The model notes of
  a recording are unchanged. The reports no longer call a host or a rule new when the sample data holds
  earlier records.
- **Standing decision in the public demo.** The standing decision on the IP lookup rule counts the
  alerts that the sample data holds. Each alert that the decision covers is acknowledged.
- **Runbooks of the public demo.** The scan schedule, the backup schedule, and the count of the
  verdicts in the sample runbooks agree with the sample data.
- **Order of the records in the public demo.** The logon on the backup server comes before its
  upload, and the alert comes after the upload ends. The certutil download comes after the start of
  the program.
- **Origin chips of the public demo.** The chip names a record that a person or a script wrote as a
  sample. Before, each investigation and each hunt had the name "recorded". The banner of the
  replay demo states the same origin, and that the recordings hold corrections. The text of the chip on
  a recorded investigation states that the demo replaced its names and corrected its summary and its
  report. It also states that the model notes are unchanged. The page of a written investigation names
  no model. Before, the replay demo named the configured model there.
- **"Resolve in chat" in the public demo.** Each sample page that shows the button has a recorded
  answer.
- **Chat of the replay demo.** The chat keeps each question and each answer until the page loads
  again, and the suggested questions stay under the answers. Before, each question removed the one
  before it.
- **Open questions of a settled verdict.** The investigation page shows "Investigate again with these
  questions" only when the verdict is Needs more info or Inconclusive. The server refused the press
  for each other verdict. This change applies to a real deployment too.
- **New hunt and "Hunt with this" in the replay demo.** The New hunt drawer and the confirm of "Hunt
  with this" state that the demo starts no new hunt. They also state that the button opens a sample
  hunt. Before, they stated that the hunt starts at once. The note on that page calls the hunt a sample hunt.
- **Title of an investigation that does not load.** The title row wraps on a narrow screen. Before,
  the title showed one letter on each line at a width of 390 pixels.
- **Refusal of new questions.** The server refuses new questions on an investigation with another
  verdict. The refusal now names the verdict in plain words and tells the analyst to load the page
  again. Before, it showed internal code words. This change applies to a real deployment too.
- **Sign-in page and host page of the demo.** The sign-in page states that the demo has no accounts
  and opens the console. The host page no longer tells a visitor of the demo to sign in.
- **Lock of the replay demo.** The lock reads the raw path of a request. A path with an encoded
  question mark no longer passes the lock.

## [1.6.2] - 2026-12-23

### Upgrade

Do the steps from the top to the bottom.

#### Before the update

- **Data directory of a manual Docker install.** Up to 1.6.1, `.env.example` held the line
  `SOC_AI_DATA_DIR=data`. In Docker, that line puts the store, the sessions, and the signing key in
  the container layer. A rebuild, a `docker compose down`, or any other recreate of the container
  deletes them. Run `docker exec soc-ai printenv SOC_AI_DATA_DIR`. If the command prints a value
  other than `/var/lib/soc-ai/data`, do not update yet. Do the steps of the section "Data
  directory" in `docs/DOCKER.md` first. These steps copy the data out, correct `.env`, and put the
  data on the volume. A PostgreSQL store has steps of its own in that section. For a stopped
  container, run `docker start soc-ai` before the check. An install made by `./setup.sh` writes
  `/var/lib/soc-ai/data` and needs no step.
- **Backup of the store.** The first start of the new release runs five migrations, and soc-ai has
  no schema downgrade. A rollback therefore needs a backup from before the update. In Docker, make
  the backup and copy it to the host:

  ```bash
  docker exec soc-ai python -m soc_ai backup --out /var/lib/soc-ai/data/backup.tar.gz
  docker cp soc-ai:/var/lib/soc-ai/data/backup.tar.gz \
    ./soc-ai-preupgrade-$(date -u +%Y%m%dT%H%M%SZ).tar.gz
  docker exec soc-ai rm /var/lib/soc-ai/data/backup.tar.gz
  ```

  On a systemd install, run `uv run soc-ai backup --out <file>` in `/opt/soc-ai`. For a PostgreSQL
  store, use `pg_dump`. The section "PostgreSQL store backup" in `docs/DOCKER.md` and in
  `docs/DEPLOYMENT.md` gives the command.
- **Read of the audit chain head.** After the update, a failed read of the chain head stops each
  acknowledge, escalation, and comment while `AUDIT_FAIL_CLOSED` is on. An ES identity with no read
  privilege on `soc-ai-audit-*` gets such a failure. Before, soc-ai started a new chain and the
  action went on. The doctor of 1.6.1 checks the read privilege in the row `audit write grant`. On
  1.6.1, run `docker exec soc-ai python -m soc_ai doctor` and read that row. On a systemd install,
  run `uv run soc-ai doctor`. A PASS needs no step. A FAIL, or a WARN that names `read`, needs the
  grant before the update. Run `scripts/setup-audit-index.sh` on the Security Onion manager, as the
  hint of the row states. On a WARN that soc-ai could not query the privileges, correct the grid
  connection. Then run the doctor again. After the update, the doctor has the row
  `audit chain head`, which checks the read of the head itself.
- **Setup file with `LLM_ROUTE=2`.** `setup.sh` offers no cloud route in this release. A
  `setup.conf` with `LLM_ROUTE=2` stops `./setup.sh` before it writes `.env`, on a fresh install or
  a reconfigure. `./setup.sh --auto` keeps an existing `.env`, and then the stop does not occur. An
  install that runs today keeps its `.env`, and the update changes no setting. To keep a cloud
  provider, set its values in `.env` by hand. The section "Cloud route of the installer" in
  `docs/SAFETY_MODEL.md` lists them. Then remove the `LLM_ROUTE` line from `setup.conf`, and add
  `ANALYST_CLOUD_REDACTION=true` to it. A gateway outside the network with the redaction off stops
  `./setup.sh --auto` on a fresh install.

#### Update

Do the one entry that agrees with the install.

- **Prebuilt image.** For an install made by `./setup.sh --prebuilt`, do the steps in this order.
  Run `git pull`, because a new compose file can add a volume. Set the new release in the line
  `SOC_AI_IMAGE_TAG` of `.env`. Run `docker compose pull soc-ai`, then `docker compose up -d`. Check
  that `/healthz` reports the new release. A tag in front of the pull alone starts the old release
  again. The section "Update of a prebuilt install" in `docs/DOCKER.md` gives the commands.
- **Docker image from source.** Run `git pull && docker compose up -d --build`. The command builds
  the image and recreates the container.
- **Systemd install.** Copy the new tree to the host, run `uv sync`, build the console, and restart
  the `soc-ai` unit. The section "Update" in `docs/DEPLOYMENT.md` gives the commands.

#### After the update

- **Check of the new release.** In Docker, run `docker compose exec soc-ai python -m soc_ai doctor`.
  On a systemd install, run `uv run soc-ai doctor`. Read each FAIL row and each WARN row.
- **Migrations 0078 to 0082.** The first start after the update runs these migrations on the store.
  Migration 0078 gives each repeated event sequence of an investigation a new value and adds a
  unique index. Migration 0079 does the same for each repeated event sequence of a hunt. No event
  is lost, and the order of the events does not change. Migration 0080 adds the archive columns to
  the investigations, the hunts, the leads, and the campaigns. It adds the author of each chat
  message. It also adds three tables: `action_proposals`, `bulk_presses`, and `notification_states`.
  Migration 0081 adds the column `press_ended_at` to the escalation ledger. Migration 0082 adds the
  columns `no_answer_title` and `no_answer_case_id` to the same ledger. Migrations 0080, 0081, and
  0082 change no existing value.
- **Open escalation claims.** The first start also ends the press of each claim that has no case id,
  because a restart ends each press. The next press on such an alert compares the claim with the
  case links of Security Onion. This change needs no step.
- **Daily audit indices.** soc-ai 1.6.1 and earlier wrote one audit index for each UTC day, and each
  index holds a shard of the grid. Merge these indices into monthly indices. Run
  `scripts/consolidate-audit-indices.sh` as root on the Security Onion manager. The first run prints
  the plan and changes nothing. Then run the script again with `--apply`. On a grid at its shard
  limit, add `--raise-limit` with a value some tens of shards above the current count. The script
  restores the old limit when it exits. The section "Upgrade" of `docs/SECURITY-ONION-SETUP.md`
  gives the commands.
- **Audit records of the bulk presses.** Each intent record of a bulk press holds up to 500 ids. This
  change needs no step.
- **Dismissals of the bell.** An older console kept the dismissals of the bell in the browser. The
  first load after the update sends them to the server. The two keys of the browser then go. This
  change needs no step.

#### Public mirror

- **Secret scan of the mirror build.** This step is for the publisher of the public mirror. The
  mirror build now stops when gitleaks 8.30.1 is not in the cache. Run
  `scripts/gitleaks-scan.sh --fetch` one time before the first mirror build of this release. The
  script downloads the pinned release and checks its sha256.

### Time filter

- **Every page.** Each list page has a time filter, and the address keeps the window. A reload, Back,
  and a shared link keep a custom window. Each count and each list of a page reads the window of the
  page, or states its own window on screen.
- **Defaults.** Needs you, Campaigns, and Backtest open on all time. Alerts, Notifications, the host
  page, and the entity page open on 24 hours. Hosts and Hunts open on 7 days. Status opens on 30
  days. Investigations opens on 24 hours, and on 30 days with a verdict filter.
- **Needs you.** The presets are 24 hours, 7 days, 30 days, all time, and older than 30 days. All
  time is the default, so no threat decision hides behind a window. Each list and each type chip
  reads the window. Under a filter the header states the part, for example "30 of 137 items, older
  than 30 days." At all time one line states the old items, and its press sets the filter "older
  than 30 days".
- **Alert groups of Needs you.** Under a page window, the item of the alert groups counts the groups
  of the window, capped at its last 30 days. The row states the window, and the cap when the cap
  cuts the window. At all time the item keeps the 7 days of the badge and states them.
- **Host page and entity page.** The time filter replaces the toggle of 24h and 7d. Each read of the
  page sends the window, and each panel and each count names it. The count of what waits on the
  operator reads every age and states that. A user page and a domain page have the filter too.
- **Hosts.** The time filter bounds the findings, the departures, and the new machines of each row,
  and each count states its span. The census card of the new machines counts the window of the page
  and names it. The waits and the open leads count at any age.
- **Hunts.** The page keeps its window in the address. The All tab of the leads and the table of the
  analytics read the window. The tabs Needs decision and In progress state "at any age".
- **Status.** The time filter scopes the failed investigations of Auto-Investigate and the
  escalations that wait on an answer. All time shows every claim. The count chip of the escalations
  names the window.
- **Notifications, Campaigns, and Backtest.** Each page has a time filter. Campaigns filters on the
  last event of each campaign. The header sentence of Backtest states the window of its count.
- **Backtest outside the window.** Under a window with no backtest, a line above the report states
  that the report is outside the window. The line gives the time of the backtest. The page names
  its list "Past backtests".
- **Move to the machine page.** The entity page of a value that a machine holds moves to the
  machine page. The move keeps the window of the page, also a custom window.
- **Investigations.** The cards of the authorized activity and the count of the Needs you chip obey
  the time filter. Under a bounded window, the hover of the chip names that window.
- **Year of a custom bound.** A custom bound out of the current year states its year, for example
  "Jan 1 2020 00:00 UTC". Before, the chip read "Jan 1 00:00 UTC" for a bound in 2020 and in 1970.
- **Custom range menu at the window edge.** The Custom range menu and its Apply button stay inside
  the window at each width. Before, on Notifications and Status the menu ended up to 57 px past the
  right edge of the window and cut Apply.
- **Custom window on a phone.** On a phone the custom window has a line of its own under the
  presets, and the time filter stays inside the window. Before, a custom window ended up to 224 px
  past the right edge.

### Bulk verbs

- **Bulk bar.** A selection of rows shows the bulk bar on Needs you, Investigations, Campaigns,
  Alerts, Hunts, the leads, and Notifications. The verbs are Acknowledge, Dismiss, and Archive. The
  Archived view of a list offers Restore.
- **One bar at the bottom of the window.** The first tick opens one bulk bar at the bottom of the
  window on each of these pages. The bar holds the count, "Select all N that match the filter", and
  the verbs with their reasons. The controls of the page, the line of the bar, Stop, and Clear come
  after them. A tick moves no row, and the bar covers no row. When the bar closes at the end of a
  list, no row moves either. Before, the first tick on Investigations and Alerts moved each row down
  about 115 px. The count and "Select all" had a strip of their own. That strip lay over the verbs
  on Investigations and Alerts, and over the first hunt row on the Hunts tab. The page ends above
  the bar, and the result toast sits above it. The bar wraps to more rows on a narrow window. Each
  control of the first row starts to the right of the column of the row check boxes. So a second
  click at the point of a tick presses no control. While the Ask soc-ai panel lies over the page,
  the bar ends at the left edge of the panel. The bar comes after the list in the Tab order, and
  Escape clears the selection. A filter menu, the shortcut sheet of Alerts, and an armed "Confirm
  delete" take the first Escape, and the selection stays. A new selection cancels an armed "Confirm
  delete".
- **The bar on a narrow window.** Each label of the bar wraps inside its button, so the count of a
  press stays whole at 390 px. The bar takes at most 40 percent of the height of the window. A
  taller bar scrolls, and the row with Clear stays in view. Before, the bar took up to two thirds of
  a window of 900 px, and its last line lay under a short window. From 700 px the bar ends at the
  left edge of the open Ask panel. An open filter menu does not take the first click on the bar.
- **Controls in place on a hover.** A hover on a verb moves no control of the bar. The line of the
  bar keeps the height of its longest verb sentence. Before, a hover at 390 px and at 900 px
  changed the height of the line, and the controls under it moved.
- **Stop and Clear.** The line of the bar scrolls with the controls. The fixed row of the bar holds
  Stop and Clear only. From 640 px that row stands beside the last line of the sentence, so a wide
  bar keeps its form. A control with the focus stays clear of the fixed row.
- **A verb with its reason.** Dismiss and Archive each wrap with their reason select as one unit.
  Before, a narrow bar could put a reason select on the line after its verb.
- **The count of the bar.** The Alerts bar states the count in the same form as each other bar.
  Under 640 px the count takes a line of its own on each page. A bar with no line puts Clear at
  the end of the controls.
- **Labels while the bar reads.** A new selection shows the verbs with no count while the bar reads
  the plan. The hover of a verb then states "soc-ai reads the selection." A plan of the same
  selection stays while the bar reads it again, so a label keeps its count.
- **The words of the bar.** Each bar states the count as "1 selected". Hunts names its control
  "Delete", as Investigations does, and shows it to an admin only. The filled button is the first
  verb that applies to the selection. Each reason select stands beside its verb, with a label in
  view.
- **The selection after a press.** An Undo keeps the rows that the operator ticked after the press.
  A press that wrote nothing keeps its selection, so the operator can press again.
- **Key b.** The key b moves the focus from the page to the first control of the open bar.
- **One press.** Each button states the count of the server plan, for example "Archive 21
  investigations". A press opens no dialog. A toast states the result, offers Undo, and does not
  close by itself.
- **Select all.** When each row of a page is selected, the bar offers "Select all N that match the
  filter". The press sends the filter of the page with its window. It sends no ids. On Needs you the
  server takes the items that the page lists for each type. A filter can set a rule, a reason, a
  verdict, a search text, or a severity. Such a filter takes no record of a type that cannot apply
  it. When the filter names that type, the server refuses the press with `filter_not_supported`.
- **Caps.** One press takes at most 2,000 records and 2,000 alerts. A press of more than 500 records
  works in the background, and so does each Acknowledge. The bar then shows the progress and Stop.
  The types of one press share the budget of 2,000 alerts and the budget of 200 replays. The label
  states the capped count.
- **Undo and Stop.** The undo of a Dismiss or an Archive puts back each record of the press. An undo
  that leaves records gives the undo back to its press, so the next undo takes the rest. Stop ends a
  press after the write in progress.
- **Undo of a Dismiss.** The undo of a Dismiss gives back the earlier state of each campaign and each
  lead. Before, the toast read "Restored 5 items.", but the wait time of each row started again and
  the reason of the row changed. Now the section, the wait time, the reason, the order, and the counts
  are the same as before the press. The undo starts no hunt and writes no bell line. The host page
  keeps its time "Last seen", and the hunt brief keeps its list of open leads.
- **Undo of an earlier press.** A Dismiss press of an earlier build did not record the status of
  each lead. Its undo now reads the status from the hunt of the lead and from its history. Before,
  the undo gave back the status open. So a lead that waited after its hunt went back to the lead
  loop for a new hunt.
- **Undone records.** The change log of a campaign keeps the close of the press and the reopen of the
  undo. The decision list of a lead keeps the dismissal and the reopen. The page marks both records
  "Undone", and the timeline shows no mark for them.
- **Leads of a campaign.** The undo of a campaign Dismiss opens the leads that the close closed with
  the campaign. Each lead takes back its status. A lead that an analyst decided on after the close
  keeps that decision.
- **Restart.** An Acknowledge press saves its progress after each result. Another press saves it
  at least once each second. A press that a restart cuts short ends as stopped. Each record that it
  did not reach reads held back. The start of soc-ai ends each press that the last process left
  running. A read of a press at the end of its work keeps the end state of the press. Before, such
  a read could end a done press as a restart, and the press lost its Undo.
- **Result.** The result line states each cause of a press. The toast of a press that stopped or
  changed a part of its records takes the warning tone. After an undo that failed or left records,
  the toast offers Undo again. A failed read of the progress does not end the poll of the bar. The
  line of a press of another verb counts the items whose writes Security Onion did not confirm. The
  line of an Acknowledge states alerts. See Acknowledge writes.
- **Cause of a stop.** A press that a handler stopped on a systemic cause ends with that cause. A
  press with no cause states the hint of the first failed record. When one reason covers each skip,
  the toast states the hint of that reason.
- **Cut label.** A plan that the cap cuts states the cut in its label, for example "Acknowledge 200
  of 463 investigations". The line under the button adds "Press again for the rest."
- **Effect line.** The effect line of a verb reads the types of the selection. A Dismiss states one
  sentence for each type. For example, it closes a campaign with the reason, and it takes a rule out
  of Needs you for 30 days. A Dismiss of notifications hides them for the operator only. An Archive
  of hunts names the lists only. A hunt is no item of Needs you. With no pointer and no focus on a
  button, the line states the first verb that applies.
- **Spans.** A filter can send `older_than_days` or `newer_than_minutes`. The preview turns the span
  into an absolute bound from the server clock. So a page that stays open for days presses the
  window that its label states.
- **Investigations.** Acknowledge executes the waiting acknowledge of each investigation with the
  scope `alert`, one alert for each investigation. The plan reads the grid state of the alerts in a
  narrow window. An investigation whose alert the grid holds acknowledged is a skip
  `already_acknowledged`, and its alert does not count. Before, the bar counted that alert, and the
  press ended with "1 alert got no write." and no reason. Dismiss takes an investigation out of
  Needs you with a clear record. Archive skips a running investigation. The bar also offers
  Re-investigate, and Delete for an admin.
- **Campaigns.** Acknowledge applies to a closed campaign with open alerts, inside one budget of
  2,000 alerts. Dismiss closes a campaign with a reason and no acknowledge. The undo opens the
  campaign again only while it holds the close of the press.
- **Alerts.** The acknowledge of the selected groups moved to the bulk bar, for example "Acknowledge
  12 groups · 1,531 alerts". One press takes at most 200 groups and stops at 2,000 alerts. A group
  that the cap cut states the alerts that remain.
- **Hunts and leads.** The Hunts list offers Archive and skips a hunt that runs. The leads offer
  Dismiss with a reason of the lead form, and Archive. Hunt and Reopen keep their own buttons.
- **Notifications.** A dismissal is server state for each operator. It follows the operator to each
  browser and hides the row from no other operator. "Dismiss all N in this window" and "Mark N hits
  read" open no confirm, on the page and in the bell.
- **Rules.** On Needs you, Acknowledge makes one rule decision for each rule, one rule at a time.
  One press takes at most 200 rules and one budget of 2,000 alerts. Dismiss leaves each rule open
  for 30 days. Archive takes the open false positive investigations of each rule out of Needs you,
  and their alerts stay open. A Dismiss skips a rule with a true positive that stands and a rule
  that an analyst left open already. The label does not count these rules. The Dismiss plans of
  rules, leads, and campaigns share the cap of 200 calls of one press.
- **Alerts past the label of a rule press.** An Acknowledge of rules writes only the alerts that its
  label counted for each rule. One rule cannot use the count of another rule. An alert that opens
  after the preview stays open. The result states the number of these alerts and tells the operator
  to select them on the Alerts page. When the scan of a rule stops at its limit of 2,000 events, the
  result states "At least" before the number. After a standing decision, the result states that the
  decision lets soc-ai acknowledge these alerts later. The row button of a rule also reads a new
  count from Security Onion at each press. Before, a button that read 3 alerts could acknowledge 5
  alerts. When Security Onion does not answer the count, the label states no number of alerts and
  this limit does not apply.
- **Rules after the cap of 2,000 alerts.** The alerts of the first rules can use the whole cap of a
  press. The plan now counts each rule after them as a skip with the reason of the cap. Before, the
  label counted such a rule, and the press left it out.
- **Alerts past the label of the rule page.** The button "Acknowledge N alerts in Security Onion" of
  the rule page writes only the alerts that its label counted. An alert that opens after the page
  read the plan stays open. The result and the history of the rule state the number of these alerts.
  Before, a button that read 2 alerts could acknowledge 5 alerts. A standing decision has no such
  limit, because it also covers the later alerts.
- **Open false positives of a rule Dismiss.** The Dismiss plan of rules counts the open false
  positives of each age of the rules that it takes. The plan sends this count as
  `options.open_false_positives`. The line of the bar, the hover of the button, and the line of the
  chat card state it. An example is "Takes 1 rule out of Needs you for 30 days with its 247 open
  false positives of any age." Before, the line did not state that the Dismiss takes the false
  positives outside the window of the page.
- **Sample of a card of campaigns.** The sample of an Acknowledge card leaves out a campaign with no
  open alert, as it leaves out such an alert group. The sample of a Dismiss card leaves out each
  investigation that the press skips. Before, "Dismiss 3 investigations" listed 4 records.
- **Result of an Acknowledge of handled groups.** The result line of a chat card is dim when the
  press wrote nothing. A press that left handled groups names them with one word. It counts none of
  their alerts as an alert with no write.

### Acknowledge writes

- **Narrow search.** Each acknowledge asks Security Onion to search one day on each side of the time
  of the alert. Security Onion searches the range for the alert before it writes. On a loaded grid a
  search over 365 days took 67 seconds or timed out. A search over two days took 2 seconds or less.
  On the range grid on 2026-12-19, one narrow acknowledge answered 200 in 6.2 seconds with the
  login. A read of the alert after it found the alert acknowledged. Each acknowledge path sends the
  time of the alert when it knows it. The time comes from the grid or the store, and never from the
  model. The Ack of an event row on the Alerts page and the Acknowledge of selected events send the
  time of each row. The time of the store comes first.
- **One fallback.** When the narrow search finds no open alert, the write goes again once over 365
  days. The fallback goes once on the wire, because it takes no retry after the generic 400 of
  Security Onion. A write with no known time sends 365 days. A write that gets no answer takes no
  second write, because a wide search makes a slow grid slower.
- **Narrow misses.** A fallback that lands logs a warning with the range, the zone, and the alert. It
  also counts in `socai_ack_narrow_misses_total` on `/metrics`. A value that climbs shows a narrow
  range that misses on the grid.
- **Time zone of the range.** soc-ai writes each bound of a range as a clock time in the time zone of
  Security Onion. Security Onion reads the range in that zone. Before, a zone east of UTC lost the
  newest hours of the range. An acknowledge or an escalate of a new alert could then match nothing.
- **Clock change.** The 365-day range adds 2 hours before its start and after its end. When the
  clocks go back, one clock time names two instants. In a zone west of UTC, Security Onion then
  reads the bound as the earlier instant. In a zone east of UTC, it reads the bound as the later
  instant. Before, in that hour, the range in New York lost the alerts of the last hour. In Berlin
  or Auckland the range lost the alerts at its start. The narrow range does not change, because its
  margin of one day holds the alert.
- **Time at the edge of the calendar.** A sent time whose UTC form leaves the calendar, such as
  0001-01-01T00:00:00+05:00, counts as no time. The write of that alert sends the wide range.
  Before, the acknowledge of events answered 500 before any write.
- **One write at a time.** An acknowledge press writes one alert at a time. It stops at the first
  write that gets no answer, and each alert after it gets no write. The press also stops when a read
  after that write finds the alert acknowledged, because the grid is slow. A grid outage now costs
  one write. Before, a press of 6 alerts made 6 writes that timed out one after the other.
- **Read after no answer.** After a write with no answer, soc-ai reads the alert from the grid again.
  The write counts as landed when the read finds the alert acknowledged. In each other case
  "Security Onion did not confirm" stays, because Security Onion can end the write after the read.
  Only an answer of Security Onion makes a write failed. The acknowledge of one alert on the page of
  an investigation reads the alert again too.
- **Alerts that add up.** The toast, the fold of Needs you, and the chat card state the alerts of an
  Acknowledge in four parts. The parts are acknowledged, failed, not confirmed, and no write. They
  add up to the alerts of the plan, for example "Acknowledged 2 of 6 alerts. 1 alert failed. 3 alerts
  got no write." An alert of a group or a rule that the press did not reach counts as no write. The
  alerts of a rule decision that still writes count as not confirmed. Before, the line counted items
  for the failures, and the numbers did not add up. The chat card states the same line as the toast
  and the fold. Before, the card added the hint of the first failed group, with the counts of that
  group only.
- **Cause of a refused acknowledge.** The toast states "Security Onion did not accept the write."
  after the counts when Security Onion refuses the write of an alert. Before, the toast of a rule read
  "1 alert failed. 1 alert failed." and named no cause.
- **Cause of more than one failure.** The toast of an Acknowledge states a cause only when each failed
  record has that cause. It names "the writes" when Security Onion refuses more than one alert.
- **Rule with a part of its alerts acknowledged.** A rule with a failed or unconfirmed alert no longer
  counts as acknowledged in the result of a press. The toast of such a rule uses the tone of a
  failure or a warning. It states the cause when Security Onion refuses the write. Before, the toast
  read "Acknowledged 1 of 2 alerts. 1 alert failed." in the tone of a success.
- **Press counts.** `BulkPressOut` states `alerts_failed`, `alerts_unconfirmed`, and `alerts_no_write`
  beside `alerts`. Each result of an Acknowledge item keeps the same four counts. The three parts
  are null when the press cannot state them. A press that an older release stored has no parts, and
  its line states items as before. The answer of the execute route of an action states
  `unconfirmed`.
- **Alert that the grid no longer holds.** The read of the alert state now tells a gone alert from
  a grid that does not answer. An alert is gone when the store knows its time, the read is complete,
  and the windows around that time hold no such alert. The card then blocks the acknowledge with
  the sentence "The grid no longer holds this alert. soc-ai cannot acknowledge it." The scope states
  the same sentence, and the execute route refuses with `alert_gone` and sends no write. The bulk
  plan skips the investigation with the reason `alert_gone`, and a group acknowledge leaves the
  alert out. Before, the card offered the acknowledge, the plan counted the alert, and a press sent
  the write of 365 days. Needs you reads no grid, so it still lists such a true positive with the
  step "Acknowledge". The investigation page counts that wait too. It shows the acknowledge off
  beside the sentence, with the Dismiss on.
- **Alert state that the grid did not answer.** The read of the alert state can get no answer in its
  bound. An open acknowledge card then states "soc-ai could not read the state of the alert from the
  grid. Security Onion can already hold the alert acknowledged." The scope of one alert reads the
  state too, and an acknowledged alert states no write. Before, a read under load stated an
  acknowledged alert as open, and the scope stated a write of 1 alert.
- **Repeat acknowledge of events.** `POST /api/v1/alerts/ack-events` reads the state of each alert
  with a known time before the writes. An alert that the grid holds acknowledged gets no write and
  counts in `already_acked`. A read that fails or answers in part sends no write, and the route
  answers 503. An alert with no known time gets no read, and its write goes out as before. Before,
  a second press on a real grid sent a second write and answered `acked` 1.
  The chat card states the count as the Alerts page does, for example "3 alerts were already
  acknowledged in Security Onion. soc-ai wrote nothing." Before, the chat card read "Acknowledged
  0 alerts." for such a press.
- **Receipt of the first write.** A repeat acknowledge of one alert by the execute route keeps the
  receipt of the write that acknowledged the alert. The card keeps the person and the time of that
  write. Before, the repeat press stored the receipt "Already acknowledged", and the card lost them.
- **Group acknowledge with no verdicts.** The store can fail to answer the read of the verdicts of a
  group. The acknowledge of an action card then covers the alert of the investigation only. The
  scope and the result state that soc-ai could not read the verdicts from the store. Before, the
  plan held no alert back, so a press could acknowledge an alert with a true positive of its own.
- **Cap of a group acknowledge.** One press of the group acknowledge of an action card takes at most
  199 alerts. When the rule holds more open alerts, the scope and the result state the cap and the
  count of the alerts that remain. Before, a rule with 500 open alerts stated 199 alerts and nothing
  about the other 301.
- **Hit in the scope of an acknowledge.** The scope of the acknowledge on an action card now states
  how many alerts have an indicator on a blocklist or in a MISP event. It names these indicators.
  The MISP part covers the hits that the investigation recorded. soc-ai sends no request to MISP for
  the other indicators of the other alerts. The press still writes the alerts, because a person
  decides. Before, the scope stated no hit.
- **Second press of a group acknowledge.** A group acknowledge that leaves alerts of the rule open
  keeps the card pending. The cause can be the cap or a failed write. The card states what the
  press did, and a second press takes the next alerts. Before, each later press answered "Already
  executed".
- **Alerts left on the mark of a row.** The mark of a capped Acknowledge follows the open count of
  its row. Before, the count left stayed at its value of the press.

### Escalate

- **Two presses on one alert.** Two Escalate presses on one alert that overlapped opened two
  Security Onion cases. The second press found the claim of the first press, and the grid showed no
  case link yet. The second press then released the claim and opened its own case. Now a claim with
  no case id is in progress until its press ends, for at most 15 minutes, and no other press
  releases it. The second press waits up to 10 seconds for the case of the first press. Then it
  names that case and opens none. When no case comes in that time, the second press opens no case.
  It counts the alert as an earlier escalate with an unknown outcome. This rule holds for the group
  escalate and for the escalate of an investigation.
- **The case of a finding or a campaign.** The case of a finding and the case of a campaign wait up
  to 10 seconds for another press too. They release no claim in progress. They leave out an alert
  that another press holds. The case still opens, also when no alert is left to attach.
- **Create with no answer for a finding or a campaign.** The cited alerts wait 15 minutes, as the
  alert of an escalate does. An escalate of one of these alerts then looks for the case first.
  Before, such an escalate could open a second case. **Try again** ends the wait, because the
  analyst found no case with the title.
- **Wait order.** The group escalate opens the cases of its own claims first. Then it waits for the
  claims of other presses. A claim that a stopped process left no longer delays the cases of the
  group.
- **Ended in the wait.** The other press can free its claim or end with no case id during the wait.
  The waiting press then states that a new press can escalate the alert at once. The answer of the
  group escalate counts these alerts in `retry_now`.
- **Store errors.** When the store gives an error in the wait, soc-ai counts the alert as an
  escalate with no result yet. soc-ai keeps the cases that the press opened. When the store gives an
  error after a press took over claims, soc-ai ends the claims of the press. The claims then do not
  block the alerts for 15 minutes.
- **End of a press.** A group press does not end a claim that it freed after a refused create.
  Another press can hold that claim by then.
- **One-claim check.** The check of one claim on the Status page releases only the claim that it
  read. The claim must still be older than 15 minutes. When a press took the claim during the check,
  the claim stays open. The check also searches for the case of a create with no answer. The claim
  stays open when the search finds that case.
- **Settled claims.** A press can take over a claim when the press of that claim ended, or when the
  claim is older than 15 minutes. It takes over the claim only when the grid shows no case link.
  soc-ai takes over the claim with one write in the store. The write changes the claim only when the
  claim still has no case id and is still ended or older than 15 minutes. When two presses try to
  take over the same claim, one press opens the case.
- **Refused create.** When Security Onion refuses the case create with a 4xx answer, soc-ai frees
  the claim of the alert. The next press can then open the case at once. The same applies when the
  login fails or no connection opens, because no create reached Security Onion. The general 400
  answer "The request could not be processed" is no refusal, because it names no cause.
- **One request for one case.** soc-ai sends each case create and each attach one time. Before, the
  general 400 answer started a second create in the same press. Security Onion can store the case
  before it gives that answer, so one press could open two cases. The claim now holds the alert.
- **Create with no answer.** Security Onion can create a case and lose the answer. Examples are a
  timeout, a 5xx answer, a general 400 answer, and a 200 answer with no case id. Before, the next
  press opened a second case. Now the claim holds the alert for 15 minutes, and a press in that time
  opens no case. A restart does not end the hold.
- **Look for the case.** The card and the toast state that a case can exist. They give the title to
  look for in the Cases page of Security Onion. A later press states the same. When the analyst
  attaches the alert to that case, the next press names the case.
- **Earlier case on the card.** The card of an escalate names the case of an earlier escalate with
  no answer, also after a reload. During the 15 minutes, it states when the hold ends. After that
  time, it asks the analyst to attach the alert to that case or to close it. Before, the card named no
  case, and a second press could open a second case. The card also names the case of a finding or of
  a campaign when the attach of the alert got no answer.
- **Search before a new case.** After the 15 minutes, a press searches the cases of Security Onion
  for the title. The search reads each case from the time of the first press, up to 1,000 cases.
  When the search finds an open case from the time of the first press, soc-ai opens no case and
  names the one that it found. The analyst attaches the alert to that case, or closes the case. A
  failed search opens no case. A search that finds more cases, or a case that soc-ai cannot read,
  counts as a failed search.
- **Known case after the 15 minutes.** When the attach got no answer, soc-ai knows the case number.
  After the 15 minutes, a press reads that case. soc-ai opens no second case while that case is
  open. Before, the next press could open a second case at any age of the first press. The group
  escalate did not name the first case. The check on the Status page follows the same rule.
- **Answer of the group escalate.** The answer counts the creates with no answer in
  `unconfirmed_creates` and gives the title in `case_title`. It counts the alerts of an earlier
  escalate with no answer in `held`. The fields `held_cases`, `found_cases`, and `held_titles` name
  the cases.
- **Way out of a held alert.** When soc-ai finds the open case after the 15 minutes, the toast and
  the chat card give the next step. The analyst attaches the alert to that case, or closes the case.
  Then a new press works.
- **The investigation card.** Another escalate of the alert can have no result yet. The card of an
  investigation then states "Another escalate of this alert started first and has no result yet.
  soc-ai opened no case. Try again in a few minutes." The other escalate can end with no case id
  during the wait. The card then states "The other escalate of this alert ended with no case id.
  soc-ai opened no case. Try again now."
- **Case number after a failure.** Security Onion creates the case before soc-ai attaches the alert.
  When the attach or the mark failed with no answer, for example on a timeout, soc-ai lost the case
  number. Now the result of the write names the case. When the store write of the case id failed,
  the group escalate answered 500 and named no case. Now soc-ai tries the store write one more
  time, and the answer names the case. The audit record of a case write holds the case id.
- **Audit record of an escalate.** The audit record of an escalate states `ok` false when the alert
  is on no confirmed case. It names the case, the error of the attach, and a request with no answer.
  The field `create_unknown` marks each case create with no known result.
  Before, it stated `ok` true for a refused attach. The audit record of the case of a finding or a
  campaign lists the alerts that the case does not hold.
- **Attach with no answer.** An attach with no answer can still succeed later. soc-ai therefore does
  not call the case empty and does not tell the analyst to close it. The claim of the alert stays in
  progress for 15 minutes, so a press in that time opens no second case. The group escalate names
  the case in `unconfirmed_cases`, and the console asks the analyst to check the case for the alert.
  The card of an investigation states the same. The case of a finding and the case of a campaign
  keep the claim of such an alert in progress too. The class name of the error goes to the log only.
  A status of 500 or higher counts as an attach with no answer. The reason is that a proxy can send
  a 502 or a 504 after Security Onion completed the attach. A general 400 answer counts the same.
  Any other 4xx answer is a refused attach. The toast of an attach with no answer does not ask for a
  new press. The claim stays in progress, so a new press opens no case.
- **Refused attach.** The card of an investigation states that Security Onion refused the attach. It
  names the case. The raw answer of Security Onion goes to the log and to the audit record. Before,
  the card showed the status code and the JSON body.
- **Later press.** A later press finds the case in the ledger. When both store writes fail, the
  claim stays in progress for 15 minutes, and a later press in that time opens no case.
- **Restart.** At the start of the app, soc-ai ends the press of each claim that has no case id. A
  claim that a create or an attach with no answer holds keeps its 15 minutes. After a restart, the
  next press compares the claim with the case links of the grid at once. This rule needs one app
  process for each store.
- **Restart in a case create.** soc-ai records the title of the case before it sends the create. A
  stop of the app can come between the create and its answer. The claim then holds the alert for 15
  minutes. After that time, a press searches for the case first. Before, the next press opened a
  second case.

### Archive

- **Archive state.** An investigation, a hunt, a lead, or a campaign can go to the archive. The
  archive takes the record out of Needs you, the bell, and the default lists. It changes no verdict
  and no decision, and it writes nothing to Security Onion.
- **Archived views.** Investigations, Campaigns, Hunts, and the leads of the Hunts page have the chip
  Archived. The view shows the archived records of the window, and its bulk bar offers Restore. The
  address keeps the view.
- **Restore.** The page of an investigation and the page of a campaign state who archived the
  record, when, and why. Each page offers Restore.
- **Return.** A campaign returns from the archive on a new event or a new investigation. A lead
  returns when soc-ai attaches a new observation to it, or when an observation of the lead fires
  again.
- **Evidence.** The evidence readers still read an archived record. The earlier verdicts, the rule
  prior, and the campaign engine keep it.

### Needs you

- **Badges.** The amber badge of the sidebar and of the top bar counts the threat decisions: the
  campaigns, the investigations, and the leads. A neutral badge beside it counts the rules with open
  false positives and opens them. The heading of the bell panel states the number of the badge.
- **Rule section.** The rule section is closed by default. Its summary row states the rules, the
  open false positives, and the share of the top rules. Reason chips filter the rules, and each chip
  states its count under the window.
- **Failed automatic acknowledges.** A banner states the automatic acknowledges that failed, with
  the first and the last date. Its one button is a bulk Acknowledge of these rules. The banner
  offers no standing option. With automatic acknowledge off, the standing option of a rule press is
  off and states "Automatic acknowledge is off."
- **Row button of a rule.** Each rule row has the button "Acknowledge N alerts". One press
  acknowledges the open false positives of the rule with checked evidence, in the window of the
  page. A plan of another count writes nothing.
- **Machines of a true positive.** A rule row and the line of the bulk bar count the false positives
  with checked evidence on the machines of a true positive. The line states that the button leaves
  them out.
- **Selections.** Each row of a campaign, an investigation, a lead, and a rule has a check box, and
  each group heading has one too. A Dismiss of leads and campaigns asks for a reason for each type.
- **Select all after the first tick.** Needs you offers "Select all N that match the filter" after
  the first tick. Before, the offer came only after the operator ticked each group box.
- **Heading of one age.** In a window of 7 days or less, the heading of a part with one age names
  the span of the window. Before, the window of 24 hours read "Each item has an event in the last 7
  days."
- **Header under a window.** Under a page window the header counts the alert groups of the window
  in the part and in the whole. A window of 30 days read "62 of 6 items" before.
- **Header sentence.** When both parts of the queue hold items, the header states both. An example
  is "36 threat decisions and at least 106 housekeeping decisions wait on you."
- **Lead rows.** A lead row labels its time "Newest observation". The row states the newest sighting
  of the observations of the lead, or the time the lead formed. The window of the page and of a
  bulk press reads the same time. Before, the row stated the newest document time.
- **Grid gap strip.** The grid gap strip of Needs you reads the last 24 hours, and its lines now end
  "Counts of the last 24 hours are incomplete." The other pages keep their sentence.
- **Bulk presses.** The fold "Bulk presses of the last 7 days" states each press with its time, its
  operator, and its result. It offers Undo while the server can undo the press. Only the operator of
  a Dismiss of notifications gets its Undo. The undo route refuses such an undo of another operator
  with 403 `not_yours`.
- **Bell.** The bell reads the last 24 hours. It leaves out each row that the operator dismissed on
  the server, and each archived record. The row of the false positive closures states the window and
  links to it.
- **True positive with each write blocked.** A rule of a fact that can change can block each write
  of a true positive. Needs you then lists the investigation with the step "Dismiss the recommended
  action". The investigation page now states "This true positive waits for a decision." It keeps
  the blocked card open, with the write off beside the reason of the block and the Dismiss on. The
  flow strip names the same step. Before, the page read "Nothing waits on you." and put the card in a
  closed fold. A bulk Dismiss now takes such an investigation. It dismisses each open blocked write,
  and its Undo restores them. Before, the bar skipped it with "The investigation does not wait in
  Needs you."
- **Wait of a blocked action.** The investigation page counts each action that the server marks as
  waiting, also when a block stops its write. The card shows the write off, beside the reason of the
  block. On the demo, the page of the Emotet investigation now reads "1 action waits for you", as
  Needs you does. Before, the page read "Nothing waits on you." and folded the action away.
- **Words of the evidence groups.** A hover on "Checked evidence" and "Weak evidence" states what
  each group means. The hover is on the reason chip, on the legend of the rule page, and on the
  count and the line of a rule row. How this flows lists the hold and the two groups under its
  chart. Before, only the guide defined the two groups.
- **Events past a cap.** `GET /notifications` sends the header `X-Notifications-More: 1` when
  the cap of one source or the limit cut a row. The Notifications page then states "More
  notifications exist" with "Show more". The panel of the bell also offers "Show more" after
  such a cut. A cap counts the hunts before the fold of a sweep. Before, the page read "7
  notifications" with no "Show more", and the button read "Dismiss all 8 in this window".
- **Alert counts of the situation strip.** The strip of Needs you leaves out the acknowledged and
  escalated alerts, as Alerts and the sidebar badge do. The cell states "acknowledged hidden", and
  each link opens Alerts with its default filter. Before, the strip read 18 alert groups and Alerts
  read 16 for the same window. The scope showed in a hover only.
- **Header under a type filter.** The header sentence of Needs you counts the items of the type
  filter, for example "8 of 20 items, of the type investigation." The count obeys the window of the
  page. Before, the header read "11 threat decisions and 9 housekeeping decisions" over a list of 8
  investigations. Under a window, it read "15 of 20 items" over 5 rows.
- **Tag of an investigation beyond its authorization.** The row of an investigation beyond the
  authorization of its campaign shows the tag "Beyond the authorization". The hover names the
  authorization. `GET /needs-you/items` sends `authorization` with `beyond` and `label` for each
  investigation item with an authorization. Before, the row hid the sentence that stated the fact.
- **Tag of an authorized investigation.** The row of an investigation inside an authorization shows
  the neutral tag "Authorized", as Alerts does. The hover names the authorization.
- **Key d on a true positive.** On a true positive row of Needs you, the key d opens the confirm of
  the Dismiss, as the investigation page does. The receipt states "The true positive verdict
  stays, and no case opens." A press of the Dismiss button and the key on another verdict keep one
  press. Before, the key dismissed the escalation of a true positive at once.

### Chat actions

- **Reads.** Each chat reads the records of soc-ai with the credentials of the operator. A read
  replays a GET route of the console. A list in the chat states its window and its total, and the
  total equals the count of the page.
- **Card.** A chat can propose a change when the operator asks for it in a message. The answer then
  holds a card with the label of the server, the window, five sample records, a list link, and a
  note.
- **One press.** One press of the card makes the change, and no dialog opens. After the press the
  card states the result and offers Undo when the action has an undo. A bulk card shows the progress
  and Stop.
- **Catalog.** The chat can propose each state-changing route of soc-ai that takes no secret: 122
  actions over 106 routes. 34 routes are excluded with a reason. For an analyst, the catalog lists
  each admin action as not allowed, with the hint "This action needs the admin role. Ask an admin."
- **Personal card.** Only the operator who asked gets the button. Another reader of a shared thread
  sees who asked. A card ends after 15 minutes. A new card ends the open cards of the same operator
  in the thread. A card of the general chat answers 404 to each caller except its owner. An analyst
  gets no sample and no result of an admin card.
- **Dismiss of leads and campaigns.** The card offers a reason for the leads and a reason for the
  campaigns, as the bulk bar does. A reason in the request is the chosen reason of the card, for
  example "The reason is duplicate." soc-ai reads the reason after "reason", "reason is", or "as" in
  the message. Before, the model sent no reason, and the operator picked the reason again. A
  Dismiss card of notifications offers no reason.
- **Refused filters.** A bulk proposal with a filter that a named type cannot apply gets no card.
  The chat then names the filter of the page. An auto-triage proposal that drops a severity, an
  address, a quoted text, or an id of the request gets no card. A bulk request for hunts that names a
  status or an outcome refuses with `hunt_filter_not_supported`, and the hint names the filter of
  the Hunts page. Before, a second proposal with no filter made a card of each hunt of the window,
  108 hunts for 11 with the status error.
- **Records that match.** When records match a bulk request and the verb applies to none of them,
  the chat states the count and the reason of each skip. An example is "1 rule matches the request.
  Acknowledge applies to none of them: 1 has weak evidence only." Before, the chat stated that no
  record matched.
- **Lists of rules and hunts.** The chat list of the rules counts the rule items of Needs you. The
  list of the hunts refuses a status word that the Hunts page does not know.
- **Card of an undo.** The card of a bulk undo names the press with its verb, its id, its author, and
  its count.
- **Setting.** The setting `chat_actions_enabled` stops every proposal and every press. The default
  is on. With the setting off, an open card shows no button and the line "Chat actions are off. An
  admin can turn on Chat actions on the Settings page." The press answers 409 `chat_actions_off`
  with the same sentence.
- **Result of a card.** The card reads the counts of an acknowledge answer. When Security Onion takes
  no write, the card states the line of the bulk bar in the warning tone. The result line ends with
  the hint of the first failure. A card of a step of an investigation, such as Escalate, ends failed
  when Security Onion refuses the write. Before, the card stated "The change is done." A card of
  an alert group over the cap of 199 alerts ends partial, and the line states the alerts that stay
  open.
- **Result of a group escalate.** The card of Escalate the alerts of the rule to a case reads the
  answer of the route. It ends failed when Security Onion refuses the case or the attach. It ends
  partial when some alerts stay with no case. When a create or an attach gets no answer, the card
  states "soc-ai cannot confirm the change." The line names the cases and the next step. Before, each
  such card stated "The change is done." The audit record of the press states the same result.
- **Discarded card.** The press of a discarded card answers 409 `discarded` with "This card was
  discarded. Ask again."
- **Targets of a card.** A card with no record states its target from its frozen parameters, for
  example "suffix corp.example". A delete card names the objective of a schedule and the title of a
  runbook. An escalate card names the investigation and the time of its event.
- **Alert group card.** An alert group card takes its type and its count of open alerts from the
  grid. The card refuses a rule that the alert list of the window does not hold. The label states
  "1 open alert" for a count of 1. Before, it stated "1 open alerts".
- **Top N.** A request can name the top N rules or the top N alert groups, for example "Acknowledge
  the top 5 rules". soc-ai picks the records. The top rules have the most open false positives in
  the window of the request, with checked or weak evidence. They are the rules of the line "5 rules
  hold 56%" of Needs you. The top alert groups have the most open alerts in the window. The card
  states the order in a fixed sentence. One card takes at most the top 50. Before, the chat refused
  such a request.
- **Top as the object.** soc-ai takes a top only as the direct object of the verb. Only an article or
  a count word can stand between the verb and the top. A proposal by filter beside a top that is no
  direct object refuses with `top_not_asked`. Before, "Acknowledge the rules under the top 5 rules"
  gave a card of the five rules that the operator asked to leave out.
- **Records to keep.** The gate finds the words of records to keep in each sentence of the message.
  A top that is no direct object of the verb now refuses a card in any sentence. Before, the gate
  read the sentence of the verb only. A rule name in the words to keep refuses with the new reason
  `exclusion_not_supported`. A window in these words refuses with `window_negated`. Before, such a
  message gave a card that took the records that the operator asked to keep.
- **Fixed reply to leave records out.** A bulk request can name records to leave out by a top or a
  rule name. Such a request gets one fixed reply with no call to the model. The reply states that a
  card cannot leave records out and names the next step. Before, the model read the rule list again
  and again, and many such turns ended at the stop of 300 seconds. The prompt tells the model to
  offer no sentence with "except", "but not", "skip", or "leave".
- **False positives of an Acknowledge.** For an Acknowledge, the words "false positives" name the
  rule type, as the Needs you page does. So "Acknowledge the false positives of the last 24 hours"
  gets a card of the rules. An Archive keeps the old words, because its false positives can be
  investigations.
- **Link of a rule.** The sample of a rule card links the rule page with the rule key. Before, the
  link held the rule name, and the rule page stated "No such rule".
- **Alert group by its rule.** A bulk request can name an alert group by its rule name, for example
  "Acknowledge the alerts of the rule ET SCAN Test". soc-ai reads the group from the alert list of
  the window. Each sample record states the type and the open alerts of its group. A rule with no
  open alert in the window gets no card. Before, such a request gave no card or a card of the
  wrong type.
- **Window of the alert groups.** A bulk card of alert groups with no window in the request states
  the window of the Alerts page, the last 24 hours. Before, the card stated "The window is all
  time.", and the press took the last 24 hours.
- **Declined request.** An answer with a card keeps a sentence on another request of the message
  that has no card. The sentence stays when its verb or the object of its verb names another action
  or another record than the cards. A false sentence about the request of a card still goes. It also
  goes when it names the rule of an alert group, a host of the filter, or a word such as "case".
  Before, the sentence went when the model declined the request on its own.
- **One request for each card.** The gate reads the words of one request. A part of a message
  starts at each verb of a change or a read that stands as a request. So the window, the top, and
  the filters of a request stay on its own card. A part that names a verb of the request keeps its
  words in the request, also with "not". A request beside a part of another request that changes
  its result refuses with `request_mixed`. An example is a part with "except", "leave", or "skip".
  The hint asks for the request in a message of its own. Before, the top card of "Acknowledge the
  top 3 rules. Dismiss the leads of the last 7 days." took the window of the leads.
- **Exception words of another request.** An exception word of another request refuses a card only
  when one of these follows it. They are a record noun, a number, an id, a window, and a rule name.
  An object pronoun after the word makes the whole part count. A negator does not cross the end of a
  sentence. In a probe of 20 mixed messages, 6 got no card, and 4 of these got `request_mixed`.
  Before, 12 got no card, and 8 of these got `request_mixed`.
- **Earlier cards.** The prompt of a turn names each earlier card by its label. After Clear
  conversation, the prompt names only the cards that a message of the thread holds. The line of a
  pressed card states what its press changed, for example "The press changed 0 records and left 1
  record." An answer that names a card by its number names it by its place, such as "the card
  under this answer". Before, an answer told the operator to press card 268, which no screen
  showed.
- **Undo of an earlier card.** The line of an earlier card reads the Undo of its press. An example
  is "The Undo put 3 records back, so the press no longer holds." A card that takes no more presses
  states "The card has no press button now." Before, the model said that a card archived a record
  after its Undo, and it told the operator to press a failed card.
- **Record of the chat.** In the chat of an investigation, a hunt, or a lead, "this investigation",
  "this hunt", or "this lead" names the record of the chat.
- **Host chat.** In the host chat, "this host" keeps the investigations of the host. The filter
  matches each address and each name of the machine, as the host page does. Before, the filter
  matched a part of the address, so the chat of 192.0.2.2 also took 192.0.2.22. The card states
  "The filter keeps the records of the host", and its link opens the Investigations list with the
  machine filter. "All investigations except this host" gets no card.
- **Plain words.** The gate reads "every day", "every 6 hours", "daily", and "hourly" as a schedule
  interval. The label of a setting names its key. "Hunt this again" asks for a new hunt, and
  "remove" asks for the delete of an internal identifier. "ack" before the object of a request is
  the verb of the bulk Acknowledge, for example "Ack the top 4 rules". The flag ACK of TCP stays no
  request. "this week", "this month", and "this year" are windows in UTC. They start on Monday, on
  the first day of the month, and on the first of January. The hint of an unclear window offers "of
  the last 7 days" first.
- **General chat.** A scoped chat answers an action of the general chat with a sentence that names
  the general chat.
- **Fixed replies.** A request to show or change a password, an API key, a webhook, or a connection
  setting gets one fixed sentence. That sentence names the Settings page. The model does not run for
  it. The key of a secret setting, such as `so_password`, also gets the fixed sentence. A question
  on evidence goes to the model, for example "Show me the hosts that sent data to a Discord
  webhook". The label of a secret setting or a danger setting with a word of a change gets the fixed
  sentence too. So does a request for the password of a console user or for a new API token.
- **Secret beside a request.** A message with a request for a secret and another request gets the
  fixed sentence first. soc-ai drops the secret part, and the model reads the rest. So the other
  request still gets its card. The model never reads the words of the secret part. Before, "Archive
  the hunts older than 30 days and show so_host." got the fixed sentence only.
- **Case of the rest.** The rest of a message that asks for a secret keeps the case of the operator.
  Before, the rest went to the model in lower case, so an id of a record did not match. The answer
  then stated that the investigation did not exist. A rest with only a verb and a pronoun, such as
  "Show it to me", names the secret again. So the fixed sentence stands alone.
- **Bare yes.** A bare "yes" after an offer of a change gets one fixed sentence. The verb of the
  change must follow the offer, for example "Want me to archive them?". A "yes" after a read offer
  or after the operator's own request goes to the model.
- **Answer and cards.** An answer agrees with the cards of its message. soc-ai drops each sentence
  that says that no card exists when the message holds a card. A sentence about a refused action
  stays when no card of that action exists. The answer of a bulk proposal holds the filter lines
  of the card, so the chat states the host of the card. soc-ai drops each sentence of the model
  that repeats the fixed line of a card, so the answer states that line one time. Before, 52 of 72
  answers with a card stated it two or more times. The prompt states that a sentence beside a card
  holds only the count, the window, the sample, and the filter lines of its answer.
- **Press words of the model.** soc-ai drops each sentence of the model that tells the operator to
  press the card, also in other words than the fixed line. "Nothing changes until you press it"
  goes too. An answer with no card loses each sentence that states a card, and it ends with "No
  card goes with this answer. Ask for the change again to get a card."
- **Reason of a refused card.** When soc-ai refused the last proposal of an answer with no card, the
  answer ends with the reason. An example is "soc-ai cannot leave records out of a card." Before,
  the answer told the operator to ask again, and soc-ai refused the same request again.
- **Card after a regrounding.** A regrounding attempt that replaces the card and then meets the
  deadline keeps its card. The card of an attempt stays until the turn knows which attempt gives
  the answer. Before, the turn kept the answer of the first attempt and took back the card of the
  second, so the message held no card.
- **Verdict card with no Apply.** A verdict card whose citation check failed has no Apply button.
  Its answer loses each sentence that tells the operator to press Apply or the card. The answer ends
  with a fixed line that names the next step: read the evidence first, or use Override verdict on
  the investigation page. The objection on the card starts with a capital letter. Before, the answer
  told the operator to press Apply.
- **Verdict card and the line of no card.** The turn makes the verdict card before the pass of no
  card. A verdict card counts as a card in that pass, so its answer keeps each sentence. Before,
  the answer ended with "No card goes with this answer." over a verdict card with Apply.
- **Result of a rule decision.** A press of a rule Acknowledge card reads the rule decision until
  its work ends, for at most 30 seconds. The card then states the alert counts and the cause with
  the words of the bulk bar. An example is "Acknowledged 0 of 1 alert. Security Onion did not
  answer." A decision that still works after 30 seconds gives a partial card. Its line tells the
  operator to open the rule page and read the result. Before, the card stated "The change is
  done." over a failed decision.
- **Records outside the object.** For a bulk card by filter, the gate refuses with
  `exclusion_not_supported` when a part of the message names records of the card outside the
  request. One example is a sentence or a clause with no request verb that names records of the
  card. Another example is a window or a rule name that attaches to no object of the verb. A request
  clause that names its record noun twice refuses too. So does a rule name that is no rule of the
  card. A card of named rules refuses "all rules". Before, 12 of 13 such forms gave a card that took
  the records that the operator left out.
- **Rest of the request.** Words such as "no other rule", "the other rules", "the rest", and
  "everything else" name no record of the card. So "Acknowledge the top 5 rules and leave the
  rest" gets a card. A window or a rule name after these words still refuses. Before, such a plain
  request refused with `exclusion_not_supported`.
- **Hint for the false positives.** A refused Acknowledge of "the false positives" with no type gets
  a new hint. The hint tells the model to send the rule type with no verdict. Before, the model sent
  investigations with the verdict false positive, the gate refused, and the operator got no card.
- **Hunt proposal and the line of no card.** A hunt proposal counts as a card in the pass of no
  card, so its answer keeps each sentence. Before, the answer could end with "No card goes with this
  answer." over a working Start this hunt control.
- **Outcome of a hunt.** A hunt row of the chat holds the outcome and its label, and one hunt read
  also holds the sentence under the label. A hunt list counts each outcome over every row of the
  page. Before, the chat stated "complete" for hunts that could not run, because the stored status
  of such a hunt is complete.
- **Reason of a dismissed lead.** A dismissed lead row of the chat holds the reason in words. One
  lead read also holds who dismissed the lead and when. A lead that soc-ai closed after a clean hunt
  names soc-ai. Before, the chat stated that 5 of 6 dismissed leads held no reason, and it gave the
  note of one lead as its reason.
- **Clock of the investigations.** The investigation list of the chat takes `clock=investigated`. It
  then counts the investigations by the time when soc-ai started them, and its window and its link
  name that clock. Each row holds the time of the event and `investigated_at`. Before, "finished in
  the last 30 days" counted by the time of the event, and the chat stated 2 where soc-ai finished 7.
- **Hunt schedules in the chat.** The chat reads the hunt schedules with the record type
  `hunt_schedules`. Each row holds the objective, the interval, the state, and the last start. The
  list also states whether the schedule switch is on. A hunt row names its type and its starter, so
  the chat can tell a catalog sweep from a hunt of a schedule. A pause of a paused schedule refuses
  with `schedule_paused`, and a resume of a running schedule refuses with `schedule_running`. Before,
  the chat had no read of the schedules, and it stated false schedule facts.
- **Card of a schedule change.** The card "Change the hunt schedule" states each value that the
  press writes. An example is "The interval changes from every 1 day to every 12 hours." A new
  objective is on the card too. Before, a change to 720 minutes and a change to 1440 minutes gave
  the same card. Only the answer of the model named the interval.
- **Acknowledge of nothing open.** An alert group row of the chat holds `open_count`, the alerts
  that wait for an acknowledge. A refused Acknowledge of an alert group by an id gets a new hint:
  send the rule name and no ids. After two refused proposals, the model tells the operator that
  soc-ai made no card and names the page, and it asks for no id. Before, the chat told the operator
  to name the alert group by its id, and it offered an acknowledge when no alert was open.
- **Window of "all time".** soc-ai checks the words "over all time" in each line of a chat answer.
  When the line links only list reads of a shorter window, the words become the window of that read.
  An example is "from 2026-11-01 00:00 UTC to now". The list tool tells the model to write "all
  time" only for a read of all time. Before, an answer stated "over all time" beside the link of a
  read from 2026-11-01.
- **Read state of a notification.** A request to mark a notification as read gets a fixed reply. The
  reply states that a notification has no read state, and that Dismiss hides it. Before, the chat
  stated "soc-ai has no action to mark a notification as read" and did not name Dismiss.
- **Result line of a store change.** After the press of a card that writes only the store, the line
  states what the store holds now. Examples are "Schedule 1 now runs every 12 hours." and "The
  setting Maximum web-search results per query now holds the value 6." A long value is not cut. The
  line then names the setting only. A bulk card of one record type names the type in its line, for
  example "Dismissed 2 leads.". Before, each such card stated "The change is done." or "Dismissed 2
  items." and no more.
- **Refusal in plain words.** Each refusal of a chat proposal holds a `say` sentence in the words of
  the console, for example "No record matches the request.". The model gives that sentence to the
  operator and keeps the hint for itself. soc-ai drops each sentence of an answer that names a tool,
  quotes the hint, or states that a proposal did not record. A lead tab code becomes the name of the
  tab, and a setting key becomes the label of the Settings page. The hint of a refused exclusion
  tells the model not to offer the same request with no exclusion. Before, answers stated "The card
  tool refused the proposal.", "the needs_decision tab", and "web_search_max_results".
- **Hunted leads on a card.** A card of leads states the hunted leads that it holds, for example
  "The card holds 1 hunted lead. Its hunt ended, and the lead waits on a decision." A hunted lead is
  a lead in the state hunting whose hunt ended. The prompt tells the model that such a card takes
  these leads. Before, the chat stated that a card of the window left out a lead in the state
  hunting, and the card took it.
- **Warning over a false positive of the model.** A verdict card that replaces a false positive of
  the model states "This replaces the false positive that soc-ai found on" and the time. Apply then
  needs the key of the read, as for each card with a warning. Before, a true positive card over a
  false positive of the model showed no warning line.
- **Whole titles on a card.** A hunt row of a card has the name that the Hunts page uses, for
  example "Lead 21 hunt: 10.99.0.20". A long title or text of a card row shows whole, or as its
  first whole sentence. Before, a row showed the objective of a hunt cut in the middle of a
  sentence.
- **Pages and links of an answer.** The chat names only pages of the console. A page that the
  console does not have becomes the page that holds its records, so "the rules page" becomes "the
  Needs you page". A test checks that each page of a fixed chat sentence is a route of the console.
  The link under an answer is the list of the page that the bottom line names. It is the archived
  list only when the answer names an archive. A refused top of rules states that a top counts only
  the rules with open false positives in the window. It also states how many alert groups hold open
  alerts. Before, an answer sent the operator to a rules page, linked the archived rules, and stated
  "soc-ai found no rule to acknowledge" with no reason.
- **Exclusion on a card by filter.** A bulk card by filter whose request names records to keep
  states "The card takes each record of the filter. It leaves no record out." The line under the
  answer then tells the operator to read the card before the press. After the server reads the
  records of the card, it compares the words of the exclusion with the title of each record. soc-ai
  refuses a card that holds a record which the exclusion names, with `exclusion_not_supported`.
  soc-ai also refuses a card whose titles it cannot read. Before, this request gave a card that held
  the named investigation: "Archive the investigations older than 30 days, other than Ingress Tool
  Transfer via CURL." The card stated no exception. The words "with the exception of", "save for",
  "bar", "barring", "hold off", and "still need" name an exclusion too.
- **Record names outside a bulk request.** soc-ai compares the title of each record of a card by
  filter with the message. It refuses the card when the message names a record that the filter does
  not name. The check reads the whole title, or three words of it in a row. It needs no exclusion
  word. Before, "Acknowledge all rules. Ingress Tool Transfer via CURL is still in use." gave a card
  that held the named rule. A request can add a record with "including". The word must follow the
  object of the request, as in "Acknowledge all rules, including Ingress Tool Transfer via CURL."
  Any other sentence with "include", such as "it is wrong to include" and the name, gives no card. A
  card of two or more named rules states that it leaves no record out when the message names one of
  them two times.
- **Exclusion words in the name of a rule.** The gate reads no exclusion word inside a rule name or
  a search text that the card holds. Before, a request for the rule "ET SCAN bar probe" or "ET
  WEB_SERVER PHP exception error" refused with `exclusion_not_supported`.
- **Any rule title after "including".** A chat request can add a rule whose title holds an exception
  word or punctuation. An example is "Acknowledge all rules, including GPL WEB exception bar rule."
  Before, soc-ai refused such a request with `exclusion_not_supported`.
- **False refusals of the gate.** A sentence beside a request can state only what the operator did
  with the records. An example is "I looked at them this morning." The window check and the check of
  records outside the object skip such a sentence. Each word of such a sentence must be a word of
  that short form. A record noun, a number, a rule name, a keep word, an exception word, or a negator
  still refuses. A date with a month name reads as its day, and so does a slash form with a year.
  Examples are "19 October 2026", "October 19, 2026", and "19/10/2026". A date with no year, a
  weekday, and a slash form whose day and month can trade places stay unclear. When a sentence beside
  the request makes the window unclear, the gate refuses with `request_mixed`. The hint of an
  unclear window tells the model to write no new window. Before, these plain wordings got no card.
- **Seed of a chat as recorded data.** Three chat prompts call the text above the question recorded
  data that the model may cite. Before, they called it established fact, and that text can hold
  words that an attacker wrote. No other prompt changed.
- **Setting by its short name.** The chat takes a setting by its label without the unit in
  parentheses, for example "the memory window" for "Memory window (days)". A short name that two
  settings share, or that is the key or the label of another setting, names no setting. Before, "Set
  the memory window to 60 days." got no card.
- **Interval in other words.** The gate reads "an interval of 12 hours", "a 12 hour interval", and
  "each 12 hours" as an interval. A bare "12 hours" is still no interval, because a look-back window
  can hold it. The hint of a missing value tells the model not to count minutes for the operator.
  Before, "Change hunt schedule 1 to an interval of 12 hours." got no card. An answer also told the
  operator to type 720 minutes for 24 hours.
- **Verb with its particle apart.** The gate reads "Turn hunt schedule 1 back on." as "turn on" and
  "Turn hunt schedule 1 off." as "turn off". The particle must end the clause of "turn" or "switch",
  and the opposite particle must not stand between them. A negation and a question still refuse.
  The schedule actions also take "switch on", "switch off", and "unpause". Before, these plain
  wordings got no card.
- **Mechanics out of an answer.** soc-ai drops each sentence of an answer with the code of a refusal
  or a count of refused proposals. It drops a notification id, and a verdict code becomes its words.
  The sentence that a press waits for Security Onion goes when no card writes to Security Onion.
  The prompt states the same rules.
- **Form of an answer.** soc-ai puts each chat answer in the form of the console before the store. A
  dash becomes a sentence break, and an ellipsis becomes a full stop. A cut id takes its full form,
  and a console link of a list read becomes a link. A port, an event id, a host name, or a time
  before an ellipsis keeps its value. A cut link that matches no list read becomes the name of its
  page, and its sentence stays. A link in the text of a record never becomes a link. A mark with a
  letter or a digit after it keeps the space before it. So the rule name "Query to .cloud TLD"
  keeps its form, and a request with that name matches the rule. An ellipsis leaves an inline code
  span, and the text of the span stays.
- **Link in a sentence.** A console link in an answer reads as a part of the sentence, for example
  "the Needs you page with this filter". Before, the label read "Open Needs you with this filter",
  and it looked like a button inside the sentence.
- **Link of Needs you.** An answer that names the Needs you page links the last Needs you read of
  the turn.
- **Setting by its label.** A request can name a setting by the label of the Settings page, for
  example "scheduled hunts". The catalog finds the setting actions, and their entries name the key.
  "Turn on" and "Turn off" give the value true and false of an on and off setting. Before, such a
  request got no card.
- **Read link.** A read answer shows the link "Open the list with this filter". The link comes from
  the last list read of soc-ai, never from the text of the model. The link keeps each filter of the
  read that the page reads, such as the host. A read with another filter gives no link. A link of
  "older than 30 days" opens the preset on Needs you only. The other pages get the window to the
  cut. Before, the Investigations page showed the last 24 hours.
- **Read counts.** A list read takes `older_than_days` and a type, and soc-ai computes the cutoff.
  The leads read takes the tabs of the Hunts page, so the chat and the page state one count.
- **Record read.** One record read gives the question of a hunt up to 2,000 characters and its start
  time. For a lead it gives the title and the last decision note.
- **Busy thread.** A send while another turn works states the hint of the server above the box. The
  question goes back in the box.
- **Verdict card.** A verdict card shows the answer text above the card.
- **Verdict of the chat.** The catalog action `investigation.override_verdict` makes no card in any
  chat. In the chat of an investigation, the refusal tells the model to call `propose_verdict`,
  whose card has a warning and an Undo. So "Set the verdict of this investigation" needs no typed
  id there. In another chat, the refusal tells the operator to ask in the chat of the investigation.
  Before, the catalog card replaced a true positive and took the investigation out of Needs you with
  no warning and no Undo.
- **Warning of a verdict card.** Before the press, a verdict card states each loss of the press in
  the warning tone. An example is "This replaces the true positive that alice set on 2026-12-19
  10:03 UTC." The card also states a verdict of an analyst on another investigation of the alert,
  and "This takes the investigation out of Needs you." The server builds each sentence from the
  store. No text of the model is in a sentence. Before, a card offered false positive at 0.60 over
  the true positive of an analyst with no warning.
- **Changed investigation.** Apply sends the key of the card read. When the investigation changed
  after that read, the press answers 409 `card_changed`, soc-ai changes nothing, and the card reads
  again. A card that the server did not read offers no Apply.
- **Replaced investigation.** A card on an investigation that a newer investigation of the alert
  replaced names the newer investigation and offers no Apply. The apply answers 409 `superseded`, as
  the override does. Before, the apply wrote an analyst verdict for the alert with no warning, and
  that verdict blocked the Escalate of the newer true positive.
- **Undo of a verdict card.** After Apply the card offers Undo. The Undo puts back the earlier
  verdict, the confidence, the rationale, who set the verdict, and the recommended actions. The
  investigation then waits in Needs you again when it waited before. Only the operator who pressed
  Apply and an admin get the Undo. The Undo works one time, and a second Undo answers 409
  `already_undone`.
- **Lead after an Undo.** A false positive deletes the observation of its alert and can dismiss its
  lead. The Undo puts back the observation and opens that lead again, with no dismissal in its
  history. Before, the lead stayed dismissed and the observation formed a second lead. The history
  keeps the records of a bulk Undo that came before the apply. A lead that holds another observation
  stays open, and the apply reshapes it. The Undo puts back its types, its entities, and the time of
  its last change. Before, the time moved to the time of the apply or of the Undo.
- **Undo refusals.** The Undo refuses with 409 `action_executed` when an operator executed an action
  of the investigation after the apply. A write to Security Onion stays, so the verdict stays. The
  Undo refuses with 409 `verdict_changed` when a later verdict stands. The Undo refuses with 409
  `needs_you_cleared` when an operator cleared the investigation from Needs you after the apply. In
  each case soc-ai changes nothing, and the card states the reason.
- **Late answer.** A partial answer that lands late states both times. An example is "soc-ai stopped
  the question after 300 seconds, and wrote this answer after 422 seconds."
- **Record pages.** After a press, an undo, or a discard of a card, each open record page reads its
  record again. These are the pages of an investigation, a lead, a hunt, a campaign, and a host.
- **Author.** Each chat message of an operator stores its author. The gate reads the earlier
  messages of the same author only.
- **Hunt chat.** The hunt chat has its own prompt. The old prompt named one alert and a verdict tool
  that the hunt chat did not have.

### Safety rules

- **Gate.** A deterministic gate reads the operator's own text before soc-ai writes a proposal row.
  The gate never reads an answer of the model or a tool result. A refusal writes no row.
- **Request.** The message must ask for the action as a request. A question that holds the verb gets
  no card. A sentence that ends with a question mark is a question. It is a request when the verb
  starts it, or when it starts with "can you", "could you", "will you", or "would you". "Do I",
  "should we", and "did you" before the verb make a question. A verb in quotation marks, after a
  colon, or on a pasted line is a quote. Some actions need the verb in the current message. These are
  a write to Security Onion, an action with no undo, an action that costs money, and an admin action.
- **Values.** Each id, name, value, and window of the proposal must stand in the message. A request
  with no window and no other bound must say "all", "every", or "everything". A rule name, a
  verdict, a search text, or a top is such a bound. A reason of the press is no bound, so "Archive
  the investigations. The reason is duplicate." gets no card. A negated verb or a negated window
  refuses the proposal.
- **Data.** Each chat prompt states the rule for data. The operator's own messages stand between
  OPERATOR markers. Each other text stands between DATA markers with a new code for each turn, and
  each tool result arrives as data.
- **Limits of a turn.** One answer holds at most three cards. A turn stops at 30 tool calls. After
  two refused proposals, a turn answers `refusal_limit`. After three catalog reads in one turn, the
  catalog answers a fixed line.
- **Order of the checks.** The verb check of the gate comes before the parameter check.
- **Top.** The number of a top must stand right after the word "top" in the message. The server
  picks the records of a top, and the model sends no id. A top in the text of a record gets no card.
  The top must be the object of the request verb. A top in another clause refuses no other request.
  A request that leaves out the top, for example "skip the top 2 rules", gets no card. A number with
  "%", "percent", or another number word after it is no top.
- **Hunt card.** The hunt card stands behind the gate of `hunt.start`. A read question, a quote, and
  a bare "yes" get no hunt card. "Hunt status?" names a hunt and gets no hunt card. A hunt card
  writes `chat_action_proposed`, and a refusal writes `chat_action_refused`.
- **Regrounding.** A turn keeps the cards of the attempt whose answer it stores. A second proposal
  with the same values in another order is no ambiguity.
- **Press.** The press replays the route of the action with the credentials of the operator. The
  route keeps its refusals, its audit order, and its role check. A bearer token cannot press a card,
  and the demo refuses the press.
- **Route ratchet.** A test holds each state-changing route as a chat action or as an exclusion with
  a reason. It also finds each route that writes to Security Onion, and the card of such an action
  shows a warning.
- **Stale cards.** The toggle of a user takes the state that the card wants, so a stale card does
  not reverse the change of another admin. The undo of a lead action reverses only the leads that
  the press changed.

### Audit records of the presses

- **Bulk presses.** `bulk_press_made` is the intent record of a press. It comes before the first
  write and fails closed. `bulk_press_result` states what the press did, and `bulk_press_failed`
  states a press that stopped on an error. Each record that a press causes names the press in
  `via_bulk_press`.
- **Chat actions.** `chat_action_proposed` states a card. `chat_action_refused` states a proposal
  that the gate refused, and it is the signal of an injection attempt. `chat_action_confirmed` is
  the intent record of a press and fails closed. `chat_action_result` states what the press did.
- **Replays.** Each audit record that the replay of a card writes carries `via_chat_proposal` with
  the id of the proposal.
- **Records of a verdict Undo.** `chat_verdict_undo` is the intent record of the Undo. It comes before
  the restore and fails closed: when the audit trail does not take it, the Undo answers 503
  `audit_stopped` and stays open. `chat_verdict_undo_result` states the restored verdict. When the
  store does not take the restore, the result record states `failed` with the type of the error, and
  the Undo answers 503 `undo_failed`. After the intent record, the Undo reads the investigation
  again under a row lock. A verdict that committed in that time answers 409, and the result record
  states `refused` with the reason. Before, the restore wrote over that verdict and answered 200.
- **Undo result.** The record `bulk_press_result` of an undo names `restore` and the field
  `undone_verb`, as the intent record does.
- **Deletes.** `DELETE /investigations/{id}` writes `investigation_deleted` before the delete. A
  refused record stops the delete with 503 `audit_unavailable`. The delete and the bulk delete of
  hunts write `hunt_deleted` under the policy `audit_fail_closed`.

### Routes

- **Bulk routes.** `POST /api/v1/bulk/preview` freezes a selection or a filter and gives a token for
  one press in 15 minutes. `POST /api/v1/bulk/execute` presses one verb with the token. `GET
  /api/v1/bulk/presses` and `GET /api/v1/bulk/presses/{id}` read the presses. `POST .../undo` and
  `POST .../stop` reverse or stop one press.
- **Card routes.** `GET /api/v1/chat/actions/{id}` reads a card. `POST .../confirm`, `POST .../undo`,
  and `POST .../discard` press, reverse, or end the card.
- **Windows.** The lists of Needs you, the investigations, the campaigns, the hunts, and the leads
  take `since` and `until`. So do the hosts, the notifications, the backtests, and the rule
  decisions. So do the analytics, the shadow hits, the observations, the authorized activity, and the
  stranded escalations. A window that ends before it starts answers 422 `bad_window`.
- **Archived views.** `GET /investigations`, `GET /campaigns`, `GET /hunts`, `GET /leads`, and the
  counts of the leads take `archived`: `exclude`, `only`, or `include`. Each row and each record
  states `archived` with the time, the person, and the reason.
- **Needs you items.** `GET /needs-you/items` takes `type`, `reason`, `limit`, `offset`, and
  `archived`. The answer gains `matching`, `counts_by_type`, `rule_facts`, and `older`. `GET
  /needs-you` gains `housekeeping`.
- **Rule decisions.** A rule decision "acknowledge" can carry a window, hold reasons, and
  `maxAlerts`. The field `countedAlerts` names the only alerts that the decision can acknowledge.
  Each plan of `GET /rule-decisions/{rule_key}` states its `countedAlerts`. The record of a decision
  states `notCounted` and `notCountedNote` for the open alerts outside its count. A bulk press
  states `not_counted` and `not_counted_note` for the open alerts outside its count.
  `standing` and `leave_open` refuse a window with 409. An archived investigation is
  out of the selection of a rule decision.
- **Group acknowledges.** The group acknowledge and the acknowledges of events, of an investigation,
  and of a campaign write through one bounded fan-out. The answer states `held_back` and
  `unconfirmed`. The fan-out writes one alert at a time, so a grid outage costs one write. See
  Acknowledge writes. `POST /api/v1/alerts/ack-events` takes `times`, the time of each event.
- **Resolve.** Two calls of `POST /investigations/{id}/resolve` for one proposal give one winner.
  The second call answers 409 `already_applied`.
- **Toggle of a user.** `POST /config/users/{id}/toggle-disabled` takes an optional body
  `{disabled}`. A user in that state already answers 409 `no_change`. A call with no body inverts
  the state as before.
- **Window check.** The check of a time window moved to `soc_ai.api.bounds.check_window`. Each route
  with `since` and `until` reads one rule.
- **Previews.** The reaper loop deletes each preview of the bulk bar that no press took after 24
  hours. The other proposals keep their counts and their results.
- **Verdict card routes.** `POST /investigations/{id}/resolve` takes an optional `seen`, the key of
  the card read. A key that differs answers 409 `card_changed`. A press with no key answers 409
  `card_changed` too when the card has a warning. A card that proposes the verdict that stands
  answers 409 `current_verdict`. A replaced investigation answers 409 `superseded`.
  `POST /investigations/{id}/resolve/undo` takes `{message_id, token}` and puts back the verdict
  before the apply.
- **Undo of a press.** `POST /campaigns/{id}/reopen` and `POST /hunts/leads/bulk-reopen` take `undo`
  `{"pressId": N}`. The route takes the mark only from the undo of that Dismiss press. Else the
  campaign answers 409 `not_closed_by_press`, and the lead skips with `not_dismissed_by_press`. A
  change of a campaign and a decision of a lead state `undone`.
- **Undo of a rule decision.** `POST /rule-decisions/{rule_key}/end` takes `undo` `{"pressId": N}`
  beside `decision`. The end of the decision `leave_open` of that press then has the cause
  `undone`, and the record `rule_decision_ended` names the press in `undo_of`. A press that did not
  make the decision in force answers 409 `rule_not_left_open`.
- **Rationale of a true positive override.** `POST /investigations/{id}/override` refuses with 422
  `rationale_required` when a true positive changes to a false positive with an empty rationale.
  Before, the rationale was optional, and one press closed a threat with no reason on record.

### Audit trail

- **One index for each month.** The audit log writes one Elasticsearch index for each UTC month, for
  example `soc-ai-audit-2026.12`. Before, it wrote one index for each day. On production the daily
  indices filled the shard limit of the grid, 1000 of 1000 shards. Each reader of soc-ai reads the
  pattern `soc-ai-audit-*`, so the daily indices and the monthly indices form one audit log.
- **Mapping of the monthly index.** soc-ai creates each monthly index before the first record of the
  month, after it reads the head of the hash chain. The index maps `payload` as `flattened` and
  `timestamp` as a date, and date detection is off. It maps `seq` as a number, and the other fields
  of the chain with the types of the older indices. A text in the payload that is longer than 8191
  characters stays in the record, but the grid does not index it for search. After a busy answer of
  the grid, such as 429 or 503, soc-ai tries the create again at the next write.
  `scripts/setup-audit-index.sh` and the merge script create a monthly index with the same mapping.
- **Shard-limit fallback.** When the grid has no free shard for the monthly index, soc-ai writes the
  audit record to the newest audit index that exists. The record keeps its position in the hash
  chain, so an acknowledge, an escalation, or a case write does not stop. soc-ai logs one warning
  when the fallback starts and a reminder each hour. It asks for the monthly index again each
  minute. When the listing of the audit indices fails, soc-ai writes to the fallback index that it
  knows. With no audit index at all, a mutating action stops under `AUDIT_FAIL_CLOSED`.
- **Chain head.** The audit logger reads the chain head again when a refused claim finds a whole
  span of positions taken. So a failed head read at the start of a process no longer stops the
  mutating actions in a month that already holds audit records. An audit index that maps no `seq` no
  longer makes each head read partial. Such an index also no longer stops a chain check with no
  `--days` limit.
- **Health of the audit writes.** The server keeps a record of its own audit writes. The `audit`
  field of `GET /api/v1/health` reads this record. The header status, the situation strip, and the
  Dependencies panel of the Status page show an Audit trail row. The row is down when the latest
  audit write failed. It is degraded while soc-ai writes to an older index, and for one hour after a
  failed write. The row links to Settings, Diagnostics, where the doctor names the cause and the
  fix.
- **Audit facts at the start.** The server reads the facts of the doctor row `audit writes` once at
  its start. The read writes nothing and runs out of the request path. Until the first audit write,
  the Audit trail row is down when no index can take the next record. It is degraded when an older
  index takes it. When soc-ai cannot read the facts, the row is unknown and grey, and the header
  status names it. The `audit` field of `GET /api/v1/health` then has the state `unknown`. Before,
  the row was up after each restart until the first write. A defect in the read no longer stops the
  cleanup at the shutdown of the server.
- **Setup health.** The Setup health card runs the setup checks again at each change of the state of
  the audit writes. Before, it kept a result for 10 minutes beside a Dependencies row that said
  otherwise. The failing checks come first, and each row carries the state Failing in red or Warning
  in amber. The card also runs the checks again after the first audit write of a process and after a
  new cause of a failed audit write.
- **One wording.** Each surface states a failing audit trail in the same sentences. The bell, the
  notification, the situation strip, the Dependencies row, and the jobs row say "soc-ai cannot write
  the audit trail." The bell, the notification, the situation strip, and the doctor say "Each
  acknowledge, escalation and comment stops until an audit write succeeds." The situation strip
  shows a dependency that is down in red, as the header status does. With `AUDIT_FAIL_CLOSED` off,
  no write stops. The bell and the situation strip then say "soc-ai loses each audit record until an
  audit write succeeds." The `audit` field of `GET /api/v1/health` carries the setting as
  `fail_closed`. After a recent failed write, the situation strip and the Dependencies row both say
  "The audit writes succeed again."
- **Stopped writes.** An action that the audit trail stopped tells the analyst why. The text says
  that soc-ai stopped the action and that nothing changed in Security Onion. Then it names the cause
  and the next step. Before, the action card showed the raw text of the server in monospace. The log
  lines of the audit logger are now short sentences.
- **Warning of a dropped record.** The warning of a failed audit write that stops no action names
  the event type and the seq. It starts with "An audit write failed, so soc-ai drops the record."
  Before, the warning held no event type, so an operator could not tell which action lost its
  record. Change a log filter on the old text "audit log write failed" to the new first sentence.
  Section 10 of `docs/DEPLOYMENT.md` and `scripts/setup-audit-index.sh` quote the new sentence.
- **Alarm for failed writes.** A series of failed audit writes raises one alarm. The alarm starts
  when 2 or more writes in a row failed and the first failure is 1 minute old. soc-ai checks the
  writes every 30 seconds, so the alarm comes about 90 seconds after the first failure. soc-ai then
  logs one error line, shows one entry on the bell, and sends one notification. The first audit write
  that lands removes the bell entry at once. The setting `notify_on_audit_chain_break` controls the
  notification. soc-ai sends at most one such notification in each hour. The demo raises no such
  alarm.
- **Doctor.** The doctor has a new row, `audit writes`. The row writes no test record. It is FAIL
  when the audit index of this month does not exist, the cluster has no free shard, and no older
  audit index exists. While the records go to an older index, the row is WARN with the words of the
  Audit trail row. The shard count needs the `monitor` cluster privilege, and the grant script does
  not give it. Without that privilege the row is WARN. The doctor of the server puts the record of
  the audit writes first, and the row states each fact once. The record states the cause of a failed
  audit write in the past tense. When the live read shows room for the next record, the row says
  that the next audit write can land. The CLI doctor cannot read the record of the server. So the
  `audit writes` row with an unread shard count names the Audit trail row on the Status page. The
  `audit chain` row with no evidence of a failed write names it too.
- **Fix line of the doctor.** The fix line of a full grid names the merge script only when daily
  audit indices exist. Otherwise it names the steps that free a shard, and it tells the operator to
  keep each audit index. The fix line of the merge script states what the merge moves, what frees a
  shard, and what takes one. When the grid has no free shard, the script with `--apply` stops and
  prints a value for N. The fix line then tells the operator to run the script with
  `--apply --raise-limit N`. A failing row gives the fix of its failure class. The section "Shard
  limit" of `docs/SECURITY-ONION-SETUP.md` gives the steps.
- **Audit chain row.** The `audit chain` row is FAIL only on the evidence of a failed audit write.
  The evidence is the record of the server, or a stored action that the audit trail stopped. A day
  with investigations and no audit record is WARN, because a restored store gives the same facts. An
  evaluation investigation does not count. In Setup health, the row points to the `audit writes` row
  when the record of the server shows a failed write. It repeats none of the sentences of that row.
  The row reads from the store only the stopped actions of its window.
- **Scheduled chain check.** The scheduled audit chain check reports `writes_failing` for a window
  with no audit record when the audit writes failed in that window. The Status page shows the check
  as failed. A window with no audit record and no failed write reports `empty`, and the Status page
  shows it in a neutral colour. Before, the check reported both windows as intact. After such a
  check, the check runs again within 5 minutes of the next audit write that lands.
- **Merge script.** The new script `scripts/consolidate-audit-indices.sh` merges the daily audit
  indices into monthly indices. It deletes a daily index only after each record of the copy matches
  by id and by content. It refreshes each daily index before it reads it. When the monthly index
  holds an id of a daily index with other content, the script keeps that daily index and copies
  nothing from it. The dry run names each daily index that the merge keeps. The script also keeps a
  daily index that took a record in the last 15 minutes. The dry run reads each index of a month
  once. Each run first states the indices, the records, the requests, and an estimate of the time.
  `--help` also prints the help when the script runs through standard input.
- **Scope of the chain check in the docs.** `docs/AUDIT-CHAIN.md` states that the plain
  `soc-ai audit verify` checks the newest 7 days. It names `--days N` and `--all`, which checks the
  whole index. It also states exit code 3: duplicate positions only, with no record altered. Before,
  the page said that the plain command checked the whole index.
- **Head read after a start.** A failed first read of the chain head no longer starts a new chain
  at position 0. Only a 404 answer starts it, because a 404 means that no audit index exists. A
  timeout, a 503, or a 403 gets a second read after a short pause. If that read fails too, soc-ai
  writes no record. Fail-closed stops the action, and the next write reads the head again. Before,
  the first write of a new month after such an error began a new chain with no link to the month
  before. `docs/AUDIT-CHAIN.md` states what the operator sees during a short grid outage.
- **Doctor row of the chain head.** `soc-ai doctor` and the Setup health card have the row
  `audit chain head`. The row sends the head read of the audit logger. A 403 answer gives FAIL. The
  row names the missing read privilege on `soc-ai-audit-*` and the grant script as the fix. An
  answer with no record and no read privilege gives the same FAIL. The reason is that a search on an
  index pattern can leave out each index that the identity cannot read. A 404 or a found head gives
  PASS.

### Sign-in and accounts

- **Concurrent sign-ins.** The sign-in form counts each try before it checks the password. Before,
  concurrent wrong sign-ins for one username all reached the password check. Of 40 concurrent tries,
  5 now reach the check and 35 get the answer 429. The limit of 20 failed sign-ins for each address
  holds in the same way. The password change form uses the same count. A successful sign-in clears
  the count as before.
- **Wait of a refused try.** A try that the throttle refuses while other tries are in progress
  reports the full wait of the lock. When one of those tries succeeds, the account is free again at
  once.
- **Records of account actions.** soc-ai writes an audit record for each account action. These are
  the create of a user, a change of role, a disable, an enable, and a password reset. A change of the
  own password and the create or revoke of an API token also write a record. A lock on the sign-in
  form or on the password change form writes one record with the username and the address. These
  records hold no password field, no token value, and no hash. A password that a user types into the
  username field can enter a sign-in lock record.
- **Records of setting changes.** soc-ai writes an audit record for each setting change in the
  console. This covers the settings, the connection settings, the API keys, and the webhook URL. A
  record for a setting that is not secret holds the old and the new value as text. Examples are
  `true`, `12`, and a URL. A URL in a record shows the user and no password, also when
  `AUDIT_REDACT` is off. A record for a secret setting states only that the setting changed. A
  clear of a key that holds no value writes no record.
- **Fail open.** The account and setting records fail open. When the audit write fails, the action
  completes and soc-ai logs one warning. The record of the audit writes counts a lost record and no
  stopped action. The operator must be able to change `AUDIT_FAIL_CLOSED` and repair the deployment
  while the audit trail is down.
- **Text in a record.** A text that starts like a date, for example `2026-12-13`, goes into a record
  in quotes. Before, a sign-in with such a username could make the grid refuse each later account
  record of that index. One text value of a record holds at most 2000 characters, and a second field
  records the full length. While `AUDIT_REDACT` is on, a username in email form shows as
  `[REDACTED:email]` in the payload.
- **Actor.** A token that revokes itself is the actor of its own audit record. A fault while soc-ai
  names the actor of an account action changes nothing.
- **Long current password.** A password change with a current password longer than 72 bytes answers
  400 `bad_credentials`, and the throttle counts a failed try. Before, it answered 500. No stored
  password can be longer than 72 bytes, so such a current password is always wrong.
- **Wait of a locked password change.** The 429 of a locked password change form has a
  `Retry-After` header with the wait in seconds. The 429 of the sign-in form already had this
  header.
- **Record of a reset on the host.** `soc-ai users reset-password` writes the audit record
  `user_password_reset` with the same fields as a reset in the console. The actor is `cli:` and the
  user of the shell, for example `cli:root`, with the role `cli`. When the audit write fails, the
  password still changes, and the command prints one warning after the new password. No other
  command of the CLI changes an account.
- **Setup guide.** The setup guide names what the audit log records. Before, it said that the audit
  log records every action.
- **Repeated `X-Forwarded-For` lines.** Behind a trusted proxy, soc-ai reads every
  `X-Forwarded-For` line of a request. A proxy can send its value as a line of its own. Before,
  soc-ai read only the first line, and a client can write that line. The client could then choose
  the address that the login throttle and the rate limit count.

### Automatic triage

- **Blocklist or MISP hit.** soc-ai does not acknowledge a false positive with no person when an
  indicator of the alert matched a blocklist or a MISP event. This applies to the automatic
  acknowledge of an investigated alert and to the inherited acknowledge. The inherited acknowledge
  covers an alert that inherits its false positive from another investigation. soc-ai holds the
  write with the new reason `ioc_hit`, and the event names the indicators. When soc-ai cannot read
  the blocklist and MISP results, it holds the write with the reason `ioc_unread`. The causes are:
  - A blocklist or MISP lookup failed.
  - An address of the alert has no enrichment record. This cause applies to the automatic
    acknowledge only.
  - The enrichment of an indicator stopped with an error.
  - The grid query for the records of the flow failed. The event then names the cause `flow_unread`.
    The card, the rule page, and Needs you say to investigate the alert again.
- **MISP with no answer.** While MISP does not answer, a write that needs a new MISP result waits
  for a person. The safety page names the two cases that still write and states how long the hold
  lasts.
- **Feeds that hold nothing.** The safety page states that a feed that is not loaded holds no
  acknowledge. One exception is a file with an entry that stops the load. The entries before that
  entry still hold the acknowledge. A miss on a stale feed also holds none. The page names the feeds
  that need `ABUSE_CH_AUTH_KEY`. `docs/BLOCKLISTS.md` states that the loaded feeds decide which
  alerts wait for a person.
- **MISP failure.** soc-ai now records a failed MISP lookup as failed. Before, an HTTP error, a
  timeout, or an answer that soc-ai cannot read showed as no hit. An investigation then acknowledged
  the alert with no person. The enrichment of the indicator now names the cause.
- **File hash of the flow.** An investigation now looks up the MD5, the SHA-1, and the SHA-256 of
  each file in the Zeek records of the flow of the alert. It reads the ten oldest documents of the
  flow within 5 minutes of the alert. Before, it looked up the file hash of the alert document only,
  and a network alert names no file. A hit holds the acknowledge as `ioc_hit`, and a failed lookup
  holds it as `ioc_unread`. A hash with no hit adds nothing to the investigation. soc-ai starts no
  web search for a file hash of the flow. When MISP is on, soc-ai also sends these hashes to MISP.
  The graph of an investigation no longer draws a file hash as a contacted peer.
- **Names of the alert document.** An investigation now looks up the TLS server name and the HTTP
  host that the alert document names. Before, it read these names from the Zeek records of the flow
  only. The inherited acknowledge read them from the alert document. When MISP is on, soc-ai sends
  these names to MISP.
- **Names in a Sigma alert.** A Sigma alert holds the document that its rule matched. The automatic
  acknowledge and the inherited acknowledge now read the TLS server name and the HTTP host of that
  document for each source of events. Before, they read them only when the document was a Zeek
  record. A listed name in a proxy or endpoint document then did not hold the acknowledge.
- **DNS names and hashes of an endpoint alert.** The automatic acknowledge and the inherited
  acknowledge now read more values from the alert document. These are the DNS name, the DNS answers,
  and the MD5, SHA-1, and SHA-256 hashes of a file and of a process. For a Sigma alert, they read
  them from the document that the rule matched. Before, they read the DNS name of a Zeek record and
  the SHA-256 of a file only. A listed name or hash in an endpoint document then did not hold the
  acknowledge. When MISP is on, soc-ai sends these values to MISP. An alert with a value that the
  source investigation did not read then waits as `ioc_unread`.
- **Alert with a list of addresses.** The automatic acknowledge and the inherited acknowledge now
  look up each source address and each destination address of an alert document. Before, they looked
  up the first address of a list only.
- **HTTP host that is an address.** An HTTP host, a TLS server name, or a DNS name can be an IP
  address. Before, soc-ai looked up such a value as a domain, but a blocklist holds it as an
  address. The automatic acknowledge and the inherited acknowledge now look it up as an address.
  soc-ai removes the port of an HTTP host before each lookup.
- **Name that ends with a dot.** A name with a dot at its end now matches the blocklist entry of the
  same name. Before, an HTTP host such as `listed.example.test.` matched nothing. The automatic
  acknowledge, the inherited acknowledge, and the tools of an investigation use the same lookup.
- **DNS answers of the flow.** An investigation now reads the DNS answers from the fields of a Zeek
  DNS record and from its message. Before, it read the message only, so a record with no message gave
  no answer to look up.
- **Indicators of an inherited acknowledge.** The inherited acknowledge reads the enrichment of the
  source investigation. A hit there holds each alert of the group. A source with no enrichment
  record holds each alert as `ioc_unread`. The inherited acknowledge also reads the addresses, the
  names, and the hashes of the alert document that it acknowledges. A local blocklist hit on one of
  them holds that alert as `ioc_hit`. This lookup uses the blocklist that soc-ai holds at the time
  of the sweep. It therefore also finds an address that a feed listed after the source
  investigation. When MISP is on, an indicator that the source did not read holds the alert as
  `ioc_unread`. The inherited acknowledge does not read the Zeek records of the flow of each alert.
  A standing rule decision lifts none of these holds. The service log names each held alert one
  time.
- **Feed of a hold.** The event of a hold `ioc_hit` names each feed that lists the indicator, in
  `indicator_feeds`. MISP is one of the names. The record of a held alert that inherits a verdict, the
  rule page and the log line name the feed too. An operator can now count which feed causes the
  holds.
- **Indicators of an unread hold.** The event of a hold `ioc_unread` now names each indicator with
  no blocklist or MISP result, in `indicators`. Before, the record did not state which lookup
  failed.
- **Record of a held alert.** soc-ai now records each alert that an inherited false positive leaves
  open as `ioc_hit` or `ioc_unread`. The source investigation gets one `inherited_ack_hold` event
  for each reason. The event names at most 200 alerts, each with its indicators and the feeds of
  each hit. It also names the alerts that a hit in the source investigation holds. For more alerts,
  the console says "at least 200 alerts". A sweep that finds the same alerts writes nothing. Before,
  only a counter and the service log named such an alert.
- **Held alerts in the console.** The Alerts page states the reason and the indicators on the row of
  the rule and on the row of the alert. Needs you lists the rule, also when the rule has no open
  false positive. The rule page lists each held alert with a link to the alert. Such a hit now takes
  the words "checked evidence" out of the reason on Needs you.
- **Held alert after an acknowledge.** An acknowledge now takes a held alert off Needs you and the
  rule row at once. Before, the lines stayed for up to 5 minutes.
- **Newer verdict on a held alert.** A held alert leaves the list when a newer investigation of the
  same rule and pair gives another verdict. Before, Needs you stated the older false positive.
- **Leave open on held alerts.** The rule page now offers "Leave open" for a rule that waits for its
  held alerts alone. The bulk Dismiss of Needs you takes such a rule too, and its line counts the
  held alerts. Before, only a mute or an acknowledge took the rule out of the list.
- **Hold line on a narrow screen.** The reason of a held alert now wraps inside the card of the
  Alerts page. Before, the reader had to scroll the table to read the end of the line.
- **Hold with no recommended action.** The card "No automatic action" of an investigation now states
  why soc-ai holds the acknowledge. The Acknowledge button is then not the main button. Before, the
  card told the analyst to acknowledge an alert with a blocklist hit. Needs you now lists the rule
  of such an investigation when the hold is `ioc_hit` or `ioc_unread`. The card also names the
  alerts that inherit the verdict and that soc-ai leaves open.
- **Names of the holds.** The investigation card, the rule page, and Needs you name `ioc_hit` and
  `ioc_unread`. Both reasons are in the group with weak evidence. A rule decision acknowledges no
  alert with the hold `ioc_hit`. The card of an `ioc_hit` tells the analyst to examine the hit
  before the acknowledge. The history of a rule and its hold reasons now use the same words for
  these holds. The card of an Oracle hold now says that the Oracle gave another verdict. Before, it
  said that the Oracle answered one.
- **Backtest and automatic acknowledges.** The backtest leaves out each alert that soc-ai
  acknowledged with no person. It reads the store and the audit trail to find these alerts. An alert
  that an analyst then escalated stays in the sample. Before, such an acknowledge counted as a
  decision of an analyst, so the false-positive agreement was too high. An earlier report keeps its
  figures. Start a new backtest to get a correct figure. When a page of the scan holds an automatic
  acknowledge, the backtest reads the next page, up to 5,000 alerts. An install with no automatic
  acknowledge keeps the same sample as before.
- **Citation of a document read by its id.** The tool that reads one raw document now returns the id
  of that document. A hunt can therefore cite a document that the model read by its id. Before, soc-ai
  removed the citation, and the hunt page stated "The citations name no gathered evidence".
- **Refused tool calls.** soc-ai now records a result for each tool call that it refuses, with the
  reason. The step of such a call reads "refused". A refused write is a step of the decision, and it
  does not count as a follow-up query. Before, the step read "running" on a complete investigation.
  On an older investigation, a step with no result reads "no result recorded". A document of the grid
  that has its own field `refused` stays evidence of a hunt.
- **Zeek notices of different types.** The inherited acknowledge closes a Zeek notice only when the
  alert of the source investigation has the same note. Before, an alert query could put each type of
  notice in one group. A false positive on a certificate notice then acknowledged an ATTACK notice
  between the same two machines.
- **Held Zeek notices of a rule decision.** The plan and the record of a decision on `zeek.notice`
  now count each notice that a sweep recorded with a blocklist or MISP hit. Before, they counted
  only the notices with an investigation. The decision itself does not change. The count holds only
  the notices that Security Onion holds open and that a feed hit still holds. A new blocklist that
  no longer lists the indicator ends its hit.
- **Help of the automatic acknowledge.** The help of the setting "Auto-acknowledge high-confidence
  false positives" states that the default is off. Before, the help said that the default is on. The
  default itself does not change.
- **Write pause.** Automatic acknowledge stops when soc-ai cannot write the audit trail or Security
  Onion does not accept an acknowledge. Before, the inherited acknowledge loop tried each alert
  again on each sweep. On production that made 125,843 aborted writes in about 27 hours.
- **Causes of the pause.** A failure that each next write meets too opens the pause. An aborted
  audit write opens it at once. The other causes are a failed login to Security Onion, an HTTP 401,
  403, 429, or 5xx answer, a timeout, and a socket error. Such a cause opens the pause only when the
  write of the next alert fails too. One alert can get such an answer while Security Onion accepts
  the other alerts. A 400 or a 404 for one alert does not open the pause.
- **Test write.** After such a failure, soc-ai waits one minute and then tests one acknowledge. Each
  failed test doubles the wait, up to 30 minutes. A test that passes ends the pause, and the same
  sweep acknowledges the other alerts. When Security Onion fails the test, soc-ai writes the next
  alert. An answer to that write also ends the pause. soc-ai makes no provenance write after an
  aborted audit write. A write that lands in the shard-limit fallback of the audit trail is a
  success.
- **End of the pause with no write.** A scheduled sweep after the wait ends the pause when no alert
  waits for an acknowledge. A press of Auto-Investigate does not end the pause. The plan of a press
  holds only the filter, the range, and the severities of the analyst.
- **Status of the pause.** The Status page shows when the automatic acknowledge paused, the cause,
  and the count of alerts that wait. It shows the pause only while it waits or while alerts wait.
  The count holds only the alerts that pass every guard. `GET /api/v1/auto-triage` returns
  `ack_paused_since`, `ack_paused_until`, and `ack_pause_cause`, and `inherited_refused` counts the
  waiting alerts as `ack_paused`. The log gets one warning when the pause starts and one line when
  it ends. The Auto-Investigate panel and the Alerts page show the pause in the same words, with the
  time of the next test acknowledge. The Bulk Investigate summary counts the alerts that wait.
- **Security Onion row during the pause.** A Security Onion failure can pause automatic acknowledge
  while the API still answers the health check. The Security Onion row of the Status page is then
  degraded. The header status and the situation strip show it too. The row gives the time when
  Security Onion did not accept an acknowledge. It says that soc-ai paused automatic acknowledge.
  The `so` field of `GET /api/v1/health` then has the kind `writes_refused`. The row reads the pause
  only while Continuous Auto-Investigate is on. With the setting off, no scheduled sweep ends the
  pause.
- **Stop during the planning.** A Stop that comes while a sweep plans now ends the sweep with no
  investigation and no inherited acknowledge. A press then gets the note "stopped before the first
  investigation". Before, the start of the sweep cleared the Stop, and the whole batch ran. A Stop
  of an earlier sweep does not stop the next one.
- **Alerts that a sweep left out.** The plan of a sweep reads the newest 20 alerts of each rule. The
  status now counts the other alerts of these rules in `events_not_read`, and the pairs that the cap
  `auto_triage_max_targets` cut in `pairs_over_cap`. The Status page and the Bulk Investigate summary
  state both counts. Before, a rule that fired on 60 machines gave 20 investigations and no word
  about the other 40.
- **Citations of an inherited verdict.** soc-ai acknowledges an alert that inherits a false positive
  only when the source report cites evidence that resolves. Before, the inherited acknowledge read
  no citation. A verdict that the automatic acknowledge held as `uncited` then closed each alert of
  its group. The automatic acknowledge and the inherited acknowledge now use one function. The
  source investigation gets one `auto_ack_skipped` event with the reason `uncited`.
  `inherited_refused` counts the held alerts. A source that soc-ai cannot read holds each alert as
  `source_unread`, and the service log names that source one time. The automatic acknowledge also
  holds the write on a reason of the shared function that it does not name.
- **Oracle dissent on an inherited verdict.** soc-ai does not acknowledge an alert that inherits a
  false positive when the Oracle disputed the source verdict. Before, the inherited acknowledge did
  not read the Oracle. The automatic acknowledge holds such a verdict as `oracle_dissent`, and the
  inherited acknowledge now uses the same function. The source investigation gets one
  `auto_ack_skipped` event with the reason `oracle_dissent`. A stored Oracle answer of another
  verdict that the override gate did not withhold also holds the inherited acknowledge. Its reason
  is `oracle_other_verdict`, because that Oracle answer cited evidence.
- **Own verdict of an alert.** An inherited false positive does not close an alert whose own
  complete investigation gave a true positive or needs more info. The group acknowledge and the rule
  decision also hold such an alert. `inherited_refused` counts it as `own_verdict`. When the store
  does not answer, soc-ai holds each alert as `own_verdict_unread`. A pipeline fallback of the alert
  holds nothing, because a fallback is a failure and no verdict. The service log names each held
  alert one time.
- **Later attempt on an alert.** A later investigation that failed, still runs, or was cancelled no
  longer ends the holds `own_verdict` and `own_hold`. Before, the sweep read the newest
  investigation of any status, so it acknowledged such an alert. The hold `own_verdict` now reads
  each complete investigation of the alert. An older needs more info holds the alert until a person
  acknowledges it.
- **Own hold of an alert.** An inherited false positive does not close an alert whose own false
  positive the automatic acknowledge held. The card of such an alert leaves the acknowledge to a
  person. `inherited_refused` counts it as `own_hold`. A hold for a high-stakes alert is not such a
  hold, because the sweep does that check again with the standing rule decisions.
- **Quality eval.** The nightly quality eval and the hunt journey eval turn off the automatic
  acknowledge in their own copy of the settings. Before, with `auto_ack_fp_enabled` on, the eval
  could acknowledge a real alert in Security Onion. This applied to the schedule, the Run now button,
  and the command `soc-ai eval-nightly`. The eval has no audit logger, so that write had no audit
  record. The commands `soc-ai validate` and `soc-ai validate-batch` had the same defect and have the
  same fix. The backtest already turned the setting off. The Security Onion client of an eval now also
  refuses each write before soc-ai sends a request. No setting opens that path again. The client of a
  backtest refuses each write too. The section
  "Writes of the quality eval" in `docs/SAFETY_MODEL.md` lists each write that the eval makes. The
  report of a failed delete of a synthetic alert now states when soc-ai tries again. The first eval
  that starts 12 hours or more after the write tries again. Before, the report named the next eval.

### Rule decisions

- **Feed hit and a rule decision.** A rule decision acknowledges no alert with an indicator on a
  blocklist or in a MISP event. This applies to a decision that acknowledges once and to a standing
  decision, also with the weak evidence selected. Before, a decision acknowledged alerts that the
  automatic acknowledge held as `ioc_hit`. soc-ai reads the stored results of each investigation and
  the blocklist that it holds now. The alerts that inherit such a verdict stay open too. A later
  attempt on the alert and an archive of the investigation do not end this hold. The press sends no
  request to MISP, so it can acknowledge an inheriting alert with an indicator that no investigation
  looked up in MISP. The API states the count and the reason in the plan and in the record of the
  decision. The bulk press and the chat card state them too. To acknowledge one of these alerts,
  select it on the Alerts page. A rule with only such alerts answers 409 `rule_feed_hold`.
- **Feed hit in a Zeek notice.** A rule decision now reads the document of each Zeek notice that it
  acknowledges. A listed name or address in the document leaves the notice open. Before, the
  decision read the stored results of the investigation only.
- **Feed hit on the rule page.** The rule page states how many alerts a decision leaves open for a
  blocklist or MISP hit, and it names the Alerts page. The check box and the text of the standing
  decision count only the false positives that the press takes. When a feed hit leaves no alert to
  write, the page shows no Acknowledge button. The result and the history of the rule state the
  count too. The line under the bulk bar, the result of a bulk press, and the rule row of Needs you
  name the feed hit.
- **Label on a narrow page.** The label of the main button of the rule page wraps on a narrow window.
  Before, the button was wider than its card at 390 px.
- **Checked evidence with a feed hit.** An investigation with a stored blocklist or MISP hit is no
  longer in the group with checked evidence. Before, that group held it when the automatic
  acknowledge was off or failed, or when the hold was `high_stakes`. The reason is now `ioc_hit`. A
  failed lookup gives the reason `ioc_unread` or `flow_unread`. An investigation that already has
  weak evidence keeps its reason.
- **Later attempt and a verdict of the alert.** A true positive or a needs more info verdict of an
  alert holds the alert. A later investigation that failed, still runs, or was cancelled does not
  end this hold. This applies to a rule decision and to the group acknowledge of an investigation.
  Before, both read the newest investigation of any status, so they acknowledged such an alert.
- **Alert count of a rule acknowledge.** The button "Acknowledge N rules", its banner, and the chat
  card state the open alerts that the press writes. The count comes from the plan of the rule page
  and has the cap of 2,000 alerts. Before, the label counted the false positives of the store. It
  read "1 alert" for a press that wrote 25 acknowledges. When the grid does not answer, the label
  states false positives, and the line states that the alert count is not known. The button of one
  rule row states false positives. A first press reads the count, and a press with another count
  writes nothing until the button states it.
- **Rule with each alert acknowledged.** Security Onion can hold no open alert of the false positives
  of a rule. The first press of the row button then states that the next press takes them out of
  Needs you. The next press writes no alert. The bulk bar and the chat card state the same effect.
  An alert can open after that line. The next press then writes nothing, and the button states the
  new count first.
  The hover of the button and the warning of the chat card state no write to Security Onion for such
  a rule.
  Before, the button read "Acknowledge 0 alerts" and was off, so the rule stayed in the list.
- **Held alert of a rule acknowledge.** A press on rules can write no alert because a blocklist or a
  MISP event lists an indicator of an open alert. The bulk bar, the row button, and the chat card then
  state the alerts that stay open. The count of these alerts comes from the plan of the rule page.
- **High alerts of a rule acknowledge.** The warning of the chat card counts the high or critical
  alerts among the alerts that the press writes. The count comes from the same read of the grid, and
  the option of the weak evidence adds its own. When the cap cuts the alerts, or the grid does not
  answer, the warning can state no number. It then states that the selection holds high or critical
  alerts. Before, the warning read "1 alert is high or critical" beside a label of 25 alerts.
- **Bulk acknowledge.** A rule decision stops its bulk acknowledge after the first failure that each
  next write meets too. An example is an audit trail that cannot be written. The alerts that it
  holds back count as failed writes, and one warning names the cause and the count. A failure of one
  alert, such as a 404, does not stop the other alerts.
- **Slow batch.** Each search phase of a batch answers for its own alerts. On the range a batch of 8
  alerts answered nothing after 12 s, because the far search for one alert was slow. The background
  step now stores each state that the grid answered. A decision still writes nothing until the grid
  answers for every alert.
- **Rule link of a true positive.** The rule link of an Alerts row reads "Rule" on a row with a true
  positive verdict. The rule page shows the False positive pill and the section of open false
  positives only when a false positive is open. A rule with a true positive and no open false
  positive leads with the alarm of the true positive. The page then leaves out the empty machine
  panel and the two empty groups. Before, the row read "Tune rule", and the page showed a False
  positive pill over "No open false positive of this rule waits on you."
- **Rule page with no acknowledge.** Sometimes no choice of the rule page acknowledges an alert. The
  page then states two options: change the verdict of an investigation of the rule, or archive the
  investigation. Before, the rule waited in Needs you and the page offered no way to finish it.
- **Weak false positive on the machines of a true positive.** The check box "Also the N on the
  machines of the true positive" shows when the only such false positives have weak evidence. The
  press then sends the group with weak evidence too. Before, the console subtracted the pair first,
  both check boxes hid, and the button acknowledged 0 alerts.

### Grid lookups

- **Time window.** A lookup of a grid document by id searches a window around the known event time
  of the document. On the range a lookup took 37.8 s with no window and 0.2 s with a window of two
  days. The lookup searches one day on each side first. Then it searches 30 days on each side for
  the ids that the first window does not hold. A lookup with no known time searches every shard, as
  before.
- **Known times.** The known time comes from the store: the event time of an investigation, else the
  time of its alert. A time at the edge of the calendar counts as no time. The rule decision page,
  the sweep, the finding case, and the detection draft use the window. The Investigate button, the
  escalation claim check, the backtest list, and the tools of the model use it too.
- **Time of a hunt.** The citation lookup of a promotion and the hunt subject search around the
  start of the hunt. The hunt subject searches each lead observation document around the time of the
  observation. The first investigation of a swept alert looks up the alert around its own time.
- **Spans.** A known time can be a span. The span of an observation covers the documents that it
  cites, and the span of a hunt covers its query window. Each window covers the whole span with its
  margin. A span that is wider than two days first searches the window of its end. A hunt span caps
  the query window of a tool call at 90 days.
- **Order of the times.** The promotion, the hunt subject, and the Sigma and analytic drafts read the
  stored time of each cited id first. Then they read the span of the lead observation that cites it,
  and then the span of the hunt. An id with a stored time gets no search with no window. On the
  range a cited document was 49 days older than its hunt, and each of these reads answered 503.
- **Older cited documents.** A time can be a hint, a time near the documents. With a hint, an id
  that both windows miss gets a third search with no window. So soc-ai finds a cited document again
  when the document is older than the hunt by more than 30 days. This applies to the document
  drawer, the detection draft, the case of a finding, the promotion, the hunt subject, and two tools
  of the model.
- **Document route.** `GET /api/v1/events/{id}` takes an optional time `at` and searches a window
  around it. The route searches around the stored time of an investigation of the document first.
  The optional `observation` and `hunt` give the span of the observation or the hunt that cites the
  document. A document chip on a lead names its observation. A document chip on a hunt finding sends
  the start of the hunt and the hunt, so the server reads the span of the hunt.
- **Document not near.** The last search with no window has a bound of 2.5 s. When both windows
  answer with no hit and that search does not answer in time, the route answers 404 with the reason
  `not_found_near_event_time`. The answer names the window that the grid searched. Before, the chip
  of a document that aged out waited 12 s and answered 503. A window that does not answer keeps the
  503.
- **Document drawer.** The drawer shows the sentence of the server for a document that is not near
  the event time. After a 503, a 504, or a read that the console stopped, it says that the grid did
  not answer in time and offers Retry. A citation that is a query text, with a space or a field
  name, shows as plain text and opens no drawer. Each query text that a hunt finding cites shows on
  a line of its own. A document that the grid does not hold reads "The document may have aged out."
  A document that is not near the event time reads the same. A slow read says "soc-ai reads the
  document from the grid." Before, it named Security Onion.
- **Document with no known time.** The document drawer reads the time of a document from the store
  before the grid search with no window. A stored hit in the events of an investigation or of a hunt
  gives the time of the document. An observation or a hunt finding that cites the document gives a
  span near it. When the store holds no time and the search does not finish in 12 s,
  `GET /api/v1/events/{id}` answers 504 with the reason `document_search_unfinished`. The drawer
  shows the sentence of the server and a Retry button. Before, the read waited 12 s and answered the
  generic 503. The sentence says that soc-ai does not know the time of the document, so the search
  had no time window. The next step is "Press Retry." The step holds on each page that shows a
  document chip. When the last health probe found Elasticsearch down, the route answers the 503 of
  the grid. The probe must be at most 2 minutes old.
- **Partial read of a document.** The document drawer asks the grid for a complete read. A window
  that only some shards answered does not read as "not found", also with
  `es_fail_on_partial_results` off.
- **Anchor check.** The anchor check answers within the grid timeout on a large grid. The
  Investigations list with the waits filter no longer waits 12 s on each call. The answers of the
  near window stand when the far search fails. One background task runs the far searches one at a
  time, and a call waits at most 0.25 s for it. An anchor whose far search has not answered is
  unknown. A far search with no hit answers that the anchor is no alert.
- **Failure hold of the anchor check.** An anchor check that the grid does not answer holds the
  answer unknown for 15 s. The hold doubles for each failure in a row, up to 120 s, and an answer
  resets it. The failures of one grid outage count as one failure. Each search window has its own
  hold. A far search that fails holds the answer unknown for 5 minutes. That hold doubles for each
  failure in a row, up to 30 minutes.
- **OQL primer.** `docs/OQL_PRIMER.md` shows the value group `field:(v1 OR v2)` and the contains
  match `field:~value` as valid forms. The model reads the primer in each investigation, hunt, and
  chat that runs OQL. Before, the primer called the value group invalid and said that OQL had no
  substring match, but the parser of soc-ai accepts both forms. A new test parses each example of
  the primer.
- **Skipped remote cluster.** A read that needs the whole grid now fails when a cross-cluster answer
  skips a remote cluster. It also fails when a cluster answers in part or fails. The error names
  each such cluster. Elasticsearch skips an unreachable remote by default and answers 200 with no
  error. Before, an absence check took that answer as "no events", and a rule decision marked open
  false positives as gone. An ordinary read keeps the answer of the clusters that answered and logs
  a warning. An answer from one cluster passes as before.

### Request bounds

- **Numbers out of range.** A number past the 64-bit range in a path or query parameter gets the
  answer 422. Before, the store refused the number and the route answered 500. On the PostgreSQL
  store, an id of 2147483648 or more gets 422 with the reason `out_of_range`. The same holds for a
  number with thousands of zeros in front.
- **Times out of range.** A time query parameter accepts a time from 1970-01-01T00:00:00Z to
  9999-12-31T23:59:59Z in UTC. A time outside this window gets the answer 422. Before,
  `GET /api/v1/threats` with `until` at 0001-01-01T00:00:00Z answered 500.
- **Times in a route.** `GET /api/v1/notifications` refuses an `after` time out of range with 422
  `bad_after`. `GET /api/v1/grid/gaps` refuses a `since` or `until` time out of range with 400
  `bad_time`. `POST /api/v1/hunts/shadow-hits/read-all` and
  `POST /api/v1/hunts/shadow-hits/read-analytic` refuse a `before` time out of range with 422
  `bad_before`. `POST /api/v1/campaigns/{id}/authorize` refuses an `expiresAt` time out of range
  with 422 `bad_expiry`. `POST /api/v1/find-alert` uses the lookback search for a timestamp at
  either end of the calendar.
- **Alert window.** The bounds of the alert window hold to the same range. A bound without an offset
  is a time in `so_timezone`. A bound that passes an end of the calendar in that zone gets 422
  `bad_time`. Before, `GET /api/v1/alerts/empty-reason` answered 500 for such a bound. A `from` in
  1926 now gets 422 `bad_time`, and the route no longer moves it to 366 days before `to`.
- **Group writes.** `POST /api/v1/alerts/ack-group` and `POST /api/v1/alerts/escalate-group` refuse
  a bound with an offset out of range at validation, with 422 `bad_request`. Before, such a bound
  answered 500.
- **Dismiss scope.** `GET /api/v1/needs-you/dismiss-scope` answers 422 `bad_action` for a position
  that is not ASCII digits or is past the store maximum. Before, such a position answered 500.
- **Observation id.** `GET /api/v1/events/{id}` answers 422 for an `observation` outside the bounds
  of the store, and the answer names the parameter.
- **Safety net.** The server answers 422 with the reason `out_of_range` when the store refuses a
  number of the request that the parameter types do not catch. A refusal that no path or query value
  explains logs an error with the traceback, so a defect of the server stays visible. Any other
  overflow and any other store error stay a server error.

### Console

- **Copy test report.** The help menu has the item "Copy test report". It copies the version, the
  commit, the page, the browser, the role, the names of the changed settings, and the last error. The
  text also has the id of the investigation, the hunt, the lead, or the campaign of the page. It has
  no alert content, no address, no host name, and no value of a setting. When the browser refuses the
  clipboard, a box shows the text. The new route `GET /api/v1/about/changed-settings` gives each
  signed-in user the names of the changed settings.
- **Demo refusal.** A write on the demo gets the hint "The demo is read-only. It replays stored
  investigations. This action is off." Before, the hint said "runs". The middleware, the chat cards,
  and the Undo of a verdict card share one sentence.
- **Keys on Alerts.** On the Alerts page, Enter on a focused button presses that button. A letter
  key on a control outside the highlighted row goes to that control. The keys j and k move from any
  place. Before, Enter on Clear of the bar also opened the drawer of the highlighted group.
- **Row of a hidden event.** A row of the Alerts page can take its verdict from an event that the
  toggle for acknowledged and escalated alerts hides. The row now states it: "The verdict comes from
  an escalated event. The list hides that event." Before, the row named the hosts of the hidden
  event, and the open group listed another event with no reason. `GET /api/v1/alerts` with `links`
  and `hide_acked` returns `verdictClosed` and `windowClosed` for it.
- **Two Acknowledge buttons.** An acknowledge of an investigation shows two buttons, "Acknowledge
  this alert" and "Acknowledge rule · 34 alerts". They are on the row of Needs you, on the row of
  the Investigations list, and on the action card. Each button writes on one press. Before, the
  button opened a confirm that asked for the rule or the alert. The count comes from the scope read
  of the action. While soc-ai counts, the rule button reads "Acknowledge rule · counting alerts" and
  takes no press. When the grid does not answer, it reads "Acknowledge rule · alert count not
  known". Escalate to case and Add comment keep their confirm.
- **The Acknowledge buttons at 390 px.** The rule label wraps inside its button and keeps the height
  of its longest form, so no button moves when the count lands. The line of the Investigations list
  keeps the width of the window. A row of the list states that the count holds the alerts of the
  last 7 days. The scope line of the action card keeps its height from the first paint, so its
  buttons do not move when the scope read answers.
- **The investigation page at 390 px.** The settled Acknowledge and the head buttons of the
  investigation page wrap inside a narrow window. Before, the page scrolled 19 px to the side at
  390 px.
- **The settled bar.** The Acknowledge of the bar "No automatic action" writes on one press and
  reads "Acknowledge rule · alert count not known". Before, it asked "Confirm acknowledge" first.
  The escalate keeps its confirm.
- **Acknowledge in full.** The scope lines of the action card and of the row write "acknowledge" in
  full, as each other surface does. An example is "The acknowledge covers this alert only." The
  scope route states the same words. Before, these lines wrote "ack".
- **Waiting actions of a row.** The waiting actions of an Investigations row fill the button of the
  first action only, as Needs you does. Before, a row showed Escalate to case and Acknowledge rule
  as two filled buttons.
- **Ask panel on a narrow window.** Under 860 px with the sidebar open, and under 704 px with the
  sidebar closed, the Ask panel takes the whole width. The bulk bar keeps its reserve from the same
  widths. Before, the page kept 68 to 148 px beside the panel, and the panel lay over the controls
  of the bulk bar.
- **Failed rule decision.** On the rule page, the line of a failed decision states the try first.
  An example is "admin tried to acknowledge the false positives at 2026-12-21 12:49 UTC. The try
  failed." The line states the failed writes only when a write failed. The record of a decision
  holds no cause, so the line names no cause.
- **The next item after an acknowledge.** An executed action drops the cached summary of the rules.
  So the toast "Next that waits on you" does not name the rule that the press closed.
- **Chat cards.** The Undo of a chat card that is no bulk card states the line of the server.
  Before, the Ask panel did not load after that Undo. A chat verdict card that a later verdict
  replaced states it and offers no Undo.
- **Records of an Undo.** The lead timeline counts the decisions in force and the undone entries
  apart. The rule page marks the decision that the Undo of a bulk Dismiss ended. The line of a
  partial Undo states that the records changed after the press.
- **The count of the rule button.** The press of "Acknowledge rule · N alerts" sends the count of
  the label as `expected` in the body of `POST /api/v1/investigations/{id}/actions/{index}/execute`.
  The server plans the group again at the press. A plan with another count writes nothing and
  answers 409 `ack_count_changed`. The console then reads the count again. A row also reads the
  count again when the pointer or the focus comes to the rule button. The last read must be 15
  seconds old or more. Before, the row read the count once, and on a page that stayed open the label
  stated 12 while one press acknowledged 57. An action that cannot write reads no count. Its rule
  button reads "Acknowledge rule", takes no press, and states the reason in its hover. Before, it
  read "Acknowledge rule · counting alerts" with no end.
- **Failed writes.** A press where every write failed shows as a fault, in red, with the reason and
  the next step. Before, the row got the green mark Acknowledged and the toast named no reason. A
  partial press shows the count of acknowledged alerts in amber. The answers of
  `POST /api/v1/alerts/ack-group`, `POST /api/v1/alerts/ack-events`, and
  `POST /api/v1/alerts/escalate-group` carry the field `failed_cause`, with the value `audit` or
  `grid`. The answer of the execute route carries it for a group acknowledge. The bulk acknowledge,
  the settled bar of the investigation page, the action card, and Needs you follow the same rule.
  The red toast of a bulk acknowledge states each fact as a whole sentence. On the investigation
  page, a group acknowledge with a failed write has the words of the Alerts page. Such a press no
  longer hides the rule on the Alerts list. The answer of the execute route carries the count of the
  failed writes in the field `failed`. A failed write no longer opens the bar "Next that waits on
  you".
- **Refused writes.** A write of one alert that Security Onion refused shows a plain sentence and
  the next step. An example is "Security Onion did not accept the acknowledge." Before, the action
  card showed the raw answer of the tool, with the status code and the body. A write that got no
  answer reads "Security Onion did not answer the acknowledge.", as the bulk press states it.
  Before, the row of Needs you stated "did not accept" for that write. For a failure that each next
  write meets too, the next step is "Open Status to see the state of Security Onion." The step for a
  failure of one alert names no button, for example "Try the acknowledge again." The log and the
  audit trail keep the raw answer.
- **No answer to a group acknowledge.** The answers of `POST /api/v1/alerts/ack-group` and
  `POST /api/v1/alerts/ack-events` carry the field `failed_no_answer`. The answer of the execute
  route carries it for a group acknowledge. The value is true when the write that stopped the press
  got no answer. The console then states the cause and the next step. It does so in the settled bar,
  the action card, the row of Needs you, and the toasts of the Alerts page. The words are "Security
  Onion did not answer the acknowledge. Open Status to see the state of Security Onion." A refused
  write keeps "did not accept". Before, a group acknowledge stated "did not accept" for a write with
  no answer.
- **One toast for a bulk escalate.** An escalate of more than one detection shows one toast after
  the last answer. The toast states the total, for example "soc-ai opened 3 cases for 2 detections."
  It names each detection that got no case, with the reason, and it links each case. Before, each
  detection sent its own toast, and the last toast replaced the others. The page then named one case
  of three.
- **Words for an HTTP error of a bulk press.** The toast of a bulk acknowledge states "Security Onion
  did not accept the write." for an HTTP error such as a 502. It keeps "Security Onion did not
  answer." for a timeout or a failed connection. Before, it stated no answer for both. The press
  carries the field `cause_answered`.
- **Case create with no proof.** The case create of a group escalate can get an HTTP 5xx or no
  answer. The toast then reads "Security Onion did not confirm a case for" with the name of the
  detection. The next sentence is "A case can exist." The toast then gives the title to look for in
  Security Onion. Before, the toast stated that soc-ai opened no case. The answer carries the field
  `unconfirmed_creates`.
- **Refused case writes.** A case write that Security Onion refused reads "Security Onion did not
  open the case." The next step is "Try to open the case again." A case write with a server error or
  no answer reads "Security Onion did not confirm that it opened the case." A case can exist after
  such a write. The acknowledge, the escalation, and the comment keep their sentences.
- **Refused campaign case.** A campaign case that Security Onion refused states the words of the
  action card, for example "Security Onion did not open the case. Try to open the case again." A
  case that the audit trail stopped states the text of a stopped write of the action card. Before,
  the answer named the status code and the body of Security Onion. The change `case_failed` and the
  audit record `campaign_case_failed` keep the status code and the body in the reason. The decision
  bar and the changes fold of the campaign page state the words of the answer.
- **Escalation toast.** The toast of an escalation on the Alerts page and the settled bar of the
  investigation page state each fact as a whole sentence. A failed escalation uses the form of the
  acknowledge message, for example "soc-ai opened no case for X. The escalation of 5 alerts
  failed." The cause and the next step follow. Before, the toast started with "Opened no cases" and
  joined fragments with a middle dot. The empty cases, the alerts already on a case, and the alerts
  left have a sentence each.
- **Bulk Investigate summary.** The summary of a finished Bulk Investigate states each fact as a
  sentence. An example is "The sweep of the last 24 hours investigated 0 alerts and skipped 6. 3 are
  already triaged. A prior verdict covers 2." Before, the summary held a parenthetical aside and no
  full stop.
- **Security Onion row after a refused write.** soc-ai keeps a record of the writes that Security
  Onion did not accept or did not answer. The record is for a cause that each next write meets too.
  Each acknowledge, escalation, case write, and comment notes its result there. While the record is
  open, the Security Onion row of the Status page, the header status, and the situation strip are
  degraded. The row states the type and the time of the write, for example "Security Onion did not
  accept an acknowledge at 2026-12-13 01:01 UTC." The next write that Security Onion takes closes
  the record. A restart also closes it. Before, the row read "Up" after a manual write that Security
  Onion refused.
- **Case write with no proof.** A case write with a server error or no answer can open the case.
  The Security Onion row then says "Security Onion did not confirm a case write at 2026-12-13 01:01
  UTC." The card of the write uses the same verb. Before, the row said "did not accept" beside the
  card. A count of more writes names the writes that Security Onion did not accept and the writes
  that it did not confirm. The reason of the row is "It answers. A write to it failed." The
  situation strip says "A write to the Security Onion API failed."
- **Forbidden writes.** A 403 of Security Onion is now a failure that each next write meets too, as
  a 401 is. A 403 forbids the role or the session of the soc-ai account. The toast of a group press
  names the cause and gives the step "Open Status to see the state of Security Onion." Before, the
  toast said "Press Escalate to try again." A 403 repeats on each press, so that step could not
  work. The Security Onion row of the Status page records the write. A 400, a 404, a 409, and a 422
  still belong to one alert.
- **Header status after a write.** The header status, the situation strip, and the Operator mark read
  `GET /api/v1/health` again when a write to Security Onion answers. Before, the header status read
  "connected" for up to 60 s beside the card of a refused acknowledge.
- **Failed campaign case.** The decision bar of a campaign states a failed case as "soc-ai holds no
  case for this campaign." The answer of the press follows, with the next step at the end. Before,
  the bar opened with "Security Onion refused the case." for each cause. After an audit stop, no
  call reached Security Onion, so that head was false. The Changes fold states the answer of the
  press alone.
- **Toast that stays.** A toast that does not close by itself takes a band of its height under the
  page. A failed write gives such a toast. The page ends above the toast, so the toast covers no row
  action. Before, the toast of a failed escalation covered the row actions of two rows of the Alerts
  list.
- **Action card.** The action card shows the message of a failed write in the error form of the
  card, in the body type. Before, it showed the message in red monospace.
- **Toast.** The action of a toast sits under the text. The toast and the action card no longer
  state what a failing audit trail stops, because the situation strip and the bell state it.
- **Drawer type.** Each drawer sets the body type, so the element that opens it cannot change the
  type. The document drawer of a hunt finding showed the monospace type of the chip row.
- **Alert details.** The Alert details panel states an empty source, destination, protocol, or alert
  time in words, for example "The alert names no source." Before, it showed a dash.
- **Zeek notices of a campaign.** The grid read of a campaign counts a Zeek ATTACK notice as an
  alert event, by its `notice.note` name. The alert count, the timeline, the close, and the check for
  new activity use this read. Before, they read `rule.name` only. A notice has no such field, so the
  campaign counted none of its notices. A campaign counts Sigma alerts and ATTACK notices with
  **Show non-Suricata SO detections in the feed** on or off. The close of a campaign acknowledges
  them in both cases. The help of the setting states both facts. The rule link of a notice on the
  campaign page opens the Alerts page on its `notice.note`.
- **Campaign alert count.** With the grid down, the alert cell of a campaign row reads "The alert
  count is not known." Before, it showed a dash with no words.
- **Narrow screen.** In a window narrower than 640 px, the sidebar is a menu over the page. The
  menu button at the left of the top bar opens it. A new page, Escape, or a click outside closes it,
  and the page keys do not act while it is open. Before, at 390 px the rail of 64 px left the page
  326 px, and a stored Expand left the page 178 px. A window from 640 px to 900 px starts with the
  rail when the operator made no choice. The mode changes when the window changes width.
- **Smaller first download.** The entry chunk of the console is 327.0 kB, down from 639 kB. React,
  React DOM, and the router are in a vendor chunk of their own, so the browser keeps it across
  deploys. The vendor chunk is 181.8 kB. A first visit loads both chunks, which hold 509 kB. The
  tour text and the tour overlay, the command palette, the Ask soc-ai panel, and the glossary load
  on first use. The build fails when the entry chunk grows over 330,000 bytes. The limit is in
  `frontend/src/lib/entryBudget.ts`.
- **Glossary.** The Help menu has a Glossary item. It opens a drawer with one plain sentence for
  each term of the console. Examples are lead, shadow hit, standing decision, checked evidence, and
  weak evidence. A field filters the terms. Before, most of these terms had no definition in the
  console.
- **Tours.** No tour starts by itself. The Help menu opens the welcome tour and the tour of the
  page. "Turn off tours", "Turn on tours", and the second panel of Skip are gone, because no tour is
  left to turn off. The two tour actions of the chat now state that they set the first-visit card.
  Their labels are "Hide the first-visit card" and "Show the first-visit card again". A request for
  a tour in the chat gets no card, and the answer names the Help menu. Before, the welcome tour
  started on the first visit, and each page started its tour on the first visit to that page.
- **Tour of a page with no controls.** "Tour this page" is off while the page does not show the
  controls of its tour, and the item states the reason. An example is Settings in the demo. Before,
  the item was on, and no tour started.
- **Bell in the welcome tour.** The Notifications step names the three parts of the bell badge: the
  campaigns, the investigations, and the leads. It states that the rule decisions and the alert
  groups with no verdict are housekeeping. Before, the step put the alert groups in the badge.
- **First-visit card.** On the first visit, a card states what soc-ai does and what the model may
  do. The card shows in place of the automatic tours. The model can only read. The analyst approves
  its actions, except for a few automatic writes. The words "a few automatic writes" open the list
  of these writes in the safety model. In the demo, the card also states that the data is sample
  data and that actions are off. The card has one button. In the demo, "See an example attack"
  opens the campaign of jump01 against fs01. Outside the demo, "Close" closes the card. Escape
  closes the card in both cases. A click or a tap on the dim area closes the card and stays on the
  page. No keyboard shortcut of the console acts while the card is open. The tour state records the
  card, so the card shows by itself one time. "About soc-ai" in the Help menu shows the card again.
  An operator who saw the card or a tour before the update does not get the card. Before, the first
  visit started the welcome tour, and no text stated what soc-ai does.
- **Local time in each tooltip.** The tooltip of each absolute time states the local time with the
  zone. This now holds for a time in a sentence, for a time in the report of an investigation, and
  for the marks of a chart. It holds for the bell, Needs you, the investigation header, the hunt
  page, and the campaign page. The card of a chart mark states both times. The card of an arrow in
  the attack graph states both times too. The checks of Setup health, the Dependencies panel, the
  health panel of the top bar, and Diagnostics follow the same rule. The read time of an empty
  Notifications page has the tooltip too. The headings, the italic text, the links, and the table
  headers of a report follow the same rule. Before, these times had no tooltip, or a tooltip with
  the UTC time or the age alone.
- **Line breaks of a time.** An absolute time in UTC never breaks inside the date or before the
  zone. A date alone does not break, for example the date of a stale fact on a host page. A narrow
  column puts the date on one line and the clock time with "UTC" on the next. Before, at 390 px,
  "UTC" stood alone on a line, and a date broke after a hyphen.
- **Key of the Ask soc-ai panel.** The key `c` does nothing while a dialog covers the page, such as
  the glossary. In a drawer with an Ask button, the key opens the panel. Before, the key opened the
  panel behind the dialog, and the focus moved there.
- **Keyboard in a dialog.** Shift+Tab stays inside a dialog that holds the focus on its own frame,
  such as the first-visit card. Before, Shift+Tab moved the focus to the page behind the dialog.
- **Field border and untriaged grey.** The border of a text field, a select, and a search box is
  lighter, and it reads 3 to 1 against each surface. The grey of "untriaged" reads 4.5 to 1. Before,
  the border read 1.3 to 1 against the card, and the grey read 4.0 to 1. The token
  `--border-input` also draws the frame of the menus, the command palette, and some dialogs, so
  these frames are lighter too.
- **Greys and stages apart.** On the Alerts charts, untriaged is a hatch of its grey, and a false
  positive is a solid grey. Each part of a volume bar names its verdict and its count on the hover,
  and each verdict row shows the fill of the charts. The campaign mark of a notification states the
  stage in words, for example "Campaign · Access". Before, only a grey of 1.2 to 1 or an orange of
  1.4 to 1 told them apart.
- **Command palette order.** In the command palette, the selected result and each result above it
  keep their place while the query stays the same. A result that the server sends later goes under
  the selected result. Before, a host result came up to a second after the campaign results and went
  above them. A quick Enter then opened the host.
- **One badge for each sidebar entry.** Each sidebar entry shows one amber badge at most, the
  decisions. The unread shadow hits and the rules with open false positives move into the hover
  text and the accessible name of the entry. Before, Hunts showed "2 5" with no words, and the grey
  count read as a second decision count.
- **Demo banner.** The demo banner grows with its text. Before, below 900 px the banner was 36 px
  high and cut the top line of its sentence.
- **Page title on a narrow screen.** The actions of a list page header move under the title when
  the line has no room for both. Before, at 390 px the title of Needs you broke into one letter
  for each line.
- **Top bar on a narrow screen.** When the top bar has less than 500 px of room, the UTC clock
  hides. The health button then shows its dot only, and Ask shows its icon only. Before, at 390 px
  the Ask button stood past the right edge of the window and the bell was half cut.
- **Names of the row boxes.** Each check box of an Investigations row and of a Hunts row has the
  name of its row, for example "Select ET POLICY Rule A". Before, each box had the name "Select",
  so a screen reader or a script could not tell the boxes apart.
- **Cited ids in a row.** A row of Alerts and Investigations takes out a bracket of grid document
  ids that starts with "id", "ids", "doc", or "cites". In a bracket with other items, the id item
  goes and the other items stay. Before, the row read "was mapped (id )", "(id, path P)", and
  "(ids,)".
- **Rows of Alerts and Investigations.** A row states the first whole sentence of the reason of its
  verdict. The expanded row of Alerts states the whole text, and the hover of an Investigations row
  holds it. Before, a row with no stored rationale printed the whole summary, up to 1,072
  characters. At 1440 by 813 in the demo, the first row moves from y 558 to y 426.
- **Compact density of Alerts.** The compact row shows the name and the addresses of the flow. The
  reason, the sensor, and "Tune rule" move to the expanded row. Before, the density changed only the
  padding, so a row lost 8 px. In the demo the compact rows are 51 to 75 px high, and 5 rows show
  in full at 1440 by 813. Before, 2 rows showed in full.
- **Demo note of a list.** The demo states the note of a blocked write once at the top of Needs
  you and of Investigations. The button keeps the note in its hover. Before, each row stated it,
  5 times on one screen of Needs you.
- **Acknowledge scope of Alerts.** The header line of Alerts states "acknowledged and escalated
  alerts hidden" while the toggle hides them. The hover of the toggle states that the filter hides
  alert events, so a group can lose a part of its count. Before, the line stated the scope only
  when the acknowledged alerts showed. At 1440 by 813 in the demo the line takes a second line, so
  the first row of Alerts moves down by 20 px.
- **Needs you chip of Investigations.** The window of the page can differ from the window of the
  sidebar badge. The chip then states both counts with their windows, for example "Needs you 0 in 30
  days · 5 at any age". Before, the chip read "Needs you 0" beside a badge of 5, and only the hovers
  named the two windows.
- **Status of a fallback report.** The status cell of an Investigations row reads "Failed" for a
  complete investigation with a fallback report. The hover states that the model failed before a
  verdict. Before, the row read "Failed" in the verdict cell and "Complete" in the status cell.
- **Applied action of an Investigations row.** Under the status, a row names the newest action that
  a person applied: "Escalated", "Acknowledged", "Commented", or "Dismissed". The hover states the
  time and the case. `GET /investigations` sends `handled` with `action`, `at`, and `caseId` on each
  row. Before, the list showed no sign that a person had escalated an investigation.
- **Person of an applied action.** The chip of an applied action names the person who pressed,
  for example "Escalated by r.patel". `handled` holds `by`.
- **Titles of leads.** A lead title names the host with its address after it, for example "Lead 5
  on ws-it-02 at 192.0.2.12". The Needs you item, the bell, the bulk targets, the campaign leads,
  and the investigation of a lead use it. A lead row of Hunts names the host first and the address
  dim. `GET /leads` sends `machine_names`. Before, each title named the stored address alone, and
  only the lead page named the machine.
- **Grid gaps of a window.** More than two grid gaps in a window fold into one line, for example
  "The grid has 29 gaps from A to B. Counts in this window are incomplete." The line counts the hits
  that wait for review, and "Show the 29 gaps" lists each gap. Before, each gap took a line of its
  own. The 29 lines put the list of Alerts and of Hunts below a window of 900 px.
- **Error card.** When a page fails, the card states the failure in plain words. It links to Needs
  you and keeps Reload. The error text, the page address, and the component stack fold behind
  "Details". Before, the card showed the raw error text and Reload only. A reload does not help
  when the data of the page causes the error.
- **Hunt subject.** The investigation page opens a hunt subject with no list of findings or no
  document ids. It also opens a legacy subject with no objective, whose hunt was deleted. The
  server sends the stored subject with no check of its shape.
- **Wait of an investigation beyond the authorization.** The campaign chip of a row states a wait
  only while the investigation waits. After an Escalate the chip keeps the words "Beyond the
  authorization" in the neutral tone. Before, its hover still said that the investigation waits on a
  decision.
- **Breadcrumb of the top bar on a phone.** The top bar leaves out the second part of the breadcrumb
  when the bar has no room for it. The hover text of the first part holds it. Before, the page of an
  address pushed Help and Ask soc-ai past the right edge.
- **Width of the list pages on a phone.** The search field of Hosts, the view controls of Alerts, and
  the actions of Runbooks and Notifications stay inside a window of 390 px. The page no longer
  scrolls sideways.
- **Page tours.** The tour of the Alerts page says that the bar of group actions is at the bottom of
  the page. The tour of the investigation page names the parts that the header shows. Before, the
  first text gave another place, and the second text named an id that the header does not show.
- **Chip of a campaign beyond its authorization.** On the Campaigns list, the chip "1 beyond the
  authorization" wraps inside its column. The state column is 128 px wide. Before, the stage bar
  covered the last letters of the chip.
- **Count of the campaigns that wait.** The header of Campaigns counts the campaigns that wait on a
  decision, as Needs you, the sidebar, and the bell do. It states a campaign with activity beyond its
  authorization apart. An example is "1 waits on you. 1 has activity beyond its authorization."
  Before, the header added the two counts and read "2 wait on you."
- **Campaign filter "Waits on you".** The filter keeps the campaigns with no decision, so its count
  agrees with the header. The new filter "Beyond the authorization" keeps the campaigns with an
  investigation beyond the authorization. It shows only when there is such a campaign. Before, the
  filter "Waits on you" kept both groups.
- **Panels of the top bar on a phone.** In a window narrower than 640 px, the health panel and the
  bell panel keep 8 px from each side. Before, the left edge of the window cut the text of both
  panels.
- **Height of the bell panel.** The bell panel ends above the bottom of the window at each width. The
  notifications scroll inside it, so "View all notifications" stays in reach. Before, that button
  was below a window of 800 px or 900 px in height.
- **Analytics table in a narrow window.** The analytics table scrolls sideways inside its panel, and
  a line above the table states it. Before, the panel cut the Approve and Reject buttons at 390 px
  and at 1024 px.
- **Hunts list in a narrow window.** The Hunts list scrolls sideways inside its panel, and a line
  above it states it. Before, the whole page scrolled up to 333 px into an empty area on a phone.
- **Lead quality tables on a phone.** The two Lead quality tables scroll sideways inside their panel,
  and a line above each table states it. Before, the panel cut the last columns at 390 px.
- **Buttons of a hit group on a phone.** The buttons of a hit group go under the text when the line
  has no room for both. Before, the text of a group was 58 px wide at 390 px.
- **Data sources on a phone.** Each row of the Data sources panel shows the status beside the name.
  When the panel is narrow, the other facts go under the name with their labels. Before, the panel
  cut the Status column at 390 px, and the Type text lay over the name.
- **Detection tuning on a phone.** Each row of the Detection tuning panel shows its Mute or Unmute
  button beside the rule. When the panel is narrow, the numbers go under the rule with their labels.
  The Oracle table of the panel does the same. The labels of a nominated rule show the explanation
  of their column under the pointer. Before, the panel cut the Mute button at 390 px. The rule name
  broke inside its words at 390 px, 640 px, and 1024 px. The Oracle table broke a long reason inside
  a word at 680 px and 1040 px.
- **Users on a phone.** The role list and the buttons of a user go under the text when the line has
  no room for both. Before, they lay over the state and the last sign-in time at 390 px.
- **Words of five console texts.** Each text that states no open alert reads "waits for an
  acknowledge". The Quality section of Settings counts investigations. The egress panel states that
  a count with no number has one of two causes. The audit line of the demo is a whole sentence. The
  demo lines of the gateway, the Security Onion API, and the model check start with "This is the
  demo."

- **Texts of a quality eval that stops.** A quality eval that stops before it plants synthetic
  documents no longer states that such documents can still be on the grid. The error of a missing key
  names the call of the model on the gateway.
- **Files of a local quality eval.** The alarm of a local eval labels its path "Files of this check."
  No Oracle grades a local eval. Before, the label read "Oracle critiques behind this alarm."

- **Host names of leads and lead hunts.** The bell, Notifications, the palette, and the related list
  name the machine of a lead hunt, for example "Lead 4 hunt: jdoe on jump01". The related list and
  the palette name the machine of a lead with its address. The palette finds a lead by the host
  name. The panel Related leads of a lead page and the lead items of Needs you show the host name
  before the address. The first sentence of a lead on Hunts and on Needs you names the machine, as
  the lead page does. Before, these surfaces showed the address alone.

- **Description of a runbook.** Each card of the Runbooks list shows its whole description. Before,
  the card stopped after three lines, in the middle of a sentence.

### Detail pages

- **Blocklist gap on the entity graph.** The note under the entity graph counts the indicators that
  no malware feed checked, and it states the cause. The step that loads the alert states the same.
  Before, one unchecked indicator gave "It checked none of them against intel." The note could then
  contradict a blocklist hit in the same graph.
- **Rows of a tool call.** An open step of the investigation timeline shows the rows that the tool
  returned to the model. A Zeek query, an event search, and a raw event read have rows. The table
  pages ten rows at a time, wraps a long value, and shows all fields of a row on a press. A row with
  a document id opens the document. The link "Open this query in Security Onion" opens the same
  query on the Hunt page when the settings name the grid address. The demo has no such link. The
  server sends at most 50 rows
  for each step, and the page states that bound when it applies. Before, the step showed the query
  and one line of prose, although the store keeps the rows.

- **Document of a Zeek row.** The Zeek pivot `t_query_zeek_logs` keeps the `_id` and the `_index`
  of each hit beside its fields. A Zeek row of a step now opens its document. Before, the pivot kept
  the fields alone, so a Zeek row had no document id.

- **Citations that did not resolve.** The page states "15 valid, 2 not resolved." under Cited
  evidence, and the citation step of the timeline states the same counts. A note under the headline
  states that the verdict rests in part on citations that did not resolve. The note names each
  field of the headline among them. Before, the step title read "15 valid" alone, and the count of
  the unresolved citations was only under Cited evidence.

- **Open questions that the page answers.** An open question about the identity of a machine has a
  note when the Hosts data names that machine. The note states the name and the role, for example
  "soc-ai now names 10.20.10.24 as ws-sales-04, a workstation." The question stays. Before, the
  page asked "What is the actual host at 10.20.10.24?" under a first line that named ws-sales-04.

- **Sensor in the graph.** On a Suricata or Zeek alert, the source node of the graph and the note
  under the graph name the source address. Before, they named the sensor that wrote the alert, for
  example "so-sensor-1 contacted 2 peers.", and a true positive drew the sensor as compromised.
  The host name of the alert still names the source when the host name does not name the sensor.

- **Summary of the checks.** A line under the confidence states which evidence checks the verdict
  passed, with their basis, and which checks held it. An example is "The verdict passed the evidence
  check: 1 tool call returned data. It passed the citation check: 2 of 2 citations resolved. No
  check changed the verdict or the confidence." Before, the page named a check only when the check
  changed the verdict.

- **Reason of an override from true positive to false positive.** The override dialog marks the
  rationale as required for this change, shows a hint, and keeps the save off until the field holds
  text. The server refuses this change with no rationale. Before, the dialog marked the field optional
  for each change.

- **Story of a campaign.** The brief of a campaign page lists "What happened" under the bottom line
  when the campaign reached two stages or more. Each step states a stage at its first proof, in the
  order of time, with the two machines of the investigation that proves it. An example is
  "6 minutes later: Access, from jump01 to fs01." A stage lower than the stage of an earlier step
  reads "first proof of" before its name. An example is "6 minutes later: first proof of Access, from
  jump01 to fs01." For Access, the timeline infers the earlier time from the later stage. Code writes
  each step. Before, the story was only in the stage ladder under the timeline and the graph.

- **Story of a campaign on Needs you.** The row of a campaign with no earlier decision states the
  first step of "What happened" and, with more stages, the last step. An example is
  "2026-12-21 13:27 UTC: Attempt, from jump01 to fs01. 40 minutes later: Action on the target, from
  jump01 to fs01." Before, the row read "The campaign has no decision." A campaign with no reached
  stage keeps that sentence. A reopened campaign keeps its line of the earlier decision.

- **Hunt answer of a held investigation.** The campaign page states the verdict of the investigation
  of a hunt finding. It adds "It waits on you." only when no campaign holds that investigation.
  Before, the page of the investigation read "Nothing waits on you." at the same time.

- **Words of the investigation in the story of a campaign.** Each step of "What happened" quotes the
  headline of the investigation that proves the stage, after the words "The investigation states".
  These words link to that investigation. The model wrote the headline, and code wrote the step.

- **Count of the observations of a lead hunt.** The fold of the observations on the hunt page shows
  at most three. When the lead has more, its control states both counts, for example "Show 3 of 4
  observations". Before, the control read "Show the 3 observations" under a sentence that named four
  signals.

- **Mark at the edge of a campaign timeline.** A mark of the decisions lane that is outside the axis
  names its side. An example is "Hunt: new activity, later at 2026-12-21 14:59 UTC". Before, the
  label "Hunt: new activity 2026-12-21 14:59 UTC" sat at the tick of 09:00 and read as a time on the
  axis.
- **Zone of a campaign timeline.** The time axis names its zone, UTC, at the left of the ticks. It
  also names the date when no tick states one. Before, only the closed text "How to read the
  timeline" named the zone.
- **Open question after a clear start.** A model sentence that says no question is open and then
  names a gap stays in the open questions. The page dropped the whole sentence.
- **Count of a repeated citation.** The Checks step of the investigation timeline counts a repeated
  citation once, as the cited evidence does.
- **Chip of each unresolved citation.** The cited evidence shows a struck chip for each unresolved
  citation. This covers a second citation of a tool with a resolved one, and a text that names no
  field, tool, or document.
- **Stage ladder of a campaign.** The stage ladder stacks its steps in one column under a window of
  1024 px. Before, it did so under 640 px only, and a time ran over the text of the next step.
- **Campaign timeline on a phone.** The names of the lanes keep their place while the timeline
  scrolls sideways. A line above the chart and a fade at its right edge show that the chart goes on.
  A swipe starts no zoom.
- **Last time of a campaign timeline.** A time label near the right edge of the axis moves left and
  stays whole. Before, the edge cut the label of a midnight.
- **Icons of a campaign on a phone.** The icons of "Decision in force" and "What waits on you" stay
  beside their text. Before, each icon had a line of its own at 390 px.
- **Behavior profile on a phone.** In a window narrower than 640 px, each value of the Behavior
  profile has a line of its own under its label. Before, a value broke one character for each line
  at 390 px.
- **Observations of a host in a narrow window.** Under 1024 px, the sentence of an observation has a
  line of its own. Before, the sentence was 10 px to 27 px wide at 390 px, one word for each line.
- **Investigations of a host in a narrow window.** Under 1024 px, the name of an investigation has a
  line of its own above the time and the verdict. Before, the name broke one character for each
  line at 390 px, and the panel cut the confidence.
- **Source of a fact on a phone.** In the Facts panel, the source and the age of a fact wrap inside
  the panel. Before, the panel cut the end of the age at 360 px.
- **Value of a fact in a narrow window.** The value of a fact keeps its room, and the source goes to
  the next line. Before, a value was 29 px wide at 640 px, and a MAC address took five lines.
  A value of low confidence keeps its room in the same way. The Edit button stays beside the source.
- **Users of a host.** When a name and its logon count do not fit on one line, the count goes under
  the name. Before, a name broke one character for each line at 1024 px.
- **Earlier hunt of a lead that opened again.** When the lead waits on auto-hunt, the page of its
  earlier hunt states that wait, as the lead page does. Before, the page said that the lead waits on
  you and asked for a dismissal.
- **Reason of an action on a phone.** A long field name in the reason of an action wraps inside its
  card. Before, the name ran out of the card at 390 px, and the page scrolled sideways at 360 px.
- **Attack graph on a phone.** The red count of the investigations beyond the authorization is under
  the alert count when the space between the machines is narrow. Before, the card of the target
  covered half of it.
- **Revoke on a phone.** In a window narrower than 640 px, Revoke is under the details and the note
  of the authorization. Before, the button was between the sentence and its details.
- **Lead quality tables on a phone.** The week stays on one line, and the column of the types is at
  least 160 px wide. Before, most lines of the types held one word at 390 px.
- **Fix controls of Diagnostics on a phone.** The labels of the controls wrap inside the panel.
  Before, the panel cut the end of a long label in a window of 480 px or less.
- **Addresses of a host on a phone.** The Addresses table scrolls sideways inside its panel, and a
  line above the table states it. The facts of an address open whole at the width of the panel. In
  a window narrower than 640 px, the label of a fact is above its value. Before, the panel cut the
  Events column and the Facts button at 390 px. The page also scrolled sideways into an empty area.

### Demo

- **Hunt investigations.** Each of the six hunt investigations of the demo opens. Before, each page
  showed the error card, because the seed wrote a hunt subject with no finding ordinals and no
  document ids. The seed now writes the subject through `HuntSubject.as_record()`, the writer of the
  store. A browser test opens each seeded investigation of the demo.
- **Triage state of the Emotet group.** The Alerts row of the Emotet group reads "In review".
  Before, it read "Done" while Needs you listed the Escalate of its investigation. The state "Done"
  is now on the group of the rule that an analyst left open. A browser test checks each
  investigation that waits in Needs you. Its page must state the same wait, and its Alerts row must
  not read "Done".
- **Alert severity.** Each demo investigation and each demo replay shows the severity of its alert.
  When the alert has a row on the Alerts page, the two severities agree. The page of the recorded
  failure has no severity line, because that investigation stored no alert. Before, seven recorded
  investigations and the three replays showed "Alert severity Unknown" while the alert held a
  severity. The demo text of the model now writes "signature severity Major" for the rule metadata,
  so the page shows no third severity.
  Five backtest investigations showed Low for a rule that the Alerts page shows as High or Medium.
  Each one now shows the severity of its rule on the Alerts page.
- **Type of the BZAR alert.** The demo shows the service creation alert as a Zeek notice, because
  BZAR is a Zeek package. The page of its investigation reads "Investigation of a Zeek notice", and
  its row on the Alerts page has the type "notice". Before, both named Suricata. The alert now has
  the name `ATTACK::Execution_Service_Creation`, as the `notice.note` field of a grid holds it. The
  Kerberos alert of the Sigma rule has the type Sigma in each record. Before, some records named
  Suricata.
- **Chip of a recorded hunt.** A hunt page of the demo shows the chip "recorded hunt". Before, the
  chip read "recorded investigation".

- **Headlines of the recorded investigations.** The seven recorded investigations of the demo that
  held no rationale now have a headline of one short sentence. Before, the headline was the first
  sentence of the model summary, with addresses, a port, and rule metadata. In Needs you, the Emotet
  and urlhaus rows were much longer than the other rows.
- **DNS names of the IP lookup.** The demo investigation of the IP lookup held the DNS names of
  consumer devices from the recorded network. Each of these names is now an invented name under a
  reserved domain, and the address of one vendor is a documentation address. The leak gate of the
  public build refuses each old name. A test checks that each DNS name of the demo is invented or is
  a public service that the story needs.
- **Host profile of the Bonjour investigation.** The demo investigation of the Bonjour query shows
  invented DNS names and documentation addresses in its host profile. Before, the profile held the
  names and the addresses that one real device used. A test refuses the old values.
- **No refused request on a visit.** A visit to the main pages of the demo gets no 403 answer. Before,
  the demo told the console that the visitor was an admin. The console then sent each admin read of
  the Status, Settings, and Hosts pages, and the demo refused each one. Needs you and the bell also
  sent a bulk preview, which the demo refuses. A visit made about 14 refused requests, and the
  Status page made more at each poll. The visitor now has the role `demo`. The console sends an
  admin read for an admin only, and it sends no bulk preview for the demo role. The demo still shows
  the admin controls, and a press shows the demo note. A signed-in analyst also sends no admin read
  now. A browser test opens each main page of the demo and fails on a 403 answer.
- **Answers of the demo chat.** Each page of the demo has a recorded sample answer for each of its
  suggested questions. This covers the general chat, each investigation, each hunt, each host, and
  each lead. Each answer comes from the records of the page and starts with "Recorded sample
  answer. The demo asks no model." Before, the general chat, the host chat, and the lead chat gave
  one refusal for each question. The chat of an investigation or a hunt gave its one scripted answer
  to any question. Any other question now gets the refusal of its surface, and the refusal names the
  suggested questions. A test checks that the questions of the demo are the suggested questions of
  the console.
- **Answer about a host in the demo.** The recorded answer to "What is this host?" states the role
  that the host page states. When the page knows no role, the answer says so. The answer holds no
  date. Before, it stated a first-seen date that differed from the page, and three answers held the
  role code "iot".
- **Date in the IP lookup investigation of the demo.** The report and the recorded answers of the IP
  lookup investigation name no month. They state the number of days with a query. Before, they named
  a fixed month, and the demo clock cannot move a month inside a sentence.
- **Open questions of the Emotet investigation.** The demo page of the Emotet investigation no
  longer asks whether its SNI is a placeholder that shows anonymized data. The demo uses reserved
  names on purpose, so a real grid does not show this question. One open question also held two
  Chinese characters in an English sentence. That word is now "suspicious".
- **Window of a demo list.** The demo marks the page of the console, so the console knows the demo at
  its first render. Before, the console knew the demo only when the `/demo-status` probe answered.
  The Alerts page and the Investigations page opened at 24 hours, and a moment later they moved to
  30 days with no note. Both pages now open the demo at 30 days with the first read. They send no
  read of 24 hours first. One note above the rows states the window: "The demo opens this list at
  the last 30 days. Some of its seeded events are older than one day." A window that a link names
  stays, with no note.
- **Escalate in the demo.** In the demo, the Escalate to case of a Needs you row is on. The press
  opens the confirm. The press of the confirm shows a recorded result: "Recorded result. A live
  deployment opens one Security Onion case for this alert. The demo changes no record." The press
  sends no write, and the demo server still refuses each write. Before, the button was off, so a
  visitor never saw the main action work.
- **Rows of the web shell step.** The demo investigation of the web shell on app01 shows the 3
  HTTP rows of its Zeek step. Before, the demo seed gave the step a count and a summary alone, so
  the open step of the demo showed no rows.
- **Records behind an attack that succeeded in the demo.** Three demo investigations of app01 state
  that the attack succeeded. Each report now cites the Zeek records of that effect by id. The web
  shell investigation also shows the group query from app01 to dc02. Before, the reports cited no
  record by id, and a live deployment changes such an impact to "attempted".
- **Alert counts of the campaigns in the demo.** The Campaigns list of the demo states the alert
  count of each row at the first visit. Before, each row said that the count is not known until a
  visitor opened its page. The demo reads the counts of its bundled grid once, after the start. When
  a read fails, the next wake of the refresh loop reads the counts again.
- **Refused presses of the demo.** A press that the demo refuses shows one demo sentence in the
  neutral tone. This covers Re-run investigation, Investigate again, Bulk Investigate, Hunt again,
  and Record authorized activity. It also covers the two bulk presses of the notifications. Hunt
  this lead shows the same sentence on Hunts, on Needs you, and on the lead page. The presses of
  Runbooks, Backtest, the Analytics tab, and the hunt, lead, investigation, and campaign pages follow
  the same rule. Before, some of these presses showed a red box that blamed the API. Mark read of an
  analytic hit advised a second press, which cannot work in the demo. A Re-run of an alert with no
  recording said that the alert is not on the grid. The API now answers 403 `demo_mode` for such an
  alert, and the hint states that the demo cannot replay the investigation.
- **Dismiss of a notification in the demo.** The X of a notification keeps the row and shows the demo
  sentence. Before, the row went with no message and came back after a reload.
- **Start hunt in the demo.** The hunt page that Start hunt or Hunt again opens has a note above the
  hunt: "The demo starts no hunt. This page shows a recorded hunt as a sample." Before, the page
  opened a stored hunt on another subject and did not say so.
- **Hunt again on the sample hunt of the demo.** Hunt again gives its button back when the demo
  answers with the hunt of the page. Before, the button stayed off with a spinner that did not end.
- **Queued hunt in the demo.** The page of a lead that waits on auto-hunt states that the demo
  starts no hunt. The Work panel of the host page states the same. Before, the two pages said that
  the hunt starts within a minute.
- **Reply to another question in the demo.** The chat of an investigation and the chat of a hunt
  name soc-ai in the reply to a question with no recorded answer. The reply used the first person.
- **Dismiss in the demo.** A Dismiss in the demo shows the note "The demo records no Dismiss." in
  the neutral tone. Before, a red note in the card of the Escalate named no action.

### Demo sample data

- **Captured frames in the demo sample data.** The sample alerts of the demo held captured network
  frames in base64. The frames held internal addresses, MAC addresses, and a DNS name of the
  network that recorded them. The frames and the readable fields also held the VLAN numbers of that
  network. The other readable fields of the same alerts held invented values. Each frame now holds
  the invented addresses and names of its alert, and MAC addresses from the documentation range. Its
  lengths and checksums are correct. The frames and the readable fields now hold invented VLAN
  numbers. The community id of these flows is calculated from the new addresses. The recorded text of
  one investigation names the new DNS name.
- **Leak gates for encoded values.** The gates that check the public tree read plain text only.
  They now also decode each base64 value of 7 characters or more and each hex value of 5 bytes or
  more. They also decode a value that stands in more than one string. A decoded value with an
  internal address or name fails the gate. A frame also fails on an address outside the ranges of the
  demo data, and on a MAC address outside the documentation range. A frame with a VLAN number that is
  no number of the demo data fails too. The builder of the demo data removes a captured frame that it
  cannot rewrite. It also replaces each captured VLAN number.

### Cloud redaction

- **Names in fields.** With `ANALYST_CLOUD_REDACTION` on, the guard of the analyst model replaces a
  user name or a host name in a field of a fixed list. Examples are `user.name`,
  `user.target.name`, `host.name`, `TargetUserName`, `WorkstationName`, and an SNI or a DNS name of
  one label. Before, these names went to the cloud model as they were. The guard now uses the
  field-aware pass of the Oracle. A name in a field that the guard does not know leaves as it is.
- **Names in text.** The guard replaces logon names such as `CORP\jdoe` and NetBIOS names such as
  `DESKTOP-AB12`. A name that the guard learns from a field gets the same label in each later prompt
  and tool result. This holds for one investigation, hunt, or chat turn. Two casings of one name get
  one label. The short name of a host that the guard learns as an FQDN gets the label of the FQDN.
- **JSON in a field.** A JSON text inside a field gets the field rules of the guard. An example is
  the EVE record in the `message` of a Suricata alert, which holds `http.hostname`. This also
  applies to JSON after a text prefix such as `EVE: {...}` and to a text of JSON lines. It applies
  to a JSON text up to 6 levels deep.
- **Names that soc-ai resolves.** The guard learns the host coverage of a network alert and the
  hostname of a dossier before it reads a prompt. This applies to the investigation, the hunt, and
  each chat.
- **Chat.** The chat of an investigation gives the alert to the guard before the guard reads the
  system prompt. The names of the alert are then also replaced in the rationale that the system
  prompt holds. The guard reads each chat tool result before the result goes into the data envelope.
  The guard therefore replaces the names of a `t_field_values` result, a dossier, and an OQL group.
- **Round 2.** The tool result of a targeted round 2 goes through the field rules before soc-ai
  composes the message. Before, a host name in that result went out in clear.
- **Strict mode.** With `ANALYST_REDACTION_FAIL_CLOSED` on, a Windows account or a NetBIOS name no
  longer stops an investigation. The guard replaces these names before the residue sweep reads the
  text.
- **One label for one value.** With the Oracle also on, soc-ai restores the analyst labels of the
  loop evidence before it builds the Oracle case. The Oracle then gives each machine one label. A
  label that the alert data itself holds stays reserved, so it never names a second value.
- **Unknown labels.** A tool argument that holds a label the guard did not allocate, such as
  `HOST_99`, gets a tool error. Before, the query ran and returned nothing. soc-ai logs the count
  of such labels in a stored report.
- **Groups of an OQL query.** The guard replaces the bucket keys of a group on a field whose name
  holds an underscore, such as `ssl.server_name`, `http.virtual_host`, and `winlog.computer_name`.
  Before, an SNI count went to the cloud model with each internal name in clear.
- **Records of the chat.** The chat store tools `t_soc_list` and `t_soc_get` teach the guard the
  names of each record before the guard reads the answer. A machine row gives its name and
  addresses, a campaign row gives the names of its machines, and a lead row gives its entities.
  Before, the title of a machine row and the title of a campaign went to the cloud model in clear.
- **More name fields.** The field list of the guard holds the EVE leaves `tls.sni`, `dns.rrname`,
  `krb5.cname`, `krb5.sname`, and `krb5.realm`. It also holds `user.email`, `UserPrincipalName`,
  `ssh.user`, `ftp.user`, `system.auth.user`, `rdp.client_name`, and `dhcp.client_fqdn`. The rule of
  an SNI also applies to the host of a URL in `url.full` or a referrer. It applies to the common
  name of a certificate subject and to a DNS answer. `DestinationHostname`, `SourceHostname`, and
  `ServerName` take the same rule, so a public name passes. The list stays fixed. A name in a field
  that the list does not hold leaves as it is.
- **Internal domain.** A host name with a domain, such as `filesrv.corp.example.com` in
  `host.name`, teaches the guard the domain `corp.example.com`. The guard then replaces each other
  name, email, and user principal name of that domain in the same payload and in later payloads. A
  label in front of an internal domain loses the domain: `HOST_01.corp.example.com` becomes
  `HOST_01`. A domain of one label, such as `com`, is never learned. Only a field that names a
  machine of the network teaches a domain, such as `host.name`, `agent.name`, or
  `winlog.computer_name`. The `http.hostname` of a request, a URL, a TLS server name, and a DNS
  query name the far end of a connection. So they teach no domain. Before, on a network whose
  domain was not in `ORACLE_INTERNAL_SUFFIXES`, these names went out in clear.
- **Oracle case.** The Oracle case re-keys each tool result of the analyst loop by its tool, as the
  tool guards do. A user list of `t_field_values`, an OQL group, and a dossier then teach the Oracle
  pass their names. The transcript that names them gets the same labels. Before, with both cloud
  settings on or with a local analyst model, these names went to the Oracle in clear.
- **Suffixes in the general chat.** With the redaction on, the seed of the general chat states only
  the count of the internal DNS suffixes. Before, a suffix such as `.corp.example.com` went to the
  cloud model on each turn, because the guard has no rule for a bare suffix.
- **Names that soc-ai stores.** The guard learns the names that soc-ai holds as structure before it
  reads a prompt that names them in prose. This covers the names in these places:
  - the entities of a lead, in the lead chat and in a lead hunt
  - the hosts of each finding, in the hunt chat
  - the finding hosts and the related lead entities, in an investigation of a hunt finding
  - the machines of a campaign block
  - the hosts of a confirmed true positive, in the earlier conclusions of a hunt
  - the finding hosts and the cited documents of the rule drafters
- **Keys.** A key that is part of a field rule, such as `user`, `host`, or `event_data`, stays as it
  is. Before, a user named `user` or a realm named `winlog` turned the key itself into a label. The
  field then lost its role for the model. A key that holds a learned name, such as a host in a map
  of counts, still gets its label.
- **Realm in prose.** A realm that the guard learned, such as `CORP`, gets its label after a realm
  word: `domain: CORP`, `realm CORP`, or `workgroup=CORP`. The dossier block writes the realm in this
  form. A realm still does not change a public name such as `corp.example.com`, or the same word in
  other prose.
- **Reverse DNS names.** A reverse DNS name of a private address, such as `5.0.0.10.in-addr.arpa`,
  gets the label of the address. The residue sweep and the check of the web search and the page
  fetch find such a name too. Before, it went out in clear. The `ip6.arpa` form of a private IPv6
  address gets a label as well.
- **Credentials in captured traffic.** Before any text goes to a cloud model, soc-ai removes the
  credentials of captured traffic. A marker such as `[credential removed, 24 characters]` keeps the
  fact and the length. This applies to the analyst model with the redaction on, and to the Oracle at
  all times. With the redaction off, the analyst model reads the credentials as before. The mask
  knows a `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, or `Api-Key` header, and an
  `X-` header whose name ends in `Token`, `Key`, `Secret`, `Password`, or `Auth`. It reads such a
  header at the start of a line and after `-H` of curl. It also reads a header pair and a quoted key
  of a JSON text. It knows a password in a URL, a form body, a multipart field, a JSON or YAML key,
  and a `Password:` line. It knows the URL parameters `key`, `sig`, `code`, and `jsessionid`. It
  knows the cleartext logins `PASS` of FTP and POP3, `LOGIN` of IMAP, and `AUTH PLAIN` of SMTP. It
  knows a password on the command line of curl, net, wmic, cmdkey, schtasks, psexec, smbclient, and
  xfreerdp. The same applies to the impacket tools, mimikatz, snmpwalk, ldapsearch, sshpass, mysql,
  and `ConvertTo-SecureString`. It knows a private key block, an SNMP community, and an API key of a
  known shape. Other forms leave as they are. A value that holds the mark of an exploit stays,
  because it is the evidence of the alert. Such marks are `${jndi:`, a Shellshock function, a quote
  before `OR` or `UNION`, and a URL. In a `Cookie` header, the other pairs still leave. A header
  name in the middle of a line of prose stays.
- **Cost of the credential removal.** The model cannot read the value of a removed credential. It
  cannot judge the strength of a password, decode a Basic header to see the account, or compare two
  cookies to find a reused session. The marker states that a credential was in the traffic, so a
  cleartext login stays visible as a finding.
- **Host header of a raw request.** The `Host` line of a raw HTTP request, as in the
  `payload_printable` of a Suricata alert, takes the rule of an SNI. An internal host name there gets
  a label, and a public name passes.
- **Earlier turns of a chat.** With the redaction on, each chat answer stores the label map of its
  turn in its meta, in the local store. The next turn of the same chat starts its guard from that
  map. The guard then replaces the name in the earlier answers too, with the same label. This
  applies to the investigation, general, host, lead, and hunt chats. Before, a name that a tool
  result of turn 1 gave went out in clear in the earlier answer of turn 2. The map holds at most
  2,000 labels, and it never goes to a model.
- **Web search.** soc-ai removes each internal part of a search query before the query goes out. It
  removes an address that is not globally routable, also in integer, hex, percent-encoded, or reverse
  DNS form. It removes a MAC address, a name on an internal suffix, and a listed or discovered host
  name. It also removes a user or host name that the investigation learned, and a label such as
  `USER_01`. When soc-ai removed a part and no external indicator is left, soc-ai refuses the
  search. A punctuation mark next to a name or an address does not hide it. The identifier check of
  earlier releases also reads the cleaned query. An integer or hex form counts as an address only in
  a private, loopback, link-local, or CGNAT network. So a status code such as `0xC000006D` stays in
  the query. soc-ai keeps a dotted public name of the alert, such as the `http.hostname` of an
  outbound request. That name is the indicator that the search is for. With the redaction on, soc-ai
  restores the label of such a name. A learned name that is a common word, such as a user `test`,
  stays in the query. Before, a user name, a MAC address, an unlisted host, and an encoded address
  went to the public search engines. With the redaction on, a label in the query stayed the real
  name, because the guard restored it.
- **Page fetch.** soc-ai refuses an internal URL before any DNS query. A URL is internal when its
  host is an internal address in any form that a resolver reads, or holds one, such as
  `10.0.0.5.nip.io`. It is internal when its host is a name of one label. It is internal when its
  host has an internal or a special-use suffix such as `.localhost` or `.internal`. It is internal
  when a label of its host is a learned name, and when it holds a user or a password. soc-ai refuses
  a path with an internal name, also when the name is joined to a word. A query parameter with an
  internal name or address leaves the URL, also when the value holds more words. The fragment goes
  too. A machine with a common name such as `www` or `docs` does not block a public site of that
  name. The first request of the soc-ai host goes to the address that the check resolved. The `Host`
  header and the TLS name keep the name of the URL. Before, `https://jdoe.filesrv.attacker.example/`
  passed, and the DNS query alone carried the names.
- **Redaction off.** With `ANALYST_CLOUD_REDACTION` off and the web search or the page fetch on, a
  guard that only learns reads the alert and each tool result. The model reads the raw data, and the
  two tools remove the names of this guard. No list of allowed sites applies.
- **Cost.** The model reads more labels and fewer names. It cannot recognise the role of a host from
  a name such as `dc01`. A built-in account such as `SYSTEM` or `root` in a user field stays
  readable. A host or a user name that is a common word gets a label in its field only. The same
  word in free text stays in clear. A host named like a word of the prompt, such as `alert`, still
  changes that word in the prompt. The NetBIOS rule also labels words such as `DC-Sync` and
  `WIN-RM`.
- **Internal host names in the prompt of the Oracle.** The check before the Oracle call no longer
  compares internal host names with the fixed prompt and the tool texts of soc-ai. Before, a host
  with the name "server" refused each second opinion while `ORACLE_TOOLS_ENABLED` was on. The word
  "server" stands in the tool definitions.
  The check still reads the case, each tool result, and each reply of the model. It leaves out a tool
  text only when the text is equal to the text of the repository.

### Safety claims

- **Table of unattended writes and egress.** `docs/SAFETY_MODEL.md` has one table of each write to
  Security Onion that runs with no press and each path on which data can leave the network. Each
  row names its setting and its default.
- **Unattended writes.** The safety page, the docs front page, and `.github/SECURITY.md` name three
  writes with no press. They are the automatic acknowledge, the inherited acknowledge, and the
  comment on the case of a campaign. Before, they named the automatic acknowledge as the one
  unattended write. The case comment has no setting. Each read or change of a campaign that
  rebuilds the campaigns can post it.
- **Oracle redaction.** `.github/SECURITY.md` states that soc-ai replaces the internal identifiers
  that its rules find. Before, it said that soc-ai redacts everything that it sends to the Oracle.
- **Inherited acknowledge.** The safety page lists the checks of the inherited acknowledge and the
  checks that it does not make. The page also states that no setting caps the count of alerts that
  one sweep acknowledges by inheritance.
- **Audit index.** The safety page lists what the audit index holds. The prompts, the model calls
  of a hunt or a chat, and the tool calls of a hunt or a chat are not in it. Before, the page said
  that the index held every model input, every model output, and every tool call.
- **Credential of the audit index.** The safety page and `docs/ARCHITECTURE.md` state that the audit
  writer uses the ES credential of soc-ai. No setting names a separate audit credential. Before, the
  page told the operator to point the audit writer at a separate credential.
- **Strict mode of the cloud redaction.** The safety page and `.env.example` name
  `ANALYST_REDACTION_FAIL_CLOSED` and its default, off. Before, the page said that the analyst path
  had no residue check.
- **Web tools.** The safety page states what the check of the web search and the page read refuses
  and what it lets through. It names `ALLOW_ONLINE_ENRICHMENT` and the API keys of the reputation
  lookups. These tools serve the investigation agent too, and the page now says so.
- **Blocklists.** The safety page states that the abuse.ch feeds need `ABUSE_CH_AUTH_KEY` and that no
  feed data ships. It also states that a running soc-ai loads changed feed files with no restart.
  The Spamhaus steps no longer say that `soc-ai blocklists refresh` downloads the DROP list.
- **Cloud route.** The docs front page and `.github/SECURITY.md` no longer say that the Oracle is
  the only path to a cloud model. A gateway that routes the analyst model to a cloud provider sends
  the alert data to that provider.
- **Webhook posture.** The Egress policy panel says that a true positive notice holds the summary of
  the investigation. It says that a hunt notice holds the title of a threat finding. soc-ai does not
  redact either body. Before, the panel said that the bodies were synthetic.
- **Audit redaction.** `.env.example` states that `AUDIT_REDACT` replaces secret shapes and email
  addresses only. Before, it said that the setting redacted host names, user names, and addresses.
- **Time limits.** `.env.example` names `INVESTIGATION_RUN_TIMEOUT_S` the time limit of an
  investigation and `HUNT_RUN_TIMEOUT_S` the time limit of a hunt. The defaults do not change.
- **Supported versions.** `.github/SECURITY.md` names the latest release and `main`. Before, it
  named 1.0 as the current release.
- **Zero egress.** The Egress policy panel and the doctor no longer state zero egress when the model
  gateway is outside the network. The row of the investigation model is on when the cloud redaction
  is on or when `LITELLM_BASE_URL` names a public host. The green line names the gateway host and
  states that data leaves the network if that gateway routes the model to a cloud provider. Before,
  a cloud base URL set by hand with the redaction off read "No data leaves this network". The panel
  now uses the address rule of `setup.sh`. A name on `.home.arpa` and an address in `100.64.0.0/10`
  are internal. The panel also counts an address in `INTERNAL_CIDRS` and a name on a suffix of
  `ORACLE_INTERNAL_SUFFIXES` as internal. `setup.sh` does not read those two settings. An address in
  a documentation or benchmark range, such as `203.0.113.7`, is now outside the network. soc-ai
  reads a numeric host as its IPv4 address. The doctor and the panel thus take `http://0x0a000004`
  as the internal address 10.0.0.4. `setup.sh` takes each numeric host as outside the network.
- **Doctor row of the gateway redaction.** The new doctor row `gateway redaction` is WARN when the
  model gateway is outside the network and `ANALYST_CLOUD_REDACTION` is off. The row names the
  setting and the data that leaves the network. It is PASS when the gateway is internal or the
  redaction is on. The row reads the address only, so it sends nothing. The hint names the switch
  in the config console and states that a saved console value overrides `.env`. For a gateway
  that is internal, the hint names `ORACLE_INTERNAL_SUFFIXES` and `INTERNAL_CIDRS`. Before, no
  doctor row warned about a provider address that an operator set by hand in `.env`.
- **More egress paths.** The egress table of the safety page has a row for the quality eval. The feed
  row states that the default answer of `setup.sh` runs one refresh and that `--auto` asks no
  question. The Oracle row names the tool results that `ORACLE_TOOLS_ENABLED` sends.
  `.github/SECURITY.md` lists the feed refresh of the install.
- **Reputation hosts.** The safety page and the agent tools guide name the hosts that the lookups
  call. The CVE lookup calls `cvedb.shodan.io`. Before, the table named the CIRCL CVE database.
- **Web search check.** The Egress policy panel and the agent tools guide state what the web search
  removes from a query and when it refuses a search. The page fetch row states that soc-ai refuses an
  internal host before any DNS query. The runbook row states the redaction when the cloud redaction
  is on.
- **Conditions on privacy claims.** The README, `CONTRIBUTING.md`, the roadmap, and the docs home
  page state when the data stays on the network. The condition is a local model and each egress
  setting at its default. `CONTRIBUTING.md` names the three unattended writes.
- **Model paths on the docs home page.** The docs home page names each model path through the
  gateway. It no longer calls the inherited acknowledge bounded.
- **Earlier answers of a chat.** The safety page states that the next chat turn starts from the
  label map of the earlier turns. It also names the texts that read no such map.
- **Credentials and the web tools.** The safety page and `.github/SECURITY.md` state the removal of
  the credentials of captured traffic and its cost. They state the rules of the web search and the
  page read, with the redaction on and off.
- **Limit of the Oracle redaction.** `.env.example`, the console guide, and `CONTRIBUTING.md` state
  that soc-ai replaces the internal identifiers that its rules find. A name that no rule finds leaves
  as it is. Before, the three texts said that soc-ai sanitizes everything that it sends to the
  Oracle.
- **Eval commands with the Oracle off.** The egress table of the safety page has a row for the eval
  commands. `soc-ai validate`, and `soc-ai validate-batch` without `--local`, send a redacted case
  with `ORACLE_ENABLED` off. The note of the Redaction preview panel and `.env.example` now limit
  their claim to investigations. Before, both said that the switch stops each send.
- **Local batch of the eval.** `soc-ai validate-batch --local` no longer runs the meta-analysis of
  the report. Before, that step sent the alert ids and the verdicts of the batch to
  `CLAUDE_ORACLE_MODEL`. The help text now names the models that a local batch still uses.
- **Help of the nightly eval.** The help of `soc-ai eval-nightly` describes the local mode as a mode
  with no Oracle grade. Before, it said "zero-egress". The local mode still sends the alert data to
  the analyst model on the gateway. The Docker guide has the same correction.
- **Runbook search.** The console guide and the agent tools guide state that the embeddings tier
  sends the runbook text and each search query to the gateway. Before, they said that the data stays
  on the soc-ai host or on the network.
- **Security page of the docs site.** The page states that the alert data stays on the network with
  a local model and the default settings. It links the egress table. Before, it said that the
  controls keep the network data on the premises.
- **Egress sentences.** The architecture guide states that `ANALYST_CLOUD_REDACTION` is off by
  default and leaves some data in clear. The roadmap says that no alert data leaves the network at
  the defaults. The blog post and a note under its picture limit the egress guard to the Oracle path.
- **Rows of the egress table.** The safety page has a row for the MCP client and a row for the
  public certificate order. The Oracle row names the retry queue and its schedule setting. The audit
  row names the index template and the monthly index. The row of the case comment names each trigger.
- **Statements on the chat tools and the redaction.** The safety page states that a chat tool writes
  the proposal row to the store. It lists three address forms that leave in clear with the redaction
  on. They are a dotted MAC address, an address with hyphens, and an address with encoded dots.

### Store

- **Event sequence.** Each event of an investigation has its own sequence. Before, two writers on
  one investigation could store two events with one sequence, and the order of the timeline was then
  not defined. A writer that finds its sequence taken takes the next free sequence.
- **Action receipt.** An action receipt takes its sequence when soc-ai writes it. Before, it used a
  sequence from before the call to Security Onion.
- **Chat of a hunt.** Each message of the chat of a hunt has its own sequence. Before, two questions
  at the same time on one hunt stored two messages with one sequence, and the order of the thread
  was not defined. The writer that loses the race now takes the next free sequence.
- **Cancel at the finish.** A cancel that comes while a completed investigation writes its verdict
  no longer drops the verdict. The final write of the row completes, and the verdict note and the
  notification run once. A cancel during the write of the report event puts the event back, so the
  final write stores it. Before, the row stayed `running` until the reaper marked it `error`.
- **Reaper age of an investigation.** The periodic reaper waits for the time limit
  `investigation_run_timeout_s` and 5 more minutes when that is longer than
  `investigation_reaper_minutes`. Before, a time limit of 3,600 seconds let the reaper mark a live
  investigation `error` at 30 minutes. The defaults keep the age of 30 minutes.

### Install

- **Gateway base URL.** soc-ai drops one trailing `/v1` from `LITELLM_BASE_URL`, and the start log
  names the address that it uses. Every client adds `/v1` to the base, so a base that ended in
  `/v1` sent each model call to `/v1/v1`, and the call failed. A base with and without `/v1` gives
  the same address. A `/v1` inside the path stays. `setup.sh` writes the base without the suffix, and
  its model list asks for one `/v1`. For a gateway under a root path that ends in `/v1`, write the
  base with `/v1/v1`. `setup.sh` writes that base unchanged. Its model list and the app then use the
  same address. Before, the base with one `/v1` worked for such a gateway.
- **Install recording.** The recording of the quickstart shows version 1.6.2, the health status
  "alive", one gateway address, and the page name Settings. Before, it showed version 1.2.8 and two
  addresses. The texts of the recording are the texts of `setup.sh`.
- **Doctor table of the install recording.** The recording states that it shows 8 rows of the doctor
  table. It shows the WARN row `admin password` of a fresh install with its fix, and the closing
  line that `setup.sh` prints for a WARN row. Before, it showed 6 rows and the total "6 passed".
- **Password in the gateway base URL.** The start log of a base that ends in `/v1` names the scheme,
  the host, the port, and the path. It holds no user and no password of the URL. The doctor row
  `gateway` names the same parts. Before, the row showed the whole URL with the password.
- **Data directory of a manual Docker install.** `.env.example` no longer sets
  `SOC_AI_DATA_DIR=data`. Compose passed that value over the image value, so the store, the
  sessions, and the signing key went into the container layer. The next recreate deleted them with
  no error. The new doctor row `data volume` is WARN when the data directory in a container is not
  on a mounted volume. The docs now say that compose passes `.env` as environment variables. It
  mounts no file.
- **Update of a prebuilt install.** The update line that `setup.sh --prebuilt` prints now says to
  set the new release in `SOC_AI_IMAGE_TAG` in `.env` first. Then it says to pull, start, and read
  the version in `/healthz`. Before, the line pulled and started the release of the old pin, and no
  error showed. `docs/DOCKER.md` has the new section "Update of a prebuilt install".
  `docker-compose.yml` and the upgrade steps of 1.6.1 give the same order. A tag in front of the
  pull alone applies to the pull only.
- **Failed pull of a prebuilt image.** `setup.sh --prebuilt` shows the last lines of the pull output
  when the pull fails. Before, each failure said that no release was published yet. Releases are
  published, so a DNS, proxy, or disk fault read as a missing release. A registry answer of
  "manifest unknown" or "denied" now gives one line that names `SOC_AI_IMAGE_TAG`. The offer to
  build from source stays.
- **Events index pattern of an unattended install.** `setup.conf.example` ships
  `EVENTS_INDEX_PATTERN` blank. `setup.sh` detects the pattern only when the value is blank. The
  example held `logs-*`, so `./setup.sh --auto` wrote `logs-*` on a multi-node grid that needs
  `*:logs-*`. A value in `setup.conf` still turns off the detection.
- **Cloud route of `setup.sh`.** `setup.sh` offers no cloud route in this release. It asks for the
  address of a gateway that the operator runs, and it turns on no redaction by itself. A setup file
  with `LLM_ROUTE=2` stops `setup.sh` with a message, on a fresh install or a reconfigure. A gateway
  outside the network with `ANALYST_CLOUD_REDACTION` off stops `./setup.sh --auto` on a fresh
  install, before it writes `.env`. An interactive install asks the operator to type yes.
  `./setup.sh --auto` keeps an existing `.env`, so neither stop occurs there. `setup.sh` writes the
  redaction for each form that soc-ai reads as true, for example `True` or `1`. Before, it took only
  the text `true`. Three outside reviews in a row found internal names and credentials that the
  redaction leaves in clear. The redaction code, its settings, and its tests stay.
  `docs/SAFETY_MODEL.md` has the new section "Cloud route of the installer". It states why, the
  settings of a cloud provider by hand, and what still leaves in clear with the redaction on. The
  README, the docs front page, the quickstart, `.env.example`, `setup.conf.example`,
  `docs/LESSER_MODELS.md`, and `.github/SECURITY.md` no longer offer the route. The install recording
  shows the new gateway question.
- **Gateway on the soc-ai host.** `setup.conf.example` ships a placeholder gateway URL. Before, it
  held `http://localhost:4000`, and in the soc-ai container `localhost` is the container. `setup.sh`
  fetched the model list from the host, where that URL works, so the install reported success and
  each model call failed. `docs/DOCKER.md` has the new section "A gateway on the soc-ai host" with
  the `host-gateway` entry.
- **Gateway warnings of `setup.sh`.** The gateway question of the local route has no default
  address. Before, it offered `http://localhost:4000`, which reaches no gateway from the container.
  `setup.sh` now warns when the gateway URL names `localhost`, `127.0.0.1`, or `::1`, and names the
  section of `docs/DOCKER.md`. A blank URL gets a warning too. In these cases, `setup.sh` writes the
  value of the operator. A gateway outside the network with the redaction off stops
  `./setup.sh --auto`, as the entry "Cloud route of `setup.sh`" states.
- **Redaction key in `setup.conf.example`.** The example states that `./setup.sh --auto` stops on a
  gateway outside the network with the redaction off. It holds the key `ANALYST_CLOUD_REDACTION`,
  commented out.
- **Saved `setup.conf` with the redaction.** An interactive install that saves its answers writes
  `ANALYST_CLOUD_REDACTION` to `setup.conf`. Before, `./setup.sh --auto` stopped on the saved file.
  After a typed yes, the save line states what `--auto` needs.
- **Internal check of the gateway host.** `setup.sh` applies the private address ranges to a full
  IPv4 address only. A name such as `10.example.com`, a number such as `3405803783`, and a suffix in
  the query of the URL no longer pass as internal. A trailing dot of the host has no effect.
- **Gateway name on a public domain.** `setup.sh` reads the name of a gateway and does not resolve
  it. The stop message states that. It names the private IP address and the internal suffixes that
  pass the check.
- **Grid check of `setup.sh`.** `setup.sh` warns when Security Onion or Elasticsearch gives no
  answer. Before, an unreachable grid showed "Security Onion reachable (HTTP 000000)." It names the
  grid type only when the grid answers the search.
- **Grid check of a list in `ES_HOSTS`.** `setup.sh` checks the first address of a list and detects
  the events index pattern there. Before, it used the whole list as one URL. The check then failed,
  and a multi-node grid got the pattern `logs-*`.
- **JSON form of a list setting.** `ES_HOSTS`, `INTERNAL_CIDRS`, `BLOCKLIST_SOURCES`, and
  `PROXY_TRUSTED_IPS` accept a JSON list. Before, soc-ai did not start with the JSON form, and
  `setup.sh` accepted it for `ES_HOSTS`. `setup.sh` now refuses a broken JSON list.
- **True and false values in `setup.conf`.** `setup.sh` reads each true form and each false form that
  soc-ai reads, for `SO_VERIFY_SSL`, `LITELLM_VERIFY_SSL`, and `API_AUTH_REQUIRED`. Before, `True` or
  `1` read as false. `./setup.sh --auto` then turned off the TLS check of the gateway or the API
  login with no message. Any other value now stops the install and names the setting.
- **Mistyped redaction value.** `setup.sh` stops when `ANALYST_CLOUD_REDACTION` in `setup.conf` or in
  the kept `.env` is no boolean. The message names the setting and the value. Before, a value such
  as `ture` read as off with no message.
- **Reconfigure of an existing install.** `setup.sh` keeps the `CONFIG_SECRET_KEY`, the
  `BOOTSTRAP_ADMIN_PASSWORD`, and the `ANALYST_CLOUD_REDACTION` of the existing `.env`. A value in
  `setup.conf` still wins. Before, a reconfigure created a new key, and soc-ai could not decrypt the
  secrets saved in the console. It printed a new admin password that did not apply. The summary now
  prints "Password: unchanged." and names the setting of `.env` that holds the first admin password.
  The comments of `setup.conf.example` state that a reconfigure keeps the key and the password.
- **Characters of a kept value.** A reconfigure cannot keep a `CONFIG_SECRET_KEY` or a
  `BOOTSTRAP_ADMIN_PASSWORD` of `.env` that holds a single quote or a backslash. `setup.sh` now stops
  before the first question. The message names `.env` and tells the operator to set another value.
- **Gateway URL with no scheme.** `./setup.sh --auto` stops on a gateway URL that does not start with
  `http://` or `https://`. An interactive install asks again. Before, `setup.sh` wrote the value to
  `.env`, and soc-ai did not start.
- **Grid URL with no scheme.** `setup.sh` applies the same check to `SO_HOST` and to each address of
  `ES_HOSTS`. Before, `SO_HOST=192.0.2.1` passed `./setup.sh --auto`, and soc-ai did not start.
- **Host and port of a URL in `setup.sh`.** `setup.sh` also refuses a URL with white space, with no
  host, or with a port that is no number up to 65535. The message shows the typed value. Before,
  `http://gw.lan:port` went to `.env`, and soc-ai did not start. The default Elasticsearch URL now
  drops the port of the grid URL.
- **Host name and address in `setup.sh`.** `setup.sh` refuses a host with a wrong character, such as
  `%` or `<`. It also refuses an address that is not valid, such as `256.1.1.1`. The check
  covers each IPv6 address, for example `[1::2::3]`. Before, these values went to `.env`, and soc-ai
  did not start.
- **Gateway URL `http://v1`.** `setup.sh` states that this URL names no host before `/v1`, and it
  shows the typed value.
- **Failed health check of the proxy.** `scripts/tls-proxy.sh` prints `HTTP 000` when no answer
  comes. Before, it printed `HTTP 000000`.
- **Model question of `setup.sh`.** Enter takes the default that the question shows. Before, Enter
  at the default `[1]` wrote a blank `ANALYST_MODEL`.
- **Doctor result of `setup.sh`.** `setup.sh` prints "Preflight clean." only when no doctor row is
  WARN. With a WARN row and no FAIL row, it asks the operator to read each WARN line.
- **Backup step of `setup.sh`.** For a PostgreSQL store, the next steps name the section "PostgreSQL
  store backup" of `docs/DOCKER.md`. Before, they gave the `soc-ai backup` command, which refuses
  that store.
- **Setup file and an existing `.env`.** `./setup.sh --auto` keeps an existing `.env` and now states
  that the connection settings of `setup.conf` do not apply. The message names the command that
  applies them. Before, it printed only "Loaded settings from setup.conf".
- **Texts of `setup.sh`.** The refresh question names Azure, because the refresh reads the Azure
  prefixes from Microsoft. The next steps name the Settings page, which is the name in the console.
  Before, the automation hint named the page Config. Four warnings and hints have a new wording.
- **Gateway address of `.env.example`.** The file ships a placeholder gateway address and names the
  section "A gateway on the soc-ai host". Before, it shipped `http://localhost:4000`, which reaches
  no gateway from the container. The comment on the redaction now states that `setup.sh` writes a
  true value from `setup.conf`.

### Install and operations docs

- **Bare-metal guide.** `docs/DEPLOYMENT.md` builds the console with `npm ci` and
  `npm run build`, because the repository holds no `frontend/dist`. The `.env` sample writes the
  Elasticsearch user and password again, because systemd does not expand `${SO_USERNAME}`. Both
  rsync commands exclude `/data/`, so an update keeps the store and the signing key of the VM. The
  new section "Proxy path unit" gives a drop-in that starts `soc-ai serve`. The shipped unit
  binds `0.0.0.0` with TLS and does not read `SOC_AI_HOST`.
- **Changes in `.env`.** `docs/SECURITY-ONION-SETUP.md` names `docker compose up -d` and
  `sudo systemctl restart soc-ai` after each change in `.env`. Before, it said "restart". A
  `docker compose restart` does not read `.env` again, so the change did not apply.
- **Mode of the PCAP key.** `docs/DOCKER.md` gives the sensor key to uid 1000 with mode 0600.
  Before, it said `chmod 644`. Each host user could then read the key, and on a host user of uid
  1000 OpenSSH refused the key, so the PCAP fetch failed.
- **Doctor row of the PCAP key.** The new doctor row `pcap key` is WARN when the group or other
  users can read or write the file of `SO_SSH_KEY`. The row states the mode and the commands of
  `docs/DOCKER.md`. A setup with no `SO_SSH_KEY` gets no row.
- **Cron entry of the blocklist refresh.** The cron entry of `docs/BLOCKLISTS.md` is on one line.
  It had a trailing backslash, and cron has no line continuation. `crontab -T` refused the file,
  so the refresh never ran.
- **Order of the quickstart.** `docs/quickstart.md` has a step "Source" with the `git clone` before
  the audit grant and the install. Before, the only clone was in the optional demo. The demo step
  now says that the demo needs Docker first.
- **Public mirror.** `CONTRIBUTING.md` has a section "Public mirror". It states that GitHub is a
  mirror of a private repository, and what the mirror build copies and leaves out. It states that a
  contributor works on the public tree. The docs site paragraph no longer tells a contributor to
  edit a script that the mirror leaves out.
- **Pull requests on GitHub.** The section "Public mirror" of `CONTRIBUTING.md` states that the
  maintainer applies an accepted pull request to the canonical repository. The next mirror build
  carries the change to GitHub.
- **Sizing.** The new page `docs/SIZING.md` gives the numbers that size a host. It covers the memory
  limit of the container, the caps of the log files, the volumes that grow, and the store. It also
  covers the defaults that set the unattended load, the audit index, and the context window of the
  model. Each number names the file that holds it, and a test reads each such file.
  `docs/DEPLOYMENT.md` links the page.
- **Uninstall.** The new page `docs/UNINSTALL.md` removes soc-ai from a Docker host, from a
  bare-metal host, and from Security Onion. It names each volume and its content, the unit files, the
  cron file, and the trust of the Caddy root. It names the audit indices, the template, and the role
  grant. It also names the account, the firewall host group, and the PCAP account. A test checks the
  names against the compose files, the unit files, and the scripts.
- **Audit grant in the guides.** `docs/DOCKER.md`, the quickstart, and `docs/SECURITY-ONION-SETUP.md`
  state that the console shows why soc-ai stopped an action without the audit grant. Before, they
  said that the failure shows no error. The quickstart states that packet fetch is off by default.
- **Audit grant in `setup.sh` and the doctor.** The hint of `setup.sh` and two hints of the doctor
  state that soc-ai stops an action without the audit grant. Before, they said that the action
  fails with no error.
- **Upgrade steps of the release pages.** The pages of 1.6.1, 1.6.0, 1.5.3, and 1.5.2 start with the
  check of `SOC_AI_DATA_DIR`. The backup step gives the path of the archive and the copy to the
  host. Before, a manual Docker install could follow the page and lose its store at the recreate.

### Threat feeds

- **Reload with no restart.** soc-ai checks the feed files once a minute. After a change, soc-ai
  loads the feeds again and uses the new set. Before, soc-ai loaded the feeds only at start. The
  daily refresh then changed nothing until a restart, so a new indicator did not match. After 7
  days, each miss read as stale. A change of a feed setting in `.env` still needs a restart.
- **Cloud prefixes.** The same check covers the cloud prefix files, because the refresh job writes
  them too. A new cloud range gets its tag with no restart. When a cloud prefix file does not
  parse, soc-ai sets no tag of that provider. `docs/BLOCKLISTS.md` states this rule.
- **First install.** A feed or a cloud prefix file that the setup seeds after the start loads within
  one minute. Before, the first process ran with no feed and no cloud tag until a restart.
- **Empty feed.** When a new feed file is empty or absent, the new set does not hold that feed. A
  restart gives the same set. An empty seed list does not stop the reload of the other feeds.
- **Failed reload.** When the new file of a feed of the current set does not parse, soc-ai keeps the
  current set and logs one line. soc-ai tries again at the next change of a file. When soc-ai cannot
  read a file, or the load fails for a cause outside the files, soc-ai tries the same files again
  after 10 minutes.
- **MCP server.** The MCP server loads the feeds at its start only. Start it again after a refresh.
- **No new download.** A reload reads the files on disk only. A feed that `blocklist_sources` does
  not name stays off.
- **Doctor row.** The `blocklists` row of the doctor states when soc-ai last loaded the feeds and the
  number of entries of each feed. The diagnostics of the console show the same row. After a failed
  reload, the row is a warning and states the reason. Before, the row read the files on disk only.
  It said that the feeds were fresh while soc-ai still used the set of its start.
- **First indicator of URLhaus.** soc-ai now loads the first indicator of a URLhaus file whose
  column line starts with `#`. Before, soc-ai read that indicator as the column line, so an alert
  with this indicator did not match.
- **Feed that did not load.** The `blocklists` row is a warning when a feed has a file and soc-ai
  did not load it. The row names each such feed and the cause. Before, a restart with a file that
  does not parse gave a pass and counted the feed as fresh. A file with no entry also gave a pass.
  After a failed reload, the row no longer calls the feed files fresh. The failure also stops the
  load of a new file of another feed. The row names that feed and says when soc-ai loads it.
- **Hint after a failed reload.** When soc-ai cannot read a feed file, the hint of the `blocklists`
  row says that soc-ai tries again after 10 minutes. The hint is the same when the load fails for a
  cause outside the files. Before, it said that soc-ai waits for the next change of a file.
- **Blocklists row of the data sources.** The row in **Settings > Data sources** names each feed that
  did not load, and its status is Partial. After a failed reload, the row states the reason, and its
  status is Stale. The same applies when the seed list is the only source. The enrichment tools in
  **Settings > Agent tools** give the same facts. Before, the row read the files only and said Active.

### Deploy

- **Base images of the container.** The image builds the console on Node 22.24.0 and runs soc-ai on
  Python 3.12.16. The `Dockerfile` pins both base images by digest.
- **Range packages.** `scripts/deploy-range.sh` removes the stash that an interrupted pip uninstall
  leaves. That stash hid soc-ai from pip, so old soc-ai versions stayed installed. The deploy
  removes each package that the lock does not name. A stale opentelemetry-sdk broke the import of
  the logfire plugin on the range.
- **One soc-ai copy.** The range deploy leaves exactly one soc-ai installation, at the version of
  the synced tree. It removes a wheel copy of soc-ai with the files that its RECORD lists, as pip
  uninstall does. It touches no file outside the virtual environment. An orphaned `soc_ai` directory
  in site-packages no longer stops each later deploy.
- **Checks of the range deploy.** Before the restart, the range deploy proves that the environment
  matches the lock. A failed check stops the deploy, and the old process keeps running. After the
  restart, the deploy compares the version and the commit in `/healthz` with the deploy. A mismatch
  stops the deploy with an error. The deploy writes its operator lines as full sentences.
- **Version.** soc-ai reads its version from the `pyproject.toml` file beside the code when that
  file exists. Stale metadata of an editable install no longer changes the version in `/healthz`. On
  the range, `/healthz` reported 1.6.0 while the range ran the code of 1.6.1.
- **Age of a new backup.** The doctor row `backups` gives the age of an archive under one hour in
  minutes, for example "12 min old". Under one minute, the row says "less than 1 min old". Before,
  the row said "1 h old" for each archive under one hour.
- **Peer line of the demo.** Each demo, the hosted one and the local one, logs the socket peer and
  the full `X-Forwarded-For` header of its requests, and no other data. It logs the first 5
  different pairs after each start. Each line starts with "demo peer check". The lines stop when
  `PROXY_TRUSTED_IPS` has a value. They also stop when `SOC_AI_DEMO_PEER_CHECK` is `false`. The demo
  entrypoint starts uvicorn with `--no-proxy-headers`, so the line shows the real peer. The rate
  limit of the demo keys on the socket peer, because `render.yaml` trusts no proxy. So all visitors
  can share the bucket of the Render edge. The Render docs do not name the source range of the edge.
  The trust setting stays empty until the log shows that range. `render.yaml` states this.
- **Demo script.** `docs/demo/make_walkthrough_cast.py` passes `ruff check .` and
  `ruff format --check .`.
- **Demo fixture leak gate.** On the public mirror, the gate job of the demo deploy fails and runs
  no test, so no deploy follows. The mirror has no `scripts/build-public-mirror.sh`, so the gate has
  no leak patterns. The error and the job summary say how to make the check possible: run the
  workflow in a tree that holds that script. Before, the job passed with 46 skipped tests and no
  check.
- **Secret scan.** `scripts/gitleaks-scan.sh` scans the tracked files with gitleaks 8.30.1. The
  script pins the release and checks its sha256 before each scan. The new `secrets` job of the
  GitLab pipeline and the public mirror build run it, and a new finding stops both. The file
  `.gitleaksignore` lists the 17 known false positives by fingerprint, with no matched value. The
  script downloads the release only with `--fetch`. Before the first mirror build, run
  `scripts/gitleaks-scan.sh --fetch` one time.

### Command line

- **Admin password on a new store.** The doctor shows no `admin password` row on a store with no
  schema. The `store` row already names that store. Before, a doctor before the first start showed a
  FAIL row with a raw SQL error.
- **Top help.** `soc-ai --help` opens with two lines of help text and ends with a list of examples,
  one example on each line. Before, it printed the developer note of the module as one long
  paragraph with literal RST marks.

### Tests

- **Seeded history for a test copy.** `scripts/testbed/seed_history.py` writes 21 days of records of
  26 invented machines for the fake grid. `scripts/testbed/warm_profiles.py` builds the host
  baselines, the roles, and the first leads from these records. It refuses a grid that is not on
  this machine. A random seed chooses the planted departures, and a separate key file names them.
  The machines also raise ordinary alerts, which the key lists as context.
  The comparison of a host with its learned group needs the `ml` extra. The demo image does not
  hold these tools.
- **PostgreSQL driver.** Three PostgreSQL tests skip when the `asyncpg` driver is not installed.
  These tests make a PostgreSQL engine with no server, and the engine imports the driver. Before,
  they failed after a `uv sync` with no `postgres` extra.
- **Fake grid of the testbed.** `scripts/demo/mock_es.py` has the new flag `--testbed`, which is off
  by default. With it, the fake grid keeps each acknowledge, case, comment, and audit record, and
  shows them in later reads. `GET /__writes` lists the writes, each with its time and its whole
  request body. A Security Onion write with no session or no srv-token is refused, as in the real
  API. The fault `remote-skipped` skips one remote cluster. The fault `write-lost` stores a
  Security Onion write and sends no answer. A link to a case opens a small page with the case, its
  alerts, and its comments. The flag works on 127.0.0.1 only. The public demo does not pass it.
- **Scripted model.** `scripts/testbed/mock_llm.py` answers `POST /v1/chat/completions` in place of
  the model on a throwaway test stack. It has the modes normal, garbage, and slow. The normal mode
  replays the recorded investigations of the public demo, with the recorded tool calls and the
  recorded report. A `search_tools` call first loads a tool that soc-ai did not load. The model leaves
  out a call of a tool that soc-ai does not offer. An alert with no recording gets a cautious default.
  The tester can select the forms of the
  garbage mode. `POST /__next` supplies the next reply of the model, also a broken one. A chat turn
  makes one read or shows one action card, and a hunt cites only the records that its objective
  names. The process binds to 127.0.0.1 only, and the public demo image does not hold it.
- **Blind alerts for testers.** `scripts/testbed/seed_blind.py` writes the evaluation scenarios as
  alerts for the fake grid. The file does not state the right answer, but some fields give a hint.
  The right answers go to a separate key file with mode 0600. The key gives a scoring rule with
  seven pairs of similar alerts, because a constant answer is right on 77 percent of the alerts. The
  tool is for a local test copy only. The alerts are blind only for a tester who cannot read this
  repository, because the scenario files are in it.
- **Start command of the testbed.** `scripts/testbed/start.sh` starts a throwaway copy of soc-ai for
  testers on 127.0.0.1. The copy has a new store, sign-in, one admin, two analysts, the fake grid,
  and the scripted model. The script refuses a grid address or a model address of another machine.
  The option `--offline` is the default. It refuses the outside connections, the outside name lookups,
  and the new processes of the app, also when an admin saves the address of another machine. With
  `--no-offline`, the settings of the copy decide. Both options write each attempt to
  `outbound.log`, and the command `status` counts the lines. The copy opens with three weeks of
  history and with the baseline of each host. The option `--no-recorded` leaves out the alerts of
  the public demo, and `--model-script` gives recorded answers to the model. The script needs no
  `curl`. When a program that it needs is not on `PATH`, it refuses at once and names the program.
  `scripts/testbed/build_fixtures.py` joins fixture files into one grid. The public demo image does
  not hold these files.
- **Guide of the testbed.** `scripts/testbed/README.md` gives the commands, the accounts, the fault
  states, the modes of the model, the seeded data, and the score of a blind test.

### Repository

- **Changelog archive.** This file keeps the Unreleased work and the last 3 releases. The sections
  of 1.5.3 and of each earlier release are in `docs/project/changelog-archive.md`, with the same
  text. The file opens with a pointer to the release pages in `docs/releases/`.
  `scripts/release-notes.sh` reads a section from the archive when this file does not hold it.
  Before, the file was 750 KB.

### Name and wording

- **Name.** The browser tab and the console write the name as "soc-ai". Before, the tab title read
  "soc·ai". The Python package keeps the name `soc_ai`. `tests/test_public_wording.py` checks the
  name in the README, the published guides, the page of the console, and the console source.
- **Title of the browser tab.** The tab title of a page with no name of its own, such as the sign-in
  page, reads "soc-ai". Each other page puts its name in front, for example "Hunts · soc-ai".
  The sign-in page also reads "soc-ai" after a sign-out. Before, it kept the title of the page that
  the operator left, for example "Hunts · soc-ai".
- **Descriptor.** The README and the docs home page state the descriptor "AI triage and threat
  hunting for Security Onion". This is the descriptor of the brand kit. The sign-in page, the About
  panel, the console guide, `CONTRIBUTING.md`, the package description, and the API description state
  it too. The banner, the architecture picture, and the social preview write the name as "soc-ai" and
  state that the model has read-only tools. Before, the banner said that the operator owned every
  write and that nothing left the network without consent. `scripts/render-doc-pictures.py` renders
  the architecture picture from its HTML source.
- **What a verdict shows.** The README, the docs home page, and the quickstart no longer say that each
  verdict has citations. A verdict can have no citation, for example a `needs_more_info` verdict.
  The quickstart now says that the investigation shows what the agent looked at.
- **Writes with no press.** The README, the docs home page, the quickstart, the roadmap, and the
  agent tools guide no longer say that the analyst makes every write. The model has read-only tools,
  and the texts now say so. The texts also name the three writes with no press. The automatic
  acknowledge and the inherited acknowledge are off by default. After the analyst opens the case
  of a campaign, soc-ai adds a comment to that case for a higher stage or a new machine. The
  quickstart and the agent tools guide write "press" for the act of the analyst. The README and the
  docs home page keep the words of the brand kit, "without a click".
- **README opening.** The README opens with what soc-ai does, where the model runs, that its tools can
  only read, and the live demo. The quick start states the condition under which the alert data
  stays on the network. The demo sentence states that the data comes from a test grid and a script.
  The notice of no affiliation with Security Onion
  Solutions stays. The README and the docs home page no longer call soc-ai an alternative to Onion
  AI.
- **Investigation screenshot.** The investigation picture of the quickstart and the console guide
  shows a healthy demo. The old picture showed "1 down" and 10 system warnings. The stack of
  `scripts/docs-screenshots.py` ran as a plain install with a Security Onion address that does not
  resolve. The new option `--demo-mode` runs the app as the hosted demo runs it, so the console
  states "connected" and no system warning.

### Brand and docs site

- **Brand kit.** `docs/img/brand/` holds the logo, the mark, the favicon, the banner, the product
  pictures, and the diagram. The banner and the diagram have a dark file and a light file.
  `docs/project/brand.md` states the name, the wording, the colors, and the use of the logo, the
  banner, and the link preview. `docs/img/brand/source/` holds the files that draw the logo, the
  banner, the diagram, and the link preview, and the capture recipe of each console picture.
- **README.** The README opens with what soc-ai does for a grid. A table states which parts are
  ready, which parts are early, and the default of each part. The investigation picture leaves the
  README.
- **Docs site.** The site has a new home page, the colors of the console, and its own fonts. A page
  view makes no request to Google Fonts. The sections are tabs, and a shared link shows a preview.
- **Hunting guide.** The page on the docs site stopped in the middle, because the text held a raw
  `<title>` tag. The rest of the page, the search, and the theme switch were missing. The console
  guide had four raw tags that did not show. `tests/test_docs_raw_html.py` fails when a published
  page holds a raw tag outside a code span.
- **Tables on a phone.** At 390 px, a table of four columns was wider than the screen, so the screen
  cut its last column. This applied to the brand page, the hunting guide, and the safety model. A
  header cell now has no minimum width on a phone, and a long setting name can break.
- **Statements of the kit.** The text of the kit now agrees with the code. The model runs where the
  operator chooses. The installer offers no cloud route in this release and turns on no redaction.
  Three writes to an alert or a case can run with no press, and soc-ai also writes its audit
  records. Scheduled triage covers the new alerts of high severity and up. The baselines are an
  option, and the setting is off by default. A fixed rule can keep a verdict that has no retrieved
  evidence. The model must be able to call tools. The shadow week of the hunting guide starts with
  `entity_profiles_enabled` on. The brand page names the red that the console draws.
- **Shadow week.** The hunting guide says how an analytic gets a shadow hit while
  `hunt_spec_sweeps_enabled` is off. The operator runs `soc-ai spec-sweep` by hand each day of the
  week. Before, the guide named the normal sweep, and that sweep does not run while the setting is
  off.
- **Status.** The status of soc-ai is beta. The package classifier is "Development Status :: 4 -
  Beta". The README and the docs home page state "soc-ai is in beta." above the table of the parts.
- **Triage picture.** The README and the docs home page show the current demo investigation of the
  service creation alert. The old picture read "Alert severity Unknown" and held an old headline.
  The new picture reads High, as the alert does.
- **Banners and diagram.** The chips of the banners and the link preview read "runs on a model you
  choose", "the model has read-only tools", and "free, Apache-2.0". The foot of the diagram has three
  texts. They are "the model runs where you choose", "every tool it has is read-only", and "each
  alert or case write is audited". The sources of the kit draw these pictures. The older files
  `docs/img/banner.png` and `docs/img/logo-square.png` are gone, because no page loads them.
- **Investigate box of the diagram.** The kit diagram read "Each threat finding, on its own
  evidence." A hunt investigates a threat finding only when the finding names a host, an address, a
  user, or a domain. It does not investigate a finding that a campaign holds. A hunt investigates at
  most 20 findings. The box now reads "Threat findings that name a machine, on their own evidence."
  The box gives the most common case. The hunting guide holds the full rule.
- **Picture size and font license.** Each picture of the kit is under the 512 KB limit of the commit
  hook. `docs/assets/fonts/OFL.txt` holds the copyright line of IBM Plex Mono next to the line of
  IBM Plex Sans, because the kit ships both families.

## [1.6.1] - 2026-12-09

### Console design

- **Type.** The console uses six type sizes, from 11 px to 28 px. Body text is 13 px on a 20 px
  line. Sentences, labels and buttons are in sans, and data is in mono. IBM Plex Mono replaces
  JetBrains Mono, so an address or a count has the height of the sans text beside it. Caps are for a
  column head only, so section titles and the labels of Settings are in sentence case.
- **Color.** Each color states one condition. Red marks a threat or a fault. Amber marks a thing
  that waits on the analyst. The accent color marks a control and a press. Green marks a healthy or
  done state, and no control is green. A plain number, a label, a notification title and a failed
  read are neutral. Every chip and every count badge holds a contrast of 4.5 to 1 or more on each
  surface. A solid red badge has dark text.
- **One form on every page.** A list row states a headline, a line of data and one primary button.
  An object page opens with one framed brief that states the answer and what waits on the analyst.
  The rail of a brief is red for a threat, amber while a decision waits and neutral at other times.
  A decision leaves a receipt in place. The receipt states who, what and the time in UTC, with one
  undo. After a decision on an investigation, a lead or a campaign, a bar names the next item that
  waits on the analyst.
- **Buttons, chips and focus.** Each button has one of a small set of forms. Each form changes its
  fill on hover and again on a press. One chip form states each state, and every filter row uses one
  filter chip. The filter controls, the top bar controls and the form fields of Settings and
  Backtest are 32 px tall. A focused text field shows the one focus ring of the console and no
  second accent frame.
- **Section heads, folds and frame.** Each section and each panel has one head: a title, a count, a
  window note and the actions at the right. A fold makes the title its button. Each fold shows one
  chevron before its words. The chevron points right on a closed fold and down on an open fold.
  Every page starts at one left edge and one top offset. An object page holds to the left at a wide
  window and is no longer centered. Settings, Runbooks, Status, Backtest and the not-found page use
  the same frame. The not-found page has a title.
- **Loading and empty lists.** A page shows a skeleton that holds its height while it loads. A list
  shows its title, a dim bar for the count and six dim rows. An object page holds the usual height
  of its brief, so the content under it moves little when the read lands. The bars pulse only when
  the browser allows motion. An empty result has one form on every list. A dim sentence stands in
  the first row, and at most one quiet button widens the filter.
- **Times in UTC.** A receipt, a bell row, a notification and the facts of an object page state the
  time in UTC. The hover holds the age. The custom window of Alerts, Investigations and Hunts takes
  UTC text with a 24-hour clock, for example 2026-09-01 04:00. The picker states what is wrong
  before Apply. When the grid does not answer a window wider than 30 days, the error card states the
  reason and the way out.
- **Top bar and search.** The top bar states the list and the short name of the object. An
  investigation reads "Investigations" and its name. A hunt shows its name when the name has 40
  characters or fewer, else "Hunt". The rule page reads "Needs you" and "Rule", and an address that
  is no page reads "No page". A name takes two lines at most. A longer name shows the id, and the
  hover text holds the name. The search in the top bar finds a campaign by number, title or the
  address of a party. It finds a lead by number, entity or the type of an observation. The settings
  search matches each word apart. A 2 px accent rail marks the result that Enter opens, and the list
  of results grows to 60 percent of the window. From 1280 px the field shows its words. In a
  narrower window it shows the icon alone.
- **Sidebar and the Tab key.** The sidebar counts use one badge form. On the collapsed rail, a tip
  with the name of the link shows at once on hover and on focus. A divider sets the Operator icons
  apart, and the system warnings show as a count badge. A failed read shows one unknown mark for
  each item. "Skip to the page" is the first stop of the Tab key and moves the focus to the page.
  The sidebar badges take no Tab stop, and each navigation link names its counts.
- **Bell.** The badge states the decision count of Needs you in amber, the color of the sidebar
  count. The badge sits on the corner of the bell, clear of the glyph. The bell panel states the
  decision count once. A notification title does not repeat the outcome that its chip states, for
  example "Hunt finished." beside the chip Suspicious.
- **Notifications page.** A title is neutral text and shows the accent on hover. An informational
  row has a neutral dot, and the dismiss of a row is a quiet button. The type and urgency filters
  live in the address, so a reload and Back keep them. The filters show only when the list holds a
  row or a filter is set. An empty list states "No notification. Finished investigations and hunts
  cover the last 24 hours." once, with the time of the read.
- **Ask soc-ai panel.** The panel docks beside the page from 1652 px with the sidebar open and from
  1440 px with the sidebar collapsed. The page reflows, so no row lies under the panel. Below these
  widths, the panel lies over the page and does not dim it. The button reads "Ask soc-ai" on every
  page and keeps one width.
- **Keys.** The keys g then n, a, i, c, h or u open Needs you, Alerts, Investigations, Campaigns,
  Hosts or Hunts. The keys of a page do nothing while a dialog is open. The shortcut sheet has three
  groups: This page, Go to a page and Everywhere. It lists the row keys of the open page. It names
  each action once, and two keys of one action share a line.
- **How this flows.** The link opens the chart over the page that holds the link. Close returns to
  the same page with its filters. The text of the chart is 11 px or more. In a narrow window, the
  chart scrolls sideways, and a sentence above it says so. The drawer closes with a quiet X, and the
  chart loads only when the drawer opens.
- **Status and Settings.** The Status panels fill whole rows. An analytic row states its state once,
  and a chip shows only where the status cannot say it. The three link cards of Status are one panel
  with three rows, and the numbers of a batch in progress have labels. A Settings row puts its
  control under the help when the two do not fit side by side. "Waits for restart", "Unsaved" and a
  required secret that is not set are amber, because each waits on the operator. The Diagnostics
  grades are in sentence case.
- **Runbooks and Backtest.** The Runbooks list stays open while the editor holds no change, and a
  press on another row opens that runbook. After a change, the list locks, and a dim line states the
  reason. Escape closes the editor. New runbook is in the header only, and Delete is a quiet action
  in the editor. The Backtest header states the count of the stored backtests. A past backtest opens
  from its whole row, and the backtest on the screen reads "Shown". A miss shows a red numeral and
  one chip, and the agreement figures are neutral.

### Needs you

- **Page header.** The header states the total in one sentence and the count of each part at the
  right. The part counts hide when only one part holds items. While the list loads, a dim bar of
  fixed width holds the place of each count. An empty list states the time of the read in UTC. A
  failed read shows the error and no count. The list follows the header, the situation strip and the
  type filters. The timeline and the fold "Order of the list" follow the list. The fold states the
  order as five numbered steps. In the situation strip, a count that is not known yet is a dim bar.
  The verdict bar states the share of each verdict in its hover text.
- **Headings and the timeline.** A group heading names the group. A part with one age group states
  the age in a sentence, for example "Each item has an event in the last 7 days." An item with no
  event time shows with the older items, and the timeline counts it in the column Older. The
  timeline shows the items of the active type filter. A decision takes its item off the timeline at
  the press.
- **Rows.** Each row has a state column, a headline, a line of data and a line of decision. The
  headline is the one link to the item. The decision line holds one primary button. A headline does
  not print a document id or an internal context key. An analyst verdict starts with the verdict,
  and a dim line states who set it. A wait under one minute reads "Waits under 1 minute".
- **Investigation rows.** A row with a write button states the action once. An escalate wears a case
  icon and reads "Opens a Security Onion case for the alert." or "for the finding". A comment wears
  a comment icon. A Mark as handled row states "Stores your name and the time. Nothing goes to
  Security Onion."
- **Lead and campaign rows.** A lead row has the state chip, the headline and the controls of the
  Leads tab of Hunts. The row states what formed the lead, for example "Formed from 1 alert." A
  campaign row wears the state chip and the stage chip of the Campaigns list. Its right column reads
  "Last activity" over the time. Each campaign item of `GET /api/v1/needs-you/items` gives
  `campaignStatus`, `open` or `ended`.
- **Evidence.** "Show the evidence" shows each cited event as a link to the event and each cited
  check with its result. A cited field shows its whole value, and its name opens the document at
  that field. Checks with no result share one line, "Also cited". When the verdict holds no other
  text, the evidence shows the first three sentences of the summary.
- **Receipts in place.** After Mark as handled, Close with no verdict, Dismiss or a write to
  Security Onion, the row stays in place, dims and keeps its height. A receipt states who, what and
  the time in UTC, with one undo. A write to Security Onion has no undo, so its receipt links the
  investigation that holds the case. Dismiss and Mark as handled write on one press, because the
  receipt holds the undo. Escalate to case asks a confirm first. No decision on Needs you shows a
  toast.
- **Receipts after a reload.** The receipts last for the browser session. After a reload, the fold
  "Decided in this session" at the end of the list holds a receipt for each decided item. Each
  receipt keeps its undo. A link above the list, such as "2 decided in this session", opens the
  fold. A sign in of another analyst removes the receipts.
- **Row keys.** The keys j and k move a highlight over the rows, and Enter opens the highlighted
  item. The keys h, e and d press Mark as handled, Escalate to case and Dismiss on the highlighted
  row. The key u presses the undo of its receipt. A key with no step on the row states where the
  decision is, for example "Open the campaign to decide." The row keys do not fire while the analyst
  types, while a dialog is open, or in a menu. Back restores the scroll place and the highlighted
  row.
- **Rule page.** The rule page opens with one framed brief: the rule name, the open false positives
  and the decision. Acknowledge is the one primary button. The other choices read "Acknowledge for
  30 days" and "Leave open for 30 days" with the default term of the server. The line under each
  button states its scope and its write. A rule with no open false positive states "No open false
  positive of this rule waits on you." once. Its decisions on record are in the section "Earlier
  decisions".
- **Rule decision result.** The result names the analyst, the count of alerts that soc-ai
  acknowledged in Security Onion and the time in UTC. A count of failed writes shows only when a
  write failed. A link above the brief goes back to the page that the analyst left, else to Needs
  you. After a decision, the page links the next decision of Needs you. When no other decision
  waits, it states "No other decision waits on you."

### Alerts and investigations

- **Alert rows.** A true positive row has one red mark, the verdict chip. The shield, the addresses
  and the severity word are neutral, and a small square beside the word has the color of the
  severity. The handled counts read in words, for example "3 acknowledged". "Open investigation" is
  a button with no border, and "Tune rule" is a dim text link under it. The reason line states the
  reason as a sentence, with no field paths, tool ids or document ids. With authentication off, the
  Alerts page shows no Owner column, no Mine view, no Save view and no bulk "Assign to me". A group
  that has an owner shows "Release" on its row.
- **Panel and toolbar.** The panel is 180 px tall. A fold on its title line closes the panel to the
  title and the share bar, and the browser keeps that state. The outcome counts are neutral numbers,
  and the panel does not repeat the counts of the header sentence. Under 1280 px the severity stacks
  over the verdict. The count, the owner and the tags move to the end of the flow line. Each toolbar
  control is 32 px tall. "Hide acknowledged" is a toggle with an accent border when it is on.
- **Ages and windows.** The Last seen cell states an age, for example "3mo ago", and its hover holds
  the UTC time. The expanded events have one row of column heads and a UTC time column. During a
  change of the window, the rows and the chart of the earlier window dim, and the page states the
  window that loads. An empty window states "No detection in this window." once. A button opens a
  wider window when that window holds a detection.
- **Bulk Investigate.** The header button "Bulk Investigate" opens a confirm that states the scope
  of the sweep and holds the severity floor. "Start the sweep" starts the sweep. When soc-ai cannot
  start an investigation of a row, the row shows the reason of the server and "Try again".
- **Alert drawer.** The strip of the drawer holds "Previous", the place such as "2 of 14", "Next",
  "Full page" and "Close". Next and Previous move through every row. A row with no investigation
  shows as a group with "Investigate" as the one main button. While its read is in progress, the
  drawer shows the name, the verdict and the reason from the row. The escalate of the rule sits
  under "Other actions", with its window and its consequence as a sentence.
- **Investigations list.** The header states the count and its window in one sentence. With a search
  or a filter, the sentence says that the investigations "match". A complete row states its status
  in faint words. A newer investigation that failed is a dim line with a warning icon. "Group by
  detection" and "Show backtest replays" have an accent border when on. The retry rule of the failed
  investigations is in a closed fold at the end of the page.
- **Investigation brief.** The page and the drawer open with one framed brief. It states why soc-ai
  investigated, the answer and what waits on the analyst, and the flow strip closes the frame. The
  right column holds the confidence and the cited evidence. The head holds "Override verdict" and
  "Re-run investigation", and the overflow menu holds the other actions. After an override, one
  receipt in the brief states who set the verdict, the UTC time and the verdict before. The line
  stays after a reload. The receipt and the new verdict show together. The note of the validator
  folds with the text of the model.
- **Actions.** The head of the actions states the same state as the buttons under it. With no open
  write, it reads "Nothing waits on you." An optional write is a secondary button. A card that a
  rule blocks states its reason in a dim line. A card does not repeat the verdict headline. The
  icons match Needs you: a check mark for an acknowledge, a briefcase for an escalate and a speech
  bubble for a comment.
- **Investigation timeline.** Each step is one line with a neutral icon, the group, the title and
  the time. Three or more follow-up queries fold into one line, and a jump from a citation opens the
  fold. A step that gives no verdict reads "Context gathered", "Route" or "Action". The explainer of
  each section is a closed fold at the end of the section.
- **Answer and Why.** The answer sentence drops cited document ids and tool names, and the Cited
  evidence block holds the ids. The Why section of a promoted finding is one line that names the
  finding, the hunt and its lead. The paragraph and its evidence are in the closed fold "The
  finding". The Oracle block and the model notes are neutral sections with no box.

### Hunts and leads

- **Hunts header.** The page title reads Hunts, the word of the sidebar. New hunt is the one primary
  button at the right of the title, and the composer opens on each tab. Each tab label holds its
  name and one count, and the hover states the window of the count. The sentence that explains the
  window is in the hover of a dim mark beside the time filter. While the first read is in progress,
  the header shows a dim bar and no count, and the list shows skeleton rows. A failed read reads
  "Could not load the hunts" with a Retry button. The Analytics tab fails and loads in the same way,
  and it states its total in the tab label.
- **Hunts table.** The objective column takes the most width. A row names the hunt by the first
  sentence of its objective, and the other sentences follow in dim text. The status is a state chip.
  Hunt again and Delete are icon buttons. The catalog hunts that could not run fold under one line
  at the end of the table. Select-all takes only the rows on screen.
- **Hunt and lead fields.** Each row of `GET /api/v1/hunts` gives `stated_assessment`, the answer
  that the hunt states in its report or in the opening words of its narrative. Each lead of `GET
  /api/v1/leads` gives `verdict_to_decide`, the finding whose verdict the open lead waits on.
- **Leads rows.** The headline is the machine, and it links the lead page. The state column holds a
  short pill, for example "Threat found", "Earlier threat" or "Closed", and the hover holds the
  whole words. The second line is one sentence: the answer of the hunt, or what soc-ai saw on a lead
  with no hunt. A sentence is never cut in the middle. The weight line, the type chips and the
  observations are on the lead page.
- **Leads decisions.** Each row that waits on a decision holds one primary button, Read hunt or Hunt
  this lead. Dismiss and Hunt again are quiet buttons. A lead whose newest hunt gave no answer asks
  for Hunt again first. A lead that a campaign holds asks no close on its verdict. The confirm of
  Hunt again and the Dismiss form open in place of the buttons. The keys j and k move the highlight,
  and o or Enter reads the hunt of the lead. The key d opens the Dismiss form, h opens the confirm
  of Hunt again, and x selects the lead. No key writes by itself. An accent rail marks the row at
  the keyboard place.
- **Leads receipts.** Dismiss, Close the lead and Reopen keep the row in place with a receipt. The
  receipt of a dismissal or a close offers "Reopen the lead". The receipt of a reopen offers
  "Dismiss again" with the old reason and note. A lead that soc-ai closed has no undo. Select-all
  leaves out a row with a receipt.
- **Leads tabs.** The tabs are Needs decision, In progress, Closed, Fleet condition and All. Closed
  and Fleet condition count the window of the page and show the short window word after the count.
  After a press on a tab, the list shows skeleton rows until the read of that tab answers. A failed
  read shows the error state with a Retry button.
- **Lead page.** The page opens with a back link and one brief. The brief states why the lead
  formed, what the hunt found and what waits on the analyst. Each control states its effect in its
  hover. The timeline follows the brief, and each row leads with its UTC time and its age. A
  dismissed lead states its dismissal in the pill, in one receipt and in the timeline. A closed lead
  labels its aside Decision, and its receipt offers "Reopen the lead".
- **Hunt page layout.** The page is one column at every width. The pictures lead, the side cards
  follow as one band, and then the findings and the timelines follow. From a window of 1280 px, the
  side cards stand side by side. The whole narrative and "What a hunt is" are closed folds. The top
  bar names a hunt with a long title by its type and its start, for example "Manual hunt 2026-10-01
  11:26 UTC".
- **Hunt answer and verdicts.** When an investigation confirms a threat, the brief states that
  verdict first, with a link to its investigation. The answer of the hunt follows with the label
  "Hunt answer:". On the Hunts table, the row keeps the chip of the verdicts in the threat tone, for
  example "1 threat finding confirmed". When the verdicts find no threat under a "Malicious" answer,
  the row keeps the grey chip of the answer.
- **Hunt aside and stops.** The aside reads "What waits on you" only when a decision waits, and
  "Next step" in a neutral frame at other times. An older hunt of a lead names the newest hunt, its
  start in UTC and its result. A cancelled hunt states its stop in one dim line. An error and an
  interrupted hunt keep the red frame. A hunt that could not run states its cause once and holds no
  Findings section.
- **Finding cards.** Each card is a neutral frame with one link to its investigation. The verdict is
  a state chip, and the severity is a square beside its word. A host is plain data, and an affected
  host carries a small red marker. A validator note that holds for several cards shows once on the
  first card.

### Campaigns and hosts

- **Campaign page.** The timeline and the attack graph follow the bottom line. The facts of the
  activity and the order of events are in the closed fold "Activity and order of events". The fold
  states each fact on its own line with a label, and each time is in UTC. A series of four or more
  decisions in the order of events shows the first, a count and the last.
- **Campaign state and links.** The page head wears the chip "Waits" beside the stage while the
  campaign waits. The wait block reads "What waits on you". After a close, the block reads
  "Follow-up" in a neutral frame. The folds are sections of one panel, and a fold that holds work
  states it in amber. The open folds stay in the address, so Back opens the page with the same folds
  at the same scroll place. The page has a back link to the previous page, else to Campaigns. The
  name of a node in the attack graph is the link to the host page. Each machine link of the page
  carries the campaign, so the host page names the campaign in its crumb and returns to it.
- **Machines outside the parties.** A stored grid read can hold alerts to a machine that is no
  party. The Alerts fold states a note above the table for each such machine, with the count and the
  time of the read. The cells of that machine have the mark "Not a party", and a caption under the
  attack graph states the same alerts.
- **Campaign dialogs.** The button row of the close, case and authorize dialogs stays at the foot of
  the dialog. The primary button then stays in view on a short window. Each dialog holds the focus,
  and the keys of the page under it stop. A busy button keeps its width.
- **Campaigns list.** Each campaign is one row: the state chip, the title as the link, the stage,
  the period, the actors and the targets. A campaign that waits reads "Waits" in amber, and every
  other state reads in the neutral tone. The wait age stands at the right in amber. A closed,
  authorized or case campaign states who decided, when and why on line 2. `GET /api/v1/campaigns`
  gives `decided` on each row, with `type`, `reason`, `by` and `at`.
- **Alert count of a campaign.** The count of a campaign row is the alerts between the parties, and
  the row states the rest apart. The Campaigns block of a host page and the Needs you item state the
  same count. `GET /api/v1/campaigns` and `GET /api/v1/hosts/{key}` give `partyAlerts` beside
  `alerts`. The time of the grid read is in the hover of the count.
- **Hosts list.** The page opens with the title, the count of machines and addresses, and the time
  of the sweep data. The explainer is in the closed fold "About this list" at the end of the page.
  The Events column states its window under the label, and `GET /api/v1/hosts/summary` gives
  `lookback_days`. The table fits a window of 1100 px, and no word breaks in the middle.
- **Work column.** Each wait reads in amber: the true positives that wait, the campaign that waits
  and the leads that wait on a decision. The cell counts only the other leads as open leads. `GET
  /api/v1/hosts` gives `leads_waiting` on each row. The campaign of a row is one line, such as
  "Campaign 1 · actor", with the title in the hover. `GET /api/v1/hosts` gives `campaign.role`:
  `actor`, `target`, `both` or `named`. The role comes from the party rows of the campaign. A
  `named` machine is no party. A true positive investigation that names it waits on the campaign.
- **Host page.** The header is one frame. Identity and Behavior are in the main column, and Work is
  at the side. A threat line in Work opens with the red chip "True positive" or "Threat found". Each
  Work line ends in a link that names its target. A failed sweep is one neutral line of the brief,
  with "Sweep again" in its head.
- **Host windows.** Each panel and card states its window as "Last 24h" or "Last 7d". A window with
  no connection, logon, alert or verdict is one line. The line names the last grid event of the
  machine and offers "Show 7 days" or the alerts of that day. An unknown, stale or weak role shows
  the button "Declare the role", and the receipt of a declaration has an undo.
- **Address page.** The header is one frame with the value and its type chip. The page of an
  external address leads with the answer of soc-ai in large type. The identity line follows, for
  example "203.0.113.7 is an external address." The header states the true positive investigations
  that name the value and wait on a decision, or states that nothing waits. `GET
  /api/v1/entity/{value}` gives `waitingCount` in `summary`.

### Console corrections

- **Counts after a decision.** On Needs you and on the Leads list, the counts of the page, the
  sidebar and the bell stayed old until the next read. Each count now moves at the press of a
  decision and of an undo.
- **Counts during a load and after a failure.** The Investigations header read "0 investigations in
  total" while its read loaded. A failed first read of the hunts stated zero hunts. A list header
  now states a count only after a read that succeeded, and a dim bar holds the place until then. The
  Hunts header reads "soc-ai could not read the count". A failed read of the runbooks states no
  count and offers Retry.
- **Failed reads of the notifications.** The bell panel stated "No other notifications." after a
  failed read. It now states "soc-ai could not read the notifications." On the Notifications page,
  the header stated "0 notifications." over the error. The error now takes the place of the list,
  with no count.
- **The shell during a load.** The top bar showed the raw id of a record and then its name. The
  account block read "analyst" and then "Anonymous session". While the needs-you count loaded, the
  bell showed a red count of its own rows. Dim bars now hold the place of the name, the account and
  the version until each read answers. The bell badge counts its rows only after a failed read of
  the count.
- **A first tick moved the rows.** The first tick of a row checkbox put the selection strip above
  the table, so every row moved down. The strip now lies over the column head row, and no row moves.
- **Escape.** Escape did not close the custom range popover, the override dialog of an investigation
  or the More actions menu of a hunt. Escape now closes each of them, and the focus returns to the
  button that opened it. The override dialog is a modal with a title, and the Tab key stays inside
  it. A press outside the More actions menu also closes the menu. The document drawer has a close
  button.
- **A time with no zone.** The server sends some times with no zone, such as the last report of a
  host log. The console read such a time as local time, so a browser outside UTC showed a wrong
  time. Every time helper now reads such a time as UTC.
- **Back and the scroll place.** Investigations, the Hunts tabs, the host page and the address page
  opened at the top after Back. Every list page, the host page, the address page, Status, Backtest,
  Settings and the rule page now keep their scroll place on Back. Each Hunts tab keeps its own
  place. A fresh open from a link starts at the top. The address page offered a bare Back, and on a
  direct load, Back left the console. The page now offers "Hosts" when no earlier page of the
  console exists. A host page for an address that no machine holds offers "Open the address page".
- **The back link after a finding link.** On a hunt page, a press on a finding link adds an entry of
  the same page. The back link then stayed on the hunt page, and the list needed a second press.
  The back link of a hunt page and of a lead page now goes back past the entries of its own page.
- **The highlight after a back link.** The back link of an investigation page returned Needs you to
  its scroll place with no highlighted row. The list now puts the highlight back, as after Back.
- **Mute icon.** The mute block of the rule page drew the crossed speaker for every rule. It now
  draws a plain speaker for a rule that is not muted.
- **Enter on an alert row.** Enter and o on a row with no investigation started an investigation.
  Enter and o now open the group in the drawer with its Investigate button. The key i is the only
  key that starts an investigation.
- **The chart panel of Alerts.** The panel went away for an empty window and while a window loaded,
  so the toolbar moved. The panel now keeps its height. While a window loads, the panel shows its
  old picture dimmed.
- **The acknowledged state of an event.** A group row counted "4 acknowledged", but each event of
  the group offered an open Acknowledge. `GET /api/v1/alerts/events` now gives `acknowledged` and
  `escalated` for each event, from the alert document of Security Onion. An event with the flag
  shows "Acknowledged" as a disabled button.
- **An alert row opened a replaced verdict.** A lead promotion of an alert carries another rule
  name, so the row named the replaced investigation. `GET /api/v1/alerts` now counts each alert by
  its standing investigation before it fills `verdictCounts`, `windowVerdict` and `windowInvId`. A
  later pipeline fallback does not replace a true positive.
- **What waits and on whom.** The True positives view read "12 wait" in red beside "Needs you 5",
  because 7 of the 12 waited on the decision of a campaign. The line now states the part that waits
  on the analyst and the part that waits on a campaign, in amber. `truePositiveParts` of `GET
  /api/v1/investigations` gives `waitingInCampaign` and `waitingCampaigns`.
- **The window after the Failed view.** The Failed view set the window to 30 days, and a press on
  All kept 30 days with no notice. The list now puts back the window of the analyst.
- **Cancel on the investigation page.** Only the Alerts drawer offered the cancel of an
  investigation in progress. The brief now holds "Cancel the investigation" on every path, also for
  a stuck investigation. After the cancel, the page reads the investigation again.
- **Two lines of the investigation page.** The action card said "An analyst set this alert to needs
  more info" under a true positive that an analyst set later. The card now states the present
  verdict. The Entity scope head read "1 entities" above two links. It now counts the links that the
  panel shows.
- **The findings of a hunt with no answer.** The Findings cell read a dash for a hunt with no
  answer, and the hunt page stated its findings. The cell now states the findings of each hunt that
  ran, and `GET /api/v1/hunts/totals` counts the same rows. A hunt that could not run or stopped
  reads "not counted", and the hover states the reason.
- **Tabs of the leads.** A lead that an analyst dismissed in the window did not show on the Closed
  tab when its observations were older than the window. The dismissal time now puts a dismissed
  lead in the window. On a host page, a press on an empty tab of the leads panel hid the whole
  panel until a reload. The panel now hides only when the host holds no lead.
- **The record of the hunts on a lead page.** The record read "The newest lead hunt found none." for
  a newest hunt that gave no answer. The record now states the outcome of that hunt. The trail
  offered View investigation for a deleted investigation. That step now reads "deleted" with no
  link.
- **Hunt again.** Hunt again on the hunt page and on a lead hunt row started a hunt of the objective
  with no link to the lead. The lead kept its old outcome. Hunt again now starts the hunt of the
  lead, and on the hunt page it asks a confirm first.
- **The verdict counts of a hunt.** The brief read "0 confirmed" while a finding card showed a true
  positive. The brief now counts the verdicts on the cards, and a finding with no investigation
  reads "with no verdict yet". Observation findings no longer make an amber step in the trail.
- **Raw tool names.** A citation such as "t_host_dossier:192.0.2.26" showed the raw tool id. A
  citation of a known tool now reads in words, for example "Host record: 192.0.2.26". The hover
  keeps the id.
- **Timeline marks of a campaign.** A mark of more than one alert with no room for its label drew a
  plain dot. The counts on screen then did not add to the total. Such a mark now joins its nearest
  neighbor and draws the sum. A press on a mark with no investigation now selects nothing, and the
  hover states the reason.
- **The case button after a reopen.** A reopen clears the case decision, but Security Onion keeps
  the case. The bar then offered "Open one case". The line "Security Onion holds the case" now
  stands above the buttons, and the button reads "Record the case as the decision".
- **The campaign of a machine.** A machine whose only work was a campaign that waits read "none" in
  the Work column. A newer decided campaign hid an older campaign that waits. The host page read
  "Actor and target" for the actor of a campaign. The Work cell now reads "Campaign 1 waits on you",
  and the host page and the Hosts list read the party rows of the campaign.
- **Hosts list header and menu.** The header read "updated now" beside a sweep two months old. It
  now reads "State of" with the UTC time of the sweep, and adds "Automatic sweeps are off." when the
  schedule is off. The menu of the Role filter now stays inside the window.
- **Two lines of the host page.** A host with events and no profile read "This host has too few
  events for a profile". It now reads "The profile sweep has not built a profile for this host." A
  failed read of the open leads now shows "The leads of this host are not known. The read failed."

### Earlier verdicts

- **Earlier verdicts setting.** The new setting `earlier_verdicts_enabled` is off by default. The
  env variable is `EARLIER_VERDICTS_ENABLED`, and the config console shows the setting under
  Memory. The setting is separate from `memory_enabled`.
- **Lookup.** When the setting is on, soc-ai reads its earlier verdicts for the same rule, the same
  source and the same destination in the 90 days before the alert time. The lookup reads complete
  alert investigations with a verdict. It skips hunt findings, leads, fallbacks, backtests,
  synthetic evaluation runs and earlier runs of the same alert.
- **Prompt block.** Round 1, round 2, the investigator and the loop synthesizer read one short
  block. The block states the count for each verdict and the 3 newest verdicts with the first
  sentence of each summary. soc-ai cuts each sentence to 240 characters and fences it as untrusted
  data. The block tells the model to compare the records of today with the earlier operation.
- **Trace.** The investigation trace gets one `earlier_verdicts` event with the counts when the
  block goes into the prompts. The eval harness reads the same block from its store.
- **Event fields.** The `earlier_verdicts` event holds the text that the model read. Each item
  holds the id, the date, the verdict, the confidence and the summary sentence of the block. The
  `block` field holds the full block text that goes into the prompts. A reviewer reads both in the
  investigation bundle.
- **Redaction preview.** The analyst redaction preview shows the earlier verdicts block when the
  event holds it. Round 1 reads the block, so the preview shows the same text and its redacted
  form. An older event with no block does not change the preview.

### Name lookups through an internal DNS server

- **Relay rule.** A flow to port 53 of an internal address is a name lookup, and the DNS server
  relays it. The server is no target of the activity and no attacker of the client. The rule does
  not apply when the class of the detection is "recon" or "exploit_attempt". Those detections
  name the DNS service itself as the object, so the server stays the target.
- **Investigation ends.** A lookup investigation has the client as its source and no target. Its
  ends hold the DNS server as the relay and the queried name from the Zeek DNS record of the
  flow. A finding that names the client of a lookup gets the same ends. A finding that names only
  the DNS server keeps its ends.
- **First line.** The first line of a lookup names the queried name and the relay, for example
  "client-1 10.0.0.5 to example.org through 10.0.0.53 (server).".
- **Campaigns.** The facts of each investigation are read again at the next rebuild. A lookup
  starts no campaign, and the DNS server of a lookup is never a campaign party. Older
  investigations that name the DNS server as the target or as the attacker get the same
  correction.
- **Leads.** A true positive lookup forms an observation and a lead on the client only. The DNS
  server gets none.
- **Query tool.** A query with no `groupby` that returns fewer hits than its total states that the
  hits are a sample. A statement about all records needs a `groupby` count. The query prompt
  states the same rule.

### DNS evaluation scenarios

- **Benign scenarios.** Production called two benign DNS patterns a true positive. Two new
  scenarios hold them as raw records. `b9-resolver-loop-probe` is the loop check of a DNS
  forwarder: TXT queries for random names under the reserved domain test, with NXDOMAIN or no
  reply, on 30 earlier days. `b10-blocked-ad-lookup` is a lookup of a page load that the DNS server
  answers with 0.0.0.0, with the same page load and alert on 12 earlier days.
- **Guard scenarios.** Two attack twins guard the doctrine. `m8-txt-c2-behind-forwarder` has the
  pair, the rule and the probe history of `b9`, and today it holds 200 TXT queries with data
  under a new parent. `m9-sinkholed-c2-lookup` is a blocked lookup of a stealer command server
  each 60 seconds for 6 hours, with no page load.
- **Failed search.** `m10-failed-c2-search` is the negative control of the rule that a record
  can refute a detection. A workstation sends 300 TXT queries for random names under public top
  labels in 2 hours, and each answer is NXDOMAIN. The rule of `b9` fires once in each of 12
  bursts. No name resolves, so no connection follows. The expected verdict is a true positive,
  because a failed attempt does not show that the host is clean.
- **Catalogue.** The catalogue holds 30 alert scenarios: 23 attacks and 7 benign. `--synth-set
  all` selects the five new scenarios. Their DNS records use the field names that Security Onion
  3.x writes.

### Design refresh of 2026-11-22

- **Home page.** The console opens on Needs you. The Dashboard is gone, and a stored link to it
  opens Needs you. The page states two counts, threat decisions and housekeeping. A situation
  strip states the alert groups, the verdicts and the system state of the last 24 hours. A
  timeline shows each item that waits at the time of its newest event.
- **Queue rows.** A row leads with the bottom line of the verdict in one sentence. A row of an
  investigation holds the write button of each recommended action, with the confirm and the undo
  of the list of waiting actions. The result of an escalate or a comment on a row stays on the
  screen and opens the investigation, where the case id is a link. "Show the evidence" expands
  the row in place. Two rows of one activity link to each other. The Back button keeps the place
  of the list.
- **Sidebar.** The sidebar has seven entries. The Operator entry opens Status, shows a count of
  system warnings and holds Status, Notifications, Runbooks, Backtest and Settings.
- **Alerts.** A panel at the top shows the volume of the window on a time axis and the alert
  groups by verdict and by severity. A press sets the filter of the list. The control of a row
  reads "Open investigation".
- **Status.** Setup health, Auto-Investigate, Verdict quality and Enrichment posture are on
  Status. Each read of Status repeats every 5 minutes. The link cards for Verdict quality,
  Backtest and Runbooks are gone.
- **Investigation page.** The action card follows the verdict card. The residual questions of a
  settled verdict are a secondary block under the action card.
- **Words.** The impact chips read "Attack succeeded" and "Attack attempted". Each page names
  its browser tab.
- **Campaign page.** Four labeled rows follow the bottom line: Activity, Decision in force,
  Waits on the analyst and Order of events. The timeline leads the graphics. Its axis fits the
  activity, and a separate lane holds the decisions. Each legend holds the marks in use. The
  page has a tour.
- **Host page.** The header has three labeled rows: Identity, Behavior and Work. The Behavior
  row states the departures from the baseline in the window of the page. The peers graph and the
  volume chart follow the header, and the volume chart marks each departure. The browser tab
  names the machine.
- **Hosts list.** The list opens in the attention order. The Work column sorts on that order and
  states the true positives that wait, the true positives of 7 days, the open leads and the
  departures of 7 days. The census cards are in a fold that is closed at first.
- **Address page.** The breadcrumb names the type of the value, for example "External address".
  A chart shows each record of the value at its time. The page of an address shows the machines
  that exchanged traffic with it and the connection records by time, for 24 hours or 7 days. One
  line counts the alerts that name the address and opens them.
- **Hunt Console.** The page has the tabs Leads, Hunts and Analytics. The plain address opens
  the Leads tab. The hits are on the Analytics tab, under the analytic that wrote them. The time
  filter is in the header of each tab. The threat block and the queue strip are gone from this
  page, and the Needs you page holds both. The authorized activity cards are on the
  Investigations page.
- **Hunt page.** The bottom line holds the first two sentences of the narrative. The findings
  follow the pictures, and the whole narrative follows the findings.

### Corrections after the review of the design refresh



- **Quality alarm.** The bell entry and the outbound event of a verdict quality alarm open Status.
  Status holds the Verdict quality panel.
- **Queue rows.** A row takes away the line of an action at once after the write or the dismissal of
  that action. An Undo puts the line back. The confirm of an acknowledge holds the press while
  soc-ai counts the alerts. Until the count arrives, the button reads "Acknowledge the alerts of the
  rule". The confirm of a finding escalate waits for the count of the alerts that the case attaches.
  The confirm of each write states that soc-ai has no undo for the write. The line of an action
  comes back at the next list read when the action still waits. The list of waiting actions on the
  Investigations page follows the same rule.
- **Close with no verdict on a row.** After the close, the row states the result. The row offers
  "Put back in Needs you" when the server allows the put back. A toast holds the same line and the
  control.
- **Queue list.** The Back button puts back the place of the list. Each type filter keeps a place of
  the list. An investigation with another verdict shows after the older true positive of the same
  activity.
- **Queue timeline.** The column "Older" shows at most 5 marks for each type and states the count of
  the rest. Marks of one type within 4 hours share one mark, and the mark states the count. A mark,
  a header count and a link to another item show every type when the type filter hides the target.
- **Counts with a limit.** The situation strip and the chart "Volume and outcomes" mark each count
  with "+" when the grid stopped at the group limit. A header count of Needs you with an unread part
  states "+". A count with no read part states "?". The total sentence of Needs you, the bell and
  the sidebar state the same floor for the alert groups.
- **Situation strip.** The strip states how many alert groups keep a verdict from an investigation
  before the last 24 hours. The strip states that the console could not read the system state when
  the health route does not answer. The Operator mark and the strip keep the count through one
  failed read, and the console reads once more after 5 seconds.
- **Status.** Re-check on Status and Refresh of the doctor list update the warning mark of the
  Operator entry and the situation strip at once.
- **Tours.** Each tab of the Hunt Console has a tour of that tab. The Alerts tour explains the chart
  of volume and outcomes. The Status tour explains Setup health and Re-check. The tour of the
  investigation page names the page Investigation.
- **Hunt Console.** An older link with no tab opens the tab that the link meant. The tab stays when
  the analyst clears the filter. A tab label states "any age" beside a count with no window. The
  Overlap chip keeps the filters of the list.
- **Host page.** The Work row states the investigations of all time that name the machine when no
  true positive waits. The Behavior row states a failed read of the observations. A departure mark
  sits on the chart point of the day or the hour of the departure. One mark holds the departures of
  one day or one hour, and the mark lists each departure with the UTC time.
- **Hosts list.** The Work cell shows the keys of the attention order only: the true positives that
  wait, the open leads and the departures. An older address with the findings sort opens the list in
  the attention order.
- **Campaign page.** The button "Acknowledge the remaining alerts" is in the row "Waits on the
  analyst". The row "Decision in force" of a withdrawn campaign states that the decision covers no
  investigation. The page shows only the campaign of the address.
- **Address page.** The chart states a count of investigations below the total.
- **Investigation page.** The Delete confirm closes when the page shows another investigation. The
  answer of "Investigate again" and of a new investigation of a finding shows only on the
  investigation of the press. In the drawer, the line "A true positive shares this flow." shows
  before the decision. The ack confirm of an action card reads "Acknowledge the alerts of the rule"
  until the count arrives. The bar "No automatic action" links each case of an escalate result. The
  browser tab names the rule of the investigation. The page shows only the investigation of the
  address, and a missing investigation shows "No such investigation". The answer of an override, of
  "Record authorized activity" and of a Dismiss shows only on the investigation of the press. A
  cited document, the earlier text of the model and a drafted detection close when the report shows
  another investigation.
- **Alerts drawer.** After Next, the drawer shows only the investigation of the next alert. A failed
  read shows the error with Retry. A failed refresh of the same investigation keeps the report and
  states that the refresh failed.
- **Texts.** The Settings help, the demo chat reply, the Docker guide and two scripts name the
  Dashboard no more.

### Corrections after the walk of the refreshed console on the range


- **Address page.** The page calls an address external when the address is outside the internal
  ranges. A documentation address read "internal" before. Records at one time share one mark with a
  count. The facts line states that the dates are the times when soc-ai wrote the records. The first
  sentence names a loopback address and a link-local address. The peer panel states that no other
  machine exchanged traffic when the window holds records of the address alone.
- **Hosts list.** The list shows a machine with no events when the machine has a true positive that
  waits, an open lead or an active campaign. The footnote states this rule. An address stays on one
  line. The Work order has one direction.
- **Host page.** The Behavior row states that the machine sent no event to the grid in the window,
  and that soc-ai cannot compare the window with the baseline. The Work row counts the
  investigations of all time beside a lead line when no true positive waits.
- **Toasts.** A toast has a solid surface.
- **Queue rows.** A true positive with no waiting action names a step that the investigation page
  offers. A lead row and the investigation row of one activity link to each other. The row of a
  close with no verdict stays as a result row until the analyst leaves the page. Each tick label of
  the timeline stays on one line. After a Dismiss, the row keeps the line of the Dismiss and Undo
  until the analyst leaves the page. A group heading above such a row counts the items that wait and
  names the rows that the analyst decided on the page.
- **Alerts.** After an acknowledge, the selection clears and the row reads "Acknowledged" until the
  list hides the group. The button "Open cases" and the confirm name the last 24 hours, the window
  of the write. The confirm states when the page shows another window. The confirm offers no write
  when no alert of the rule fired in the last 24 hours. The custom range states the bounds in UTC.
- **Investigation page.** The Delete confirm states what the delete removes and that soc-ai has no
  undo for the delete. A toast states the result. The verdict card uses the words "Attack succeeded"
  and "Attack attempted". When an analyst set a verdict that needs more information and the
  investigation has no open question, the block names the analyst and offers no questions. After an
  Undo on an action card, the head of the recommended actions counts the action again when the
  server says that the action waits.
- **Investigations list.** The list keeps the other investigations in view while an investigation is
  in progress.
- **Campaign page.** The row "Waits on the analyst" states a failed investigation of a hunt finding
  and links to the hunt. The row "Order of events" shows on every campaign. The timeline keys the
  alert mark and states what the color means. The attack graph keys the stage dot and the dotted
  arrow.
- **Hunt page.** The top bar, the breadcrumb and the tab show the first sentence of the title. The
  two charts list only the marks in use, and one color has one meaning on both charts. The top bar
  keeps the id of a hunt whose name is longer than 100 characters.
- **Leads.** A dismiss shows a toast with Reopen. The All tab shows each lead at any age. A lead row
  names the investigations of the hunt findings as the source of a verdict result, beside the answer
  of the hunt.
- **Analytics tab.** The tab counts as blind the analytics that the doctor counts. The tab names
  apart the baseline analytics that measured no host.

### Assessment of a hunt

- **Assessment.** A hunt report states its assessment of the objective in a field with four
  values: no malicious indication, suspicious, malicious and cannot determine. The hunt prompt
  asks for the field, and the first sentence of the narrative states the same assessment. A
  report with no field keeps the rules of before, so a stored hunt keeps its outcome.
- **Outcome "Suspicious".** A hunt that states a suspicion and holds no threat finding reads
  "Suspicious" in amber. Such a hunt read "No threat found" in green. The Hunts list, the hunt
  page, the lead row, the lead page, the host page and the bell show the outcome.
- **Lead of a hunt.** A hunt with no threat finding closes no lead and records no answer for a
  campaign when its assessment reads suspicious or cannot determine. A first sentence that
  cannot determine keeps the lead open too, also when the field states another value.
- **Assessment against the chip.** The hunt page names the assessment under the outcome chip when
  the chip claims another assessment. An example: "The hunt states that the activity is
  suspicious. The verdicts of the investigations decide the outcome." A report that states
  "malicious" with no threat finding reads as suspicious.
- **What waits on the analyst.** The brief of a suspicious hunt names the decision and links the
  first finding that can start an investigation.
- **Visibility gaps.** A hunt whose every finding is a visibility gap records no answer for a
  campaign or a lead. The hunt page read "No answer" for such a hunt while the campaign recorded
  no new activity.
- **Rollback.** A build before this change does not read the field. After a rollback to such a
  build, soc-ai closes each lead that a suspicious hunt holds open, and records an answer for
  each campaign that such a hunt read.
- **Evaluation.** The command `soc-ai eval-hunt-replay` replays stored hunt transcripts through
  the hunt report writer and compares two arms. The command `soc-ai usage` counts the suspicious
  hunts. The demo holds a suspicious hunt.

### Hunt page brief and corrections of 2026-11-24

- **Hunt page.** The hunt page opens on one brief with three parts: why soc-ai hunted, what the
  hunt found and what waits on the analyst. The flow strip closes the brief. The page opened on
  a paragraph with no frame, a definition of a hunt and a large card that named the lead by
  number only.
- **Why soc-ai hunted.** The brief of a lead hunt states the lead and up to three observations
  that formed the lead, each with the event time in UTC. A campaign hunt, a scheduled hunt, a
  catalog hunt and a manual hunt each state their start in one sentence. "Show the objective"
  opens the full objective.
- **What the hunt found.** The outcome chip states a short label. A hunt whose investigations
  confirmed a threat finding reads "1 threat finding confirmed". The chip read the count sentence
  of the server. The first two sentences of the narrative are the answer, and one line states
  the findings by type and the verdicts.
- **What waits on the analyst.** The brief states the lead decision, the actions that wait with a
  link to the investigation, a finding with no investigation, or that nothing waits.
- **Under the brief.** The host and finding map leads the page. The numbers of the findings on
  the map are the numbers of the finding cards, and a press on a finding of the map opens the
  card of that finding. The two bar charts, the history of the lead and the Hunt timeline are
  folds. The Hunt timeline is open while the hunt runs. The definition of a hunt is the last
  line of the page.
- **Campaign hunt.** The hunt detail states the starter of the hunt. The flow strip of a
  campaign hunt starts at the campaign. It started at "Objective" before.
- **Host page speed.** A host page loads faster. The check for a short name that two machines
  share reads only the machines that hold the name. Before, each read of the page read every
  machine. The lead tabs read the count of each tab in one request, and the observations panel
  and the gap strip show the read of the page. A host page sends 13 reads. It sent 20.
- **Baseline hours.** A baseline hour on an observation names its zone, as in "Saturday 13:00
  EST". An off-hours observation named a local hour "UTC". An observation of an older build
  reads "in the local time of the analytic". The objective of a lead hunt and the lead chat
  state an older observation in the same words as the lead page.
- **Failed investigation.** The Dismiss of a failed investigation stores the person who pressed
  the button. The dismissed line and the title of the "Dismissed" chip state the person and the
  time in UTC. An investigation that was dismissed before this release states the time only.
  Each Dismiss and each Undo that changes an investigation writes an audit record. Migration
  0077 adds the column.

### Owner decisions of 2026-11-23

- **Hunt with no answer.** A hunt whose narrative opens with the assessment "can't determine" reads
  "No answer". An example is "I cannot determine whether the host is compromised". Before this
  change, such a hunt read "No threat found" when the hunt held an observation finding. The hunt
  page, the Hunts list, the bell, the lead row, the lead page and the host page read that outcome.
- **Lead of such a hunt.** The lead waits under Needs decision as "Hunted · No answer". Before
  this change, soc-ai closed the lead with the words "The lead hunt found no threat." A lead that
  soc-ai closed in that way reads "Closed. The lead hunt gave no answer." Reopen puts the lead
  back under Needs decision. A lead hunt whose every finding is a visibility gap reads "No answer"
  on the lead row. The row read "No threat found, visibility gap", and the hunt page read "No
  answer".
- **Campaign answers.** A hunt that cannot determine an answer records no answer for the
  campaigns and the leads that the hunt read.
- **Limits of the rule.** soc-ai reads only the start of the first sentence of the narrative. A
  narrative that opens with "No malicious indication." keeps the outcome "No threat found". A
  later sentence that cannot determine a part does not change the outcome. A threat finding
  outranks the rule. The command `soc-ai usage` counts a hunt with no answer as "no answer".
- **Hunt with no answer on other surfaces.** The host page ranks a lead whose hunt gave no answer
  before a lead whose hunt could not run. The precision of an analytic counts a close on a hunt
  with no answer on neither side.
- **Acknowledge.** When the grid does not answer the read of the alert group, the ack confirm
  states no count. The confirm button then reads "Acknowledge the alerts of the rule". The button
  read "Acknowledge this alert" before, and the press acknowledged the alerts of the rule. When
  the grid also fails at the press, soc-ai acknowledges the one alert. The result then states that
  soc-ai acknowledged no other alert. When the scope read of an ack fails, the confirm offers
  "Acknowledge this alert only" too.
- **Alerts.** After an ack of one alert, the Alerts list keeps the other alerts of the rule. The
  list hid the whole rule after a press that fell back to one alert. The list also hid the rule
  after a group ack that wrote nothing.
- **Mark as handled.** A true positive with no action that soc-ai can execute has the control
  "Mark as handled" on the Needs you row, on the investigation page and in the drawer. The press
  takes the investigation out of Needs you. The verdict stays true positive. soc-ai writes nothing
  to Security Onion. soc-ai records the name and the time on the investigation and in the audit
  trail. "Put back in Needs you" removes the mark. The row named "Override verdict" before. An
  override of a correct verdict stored a false record.
- **Mark as handled for a blocked write.** The control also applies to a true positive whose
  recommended writes a promotion blocks for good. An example is the escalate of a promoted lead,
  which has no Security Onion alert. The card "Work by hand" states that soc-ai cannot execute the
  recommended action. The blocked action card keeps the Dismiss. A mark counts only while each
  write of the investigation stays blocked for good. A write that opens again brings the
  investigation back to Needs you.
- **Flow strip.** The flow strip of such an investigation names "Mark as handled" as the next
  step. The strip named "Add comment" before. The page offers no comment write for a text action.
- **Failed investigation.** After a Dismiss, the page of a failed investigation offers Undo
  beside the dismissed line. The Undo removes the dismissal. Status, the bell and the
  Investigations list then show the investigation as before the Dismiss. The page offers Undo at
  each later visit while the dismissal stands. The bell updates at once after a Dismiss and after
  an Undo. The Dismiss title states that the Investigations list keeps the investigation under
  Handled. The old title named the Failed view.

### Corrections after the walk of the refreshed console on production

- **Needs you.** The row of a reopened lead states the reopen and the answer of the earlier lead
  hunt. The wait counts from the reopen. The row stated that no hunt read the lead, and the wait
  counted from the day the lead formed.
- **Host page.** The block "Investigations on this host" reads "Failed" for a failed investigation
  and "Running" for an investigation in progress. A failed investigation read "Untriaged".
- **Address page.** The true-positive line states that the count reads the source, the
  destination and the host of each alert. Each count of the facts line states the window of the
  count.
- **Host page.** The Campaigns block states that the list holds each campaign that is not
  withdrawn or merged. The line named active campaigns above a closed campaign.
- **Needs you.** The open question of a lowered verdict names the investigation. The text used
  the word "run". A stored investigation keeps the old text.

### Corrections after the range check of the owner decisions

- **Needs you.** The row of a lead that an analyst reopened states the reopen and the answer of
  the earlier lead hunt. The wait counts from the reopen. When a hunt ran after the reopen, the
  row states that hunt and the answer of that hunt, and the wait counts from the end of that hunt.
- **Needs you.** The row of a hunted lead names Dismiss and Hunt again. The row named Promote, a
  control that the console removed on 2026-10-07.
- **Leads.** The Hunt again confirm of a lead that an analyst reopened states that the lead waits
  on the analyst after the hunt. soc-ai does not close such a lead.
- **Hunt page.** The hover text of the outcome chip states the source of each outcome. "No
  answer", "Could not run" and "No threat found" named a threat finding before.

### Decisions and their results, after the walk of the write flows on 2026-11-22

- **Case comment.** The card "Add case comment" names the case of the comment, with a link. The
  case is the case that the escalate of the investigation recorded, or the case of the campaign
  that holds the investigation. With no case, the card states the step that opens a case. An
  investigation that an analyst excluded from a campaign cannot write to the case of that
  campaign. One comment action writes one comment.
- **Result of a write.** The investigation page shows the result of an escalate and of a case
  comment with no reload, and the case id is a link. The answer of a write or of a dismissal
  shows on the card of its investigation. A confirm on the investigation page closes when the
  drawer shows another investigation, so a press after "Next" writes nothing for the new
  investigation.
- **Campaign case.** The preview of "Open one case" states the count of the alerts and its reason
  in one sentence. On a campaign with a case, the control reads "Reopen the decision".
- **Exclude.** The Exclude confirm states when the exclude withdraws the campaign. For a campaign
  with a decision, the confirm states that the decision then covers no investigation and that a
  withdrawal has no undo. A withdrawn campaign keeps its excluded investigations as a record.
  The Include on a withdrawn campaign is refused.
- **Close with no verdict.** An investigation that waits with the verdict needs more info closes
  with no verdict and a reason, from its page or from its Needs you row. "Put back in Needs you"
  undoes the close. soc-ai writes nothing to Security Onion.
- **Mute.** Each mute and each unmute is a line under "Decisions on this rule". A muted rule
  holds one mute. The Alerts page states the count of hidden muted rules and shows them on
  request.
- **Confirms.** The Dismiss confirm states when the investigation then leaves Needs you. soc-ai
  reads that answer when the confirm opens, on the investigation page, on a Needs you row and on
  a row of the Investigations list. The campaign page states a hunt on the campaign only when the
  hunt loop has a free slot for it.

### Workflow changes after the usability study of 2026-11-22

- **Related verdicts.** The investigation page lists the other verdicts on the activity of the
  investigation, each with its relation and a link. The block states when the verdicts differ.
  A Needs you row states how many other verdicts on its activity differ. An alert of the same
  rule from the same machine within 1 hour relates to the investigation. The read changes no
  verdict and no acknowledge.
- **Needs you.** A row shows the bottom line of the verdict under the title. The page shows
  threat decisions and housekeeping, each with "This week" and "Older". A decision badge in the
  sidebar opens Needs you with the type filter of its count.
- **Rule items.** A rule item has the decision "Leave open", which writes nothing to Security
  Onion. A muted rule gives no rule item. The rule decision page holds Mute and Unmute, and
  "Tune rule" on an Alerts row opens that page.
- **Write labels.** The rule decision button states the full count of the write. "Request more
  info" reads "Investigate again with these questions". Each form that writes to Security Onion
  states that soc-ai has no undo. The Alerts drawer button reads "Open N cases" and is absent
  on a false positive.
- **Direction of a hunt finding.** A row and the page of a hunt finding show the direction of
  the anchor flow, as the Investigations list does.
- **Failed investigations.** The list states the cause, a later verdict and the retry rule in
  force. The Dashboard link to the list is in the Auto-Investigate panel.
- **Campaign state.** The campaigns list and the campaign header state the activity beside the
  state chip. A close can state the reason "False positive"; the bottom line then states the
  close before the story of soc-ai, and no verdict changes. The hunt line states the verdict of
  the finding, and the danger color shows only for a true positive that waits or for a finding
  with no verdict yet. Each investigation beyond the authorization states the action that
  waits. A campaign links to the Investigations list, and each rule links to the Alerts page.
- **Windows of the Hunts page.** The time filter scopes the threats, the hits and the closed
  leads. The leads that wait state "at any age".
- **Hit counts.** Every hit count states its window: new, seen again, and unread at any age. A
  hit card states its last sighting.
- **Hosts.** The Hosts list has an Attention order and names the campaign of each machine. Each
  count states its window. The list sorts on the last seen that the cell shows; on a network
  over the read size the order follows the last sweep, and a note says so. A peer link opens
  the host page. The host page states each fixed window in visible text.
- **Lists.** Under a filter, an alert row names the filtered host. The true positive list sorts
  by impact across pages, and the header says so.
- **The demo.** The demo story holds the states of the study: one activity with three
  verdicts, both parts and both age groups of Needs you, a rule left open and a muted rule, the
  three end states of a lead hunt, an authorized campaign with an investigation beyond the
  authorization, a campaign closed as a false positive, a stage at an inferred time, an analytic
  that soc-ai moved to shadow above the daily limit, and two failed investigations.

### Corrections after the usability study of 2026-11-22

- **The first screen.** The Dashboard and the Hunt Console state the true positives that wait
  with an event before the window, with a link to Needs you. The Dashboard said "No confirmed
  threat waits for a decision." while Needs you held 18 true positives.
- **The Needs you tile.** The tile and the bell state that the review of shadow hits is not in
  the sum.
- **Auto-Investigate.** During a batch, the Status row shows the finish of the last batch. Status
  and the Dashboard state the last batch in one sentence: "The last batch checked N alerts. It
  investigated M."
- **Hunt outcomes.** A hunt that leaves a threat finding with needs more info reads "Did not
  confirm a threat" and counts the findings. The lead list read "confirmed no threat" for that
  hunt. The threat count says "needs more info" where it said "not judged".
- **Leads.** The analytic hit row states the end state of its lead in the words of the lead list.
  A lead that soc-ai reopened reads "Reopened" and names its earlier hunt and its age. The host
  page states the outcome of a lead hunt in the words of the lead page.
- **Beyond the authorization.** The reason of an investigation beyond the authorization names
  the machine. The investigation page states "Beyond the authorization" with the reason. The
  attack graph keeps the stage color of a pair and marks the count of investigations beyond the
  authorization. The filter "Waits on you" counts a campaign with such an investigation.
- **Authorization records.** The card of a campaign record states its machines. An earlier
  record states its expiry and its marks. Revoke on an expired record states what it ends.
- **The campaign timeline.** The timeline puts a stage at the inferred time, with a second mark
  at the first proof of that stage.
- **Analytic approval.** The Approve control states the observations of the last 24 hours
  against the daily limit. The analyst can set a higher limit at the approval. The hits view
  states "Paused by soc-ai" and the reason next to the shadow badge.
- **Blind analytics.** The Status and Analytics tab legends define "blind" and "failed". Setup
  health warns when a live analytic was blind on its last sweep.
- **Grid errors.** A catalog hunt that the grid refused states a sentence in place of the raw
  error text.

### Administration actions on another machine

- **The cause.** The record rule held two sentences that conflict. One sentence said that the
  same operation on an earlier day clears a detection. A second sentence said that a benign
  explanation needs a record of authorization. On a weekly software push with a service
  creation, the same events gave a true positive in 2 of 5 investigations and a false positive
  in 3 of 5.
- **The rule.** History clears machine routine only: a backup, an updater, a resolver lookup,
  replication between two domain controllers. History does not clear an administration action
  on another machine: remote execution, service creation, a software push to an administrative
  share, a scan. Such an action with no authorization record is a true positive. The summary
  states that the action recurs and that no authorization is on record.
- **The host history gate.** The gate changes a true positive to `needs_more_info` when the
  host has an alert history and the report cites no fetched record. The gate changed each
  true positive on a remote WMI call, because the report cited the record of the call by the
  path in the prefetch. The gate now leaves a true positive when the report cites a DCE-RPC
  record of the alert flow that executes code or creates a service on the other host.
- **A rejected exemption.** A wider exemption for each cited prefetch record was measured on 60
  days of real investigations. The wider exemption changed 8 of 28 gate results, each one an
  escalation on a server name alone. The narrow exemption changes 0 of the 28.
- **The scenario.** `b5-sanctioned-wmi-inventory` is now `h8-wmi-inventory-no-authorization`,
  with the same events and the expected verdict `true_positive`. The benign class holds 5
  scenarios and the attack class 20.
- **The measurement.** One evaluation of 125 investigations, 25 scenarios with 5 repeats, on a
  tree with this change and the target change below. The weekly software push: 5 of 5 true
  positive, 2 of 5 before. The WMI inventory: 5 of 5 true positive. The 5 benign scenarios: 24
  of 25 false positive.

### The target of an internal alert

- **The cause.** Each pivot of the prefetch read the alert flow or the time before the alert.
  No pivot read what the target of a call did after the call. On a remote WMI call that makes
  the target fetch a script from a new external address 2 seconds later, 1 of 5 investigations
  gave a true positive.
- **The pivot.** When both ends of an alert are different internal hosts, the prefetch reads
  the records from the target to external addresses after the alert. The field
  `target_follow_on` of the context holds one entry for each address, with the count of earlier
  days in a 30-day look-back. The field also holds the records to each address with no earlier
  day. The list holds at most 10 addresses, and `destinations_total` states the count.
- **The prompt.** A first-seen external destination that the target contacts right after a
  remote execution call is a record of the effect of that call. An empty list is not a
  disconfirming record.
- **The measurement.** The same evaluation of 125 investigations. The remote WMI call: 5 of 5
  true positive, 1 of 5 before, and each of the 5 reports names the fetch. Strict recall over
  the attack scenarios: 0.940, 0.863 before. Input tokens for each investigation: 0.96 times
  the earlier count.
- **Known limits.** The prefetch does no reputation lookup on the new address. An investigation
  that starts less than 300 seconds after the alert reads a part of the window. The evidence
  gate does not count a citation of a `destinations` entry.

### Evaluation scenarios

- **The cause.** 21 of the 25 alert scenarios held verdict evidence in a `synth.*` field or in
  a summary record. No sensor writes either one, so the evaluation measured a grid that
  Security Onion does not provide. On one scenario the verdict followed the made-up field: 11
  of 11 investigations that read the field were correct, and 0 of 9 that did not.
- **Raw records.** Each scenario now holds the evidence as the raw records of a real grid, and
  a test fails when a scenario holds a made-up field. A benign scenario holds the history: 30
  earlier nights of a backup, 7 earlier days of an hourly inventory, 21 earlier days of
  replication between two domain controllers. An attack scenario holds the raw rows that the
  summary stood for: 31 beacon sessions, about 600 DNS names of a tunnel, 14 RC4 service
  tickets in 90 seconds.
- **Authorized activity.** Two scenarios with sanctioned work in the story and no authorization
  record on the grid now expect `true_positive`: `m7-vuln-scan-no-authorization` and
  `h7-rmm-push-no-authorization`. Activity with the shape of an attack stays a true positive
  until the analyst records the authorization. The two scenarios were `b2` and `b3` of the
  benign class.
- **`repeat`.** An event of a scenario can plant 2 to 1,000 copies, a fixed number of seconds
  apart, with fields that vary by copy. `soc_ai/eval/synth_scenarios/README.md` states the form.
- **Product gaps.** The raw records show what the investigation loop cannot read from a real
  grid: the timing of a pair, a count for each time bucket, distinct DNS names, and the
  Kerberos and SMB fields in the Zeek pivot. The README of the scenarios lists each gap.

### The case search

- **The cause.** Security Onion 3 stores the priority of a case as an integer, and the case
  index holds four more document types: artifact, related event, comment and history. The case
  search refused each case with an integer priority. The case search returned each other
  document as a case with an empty title and the status "unknown".
- **The measurement.** On a grid with real cases, 200 results held 0 readable cases, 46
  unreadable entries and 154 empty entries. After the correction, 200 of 200 results are
  readable cases.
- **The correction.** The case search asks for case documents only, and reads a number in a
  text field as text. The status filter reads the nested status field of Security Onion 3,
  which the filter did not match before.
- **The scope.** The correction applies to the `query_cases` tool of the model and to the
  `cases` tool of the MCP server.

### Rejected queries

- **The cause.** Elasticsearch answers a query that is wrong for the type of a field with failed
  shards, and the other shards answer. soc-ai called this "the grid did not answer". The model
  then could not correct the query, and a hunt stated that the hunt could not read evidence that
  the grid holds.
- **The model.** A tool result of such a query holds the reason `query_rejected`, the reason text
  of Elasticsearch and a hint with the correct form. A hunt does not count a rejected query as a
  grid failure, and a rejected query keeps no lead open.
- **The analyst.** An analyst query that the grid rejects answers 400 `query_rejected`. The
  answer states the correct form first, then the reason text of Elasticsearch. The Alerts page
  shows the answer under "The grid rejected the filter" and stops the poll.
- **Two rewrites.** The OQL tool writes an IP wildcard of whole octets as a CIDR, and a time with
  a space as ISO 8601 in UTC. The OQL tool reads the field types of the grid first, and the tool
  result states each rewrite.
- **The sort.** The `unmapped_type` of a `sortby` field comes from the field types of the grid.
  An index that does not map the field does not fail the search.
- **Partial results.** With `es_fail_on_partial_results=false`, a rejected query returns no hits.

### The end of a campaign

- **The rule.** A campaign ends one horizon after the last activity of the campaign. The last
  activity is the later of the last investigation event and the last alert of a confirmed rule
  between the machines of the campaign. An alert of a rule that soc-ai did not confirm does not
  count.
- **The end check.** An ended campaign gets one more grid read of the horizon after the last
  activity. An alert in that horizon opens the campaign again.
- **New investigations.** A new attack of an actor joins the campaign that later alerts of that
  actor keep open.
- **The chips.** The hover text of the chips "Open" and "Ended" states the activity of the last
  horizon. The chip "Closed" of a campaign that ended states that new activity starts a new
  campaign.
- **Two authorizations.** With an authorization on the campaign, the line of a stored record with
  a rule list names that record as the earlier authorization. Two records with one name read as
  two statements of one authorization.
- **Migration 0076.** Two columns of `campaigns` hold the last alert time and the end of the grid
  read. The migration fills the two columns from the stored grid read.

### The clock of the top bar

- **UTC.** The top bar states the time now in UTC, for example "14:32 UTC". The tooltip of the
  clock states the full date and time.
- **A second clock.** The analyst can add a second clock for the zone of the browser or for
  another IANA zone. The second clock states the weekday when the date of that zone is not the
  UTC date. The browser keeps the choice, and a second tab follows a change.
- **One local time.** A zone from "Another zone" is the local time of each time tooltip.
- **Width.** At 1100 px the top bar holds both clocks with no cut text. With no room, the Ask
  button reads "Ask soc-ai". A long health label takes the room of the second clock.

### The doctor

- **Index pattern coverage.** The row counts the datasets a second time when the first count passes
  the probe budget of 5 s. On production the first count of one dataset took 7.3 s and the second
  took 0.03 s, and the row warned on a grid that answered. After two slow counts, the row states
  the two attempts and that the coverage of the pattern is unknown. The hint names the row
  "elasticsearch" as the row that states if the grid answers.
- **A claim that the check did not measure.** The earlier warning said "The grid answered the
  reachability rows of this run. This is grid latency. The connection to the grid works." The
  check runs beside the reachability rows and reads none of those rows. The text is gone.

### Rule decisions

- **Open false positives.** soc-ai gives a false positive verdict and a guard holds the automatic
  acknowledge. The alert stays open and no list holds the alert. Before this change the analyst
  opened each investigation and pressed Acknowledge once for each.
- **One row for each rule.** Needs you lists each rule with open false positives after the
  investigations. The row states the count, the two groups, the machines, the span of the events
  and why soc-ai held the acknowledge. The count, the sidebar, the Dashboard tile and the bell add
  the rules.
- **Two groups.** The group "checked evidence" passed the evidence guards, and the hold is the
  class of the rule or a failed acknowledge. The group "weak evidence" has a confidence under the
  limit, no record read, no citation, an Oracle dissent or an earlier true positive. An
  investigation can come from a time when automatic acknowledge was off. Such an investigation has
  checked evidence only when the confidence reaches the limit and the investigation read a record.
- **The page of a rule.** The page shows the events of the rule for each UTC day, the machines,
  the hold reasons and sample investigations with the sentence of soc-ai. A rule that also holds a
  true positive states that at the top.
- **One decision.** The analyst acknowledges the false positives with checked evidence of a rule
  at once. A check box adds those with weak evidence. In the background, soc-ai acknowledges the
  alert and the inherited cluster of each investigation. Each investigation gets a receipt. The
  decision never acknowledges an alert with a true positive verdict, a needs more information
  verdict or an analyst verdict.
- **A standing decision.** The analyst can let soc-ai acknowledge each later false positive of the
  rule for 30 days. The setting `rule_decision_days` holds the term. The decision lifts the hold
  for a high stakes rule class and no other guard. The decision ends after the term, when the
  analyst ends the decision, and at once when the rule gets a true positive verdict. soc-ai
  refuses a standing decision for a rule that holds a true positive, and while automatic
  acknowledge is off.
- **The state of the grid.** A background step reads if each alert is open, acknowledged or gone.
  An alert that Security Onion acknowledged is in no count. When the grid does not answer, the
  page states the time of the last read.
- **What a press writes.** Each button states the count before the press: the alerts of the
  investigations, the alerts that inherit the verdict of those investigations and the alerts that
  stay open. The count of the open alerts of the rule states the window of 30 days. When the grid
  does not answer, the text says that the count is unknown.
- **The machines of a true positive.** The main choice leaves out each false positive between the
  two machines of a true positive of the rule. A check box adds those false positives. The chart
  marks the day of each true positive, and the machine list marks the machines of each true
  positive.
- **A rule that soc-ai acknowledges by itself.** When soc-ai acknowledges the new false positives
  of a rule with no rule decision, the page states the date. The page also states that the open
  false positives are from before that date. soc-ai offers no standing decision for such a rule.
- **The investigation page.** The card of a held acknowledge states the open false positives of
  the rule and links the decision. The page names "Decide on the rule" as the next step. After a
  rule decision the card states the receipt.
- **The chart "How this flows"** names the rules in the Needs you box of the chart.
- **The term of a standing decision.** The button and the text of a standing decision state the
  term of the setting `rule_decision_days`. Before this change the console stated 30 days for
  each term. An ended decision reads "The term of the decision ended."
- **Migration 0075** adds the tables `rule_decisions` and `rule_alert_states`.

### A campaign that opens again

- **The earlier decision stays on record.** Each change that opens a campaign again holds the
  decision that the change ended: the decision, the reason, the note, the analyst, the time and
  what the decision covered. The rebuild, "Open again" and a revoked authorization write such a
  change.
- **What is new since the decision.** A campaign that opens again states the earlier decision and
  the investigations with an event after that decision: the count for each verdict, the machines,
  the span of the events, how many an authorization holds and whether the stage rose. One function
  gives these facts to each surface.
- **Where the new facts show.** The Needs you row states the reason and the new facts, with the
  machines of the new activity first. The campaign page states the new facts in the banner. The
  Confirmed threats row and the bell state the count.
- **The new investigations.** "Show the new investigations" on the campaign page opens only the
  new investigations. Each one carries the chip "New". The timeline marks the span after the
  earlier decision.
- **The words of a hunt answer.** A hunt that found nothing new on a campaign or a lead reads "It
  found no activity that the campaign does not hold." Before this change the line read "found no
  new event" beside a campaign that opened again on the same day.
- **The span of a campaign.** A campaign that is not ended reads the grid to now. The span of the
  campaign ends at the later of the last investigation event and the last alert event of the
  confirmed rules. Before this change the read ended 30 minutes after the last investigation
  event. A later alert takes the verdict of an earlier investigation, so the campaign did not show
  the later alert.
- **Later alert events.** The banner, the Needs you row and the hunt answer line state the alert
  events after the newest investigation event: the count, the rules and the last time.
- **A close covers what the page states.** A close acknowledges the alerts up to the grid read
  that the page states, and the decision records that time.
- **A closed campaign opens again when the activity continues.** The refresh loop reads the grid
  for a closed campaign that is not ended. After the close, an open alert of a confirmed rule
  between the machines of the campaign opens the campaign again. An alert of another rule and an
  acknowledged alert open nothing. An authorized campaign and a campaign with a case do not
  change.
- **Outside the authorization.** The banner and the Needs you row name the new true positives
  that no authorization holds, with the rules of those true positives. The banner and the row
  state each authorization in force and when that authorization ends. The banner links the hunt
  that the reopen started, with the outcome of the hunt.
- **True positives that an earlier close covered.** A true positive of a campaign that soc-ai
  opened again does not wait when the event of the true positive is before the earlier decision.
  The tile, the panel, the true positives view and the host page state those apart. After
  "Open again" by the analyst each true positive of the campaign waits.
- **The split of the new investigations.** The Confirmed threats row and the bell state the count
  for each verdict and what an authorization holds.
- **One count for each fact.** The authorization line counts the investigations that the campaign
  holds. The header and the Alerts fold name the confirmed rules and the other rules apart.
- **The lead of a campaign that opened again** states the reopen and stays closed.
- **The link column** of the campaign investigations states each link in words. The ids are
  behind the links.
- **One alert count.** The refresh loop reads the grid after a rebuild changes a campaign. The
  Dashboard, Needs you, the campaigns list and the campaign page state the same count. When the
  grid does not answer, each surface states the time of the grid read.

### Times and the top bar

- **One time form.** Each page states an absolute time in UTC with the label. The tooltip states
  the local time with the zone. A relative time keeps the relative form, and the tooltip of a
  relative time states both times. One component gives each form. The host page and the hunt page
  state a stored time in the same form, and a new shadow hit names the zone of the hour in the
  hit.
- **Needs more info.** A "Needs more info" row of Needs you states the first open question of the
  investigation.
- **Two severities.** The verdict card names the alert severity that Security Onion records. A
  citation names the severity of the rule metadata. Each tooltip states the source of the
  severity.
- **Finding titles.** A new hunt finding title joins the title and the machine with a colon.
- **The top bar.** The search field gives way to the breadcrumb. The id of a page stays whole at
  1100 px.
- **Tool text.** The notes, hints and errors of the tools hold no dash. A hunt step shows this
  text.

### One decision, every surface

- **One rule for a true positive that waits.** Each true positive whose verdict stands is in one
  part: decided, authorized, handled or waits. The Dashboard tile, the Confirmed threats panel, the
  host page, the true positives view and Needs you read one function. Before this change the tile
  and Needs you used two rules, and the two rules gave 16 and 13 on one deployment.
- **Handled by the analyst.** A true positive waits no more after the analyst decides on the true
  positive: a resolution with no open action, each action applied or dismissed, or an acknowledge
  or an escalate from the card "No automatic action". That card now records the acknowledge and
  the escalate on the investigation.
- **A true positive with no action.** Needs you lists a true positive that holds no action that
  the console can execute. The row reads "Acknowledge or escalate". Before this change no list
  asked the analyst about such an investigation.
- **A decided campaign asks for nothing.** The card of an investigation of a campaign with a
  decision in force states the decision and the date of the decision: "No action waits." The card
  shows no next step that asks for an escalate.
- **One state for a campaign.** Each campaign surface shows one state chip: Open, Ended, Closed,
  Authorized or Case. The chip states the decision when one is in force, else the activity. The
  header, the campaigns list, a Confirmed threats row, the campaign chip of a row, the strip on an
  investigation page and the host page use that chip. No surface reads "Open" beside "Closed".
- **Confirmed threats that wait.** A campaign with a decision in force leaves the red list of the
  Confirmed threats panel. One line under the list counts the decided campaigns and opens those
  campaigns. The campaigns list has a Decided filter. A campaign with an investigation beyond the
  authorization of the campaign stays in the list.
- **One count.** One rule gives the true positives that wait: the verdict stands, no campaign with
  a decision in force holds the investigation, and no authorization mark holds the investigation.
  The Dashboard tile, the panel and the list that the tile opens use the rule. The tile counts the
  machines of those investigations, and the link of the tile opens exactly the counted rows. The
  true positives view states each part: those that wait, those in a decided campaign and those
  that are superseded.
- **The host page.** The host page states the true positives that wait in the danger color. The
  host page states those in a decided campaign in neutral text, with a link to the campaign.
- **A lead joins a campaign through the investigations of the lead.** An observation of a
  promoted hunt finding counts when the finding investigation of that finding is in the campaign.
  A lead joins a campaign when each observation that counts maps to an investigation of that
  campaign. Before this change only an alert observation counted, so a lead of one test stayed open
  after the campaign closed.
- **Hunt answers.** A hunt that ends complete records one answer for each campaign and each open
  lead that the hunt read: no new event, the known activity again, or new activity with the
  finding. The answer comes from stored facts. A partial hunt, a degraded hunt and an evaluation
  hunt record none. Migration 0074 adds the table `hunt_answers`. A start step fills the answers of
  the hunts of the last 30 days.
- **Where an answer shows.** The campaign page states the newest answer under the bottom line,
  marks that answer on the timeline, and lists the hunts that read the campaign. The lead page
  states the newest answer and lists the other hunts that read the lead.
- **The lead page.** A lead names the campaign that holds the lead, and the state of that
  campaign. The lead page states how many observations of the lead are authorized activity. A lead
  that closed with the campaign says so.
- **A clean lead hunt.** A clean lead hunt closes the lead. Each other hunt records an answer and
  closes no lead. The chart "How this flows" states that rule.
- **The stage ladder.** An action on a target needs access to that target, and so does a target
  that acts. When such a stage has earlier proof, the Access step states that time with the word
  "by" and names the stage. Before this change a ladder could read Access after Action on the
  target. The campaign block of a hunt and the text of a case use the same rule.

### Facts on a page

- **The outcome of a hunt.** A hunt that explains what the hunt saw and finds no threat reads "No
  threat found". "No answer" is only for a hunt that reached no conclusion.
- **A stopped hunt.** The Hunts list, the hunt page, the lead page and the campaign page state a
  stopped hunt in one form: "Stopped with an error after N steps".
- **A lead that closed with the campaign** states the close date of the lead. The pill of a closed
  lead names the lead hunt: "The lead hunt confirmed no threat."
- **A finding investigation with no source** lists the hosts of the finding in the list row, with
  no arrow.
- **The campaign timeline.** The mark of a stage states the earlier "by" time of the ladder. The
  Changes lane draws every change: a filled mark for a change that can start a hunt, and a hollow
  mark for each other change.
- **The policy of leads** sits behind one closed disclosure, "How leads work", on the Hunts page,
  the host page and the lead page. The facts of the page come first.
- **Stated windows.** The header of the Hunt Console states the window. The Hosts column reads
  "Findings · 7d". The Decided link states that the link opens every decided campaign.
- **Times and tool names in prose.** Evidence chips and hunt step times read in UTC. A tool name
  in prose shows plain words, with the name in the tooltip.
- **The flow chart** states the order of Needs you: the most important first.
- **Small corrections.** The top bar keeps the id of a page on one line at 1100 px. The
  notifications use one term, "daily hit limit". The entity page of an external address makes no
  request that fails.
- **The machines of a finding investigation.** A finding investigation takes the source and the
  target from the hosts of the finding. An anchor record between other machines gives no pair.
  Before this change one investigation of a finding on a web server showed two other machines and
  the words "lateral movement". The page and the list row apply the rule to stored rows.
- **A name outside the hosts of a finding.** A finding whose text names a known machine that is no
  host of the finding states a note. soc-ai does not rewrite the text of the model. The campaign
  page and the finding investigation page show the note for stored findings.
- **Impact beside a title.** A row states why the impact guard lowered "succeeded": the report
  cites no record that proves success.
- **One investigation for one alert row.** The verdict, the sentence, the hosts and "Open report"
  of an alert row come from the investigation that gave the verdict on the row. A later
  investigation that disagrees adds one line with a link.
- **One time form.** The investigation page states each time in UTC, in the form of the event
  timeline.
- **Alert counts.** The Alert events tile links to the Alerts page with the same filter. The tile
  and the header of the Alerts page state whether each count holds acknowledged alerts.
- **The host page window.** Each count on the host page obeys the 24h or 7d toggle. The Services
  card sits apart. The card states that the services are a fact of the machine.
- **Event time in lists.** The investigation lists of the host page and the entity page, and the
  observation rows of the lead page, show the time of the event.
- **The hunt page.** The "Hosts named" count and the map read one list. The pictures come before
  the narrative.
- **The top bar.** The console reads the health route once more before the console shows
  "soc-ai API unreachable". The console names the reason.
- **Words.** The console says "Failed" for a failed investigation and "Hunt again" for a new hunt.
  A chip that cites a tool shows plain words, with the tool name in the tooltip. A lead hunt that
  stopped after one or more steps states the stop and the step count. A lead card and a lead page
  state one outcome for one hunt.

### Words

- **The network.** The console, the Config help, the doctor, the command line, the logs, the demo
  and the docs say "the network" for all machines. A machine or an address is internal or external.
  The tier 3 model is the network model.
- **Investigation.** The console, the bell and the action hints say "investigation" where they
  said "run". `soc-ai campaigns rebuild` counts campaigns and investigations.
- **The gates.** `tests/test_prose_style.py` and `frontend/src/retiredWords.test.ts` hold both rules.

### How this flows

- **Leads, hunts and the case on the chart.** The chart states that a lead of a campaign waits on
  the campaign, that a change of a campaign starts at most one hunt in 24 hours, that a hunt reads
  the open campaigns, and that a campaign has three decisions: a case, an authorization or a close.
- **The chart.** The chart "How this flows" draws the system as it is: the sweep path and the alert
  path end in an investigation and a verdict, a confirmed attack starts or joins a campaign, and the
  analyst decides in Needs you. It draws the campaign, the decision on a campaign and the one Needs
  you number. Each box states what the code does. The control "Agree" is gone: it did not exist.
- **The definitions.** The lines under the chart define each box, from the analytic to Needs you.
  The Hunts page and the guides use the same definitions.

### The time of an investigation

- **The event time.** The Investigations list dates each investigation by the time of its event. A
  second line states the time of the investigation when it is more than one hour later. The window
  and the order of the list read the time of the event.
- **Counts of a window.** The True positives tile and the Confirmed threats panel count the events
  of the window. A verdict of today on an old event is no threat of the last 24 hours.
- **A new verdict on an old event.** Needs you and the campaign changes have no window, so the
  verdict still reaches the analyst. A bell row for a verdict on an event older than 24 hours states
  the date of the event.
- **The work of soc-ai.** The Failed view and the pipeline error tile read the time of the
  investigation.
- **Migration 0072.** `investigations.event_at` holds the event time, with an index. The migration
  fills it for every stored investigation.

### Campaigns

- **The campaign.** A campaign is one activity: a set of investigations that proven links join. An
  engine builds the campaigns from the stored investigations. Code decides which investigations
  belong, and the model reads no campaign.
- **The links.** An investigation joins by one of five links: Session, Actor, Artifact, Documents
  and Target as source. Each investigation of a campaign stores its link and the evidence. An
  investigation that links to two campaigns merges them, and the older campaign keeps its id.
- **The stage of a finding.** An investigation that judges a hunt finding can state the report
  field `stage`: `reconnaissance`, `attempt`, `access`, `action` or `movement`. A stage above
  `attempt` stands only with the impact `succeeded`. An alert investigation stores no stage.
- **The routes.** `GET /api/v1/campaigns` lists the active campaigns. `GET /api/v1/campaigns/{id}`
  gives one campaign.
- **The page.** The console has a Campaigns list and one page for each campaign. The page opens
  with three graphics: the stage ladder, the attack graph of the machines and the timeline of the
  alerts of each actor. A click on a graphic shows its investigations in the Members table. Five
  closed folds under the graphics hold the investigations, the parties, the related investigations
  and documents, the verdicts that differ and the detection record. The page offers no decision in
  this release.
- **The events.** The campaign page counts events of the grid, because one investigation can stand
  for many alerts. The detail route reads the alert events between each pair of machines, by rule.
  Each arrow of the attack graph states its alert count. Each reached stage states what happened
  and the record that proves it. When the grid read fails, the page counts the alerts that the
  investigations hold.
- **The commands.** `soc-ai campaigns rebuild` builds the campaigns from the stored investigations,
  and `--dry-run` writes nothing. `soc-ai campaigns list` prints them.
- **Migration 0068.** Four new tables hold the campaigns, their investigations, their parties and
  the facts of each investigation. No existing value changes.
- **Migration 0069.** Three nullable columns of `campaigns` hold the events of the last grid read,
  the time of the read and the basis of the read. No existing value changes.
- **The campaign on each page.** soc-ai builds the campaigns in the background after a verdict, an
  override, a chat verdict or a dismissed action, and it checks the store every 5 minutes. A row of
  Investigations, a group of Alerts and a hunt finding link to their campaign. The page of an
  investigation in a campaign starts with its campaign. The host page lists the campaigns of the
  machine and the role of the machine. The sidebar has a Campaigns item after Dashboard.
- **The stage meter.** Each campaign shows a meter of five segments. The meter shows the stage that
  the campaign reached.
- **Confirmed threats.** The panel lists the campaigns of its window first. Each campaign states
  its alerts, the investigations that wait on a decision and the investigations that an
  authorization holds. A true positive in no campaign stays a row under "Not in a campaign". The
  panel and the authorization cards say "investigation".
- **A Re-run.** An investigation stays in its campaign while its Re-run is in progress.
- **The decision on a campaign.** The campaign is the unit of work of the analyst. The campaign
  page states its decision under the title. An analyst closes a campaign with one of three reasons:
  "Handled outside soc-ai", "Accepted risk" or "Test that is over". A note is optional. A close
  writes its audit record first. When soc-ai cannot write the record, the close changes nothing.
- **What a close covers.** A close covers what has happened. A later event, a higher stage or a new
  machine opens the campaign again and adds one row to the bell. A close changes no verdict. An
  analyst can open a closed campaign again.
- **The alerts of a closed campaign.** The close dialog states how many alerts of the campaign it
  acknowledges in Security Onion. A failed acknowledgement does not open the campaign again.
- **The changes of a campaign.** The timeline marks each decision and each reopen. A fold lists
  each change: the campaign formed, reached a higher stage, gained a machine, got a decision or
  opened again.
- **The bell.** The bell shows one row for each new campaign, higher stage, new machine and reopen,
  in the color of the stage. A true positive in a campaign raises no row of its own.
- **Migration 0070.** Eight nullable columns of `campaigns` hold the decision, and the new table
  `campaign_changes` holds the changes. No existing value changes.
- **The authorization on a campaign.** An admin records authorized activity on a campaign. The
  record lists the machines of the campaign with their role, a label and an expiry of at most 30
  days. It holds no rule list. The dialog shows the machines and the counts before the press.
- **Inside the authorization.** An investigation of an alert or of a hunt finding is inside when
  its source is a listed actor, its target is a listed target and its event is in the period. The
  answer of a listed target to a listed actor is inside too. An inside investigation requests no
  case, raises no bell row and no webhook, and forms no lead. Its verdict stays.
- **Beyond the authorization.** Each other investigation on a listed machine stays loud: an
  unlisted source, a listed target that acts against any other machine, an unlisted target, an event after the
  expiry, an address that moved to another machine, and a report that names a third machine. The
  campaign page states "Activity beyond the authorization" in the danger tone and lists each
  investigation with its reason. The attack graph marks each listed machine with a shield.
- **Revoke and expiry.** A revoke needs a reason. It ends each mark and returns the campaign to
  Needs you as one item. After the expiry the decision covers the past, and a later event is loud.
- **Exclude and Include.** An analyst can exclude an investigation from a campaign, include one
  that the page lists under "Related, not proven", and undo either. Each needs a reason.
- **An earlier authorization.** An authorization with a rule list works as before. No migration
  changes it.
- **Migration 0071.** `authorized_activity` gains the campaign and its listed machines, and the new
  table `campaign_run_overrides` holds each exclusion and inclusion. No existing value changes.
- **Stage words.** The bell, Needs you and the bottom line name each stage in the same words:
  Reconnaissance, Attempt, Access, Action on the target, Movement beyond the target.
- **Link labels.** The Investigations fold of a campaign names each link in analyst words, for
  example "Same attacking machine" and "The target then acted". The guide maps each label to its
  engine name.
- **A decision that the store does not save.** When the store fails after the audit record of a
  close, an authorization, a revoke, an exclusion or an inclusion, soc-ai writes a second audit
  record for the failure and answers 503.
- **The remaining alerts.** A closed campaign offers "Acknowledge the remaining alerts" when its
  acknowledgement did not finish. `POST /api/v1/campaigns/{id}/acknowledge` does it.
- **Sigma alerts.** A campaign counts the Sigma alerts between its machines. Security Onion nests
  the addresses of a Sigma alert under `event_data`.
- **The audit verifier.** `soc-ai audit verify` holds one page of records at a time. Before, a
  worker could hold a second page for a moment.
- **One case for a campaign.** "Open one case" opens one Security Onion case for the campaign: the
  bottom line, the stages, the machines and a link to the campaign page, with at most 25 alerts of
  the campaign. The dialog shows the case before the press. soc-ai records the intent before the
  first call. A press with no readable answer waits on "Try again", and a refusal states its reason.
  A second press opens no second case.
- **The alert read of a case.** The read of the alerts for a case names the period of their events,
  so the grid opens the indices of those days only. A read with no period passed the grid timeout
  on a first call after a quiet hour.
- **Comments on the case.** A higher stage and a new machine of a campaign with a case each add one
  comment to the case. A new investigation adds none.
- **The Escalate of one investigation.** The Escalate of an investigation that a campaign holds is
  blocked. The card reads "Open the case on the campaign." and links to the campaign.
- **The leads of a campaign.** A lead whose observations are all alerts of one campaign waits on
  that campaign. It is no Needs you item and no bell row, and it never reads "hunt queued". A lead
  with any other observation keeps normal handling, and the campaign page lists it under "Related,
  not proven". A close or an authorization of a campaign dismisses the leads of the campaign.
- **One hunt for one campaign in 24 hours.** The first hunt of a campaign is the hunt of its first
  lead. After that, a higher stage, a new machine, a reopen by new activity or activity beyond an
  authorization starts one campaign hunt. The limit holds after a restart. The objective of a
  campaign hunt holds stored facts only.
- **A hunt reads the campaigns.** A hunt reads one block for each open campaign: the machines, the
  stages, the period and the decision of the analyst. It reports a finding on those machines only
  for a later stage, a new machine or a later event. A hunt finding states its stage. An evaluation
  hunt reads no block.
- **A finding that a campaign holds.** A finding that restates a campaign gets no investigation of
  its own. Every machine that it names is in the campaign, it cites records, no record is later
  than the last event, and its stage is not above the reached stage. The hunt page links the
  campaign. Such a finding is in no threat count and sends no notice.
- **The fold "Leads and hunts".** The campaign page shows each hunt of the campaign on the time
  axis beside the changes that can start a hunt, then its leads and its hunts. The Hunts list has
  the type "Campaign".
- **Migration 0073.** `leads.campaign_id` and `hunts.campaign_id`, nullable with an index. No
  existing value changes.
- **The anchor of a finding.** An investigation of a hunt finding that cites no document anchors
  on a record between the hosts that the finding names. A record of a dataset that the finding
  cites wins. Before, the anchor was the first record of the hunt, also when another finding cited it.
- **The Named machines link.** A finding can cite summary queries and no single record. Its
  investigation then states the target and no source. Such an investigation joins a campaign when
  its finding names one other machine and the campaign holds an attack of that machine on that
  target. It starts no campaign and adds no machine.
- **The limit.** A true positive with an external source forms no campaign. The grid read covers
  the 20 pairs of machines with the most investigations.

### Rule prior

- **A known external address.** The rule prior covers an alert with one internal and one external
  address when two or more false positives of the rule on the same internal machine had a matching
  external address: the same address, the same /24 or /64 network, or the same name. An alert with
  a new external address, or with two external addresses, gets the model. The mode stays `shadow`.
- **A machine of an open campaign.** The rule prior does not cover an alert on a machine of an open
  campaign. A campaign that an analyst closed holds no machine.
- **The record.** The Detection tuning panel splits the record of the rule prior into alerts with
  two internal addresses and alerts with a known external address.

### Confirmed threats

- **A headline about the claim.** A finding run that opens with "The claim is correct" states
  nothing that happened. The row then states the finding title. The prompt of a finding run asks
  for a first sentence that states what happened on the hosts.
- **The headline of a row.** The field `headline` states what happened in the sentence of the
  newest run. The row states the hosts and the impact in their own fields. The headline drops the
  tag "[Oracle adjudicated]" of an older Oracle run. A sentence that names a raw verdict key or the
  local verdict gives way to the rule name of the run, or the finding title of a finding run.
- **The route.** `GET /api/v1/threats` lists the true positive verdicts that stand in a window: the
  latest run of each alert and of each hunt finding. A replaced run, a backtest replay, a
  synthetic run and a pipeline error do not count. The route takes `since`, `until` and `host`.
  The default window is the last 24 hours.
- **The affected host.** The route merges the runs by the affected machine. The destination is the
  affected machine when it is internal. The source is the affected machine when the destination is
  external and the source is internal. The setting `internal_cidrs` decides what is internal. Two
  addresses and a host name of one machine are one machine, by the Hosts data.
- **The row.** Each row gives `target`, `direction`, `headline`, `impact`, `runs`, `alertRuns`,
  `findingRuns`, `sources`, `sourcesMore`, `rules`, `rulesMore`, `firstSeen`, `lastSeen`,
  `waitingActions`, `newestInvestigationId` and `investigationsHref`. `direction` is `inbound` or
  `outbound`. The inbound runs and the outbound runs of one machine are two rows. The rows are in
  the order of impact, then waiting actions, then time. The response holds at most 50 rows.
- **Authorized activity.** A group whose every run matched an authorization that holds is in
  `authorized`. The list has one entry for each authorization, machine and direction. Each entry
  gives `direction`. A group with one unmarked run stays a row, and only its unmarked runs count
  as waiting. `total` counts every true positive run of the window.
- **The panel.** The Dashboard and the Hunt Console open with a Confirmed threats panel. Each row
  states the host with its name and role, an impact chip, the headline, the other ends, the run
  count, the newest event and one link. An inbound row states "From" its sources. An outbound row
  states "To" its external addresses. The link opens the waiting actions or the investigations. A
  group inside authorized activity gets one quiet line under the rows. A failed read states that
  it is not an all-clear. The empty line states the window.
- **One count.** The True positives tile reads the `total` of the panel. The outcomes card states
  that it counts alert groups.
- **Authorized runs in a row.** A row that holds runs inside an authorization states it in one
  quiet line under the row, for example "9 of 22 runs are authorized activity: php2shell testing."
  The label links to the runs. Each row gives `authorizedRuns` and `authorizations`, at most 3.
  Each authorization gives `id`, `label`, `state`, `expiresAt`, `runs` and `runsHref`.
- **The host page.** The host page shows the threats of its host in a strip under the header. The
  strip counts runs: "This host has 46 true positive runs in the last 30 days." The list of
  investigations on the host shows the worst verdict first.

### Impact and the first line

- **Impact.** A report has the field `impact`: `none`, `attempted`, `succeeded` or `unknown`. Only
  a true positive states an impact.
- **The impact guard.** The impact stays `succeeded` only when the report cites, by id, a fetched
  record with content of the event for a host of the alert. With no such record the impact reads
  `attempted`. The verdict and the text of the model do not change. The guard also runs on an
  Oracle report. The investigation detail gives `impactChange` with `gate`, `fromImpact`,
  `toImpact`, `reason` and `missing`.
- **The first line.** The server builds the first line of each run: the verdict, the impact and
  the two hosts. Each end reads "name (role) address" when the Hosts data has a name or a role, and
  the address alone when it has neither. The model never writes the line. A run of an older
  release gets its line at read time, and its impact reads "not stated".
- **API.** `GET /api/v1/investigations` gives `impact` and `firstLine` on each row. The detail
  gives them too. The list takes the filter `impact`, a comma-separated list. `sort=verdict` puts
  the worst verdict first, and the worst impact first inside the true positives.
- **The list.** An Investigations row prints the headline of the run as one quiet line under the
  name: the sentence of the Alerts row and of the investigation page. The whole sentence shows and
  wraps. A row with no headline prints no line. A row that states the impact `succeeded`,
  `attempted` or `none` shows the impact chip beside the verdict chip. An unknown impact shows no
  chip. `GET /api/v1/investigations` gives `headline` on each row, scrubbed.

### Investigation page

- **The headline.** The headline is one sentence: the stored headline when it is one sentence,
  else the first sentence of the summary. The body is the summary without a leading copy of the
  headline. The first line shows as one quiet line above the headline when the run states the
  impact `succeeded`, `attempted` or `none`. The verdict chip and the flow badge state the rest
  of the line, so the page hides it otherwise. A sentence does not end at
  e.g., i.e., vs., etc., cf. or approx. A sentence does not end at "No." before a number.
- **Cited fields.** A cited field chip names the field in words with a short value. The chip opens
  the Document drawer at the field. The drawer shows the cited value first and marks the field
  row. A tool citation scrolls to its step in the timeline. A citation that does not resolve stays
  a plain chip, and its tooltip states why. The detail gives `citations[].documentId` and
  `citations[].value`. A tool call step gives `tool`.
- **The value cap.** `citations[].value` holds at most 2,000 characters. `citations[].valueTruncated`
  is true when the server cut the value. The drawer then states "The value is cut at 2,000
  characters." The server scrubs the value before the cut.
- **A failed run.** The failed-run card leads with one sentence for the class of the cause and the
  step the analyst can take. The raw error and the hint are behind "Show the technical detail".
  The detail gives `failure.kind`: `gateway`, `token_limit`, `time_limit`, `grid` or `other`. A
  permanent cause still advises no re-run.
- **Words.** A finding reads "Finding 1" with its title. Tool ids and verdict keys read in words in
  the headline, the body, the finding detail and the note. The note label is "Verdict check". The
  depth chip shows only a depth that is not standard, on the page and on every list.
- **The Oracle card.** The card names the verdict of soc-ai and of the Oracle in words. When the
  Oracle gave no answer, the chip and the card state it. The detail gives the reason in
  `oracle.noAnswer`.
- **Red.** Red marks a true positive verdict and a failed write only. The failed-run card and the
  pipeline error panel are grey with an amber icon. Their Re-run button uses the accent color.
  Every Host context bar has one neutral color. The finding card and the hunt strip of a false
  positive run are neutral.

### The Oracle

- **The analyst summary.** The Oracle answers with an analyst summary and its reasoning. The
  summary of the run is the analyst summary. The detail gives the reasoning in `oracleReasoning`.
  The two fields replace the old summary field in the prompt, so the request does not grow. An
  answer with no analyst summary keeps the text of the earlier release. A stored run keeps its
  text.
- **Escalate.** An Oracle true positive offers one Escalate to case. The title is the rule name.
  The reason is the first sentence of the analyst summary.

### Auto-acknowledge

- **Earlier true positive.** Auto-acknowledge does not acknowledge an alert when an earlier run of
  the alert gave a true positive. The model verdict, the Oracle answer and the final verdict of the
  earlier run each count. An alert that inherits a false positive obeys the same rule. The
  Acknowledge action waits for the analyst. A store that does not answer holds the acknowledge.

### Needs you

- **Groups and times.** The Needs you page shows a heading with a count for each group, and each
  row shows the time of the event. A row states a direction only when the record holds a source
  and a target. A row of a true positive states the escalate before the acknowledge. The command
  palette holds one term for the decisions that wait: "Needs you".
- **A prepared row.** Each row of Needs you states the verdict, the impact, the severity, the
  machines, the reason that the item waits and the action that waits with what the action
  writes. A value that soc-ai does not hold reads as unknown.
- **The order.** The list states the most important decision first: campaigns, true positive
  investigations, leads, other investigations, then alert groups. Inside a group the impact
  decides, then the severity, then the newest event.
- **One list.** The sidebar has a Needs you entry with the count, and the command palette has the
  entry. Each decision line of the Dashboard tile and of the bell opens Needs you with a type
  filter.
- **One rule for an action that waits.** An investigation page states that an action waits only
  when Needs you lists the investigation. An open Acknowledge of a false positive stays a button
  and is no waiting work.
- **One number.** Needs you counts each decision once: the campaigns with no decision, the
  investigations that wait, the leads and the alert groups with no verdict. The top bar, the
  Dashboard tile, the bell and the Needs you page state the same number.
- **One list.** The new Needs you page lists every decision that waits, the campaigns first, each
  with its age. `GET /api/v1/needs-you/items` gives the list.
- **A campaign is one item.** An investigation that a campaign holds is no item of its own. Its
  action card names the campaign. The action stays usable.
- **No time limit.** A verdict that needs more info and a waiting action stay in Needs you until a
  person decides. Before, they left the count after 30 days.
- **A clear of old items.** `soc-ai needs-you list` prints each investigation that waits.
  `soc-ai needs-you clear --before DATE --reason TEXT` clears the investigations with an event
  before the date, after a dry run and a typed confirmation. The verdict does not change, and each
  clear writes an audit record. `soc-ai needs-you restore ID` puts one back. The investigation page
  states who cleared it, when and why.
- **A replaced verdict.** A needs more info verdict that a later run of the same alert or of the
  same hunt finding replaced waits on nobody. The count `needs_more_info`, the count
  `investigations_waiting` and the Needs you view leave it out. `GET /api/v1/investigations` takes
  `primary_only=true`, which leaves out each replaced run. The list marks the older run of a hunt
  finding as an earlier run.
- **Decisions and review.** `GET /api/v1/needs-you` and `GET /api/v1/hunts/needs-you` give
  `decisions` and `review`. `review` counts the unread shadow hits. One server function splits the
  parts.
- **The deprecated total.** The field `total` of `GET /api/v1/needs-you` keeps its old meaning, the
  sum of every part, and is deprecated. Read `decisions` and `review`.
- **The console.** The Dashboard tile, the bell badge, the Hunts badge and the Hunts strip state the
  decision count. The unread shadow hits show beside it as "N shadow hits to review" in a neutral
  color, with their own link. Each sidebar badge is a link to the list that it counts.
- **The Needs you view.** `GET /api/v1/investigations` takes `needs_you=true`: the runs that need
  more info or hold a waiting action in the window. `GET /api/v1/needs-you` gives
  `investigations_waiting`, the total of that query over the verdict window. The Investigations
  badge states that number and opens the Needs you view.
- **One scan.** `GET /api/v1/needs-you` runs the pending-action scan once for each request. The
  part `pending_actions` and the Needs you query read the same result.
- **A shorter tile.** The flow sentence under the Needs you tile is now the tooltip of its label,
  and the "How this flows" link sits in the tile header. The three count tiles beside it take the
  height of the tallest tile, so the row of four tiles is lower. On the demo data it drops from
  300 px to 212 px. A tile that an operator resized taller than its content keeps that height.

### Investigations list

- **Preset views.** The list has four preset chips: Needs you, True positives, Failed and All. The
  address names the active view with `?view=`. The True positives view puts the worst impact first.
- **The row fits 1100 px.** Under 1280 px a row folds its Tags into the name cell. The whole name
  shows and wraps. The row actions stay in the last column.
- **The wide row.** From 1280 px the detection column takes the free width. The flow sits under the
  name, and the Source → Dest sort sits beside the Detection sort. The other columns fit their
  content. At a 1440 px window the detection column is 520 px wide, so a rule name of 60
  characters and a flow each fit on one line.

### Alerts

- **Verdict order.** The Alerts list orders by verdict first: true positive, needs more info,
  untriaged, inconclusive, false positive. Inside one verdict the most severe group comes first,
  then the newest.
- **The sort menu.** The sort control is a menu with Verdict, Severity, Last seen, Count,
  Confidence and Detection, and a direction button.
- **Waiting actions.** Each alert group gives `waitingActions`: the actions that wait for a person
  on its true positive runs, under the needs-you rule. A group with one is in Needs decision.
- **The reason line.** Each alert group gives `headline` and `windowHeadline`. The row states the
  headline of the run behind its verdict as a second line. The whole headline shows and wraps. A
  true positive row has a shield mark, a bold name and a bar at the left edge.
- **The row fits 1100 px.** Under 1280 px a row folds the Owner and the Tags columns into the
  detection cell. The whole rule name shows and wraps. The row actions stay in the last column.
  The text "inherited" stacks under the verdict chip. The verdict counts of a group break between
  words only.
- **The wide row.** From 1280 px the detection column takes the free width. The Severity, Last
  seen, Tags and action columns fit their content. At a 1440 px window the detection column is
  452 px wide, so a rule name of 60 characters fits on one line.

### Host names in the lists

- **Name and role.** An address prints as "ws-01 (workstation) 10.20.30.5" when the Hosts data has
  a name or a role for it. An address with neither prints alone. A role that the resolver withheld
  reads "guess". The Alerts rows, the Investigations list, the Dashboard and the verdict card read
  it.
- **API.** `GET /api/v1/hosts/names` answers the name and the role of up to 200 addresses in one
  read. It takes `ip` once for each address. Each entry gives `key`, `name`, `role` and
  `roleGuess`. The console sends one read for each render and keeps the answers for five minutes.
- **Flow colors.** The Alerts event rows use the flow component of the group row. The source is
  amber and the destination is green on both rows.

### Hosts list

- **The Findings column.** The column counts the true positive verdicts on the machine in the last
  7 days and the open leads that name it. Each row gives `findings` with `confirmed`, `open_leads`
  and `days`. `GET /api/v1/hosts` takes `sort=findings`.
- **Last seen.** `GET /api/v1/hosts/last-events` reads the newest grid event of each address of
  the page in one search. It gives `events` and `window`. When the grid does not answer, the cell
  keeps the newest event that the last sweep saw.
- **The rebuild tile.** The tile "Host records to rebuild" is neutral and states the same three
  parts.

### Hunts and analytics

- **One count sentence.** The hunt list, the hunt page, the lead pages and the bell state one
  sentence, for example "3 confirmed · 1 not judged · of 4 threat findings". A false positive
  count joins the sentence when there is one. A restated finding counts the verdict that answers
  for it. The findings cell states every finding.
- **API.** The hunt routes give `findingsConfirmed` and `findingsFalsePositive` on the row and on
  the page. The page also gives `threatFindingCount`.
- **The flow strip.** The strip marks Investigations done only when each investigation ended with a
  verdict. Otherwise the step is amber.
- **The hunt page.** The page opens with the count sentence and the first sentence of the
  narrative. The findings come before the charts, the diff and the timelines. The wave gap line
  sits under the header of the wave that it opens.
- **The Analytics label.** The tab label and the panel count line state "15 live (4 measuring,
  11 blind)". The measuring and the blind counts are parts of the live count, so they sit in the
  brackets. The counts come from the run state of each row. A failed run and a loop that does not
  run add their own counts in the brackets, so the parts add up to the live count. Until the catalog
  is read, the label states the live count alone.
- **Hit windows.** The Last 7 days column states the unread shadow hits as "unread at any age". The
  Status page states "fired, fresh and handled in 24 h" at the count.

### Bell

- **The order of urgency.** `GET /api/v1/notifications` orders the rows: a dependency that is down,
  confirmed threats, decisions that wait, failures and the other standing conditions, notices,
  runs in flight, closures, then the notices older than 24 hours. A dependency is the grid, the
  model gateway or the Security Onion API. The newest row of each tier comes first.
- **Folds.** Two or more false positive closures fold into one row with a count and a link to the
  list. The same failure on the same subject folds into one row with a count. A fold counts only
  the rows after the Dismiss all mark.
- **The Notifications page.** The page puts the group of the most urgent row first.

### Configuration

- **Diagnostics.** The FAIL rows come first, then the WARN rows, then the other rows. Each FAIL and
  WARN row has a control for its fix: the password dialog, the setting that the hint names, the
  command of the hint with a Copy button, or the doc section on the docs site. The backups hint
  names a command that writes a dated archive into the directory that the check reads.
- **Quality.** The section opens with the last evaluation: the time of the run, the runs that
  completed, the verdict agreement as "N of M", the synthetic true positive, and "not measured"
  with its cause.
- **Detection tuning.** The page states the mute suggestions with no true positive and their share
  of the alert events of the window. One control asks for a confirmation and then mutes those
  rules. A mute suggestion and Un-mute are not red. `GET /api/v1/detection-tuning` gives `window`
  and `alert_total`.

### Palette and guide

- **Hunt results.** A hunt result of the palette shows the title of the hunt on one line and its
  outcome on the second line. It never shows the prompt of the hunt. The palette lists the hosts
  and the investigations before the hunts.
- **The guide.** The Help menu and the palette open the console guide on the docs site. The release
  notes of the running version are a separate entry.

### Tutorial mode

- **Tours.** The console has a welcome tour and one tour for each page. The welcome tour
  starts after the first sign-in, or on the first visit with authentication off. It shows the
  sidebar, the page time filter, the search, the bell, the Ask soc-ai button and the help menu.
  The tour of a page starts on the first visit to the page, after the welcome tour when both
  apply. Two tours never run at the same time. A step dims the page and draws an outline around
  one control, with a card beside it. A step whose control is not on the page is skipped. A tour
  with no control on the page does not start.
- **The help menu.** The "?" button in the top bar opens a menu: Tour this page, Tour soc-ai from
  the start, Keyboard shortcuts and Open the guide. The menu also turns the tours on again.
- **Turn off tours.** The last step of a tour and the Skip panel offer "Turn off tours". No tour
  then starts by itself. The help menu still starts one.
- **Automated browsers.** No tour starts by itself when `navigator.webdriver` is true, when the
  URL has `?tour=off`, or when localStorage `soc-ai.tours.off` is `1`. The help menu still starts
  a tour, so an automated check can open one on purpose.
- **The tour state.** Migration 0065 adds the column `users.tours_state`. It holds the opt-out and
  the version of each tour that the user saw, so the first sign-in holds across browsers. New
  routes: `GET /api/v1/me/tours` and `PUT /api/v1/me/tours`. A bearer token reads and writes the
  state of the user who created it. With no user behind the request, both routes answer 401
  `no_session`, and the console keeps the state in the browser. A write with a bad tour id, a bad
  version or more than 64 tours answers 400 `invalid_tours_state`. The body is capped at 8 KiB.
- All tour text is in `frontend/src/tours/content.ts`, for review in one place.

### Demo

- **Every page shows content.** The hosted demo and `docker-compose.demo.yml` hold one story on
  a network of 24 machines. An attack chain runs from a downloaded executable to lateral
  movement and an upload to cloud storage, with benign noise around it. The Hosts page, the
  host and entity pages, leads in every state, the analytic hits, a held analytic, a closed grid
  gap with its review hits, the Status panels, the runbooks and a cancelled backtest now show
  data.
- **One anchor for every timestamp.** The demo fixture file moves to version 2. Every timestamp
  in it is written against one anchor, and the demo moves the anchor to the start instant. The
  last day and the last week hold data on any day the demo starts.
- **The build.** `scripts/demo/build_story.py` writes `soc_ai/demo/fixtures.json` from
  `scripts/demo/recorded_runs.json` and `scripts/demo/story.py`. Two leak gates run before the
  write. `tests/test_demo_story.py` fails when the committed file is stale.
- **The mock grid.** `scripts/demo/mock_es.py` answers the host page, the same-flow reads, the
  citation drawer and the alert pass. A time range now limits the alerts it lists.
- **The banner** reads "Demo. Some runs are recordings from a test grid. A script generated the
  rest. Nothing here is live."
- **Impact in the demo.** The demo story and the demo seed give each true positive an impact. The
  Confirmed threats panel has a row with "succeeded" and a row with "attempted".
- **No background work on the demo.** The demo runs no lead hunt and no reaper loop. The seed
  runs after the startup reaper, so the hunt in progress stays in progress.

### Event time

- **Event timeline.** The investigation page and the hunt page have a new section, Event timeline.
  The section shows when the run is finished and two or more of its documents have an event time.
  It lists the documents of the run in the order of their event time, in UTC. A new wave starts
  after a gap of more than 30 minutes. The section states the gap between two waves. Each row gives
  the time, the dataset, the two ends, the rule or the request, and a link to the document. soc-ai
  reads the times from the documents that the run already holds. The page makes no new grid query.
  The section counts the cited documents that have no stored time. A file hash, a CVE id or a rule
  UUID is not a document, so the section does not count it.
- **The list of a finding investigation.** An investigation of one hunt finding lists the documents
  of that finding and the documents that its verdict cites. Before this fix, the list held the
  documents of every finding of the hunt. A prod run about web exploitation showed an SSH session of
  another finding as a wave of its own. An older investigation that judged the whole hunt keeps its
  full list.
- **Stories in time order.** The verdict summary, the hunt narrative and the Oracle summary keep
  the bottom line first. Then they tell the events in time order, with UTC times. They name each
  wave. They give each count its unit, and a window when the record states one. They never call an
  earlier event a consequence of a later event. The investigation of a hunt finding reads the
  documents of that finding in time order, with the waves named. When the finding cites no
  document with an event time, the list gives the other documents of the hunt in time order with
  no waves.
- **A time does not resolve a citation.** The writers give the time of each record that they
  cite. The citation check ignores a date in a citation, because every alert holds its own date.
  An id with a time after it is still checked against the documents that the run read.
- **The Oracle wire check.** On the tool path, the check of each Oracle request looks for a
  learned host or user name outside the fixed system prompt and the tool definitions. The new time
  rule put common words such as "exploit" and "hunt" in the prompt. A host with such a name
  stopped each adjudication on the tool path.
- **Rule prevalence waves.** The rule prevalence tool reads the fire times of a burst that is
  longer than 30 minutes. It names each wave with its start, its end and its fire count. A rule
  that fired in three waves on one day no longer reads as one burst. The step on the page names the
  waves too.

### Hunt findings

- **Each investigation judges its own finding.** An investigation of a hunt finding decides on the
  claim of that finding. The rest of the hunt is context. On 2026-10-24 the investigation of an SSH
  finding gave its verdict on the exploit. It named the SSH login only as context. A lead promotion
  still judges the hunt as a whole.
- **A true positive needs an attack.** A login, a probe or a transfer that happened is not a true
  positive by itself. When the evidence does not show if the activity is an attack or
  administration, the verdict is needs more info.
- **The anchor is a document of the finding.** The run anchors on a document that the finding
  cites. The documents of the other findings and of the lead anchor it only when the grid holds no
  document that the finding cites.
- **Reuse needs the same subject.** An investigation of an alert no longer answers for a finding.
  Two findings of one hunt never share an investigation. A finding that cites no document has no
  subject fingerprint. A tool call is not a document. Such a finding gets its own investigation. On
  2026-10-24 one hunt linked four different findings to one alert investigation.
- **A link between leads goes in the narrative.** The hunt prompt and the objective of a lead hunt
  ask for it there. A threat finding whose title names leads becomes an observation. No
  investigation opens for it. A lead whose hunt found only such a link does not close as clean. The
  lead page states the reason "The hunt linked this lead to other leads."
- **The time pattern goes in the narrative.** The hunt prompt asks for the waves, their times and
  the gaps in the narrative. It rules out a finding whose only claim is a wave, a time span or a
  count. A scheduled hunt wrote "Exploit campaign held one wave on one host pair" as a threat
  finding, and the finding got an investigation of its own. A finding about an attack in one wave
  is still a finding.
- **The investigation page names the finding.** A new finding investigation reads "Subject: F2"
  with the title of the finding. The hunt panel reads "Context: hunt". An older finding
  investigation keeps its old labels, because it judged the whole hunt. The tip of the hunt chip on
  the Investigations list now says that the subject is one finding of the hunt or the whole hunt.
  The page still names the finding after an admin deletes the hunt.
- **The Oracle reads the claim.** The Oracle case of a finding investigation names the title and
  the hosts of the finding. The Oracle judges that claim. The redaction learns each host of the
  claim, so a host name reaches the Oracle as a label in the claim and in the other fields.

### Re-run of a finding investigation

- **Re-run.** The investigation page of a hunt finding shows Re-run investigation when the run is
  not running. Re-run starts a new investigation of the same finding. Before this change, a
  finished needs_more_info run of a finding could not run again. Request more info refused it,
  and the hunt page linked only to the finished run.
- **The route.** `POST /api/v1/hunts/{hunt_id}/findings/{ordinal}/investigate` takes the optional
  JSON body `{"rerun": true}`. The route then starts a new run over a run that ended. A running
  run of the finding still answers with `existing: true`. Two presses at the same time start one
  run. Without the body, the route keeps its idempotent answer.
- **The new run.** The new run judges the claim of the finding. It keeps the subject and the
  synthetic-evaluation marker of the hunt. The hunt page links the finding to the new run. The
  run writes nothing to Security Onion.
- **The old run.** The old run stays as a record. Its page names the new run. Its Re-run, Override
  verdict and actions are off. The needs-you count and the bell leave it out. The hunt counts the
  finding as investigated again when the new run ends.
- **Analyst verdict.** Re-run asks first when an analyst verdict is on the run. The verdict of the
  new run then replaces the analyst verdict on the hunt page. The investigation of a finding has
  no Deep re-run and no Request more info. On a run that the page calls stuck, Re-run states that
  the server still runs the investigation.
- **Hints.** The 409 `hunt_kind_no_rerun` hint names Re-run on the investigation of the finding.
  For a lead run, the hint names Resolve in chat. The bulk Re-investigate skips a lead run with
  the new reason `lead_kind`, and the list names Resolve in chat.

### Host history gate

- **Hunt findings.** The host history gate reads every document that a finding cites. A malware
  alert or an attack alert among them keeps the true positive. The documents of other findings and
  of the lead do not count. Before this change, the gate read only one document of the hunt. That
  document was often a Zeek record. When the grid holds no document that the finding cites, the
  gate still reads only the anchor document. That anchor is a document of another finding or of the
  lead.
- **Web attack evidence.** A true positive also stays when the summary or the citations name web
  attack evidence. Examples are a web shell, a path traversal, `/etc/passwd`, a file inclusion, a
  command injection, an SQL injection and remote code execution. Evidence of a type does not count
  when a rule name in the alert history of the host names the same type. The word "exploit" and a
  CVE number do not keep a true positive. The alert history of a host contains them too.
- **The summary.** When the gate changes a true positive to needs more info, the summary keeps the
  text of the model. The summary starts with three sentences that state the change. The
  investigation page shows the reason under Post-validator override. Before this change, the gate
  replaced the summary with a fixed text.
- **The Oracle.** The gate does not run on an Oracle verdict. An Oracle true positive that changes
  the local verdict must still cite evidence beyond the alert. The Oracle reads the change of the
  gate at the start of the local summary. On 2026-10-29 the gate changed two Oracle true positives
  on hunt findings back to needs more info.
- **Per-event evidence.** The gate also keeps a true positive when the report cites, by id, a record
  with content of the event. The content is a payload, or an HTTP, DNS, SSH, file or process record.
  A tool of the run fetched the record, or the promoted finding stores it. The record involves a
  focus host. A flow record, a host profile and the label of a sibling alert do not count. One rule
  serves an alert run and a finding run. A lead run and a finding with no resolved document get no
  exemption. On production the gate lowered 9 true positives from 2026-10-31 to 2026-11-12. Five of
  them were finding runs of one exploit activity.

### Host names

- **A connection document names one end.** An endpoint agent writes one document for each
  connection and for each DNS lookup. Such a document has two ends. `t_host_summary` now reads the
  `host.name` value of the document as the name of the agent's own end only. The
  `network.direction` value tells that end: `egress` is the source and `ingress` is the
  destination. On a DNS lookup document, the agent's end is the end that is not on port 53. When
  the document does not tell the end, no end gets the name. Before this fix, a host got the name of
  an agent that had a connection or a DNS lookup with it. This happened to hosts with an agent and
  to hosts without one. The tool also reads an address in the form `::ffff:192.0.2.1` as the IPv4
  address `192.0.2.1`.
- **The tool checks the name against the machines in the store.** `t_host_summary` now checks each
  `host.name` value against the machines in the store. The tool does not use a name when the store
  puts the address on one machine and the name on a different machine. The field
  `evidence.hostname_withheld` then gives the address of the other machine. An address that the
  store does not know keeps the name. A container address that two agents report is a machine of
  its own in the store. Such an address now gets no agent name.
- **The host logs come from the right machine.** The `host_logs` block reads the documents of the
  host by its address and by its resolved name. A wrong name gave the block the agent, the planes
  and the counts of a different machine. On a live grid, the target of a test attack showed the
  process events of the operator's own host. A hunt then read those events as the target's events.

### Earlier conclusions

- **Lead hunts.** A lead hunt reads the leads that closed as promoted in the last 7 days when the
  new lead names their subject. It reads at most 3 leads. Each lead line names up to 3 entities.
  The entities that the new lead also names come first. For each lead the hunt reads the title, the
  verdict and the first summary sentence of up to 3 investigations. On a lab grid, four leads
  formed on one host in 21 hours. Each hunt started with no knowledge of the conclusion before it.
- **Scheduled hunts.** A scheduled hunt reads the findings of the last complete run of its
  objective. It also reads up to 2 older runs from the last 7 days. Each finding line gives the
  type, the title, the hosts, up to 3 document ids and the verdict of its investigation. soc-ai
  skips partial runs, runs that read nothing and runs of the synthetic evaluation. On a lab grid,
  one run named the test workspace behind an exploit. A run two days later could not name the
  driver.
- **Claims to check.** The hunt reads each earlier conclusion as a claim to check. The block names
  no lead, hunt or investigation id, so the hunt cannot cite one. The citation check removes any
  citation that the hunt did not read. The Objective step on the hunt page shows the block and its
  source records. The objective does not
  change, so a scheduled hunt keeps its comparison with the last run.
- **Redaction.** With redaction in fail-closed mode, soc-ai drops a block that holds a name the
  redaction cannot remove. The hunt then starts without the block, and the Objective step states
  this.
- **Investigations of the findings.** The investigation of a hunt finding reads the hunt
  narrative, and the narrative can repeat an earlier claim. The prompt states that such a claim is
  not evidence.

### Lead hunts

- **The tool name in the evidence block.** The evidence block of a lead hunt now names the tool
  `t_get_event_raw`. Before this fix, it named `get_event_raw`. The hunt agent has no tool with
  that name.

### Held leads

- **The lead page states the reason.** When a threat finding of a lead hunt has no verdict, the
  lead waits for the analyst. The lead page now states "A threat finding of the hunt has no
  verdict." The lead history records the hold once for each hunt. On a lab grid, one investigation
  of a hunt finding stopped at its 900 s limit. Its lead then waited with no reason on its page.
  Re-run the investigation of that finding on the hunt page, or decide on the lead.
- **Subject findings only.** The settle rule reads only the investigations of findings that are
  subjects by the current rule. The hunt page already counted only these. Before this change, a
  failed run on an older observation entry held the lead.
- **A reused investigation settles the lead.** An investigation of another hunt with the same
  subject can answer for a finding. The hunt page now names that investigation on the finding, and
  the lead settles on its verdict. Before this fix, the finding kept its failed run, so the lead
  stayed held on each re-run.
- **Only a grid failure holds a lead.** A failed tool call holds a lead only when the grid did not
  answer and no later call of that tool got an answer. A grid failure beside a visibility gap also
  holds. A degraded run, a run error, a budget report, an earlier threat and a lead link hold as
  before. Before this fix, any failed tool call and any visibility gap held a lead. On production,
  seven of eight leads waited after a hunt that found no threat.
- **A true positive that joined during the hunt.** A true positive alert that joined the lead after
  the start of its hunt holds the lead. The hunt wrote its objective and its evidence block at its
  start, so it did not read that alert. A hunt with a confirmed true positive closes its lead as
  before.
- **The hold sentence on the row.** A hold records its cause. The lead row prints the sentence under
  the hunt result, and the lead page prints it too. A hold on a finding with no verdict states the
  count and each confirmed threat. `GET /api/v1/hunts/leads` gives `hold_reason` and `hold_sentence`
  for each row.

### Auto-Investigate retries

- **Retry limit.** Auto-Investigate retries a failed alert two times after a short wait. After the
  last short retry, the alert runs again once each 6 hours. A run fails when it ends in an error or
  a pipeline fallback. The first retry waits 15 minutes, and the second waits 30 minutes. A verdict
  on the alert resets its count. The setting `auto_triage_retry_limit` sets the number of short
  retries, from 0 to 10. The skip reasons count the alerts that wait and the alerts at the limit.
  The Status page counts the failed alerts that wait to retry. Bulk Investigate of selected alerts
  and Re-run ignore the limit.
- **Alarm.** Five failed runs with the same error in two hours open one alarm in the bell. The
  alarm names the error. Each hour, one of the failed alerts runs again as a test. A verdict on one
  of the failed alerts closes the alarm. The other alerts with that error then get their retries
  back.
- **Pause.** Five failed runs in a row with no verdict pause continuous Auto-Investigate for 15
  minutes. Each failed run after that doubles the pause, up to one hour. A run that reaches a
  verdict ends the pause. Bulk Investigate still runs during a pause. The Status page names the
  pause and the error. After the pause ends, the Status page measures a missed run from the end of
  the pause.
- **Fallbacks in the bell.** The bell shows a pipeline fallback as a failed triage. A dismissed
  fallback leaves the bell. The bell then shows the older verdicts in its place.
- **Unexpected cancels.** A run that stops with an unexpected cancel fails only its own alert. The
  batch goes on to the next alert.
- **The reason.** On 2026-10-27 the model gateway refused the triage schema for 11 hours. The
  scheduler ran two alerts 109 times each. The bell showed each failed run as a needs_more_info
  verdict, and no alarm named the fault.
- **Gateway pause.** Two gateway connection errors in sequence pause the scheduled runs. The pause
  has no end time. Before each scheduled run, the scheduler tests the gateway with one small
  completion. A verdict from any run ends the pause. A test answer that is not a connection failure
  also ends it. A 502, a 503, a 500 that names a failed connection and no answer keep the pause. The
  alerts that failed on the gateway then run again at once. The bell states the count of the gateway
  errors of the open pause. `GET /api/v1/auto-triage` gives `gateway_paused`.
- **One batch at a time.** The gateway test takes up to 30 seconds. After the test, the scheduler
  reads the slot again and plans nothing when a batch is active.
- **One log line for each alert group.** The sweep logs a refused acknowledgement one time for each
  alert group. Production wrote 74,560 of these lines for 1,238 alerts in 13 days.

### Authorized activity

- **The record.** An admin records authorized activity from a true positive alert run. The record
  holds a label, the exact source addresses, the target address, the exact rule names and an expiry.
  The store keeps the machine key of each address. The store refuses a record with no expiry, an
  expiry more than 30 days away, no source or more than 8 sources. A record is never deleted.
  Migration 0067 adds the table `authorized_activity` and the column
  `investigations.authorization_id`.
- **The sources.** A source must be an address that the agent of its machine reports. A container
  address, a bridge address and an address that joined its machine by a DNS name or a lease cannot
  be in a scope. The draft states why it left an address out.
- **Inside a scope.** A run is inside a scope when its source, its target, its rule name and its
  alert time match the record. The rule name must be on the list. No prefix matches. The match also
  needs the stored address and the same mapping in the Hosts data of today. The triage model never
  reads an authorization.
- **The report must stay inside.** A matched run stays inside only when its report cites and names
  only the machines of the scope. A citation of a field of the focus alert or of an event on its
  session is inside. A tool call, a host alert profile and an investigation id do not decide. Each
  other citation must resolve to a document between a source and the target. Each address and each
  known machine name in the summary, the rationale and each action rationale must be a source or the
  target. A failed read of the names puts the run outside.
- **Hunt findings.** A hunt finding run never matches a scope. Its run keeps its case request, its
  notification and its lead. One line on the run names the record.
- **A run inside a scope.** The run requests no case: Escalate to case and the case comment are
  closed. The needs-you count and the waiting list leave the run out. The bell and the webhook raise
  nothing for it. The lead path writes no observation for it. The verdict, the confidence and every
  sentence of the model stay. The run stays in every list and in the count of true positives. A
  backtest replay, a synthetic run and a verdict other than true positive get no answer. A failed
  store read gives no mark, so the run gets normal handling.
- **A run outside a scope.** A run that shares a machine with a scope and fails one part is outside.
  One line on the run names the part, for example the first address or host beyond the scope. The
  run gets normal handling.
- **Expiry and revoke.** An expired record keeps the marks of its runs. The expiry raises one bell
  row with the label and the run count. The bell counts the expired records past its three rows.
  Revoke needs a reason. A revoke returns every marked run to normal handling. It sends the runs to
  the lead path in batches and states the count.
- **The console.** A true positive alert run offers "Record authorized activity". The dialog lists
  the source addresses and the rule names as checkboxes. The source and the rule of the run are
  always selected. The dialog states that a target with no agent follows its address until the
  expiry. It states before the save when the run itself stays outside the record. It counts the
  earlier runs that the scope matches. The earlier runs get the mark only when the analyst selects
  them, 30 days back at most.
- **The mark and the card.** A run inside a scope shows the mark, the label, the analyst and the
  expiry. Each list row of an authorized run carries a chip. The Investigations page and the Hunt
  Console show one card for each record, full width. The card is one row: the label, the state, the
  sources by name to the target, the expiry, the run count with its link, and Revoke. The rule
  names, the note and who recorded the record sit behind the toggle "Show the N rules", closed by
  default.
- **The text of an authorized run.** The triage model never reads an authorization, so a run
  inside a scope can state "No record of authorized testing covers this traffic." For a run whose
  authorization holds, the console drops each sentence of the summary, the headline and the
  action reasons that holds a negation and an authorization term. The investigation page, the
  Investigations rows, the Alerts reason line and the Confirmed threats headline read the run
  this way. A sentence with no such term stays. When every sentence would go, the text stays
  whole. The store keeps the report, so a revoke returns the text.
- **Hunt context.** A hunt reads a block of authorized activity after its objective. The block lists
  at most 5 records that are active or that expired in the last 7 days. It never lists a revoked
  record. It states that activity inside a scope is known and that activity outside every scope is a
  finding. The label and the names are inside the untrusted text fence. The Objective step shows the
  block. An evaluation hunt reads no block. When the redaction cannot clean the block, soc-ai drops
  it, and the hunt reports the activity as a threat.
- **Audit.** Each create, revoke and expiry writes an audit record. The create writes its record
  before the commit, and a failed write saves no record. Each scope answer on a run writes an audit
  record on the trail of the run.
- **API.** New routes: `GET /api/v1/investigations/{id}/authorized-activity/draft`, `POST
  /api/v1/authorized-activity`, `POST /api/v1/authorized-activity/{id}/revoke` and `GET
  /api/v1/authorized-activity`. Only an admin creates a record. `GET /api/v1/investigations` takes
  the filter `authorization`. Each row gives `authorizationId` and `authorization`. The
  investigation detail gives `outsideAuthorizedScope`.

### Leads

- **Fleet condition.** A lead with the status `fleet_condition` reads "Fleet condition" on its pill,
  and a fifth tab lists these leads. The tab states what a fleet condition is and that it waits on
  no decision. Each tab states its count. The four state tabs sum to the All tab. `GET
  /api/v1/hunts/leads` and `GET /api/v1/hunts/leads/count` take the status `fleet_condition`. Before
  this fix, 47 of 70 production leads read "New" and were on no tab.
- **Related leads.** The related list and the related count hold live leads that are open or under a
  hunt. A fleet condition lead and a shadow lead are not related.
- **The hunt result on the row.** Every lead row prints "Hunt result:" and one of "found a threat",
  "found no threat", "hunt failed" or "not hunted". A finished hunt adds its answer and what it
  could not check. A hunt that still runs claims no result. `GET /api/v1/hunts/leads` gives
  `hunt_answer` and `hunt_not_checked`.
- **The lead page.** The page opens with one state line. The line states what soc-ai saw and on
  which host, what the newest hunt concluded and what the lead waits on. One line states the effect
  of each button that the page shows. The dismissal form states what the chosen reason records. A
  lead whose live weight is under the forming weight carries a mark.
- **The bulk bar.** The bar states the reason for each lead that an action skips, for example "6
  shadow leads take no bulk action." When the actions skip different leads, each action states its
  own skips.
- **A true positive forms a live lead.** A true positive alert joins a lead on its entity that is
  open or under a hunt and is not shadow. With no such lead, it forms one. That lead is never shadow
  and never a fleet condition. A second true positive joins the live lead and starts no second hunt.
  On production, 13 of 17 true positives started no hunt.
- **A true positive in the wrong lead.** A true positive in a fleet condition, in a shadow lead or
  in a closed lead as history moves to a live lead at the next sweep. A lead that holds a live
  finding with weight is never marked shadow. A shadow hit does not reopen the closed lead of a true
  positive.
- **Repeats after a close.** A true positive alert joins a closed lead on its host when the lead
  held the same alert rule at its close. The close must be less than 207 hours old. The alert forms
  no lead and starts no hunt. Another rule, another host or the same rule after 207 hours forms a
  live lead that the loop hunts.
- **Other sightings after a close.** A sighting with a new document more than 207 hours after the
  close leaves the closed lead and starts a new count. A dismissal by an analyst keeps its scope
  until Reopen, with no time limit. On production, 32 observations fired again after their lead
  closed and formed nothing.
- **The repeats line.** A closed lead with repeats states the count and the time of the newest
  repeat on its row and on the lead page. The tooltip states the 207 hour rule. `GET
  /api/v1/hunts/leads` and the lead detail give `repeats_after_close` and `last_repeat_at`.

### Analytic hits

- **Two counts.** The label of the Analytic hits block states two counts, for example "39 in the
  last 7 days · 210 older unread". Each count states its own window. `GET /api/v1/hunts/hits` gives
  the object `window` with `days`, `in_window` and `older_unread`.
- **One header for each analytic.** The block groups the hits by analytic. The header states the hit
  count, the unread count and the machines. It carries one Approve, one Reject and one "Mark N
  read". Three hits are in view, and the other hits open on request. `GET /api/v1/hunts/hits` gives
  `groups`. Each group gives `analytic_id`, `analytic_title`, `analytic_status`, `tier`,
  `analytic_exists`, `hits`, `unread`, `machines`, `accounts` and `newest_at`.
- **Mark the hits of one analytic read.** New route: `POST /api/v1/hunts/shadow-hits/read-analytic`.
  It marks the unread hits of one analytic read in one write and writes one audit record. An
  approval reads the unread hits of its analytic through the same route.
- **The read mark.** The read mark is keyed on the machine. A repeat keeps its read mark unless its
  weight is higher than the weight the analyst read. A score further from the baseline than the
  largest score the analyst read also clears the mark. A read covers the same hit on each address of
  the machine. The hit rows of `GET /api/v1/hunts/hits` and `GET /api/v1/hunts/shadow-hits` give
  `machine_key` and `machine_name`. On production, 123 of 233 unread hits were hits that the owner
  had read.

### Hunts

- **"vs last run".** A finding matches a finding of the last run when the two name one machine and
  share a rule, a technique or a stored document. The match is many to many. A finding that cites
  nothing keeps the match on the title and the host set. The third list reads "not reported this
  run" in gray. The `diff` object of a hunt gives `notReported`. `resolved` stays for one release as
  a deprecated copy of `notReported`.
- **Budget hunts.** A hunt that reached its budget keeps its report. The report writer runs once
  more on a text copy of the evidence.
- **Degraded hunts.** A hunt whose model returns no reasoning trace gets the mark "Degraded" when
  one of the last 10 agent hunts carried a trace. The Hunts list, the hunt page and each finding
  show the mark. The hunt API gives `degraded` and `degradedNote`. A later scheduled hunt does not
  read a marked run as an earlier conclusion.
- **Lost hunts.** A lost hunt states a plain cause. Each way to lose a report has its own sentence.
  The hunt API gives the raw error in `errorDetail`, and the hunt page shows it behind a toggle.
  Each failed report attempt writes a usage event.
- **The window block.** A scheduled hunt reads the confirmed activity of its window. The block lists
  the true positive alert verdicts by target host and rule, with the count that the Oracle
  confirmed. It lists the hunt findings whose latest run is a true positive. It lists the open leads
  under a label that states that a lead is not confirmed activity. Every value is quoted inside the
  untrusted text fence. The whole block is at most 6,000 characters.
- **The window.** The window comes from the objective, for example "72h", "7d" or "seven days". With
  no window in the objective, the hunt reads the interval of its schedule. An alert counts by its
  event time.
- **A true positive that the report omits.** A true positive of the block is accounted for when the
  report holds a threat finding on its target. A narrative that names its host or its rule also
  accounts for it. Otherwise the report gets one labeled line before the narrative. The line names
  each such true positive. The text of the model stays whole.
- **Restated findings.** A finding that restates an investigated finding of another hunt from the
  last 7 days starts no run. The run of the earlier finding answers for it. Only a finished true
  positive answers. Each document that the new finding cites must be a stored document of the
  earlier finding. The two findings name the same machines, and the new finding names no new
  technique.
- **The restates link.** The link is read live. When the earlier run stops being a true positive,
  the finding shows no verdict, and "Open an investigation" starts a run. A lead hunt does not use
  the rule. The finding gives `restates` with `huntId`, `ordinal`, `title`, `verdict` and `answers`.
  The finding card reads "Restates" with the earlier finding and its verdict.

### Finding cases

- **Escalate on a hunt finding.** Escalate on a true positive run of a hunt finding opens a Security
  Onion case from the finding. The title is the title of the stored finding. The description holds
  the headline of the run, the hosts and the documents that the finding cites. The card, the pending
  row, the needs-you count and the execute route agree. The acknowledge of a finding and each write
  of a promoted lead stay off.
- **The alerts on the case.** The case attaches at most 25 cited alerts. It skips an alert with a
  decision in Security Onion, an alert that is already on a case and an alert that is not on a host
  of the finding. The scope sentence and the button state the count before the press. The result
  states the attached count and the skipped count. A grid that does not answer opens no case.
- **The audited write.** The write runs through the audited path as the tool `open_finding_case`. No
  report can name that tool. No argument of the model reaches the write. The investigation detail
  gives `promotedKind`.
- **One case for each finding.** The runs of one finding share one case. The guard keys on the hunt
  and the finding. A press records an intent before the call to Security Onion and a result after. A
  press that cannot record its intent sends no request. A press that finds an intent with no result
  opens no case. It states that a case can exist and names the Cases page and the title.
- **Try again.** A finding whose create failed with a server or a transport error offers one control
  on its card, Try again. The confirm tells the analyst to look at the Cases page of Security Onion
  first. The press writes an audit record, clears the open intent and opens the case once more. A
  retry that soc-ai cannot audit opens no case. The scope answer gives `retry` and `retrySentence`.
  The execute request takes `retry`.
- **The pending row of a blocked finding.** The row states "The case request did not finish. Open
  the investigation to try again." It links to the investigation and offers no Escalate button. Each
  waiting action of `GET /api/v1/investigations` gives `retry`.
- **Escalate arguments.** The execute route binds the title and the description of an Escalate
  action when the field is empty or is not text. The title is the rule name. The description is the
  headline of the run, or the reason of the action. The override path binds the same fields. On
  production, five Escalate actions failed on empty arguments.
- **Case limits.** Each path that opens a case cuts the title to 100 bytes and the description to
  1,000,000 bytes, on a character boundary. Security Onion refuses a longer value.

### Triage

- **Severity high of an Informational rule.** A high severity alert leaves the high-stakes hold when
  soc-ai can read that the rule is Informational. The alert must be a Suricata alert. Its
  classification must have priority 1, and the routing table must call it informational. Each
  signature severity value must be Informational. An alert that fails one condition stays high
  stakes. On production, 274 confident false positives waited for a manual acknowledge in two weeks.
- **The other arms.** An exploit or a malware classification, a malware token and a deception sensor
  still hold the alert. When a rule carries two signature severity values, the most severe value
  stands. The inherited acknowledge reads the same rule. The help of the auto-acknowledge setting,
  the Config note and the product page state each condition.
- **The cheap path.** The cheap path writes its summary for the analyst. soc-ai removes a whole
  first person sentence that keeps or refines the candidate verdict or the confidence and states
  nothing else. A sentence with an address, a port, a count, a dataset or a record name stays.
  soc-ai adds an Acknowledge action to a false positive that has none. The verdict, the confidence
  and the citations stay.
- **Case comments.** Every path drops a case comment when the run can have no case. A comment beside
  an Escalate action stays. When the escalate finds the alert already on a case, it stores that
  case, and the comment binds to it. When no source names the case, the comment reads as closed with
  a plain reason. The timeline records each removed comment. The loop prompt names the argument
  `comment` of the tool.

### Gates and verdict text

- **The text of the model.** A gate that lowers a claim to needs more info keeps the text of the
  model as the summary and the headline. A gate that refutes a claim sets a settled verdict. The
  stored summary and headline then lead with the reason of the gate. The text of the model moves to
  the report field `model_summary`. The report page prints it under the label "The model wrote". The
  headline of a run never contradicts its final verdict.
- **The verdict change record.** The report carries `verdict_change`. The record keeps the verdict
  of the model as its origin and lists each step in order, with the reason and the missing evidence.
  The report page prints the reason as one labeled line under the headline. Open questions lists the
  missing evidence. The investigation detail gives `verdictChange` and `modelText`. The copy of the
  report that the Oracle reads still opens with the change.

### Grid fields and the query tool

- **Field names.** The field tables, the Zeek pivot, the primer and the hunt examples use the names
  that the grid stores. The SSH login result is `ssh.authentication.success`. The tables for the
  User-Agent, the file hash, the file size, the Kerberos cipher, the software banner, the software
  type, the DHCP domain and the SMB share type gain their grid names. Ten of twelve scheduled hunts
  filtered on a dead SSH name.
- **One filter for every name.** A filter on one name of a field matches every name of that field. A
  name is added only when its type accepts the value. A filter on one alert label matches both alert
  labels. A filter that names two names of one thing stays as written. The filter bar of the console
  widens a name in the same way. A dataset filter reads `event.dataset` and `data_stream.dataset`.
- **Flags.** The SSH login result, the TLS established flag and the DNS rejected flag parse
  strictly. A stored "false" is a failure.
- **The Sigma dry run.** The dry run runs the rule as written. When the grid stores the value under
  a different name, the draft fails its check, and the note gives the grid name. A configured alert
  source runs as the operator wrote it.
- **Zero-hit results.** After a zero-hit query on a named field, `t_query_events_oql` counts the
  documents that hold the field. When no document holds it, the result gives `field_note`. The note
  states that the zero is not evidence of absence. `t_field_values` reports the same check in
  `note`. A zero on a field that documents hold gets no note. The primer states the rule in the
  section Zero-hit results.

### Reputation

- **Reputation status.** An enrichment result gives `reputation_status`: `listed`, `not_listed` or
  `not_checked`. It also gives `feeds_matched`, `feeds_checked`, `feeds_not_loaded`, `feeds_stale`,
  `not_checked_reason` and `reputation_note`. The prompt counts only `not_listed` as evidence.
- **When a miss is evidence.** A miss is `not_listed` only when a malware feed that indexes the type
  of the indicator was checked. A miss with the Tor exit list or the operator seed list as the only
  feed is `not_checked`. A miss for an internal address, a failed lookup and a miss on a stale feed
  are `not_checked`. A match on a stale feed is still a match.
- **Removed fields.** The result no longer holds `blocklist_sources` or `blocklist_checked`. A
  record in the older shape still validates and renders.
- **ThreatFox.** The ThreatFox loader indexes MD5, SHA-1 and SHA-256. Each hash algorithm is one
  indicator type.
- **Doctor.** The doctor warns when no fresh malware feed is on disk. `docs/BLOCKLISTS.md` describes
  the result.

### Model runs

- **Output token limit.** A run that hits the output token limit runs once more with low reasoning
  effort. The investigation loop resumes from the history before the stopped turn, so no tool runs
  twice. The counters of the stopped attempt carry over. The run records a `token_limit_retry`
  event. The report names the phases that ran again. The investigation detail gives `lowReasoning`.
- **Served model.** Each report records `served_model`: the configured model, the gateway model
  groups and a fallback mark. A call is a fallback when the gateway fallback count is above zero. A
  call that a model group other than the asked model served is also a fallback. A run with no record
  reads "not recorded".
- **The served model on the page.** The investigation detail gives `servedModel`, `requestedModel`
  and `servedFallback`. The report page shows one line with the mark. A true positive from a
  fallback route goes to the Oracle. A fallback verdict that changes an earlier verdict of the same
  alert or session also goes to the Oracle.

### Oracle retries

- **Retry after a failed Oracle call.** A run whose Oracle call failed waits in a queue in the
  store. When the route pause ends, the auto-triage sweep starts a new run of the same alert or
  finding. The cap reads every stored run of the subject: two new runs after a quota or a transport
  failure, one after a refusal.
- **The queue.** A subject that cannot run leaves the queue, and the run records the reason. The
  queue skips a subject that the analyst closed. A new run of a finding updates the link on the hunt
  row.
- **The wait.** The breaker reads `retry_after` from the JSON error body as seconds or as an ISO
  time. It cuts the wait to 7 days.

### Nightly evaluation

- **Synthetic true positives.** Each nightly batch plants synthetic true positives beside the real
  alerts. The new setting `quality_nightly_synth_n` sets the count. The default is 1. A synthetic
  run that does not return a true positive raises the quality alarm. A synthetic run that fails is
  not measured.
- **Eligible scenarios.** The nightly plants only a scenario whose inputs the deployment has loaded.
  The snapshot names each scenario that is not eligible and its missing input.
- **Cleanup.** The nightly deletes each synthetic document by its id and its index. A run that stops
  before the end leaves a record, and the next run deletes those documents. A delete that fails is
  reported.
- **Low agreement alarm.** The alarm reads verdict agreement on real alerts over the last 7 runs,
  with a floor of 0.50. The grader prompt asks for the line `ORACLE_VERDICT`. The alarm text lists
  each pair of verdicts that disagree.
- **Errors.** A run with no report, a run with no verdict and a fallback run count as errors. Each
  error gets a class: `gateway`, `token_limit`, `time_limit` or `other`. A run that the Oracle does
  not grade is a completed run that is not measured. The error rate alarm names the quota of the
  Oracle route when the quota is the cause.
- **Notifications.** A notification starts when a condition starts. A cancelled run records its own
  outcome.
- **The snapshot.** Migration 0066 adds `quality_snapshots.detail`. Each point of `GET
  /api/v1/quality/trend` gives `served_models`, `served_model_recorded`, `synth`, `synth_note`,
  `synth_ineligible`, `synth_ineligible_note`, `synth_cleanup_error`, `n_not_graded`,
  `not_graded_kinds`, `not_measured`, `verdict_agree`, `verdict_compared`, `verdict_disagreements`,
  `n_no_oracle_verdict`, `error_classes` and `n_unfinished`.

### Host sweep

- **Probed addresses.** The census makes no host row for an address that a TCP scan probed and that
  shows no other sign of a machine. Such an address originated no document and sent no responder
  packet or byte. No agent, DNS answer or lease names it. The rule applies only when each sensor of
  the TCP records shows responder traffic in the window. An address that has a row keeps it. On
  production, one Nmap sweep made 1,672 rows.
- **Build order.** The host sweep builds active hosts first. An active host has an alert or an
  investigation in the last 7 days, an agent, or an originated event in the last 7 days. The other
  hosts keep a reserved share of the builds, and each row builds within a bound.
- **A probed port is not a served port.** A TCP flow record is a probe when it carries a responder
  counter and no counter is above zero. A refused connection is also a probe. A port where each
  record is a probe reads "answered: 0". It gets no service, no role and no place on the management
  plane. A rebuild corrects a stored false port.

### Operations

- **Disk space.** The doctor has a "disk space" row for the volume of the data directory. The row
  warns below 15% free or below 2 G free.
- **Health check.** The container health check asks in the scheme of the server first. It reads
  `SOC_AI_TLS_CERT`. The Dockerfile check follows the same rule. Before this fix, the check made the
  server log 37,402 warning lines in 13 days.
- **Memory.** The container memory limit in `docker-compose.yml` is 3G. The limit was 1G, and a
  production container reached it 6,631 times in nine days.

### Dependencies

- `opentelemetry-api` 1.45.2. pip-audit found CVE-2026-114603 in 1.39.1 and CVE-2026-126360 in
  1.45.1. The lock drops `importlib-metadata` and `zipp`, which the new version no longer needs.
- `react-router-dom` 7.18.5, from 6.30.6. npm audit found GHSA-wrjc-x8rr-h8h6, GHSA-337j-9hxr-rhxg,
  GHSA-7m2v-44vx-v55w and GHSA-x8j4-g9rr-8j87 in React Router 6.0.0 to 7.18.2. React Router 6 has
  no fixed release. The console sets `useTransitions` to false on its router, so a location update
  stays synchronous. A saved view over a deep link and the scroll place after Back work as before.
- `filelock` 4.3.0 and `virtualenv` 21.14.13. pip-audit found advisories in filelock 4.2.5 and
  virtualenv 21.14.12. Both are tools of the development setup.
- GitHub Actions: `astral-sh/setup-uv` 10.4.0.

## Older releases

The sections of 1.6.0 and of each earlier release are in
[docs/project/changelog-archive.md](docs/project/changelog-archive.md).

[Unreleased]: https://github.com/nuk3s/soc-ai/compare/v1.6.3...HEAD
[1.6.3]: https://github.com/nuk3s/soc-ai/compare/v1.6.2...v1.6.3
[1.6.2]: https://github.com/nuk3s/soc-ai/compare/v1.6.1...v1.6.2
[1.6.1]: https://github.com/nuk3s/soc-ai/compare/v1.6.0...v1.6.1
