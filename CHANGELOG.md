# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and the project aims to follow
[Semantic Versioning](https://semver.org/) from 1.0 onward.

## [Unreleased]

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

## [1.6.0] - 2026-10-21

### Dependencies

- `aiohttp` 3.14.5 and `certifi` 2026.10.19. pip-audit found four CVEs in aiohttp 3.14.3 and
  one advisory in certifi 2026.4.22.
- `virtualenv` 21.14.12, `packaging` 26.3 and `distlib` 0.4.4. pip-audit found five CVEs in
  virtualenv 21.14.1. The newer virtualenv needs packaging 26.
- GitHub Actions: `docker/build-push-action` 7.4.0, `docker/login-action` 4.6.0,
  `docker/setup-qemu-action` 4.4.0, `docker/metadata-action` 6.2.0,
  `docker/setup-buildx-action` 4.4.1 and `astral-sh/setup-uv` 10.3.0. The docker actions move
  to the Node 24 runtime. The workflows use no input that these versions removed.

### Operator workflow (2026-10-20)

- **Act on a waiting action from the list.** The Investigations list of runs with a waiting
  action shows each action on its row, with the write named on its button and Dismiss. Both use
  the routes of the action card. A write on a run that a newer run replaced answers 409. Select
  rows and press Dismiss actions to dismiss their waiting actions with one confirm. The result
  line names each row and offers Undo for the press.
- **One action rule.** The action card, the list row, the needs-you count and the execute route
  read one rule. A write is off on a replay and on a superseded run. A write is off on a
  promoted finding or lead, and on a document that a promotion uses as its anchor when the
  document is not a Security Onion alert. A write is off on a run with no alert, on a comment
  with no case, and in the demo. A write is also off when it disagrees with the analyst verdict
  on the alert. Each case states its own reason. The execute route refuses a write against the
  analyst verdict with 409 `analyst_verdict`. New fields on `GET /api/v1/investigations/{id}`:
  `blockedReason` on each action, `writeBlockedReason`, `alertCases` and `alertCasesComplete`.
- **The anchor of a real alert.** The anchor rule refused every Security Onion write on a
  document that a promotion uses as its anchor. On the range, lead 17 cites a real Suricata
  alert, and the execute route refused "Escalate to case" on the investigation of that alert.
  soc-ai now asks the grid whether the alert feed holds the anchor document, with the alert
  filter of the Alerts page and no time window. A real alert takes the write, the ack and a new
  run with writes on. Telemetry keeps the refusal, and its reason now reads "A promoted lead
  uses this document as its anchor. The document is not a Security Onion alert." One search
  answers a page of rows, and the answers stay in memory for 6 hours. When the grid does not
  answer, the write is off with the new code `anchor_unread`. The execute route,
  `POST /api/v1/alerts/ack-events`, `POST /api/v1/hunt` and request-more-info then answer 503.
  Bulk re-hunt skips the run with the same reason. `POST /api/v1/hunt` over a telemetry anchor
  of a lead now runs with Security Onion writes off, like `POST /investigate`.
- **The needs-you count holds actions that can run.** The count, the badges, the bell and the
  pending filter leave out an action that no person can execute. The run page keeps it with its
  reason. On the range, 8 of the 9 counted actions were on promoted findings.
- **The cases of an escalate.** The escalate card and the row confirm name and link each case
  that the alert is already on. A press then opens no second case and records the action as
  done. The scope of an escalate adds `cases` and `casesComplete`.
- **Same flow.** An Alerts group names the other groups on its network flow: an alert of each
  group with the same community id within 1 hour of the other, or an alert of each group between
  the same two hosts within 5 minutes of the other. A community id repeats across days for
  fixed-port traffic such as NTP, so the community id link has a time bound too. The chip warns
  when the verdicts are opposite. A report shows the same block, and Show in Alerts opens the
  row of each sibling. The Alerts screen asks for it with
  `GET /api/v1/alerts?links=true`. The read costs at most two searches and stays one minute for
  each window. When a size limit cuts the read, the count reads "at least" and the list says
  that it can be partial. New fields: `siblingsPartial` on each row, and `partial`,
  `windowFrom` and `windowTo` on the new route `GET /api/v1/alerts/siblings`.
- **The case of an escalated alert.** The escalate confirm and the escalated marker on a row
  link the Security Onion case that the alert is on.
- **Bulk decisions on leads.** The Hunts page selects leads. One press dismisses, reopens or
  hunts the selection. The confirm states the count and the skips. A bulk hunt starts at most 3
  hunts. Undo stays for 2 minutes. New routes: `POST /api/v1/hunts/leads/bulk-dismiss`,
  `bulk-reopen`, `bulk-dismiss-again` and `bulk-hunt`, and `GET /api/v1/leads/bulk-hunt-plan`.
- **Cancel a backtest.** `POST /api/v1/backtest/{id}/cancel` stops the run after the alert in
  flight. The run keeps the results it finished and reads "Cancelled after N of M alerts."
- **Check one stranded escalation.** "Check Security Onion now" on the Status page re-reads one
  escalation claim and settles it when Security Onion confirms the case. It writes nothing to
  Security Onion. The result links the case it found. New route:
  `POST /api/v1/escalations/check`, with the field `case_url`.
- **Generated password banner.** Every page shows a banner while the account still uses the
  generated password. The banner opens Change password.

### Dogfood fixes (2026-10-19)

A dogfood on the attack range and on a fresh install with authentication on found 141
defects. The range sensor was down from 2026-10-15 to 2026-10-19, and many defects came from
that real outage. Migration 0064 adds the `grid_gaps` table.

**Grid gaps**

- soc-ai records a grid gap when the grid stays unreadable for 3 minutes. It closes the gap
  when the grid answers again. The ledger survives a restart.
- The sweep also records a gap when most hosts of a plane go dark in the same hours. One quiet
  host among busy hosts still gets its departure.
- The sweep does not score the hours of a gap or the settle margin after it. The new setting
  `grid_gap_settle_minutes` sets the margin. The default is 60.
- A profile stores a gap hour as missing. The baseline no longer learns the outage as zero.
- A hit inside a gap does not count toward the daily hit limit of its analytic.
- A closed gap stays in the bell for 24 hours. The Dashboard, Alerts, Hunts and the host page
  show a strip for each gap in the window. The Alerts empty state no longer says "The grid is
  quiet" over a gap.
- The general chat and a hunt get one fact line for each gap in their window.
- New route: `GET /api/v1/grid/gaps`.
- An operator can record a gap that soc-ai did not see: `soc-ai grid-gaps add --start --end`,
  or `POST /api/v1/grid/gaps` as an admin. `soc-ai grid-gaps list` prints the ledger.
- "Review N hits in this gap" lists the hits that a gap wrote. soc-ai selects a hit when its
  event window lies inside the gap and it is not a spike. The drawer states the reason under each
  hit it does not select. The operator can change each selection. One confirm marks the selected
  hits benign with the reason `grid_gap`. The marks have no undo.
- `POST /api/v1/grid/gaps/{id}/hits/benign` requires `ids`. A body without `ids` answers 422.
  A selected id that left the gap list answers 409.
- The hold card of an analytic says how many of the hits that broke its limit fall inside a
  gap. It offers **Return to live** when the gap hits alone broke the limit. A spike inside a
  gap does not count toward the offer. The card still
  finds the hold after the next sweep marks those hits shadow.
- The lead page leaves benign observations out of its weight.

**Verdicts and writes to Security Onion**

- Auto-acknowledge never acts on an alert that carries an analyst verdict other than false
  positive. The guard covers a re-run and the cluster fan-out.
- A re-run reads the analyst verdict. Re-run, Deep re-run and Request more info ask first when
  an analyst verdict stands on any run of the alert. The confirm names that verdict.
- The investigation page and the Alerts row name an analyst verdict that stands on another run.
- A new run from a backtest replay asks first. The confirm says that the new run becomes the
  live verdict of the alert.
- Bulk Re-investigate skips an alert that carries an analyst verdict.
- An override on a superseded run gets 409. The console turns off Re-run and Override on a
  locked record and says why.
- An Alerts row opens the newest complete run of its alert.
- The Acknowledge button and the escalate confirm state what one press writes, with the caps. A
  second press names what is already done.
- The rule prevalence window ends at the alert time.

**Hunts, leads and analytics**

- The Analytics tab and the Status page show a failed or blind sweep. They no longer show a
  green "live" over failed runs.
- An observation finding is no longer an investigation subject. The outcome counts threat
  findings over all findings. A card names an investigation that it shares.
- A lead that soc-ai closed on the verdicts of its hunt says so.
- Every unread shadow hit counts and lists on every surface.

**Hosts and entities**

- The entity page reads every key of a machine. An address and a name of one machine show the
  same counts.
- The host page lists the investigations of the machine. `GET /investigations` takes `entity`.
- The Users card reads Windows logons.
- The Connections rate divides by the window hours that hold records. It counts the part of
  each edge bucket inside the window, and it leaves out the hours of a grid gap. The 7d rate
  divided by 192 hours on a 168-hour window. `GET /dossiers/{ip}/activity` adds `window_end`.
- Every relative age reads one rule. The host header, the facts and the entity page read
  "30h ago" where the lists read "1d ago". An age from 60 days reads in months.
- The host header reads "last grid event". The entity page reads "last soc-ai record".
- A stale traffic pattern shows its stored sentence. It read "a traffic pattern".
- The Role filter says that a guessed role also counts in "weak guess" or "old guess".
- The bulk note and its Undo show the role label. They showed the role identifier.

**Sign-in, Settings and Status**

- An admin cannot reset their own password in Settings. The new command
  `soc-ai users reset-password <name>` recovers a locked-out admin. `soc-ai users list` prints
  the accounts.
- The sign-in page states the real transport. With authentication off, it says so.
- Number fields no longer clip their values. A field now has room for its spinner.
- Data sources shows the grid in its first row, with the state of the health probe and the
  event index pattern. The blocklist row names the feeds that the config loads.
- The Notification webhook section links to Settings > Notifications. It said "above".
- API keys turns off Set and states the reason when CONFIG_SECRET_KEY is not set.
  `GET /config/api-keys` adds `can_store` and `store_hint` to each row.
- The blocklist remedy in Diagnostics names the feeds and shows its command as code.
- Each setting shows DEFAULT, ENV or DB. "Use the default" removes a database override.
- A model check that meets only transport errors reads "could not measure" and raises no alarm.
- The Status page shows the dependencies and each scheduled job.
- "Danger Zone" is now "Connections". It shows the current values and tests an edited value.
- An API token has a name. Revoke asks first.
- New doctor rows: `admin password` and `backups`. An empty alerts feed is WARN.

**Dashboard, shell and chat**

- The needs-you count leaves out actions on backtest replays.
- The Dashboard, Hunts, Investigations and host page keep their window and filters in the URL.
- A custom window means the same hours on every page.
- A chat turn that times out after its tools returned writes a partial answer.
- Chat answers link addresses, leads and investigations.
- Dialogs stay centred and fit the screen.
- `/` opens the Dashboard. An unknown page address opens the console not-found page.

**Text**

- The console, the backend operator strings, the docs and the in-app guide follow ASD-STE100.
- The timeline no longer shows prompt text or internal labels. It names the trigger of a
  deeper investigation. Stored text that the timeline cannot read stays as it is.
- Toasts show at the bottom centre of every page.

### Swarm triage experiment (2026-10-08)

The experiment tests whether a team of agents triages an alert better than the one
investigator, at a cost the owner accepts. The design record is
`docs/dev/specs/2026-10-08-swarm-triage-experiment-design.md`. Production keeps the default.

- **One setting selects the investigator strategy.** `investigator_strategy` takes `single`,
  `spend`, `ensemble`, `advocates` or `planes`. The default is `single`, and the loop runs as
  before. The environment variable is `INVESTIGATOR_STRATEGY`. The override store accepts the
  setting live. The Settings page does not show it, because it is an experiment setting.
- **The loop fills one result object.** The investigation loop hands the pipeline one
  `LoopResult`. Each strategy fills the same object. The steps before and after the loop do not
  change, and the gates do not change.
- **Two advocates and a judge.** The `advocates` strategy runs a threat advocate and a benign
  advocate in parallel. Each advocate is the investigator of the loop, with a mandate and its own
  limits. Each advocate writes a brief: a claim, the records that support it, the strongest
  counterpoint, a confidence word and the gaps. A judge with no tools writes the report from the
  alert context and the two briefs.
- **One worker for each plane.** The `planes` strategy runs one worker for each evidence plane of
  the alert. A worker can use the tools of its plane only. A lead with no tools writes the report
  from the briefs.
- **The judge cites only the briefs.** The pipeline removes from the report each document id that
  no brief carries. The report counts the removed ids. The gates then check each citation that
  is left.
- **Hard budgets.** Each agent has its own limits. The agents of one strategy share
  `agent_tool_calls_limit`. An agent that reaches its limit writes its brief from the evidence it
  has. An agent that fails returns an empty brief with the error, and the judge reads it.
- **Every agent is counted.** Each agent emits the tool, model and usage events of the loop. Two
  new events, `swarm_agent_started` and `swarm_agent_finished`, record the role, the calls and the
  tokens of each agent. The audit trail accepts them, and the timeline gives them a title. The
  report names the strategy when it is not `single`.
- **The vote counts each sample.** The self-consistency vote emitted no usage event for its extra
  samples, so a run with three samples read at the cost of one. Each sample now emits a usage
  event.
- **A run cut at the budget votes.** When the vote re-runs the loop, a run that reaches its tool
  budget votes with the partial verdict that one more call with no tools writes. The first run
  votes the same way. Only a run that raises or ends with no verdict is dropped. Before, the vote
  dropped each run cut at the budget, so an ensemble at 8 tool calls often ran as a single run.
  The `self_consistency_vote` event states `requested`, `voted`, `partial` and `dropped`.
- **A backtest replays a fixed list.** `POST /api/v1/backtest` takes `alert_ids`, a list of 1 to
  200 alert ids. The run replays those alerts in that order and reads the analyst label of each
  from the grid. Each backtest status lists the ids it replays, so the next strategy can replay
  the same alerts.

## [1.5.3] - 2026-10-15

1.5.3 is the detection ladder release. It holds the work from 2026-10-01 to 2026-10-14. The
release note is [docs/releases/1.5.3.md](docs/releases/1.5.3.md). The work started with a fleet
of twelve browser and API dogfood agents on 2026-10-01. The sections below hold what they found
and what changed after.

### Security (2026-10-15)

- **pydantic-ai-slim 1.107.7.** The lock moves `pydantic-ai-slim` and `pydantic-graph` from
  1.107.0 to 1.107.7. The new version closes PYSEC-2026-4283 to PYSEC-2026-4291. The dependency
  audit of the first 1.5.3 release run found them. The pin stays `>=1.0,<2`.

### Alert verdicts follow the time filter (2026-10-14)

- **Runs inside the page window decide the verdict of an alert group.** Everything on a page
  follows the time filter of that page. The verdict counts of a group reached back seven days
  past a 24-hour window. The alerts API now counts only the runs made inside the window. It
  names the worst of them as the window verdict.
- **A group with no run in the window keeps its older verdict.** The Alerts row marks that
  verdict "inherited" and states its age. The Dashboard outcome panel states how many groups
  carry an inherited verdict.
- **The Dashboard and the Alerts list read one verdict.** The verdict filter, the verdict sort,
  the "untriaged" count and the "Needs decision" chip read the verdict that the Dashboard
  breakdown counts. A tile opens a list that holds the same groups. The row pill and the
  confidence column show that verdict too.
- **A custom window reaches the server as a custom window.** The console sent the two bounds
  without `range=custom`, and the verdict counts read the default 24 hours. The console now sends
  the marker. The server also reads the two bounds alone as a custom window. A bound without an
  offset reads in `so_timezone`. The grid query reads it in that zone too.
- **A backtest replay does not decide a window verdict.** The standing verdict already skipped a
  replay. The verdict counts of a group now skip it too.
- **The alerts API adds four fields.** `GET /api/v1/alerts` adds `windowVerdict`, `windowConf`,
  `windowInvId` and `verdictAt` to each group. `verdictCounts`, `worstVerdict`, `worstConf` and `worstInvId` now
  read the runs of the window only. `verdict` keeps its meaning: the standing verdict of the rule.
### Host page window (2026-10-14)

The owner set a rule for every page. The time filter of a page filters everything on it. A
number that the filter does not change says its scope in words on the screen. A hover title is
not a label.

- **The host page shows every open lead on the host.** The page read the newest 50 leads of all
  hosts and kept the leads on this host. A host lead older than those 50 did not show in the
  first lines or in the leads list. The server now filters the leads by host before the row
  limit. The filter reads every address and every name of the machine.
- **The lead counts read the whole set.** `GET /leads/count` gives the total for a filter. The
  first lines and the leads heading on the host page and on the Hunts page use this total. The
  heading said at most 50 before. When the list holds fewer leads than the total, a line under
  the list says so.
- **Each count says its scope.** The leads heading says "all open" on the Needs decision and In
  progress tabs, and "all time" on the Closed and All tabs. The first lines of the host page say
  "all open leads" beside a lead and "last 7 days" beside a verdict count.
- **The sweep counts say their window.** The event count in the host header, the Events columns
  of the Addresses table and the connection counts under Why? say "last 14 days". The number is
  the "Dossier window (days)" setting. `GET /dossiers/{ip}` gives it as `lookback_days`.
- **`GET /leads` takes `entity` and the status `open_or_hunting`.** A blank `entity` gets the
  answer 422 `entity_required`.
### Page windows (2026-10-14)

The owner set a rule for every page. The time filter of a page filters everything on it. A part
that the filter does not filter states its scope in visible words. A tooltip is not a label.

- **The Needs-you tile states the scope of each line.** Leads read "all open" and shadow hits
  read "all unread". Alert groups read "last 7 days", and verdicts and actions read "last 30
  days". The total says that it is the sum of the lines below. With no work, the tile names
  every scope in one sentence.
- **The shadow-hit tile reads "all unread".** Its link reads "Read the last 7 days on Hunts",
  because the hits block on Hunts lists 7 days.
- **The recent list on the Dashboard obeys the page window.** It listed the newest runs of any
  age. An empty window now reads "No investigations in the last 15 minutes." View all opens the
  same window. The running tile keeps its scope words while Auto-Investigate runs.
- **The tuning nudge states its two scopes.** Alert counts cover the last 7 days. Verdict counts
  cover all investigations. The summary route sends the window as `volume_window`.
- **The Hunts header counts the whole window.** The header, the section badge and the type chip
  counted one page of 100 rows, so a window of 140 hunts read "100 hunts". The new route
  `GET /hunts/totals` counts every hunt in the window, per type. A line under the table states
  how many hunts of the window the table shows. When the totals do not load and the page is
  full, the counts read "100+".
- **The Needs-you strip on Hunts states its scope.** Shadow hits read "all unread" and leads
  read "all open". The hit link reads "Read the last 7 days", because the hits block lists 7
  days.
- **Bulk Investigate names its window.** The header sweep reads the last 24 hours, whatever the
  list window is. The button, the progress line and the summary now say "last 24 hours". The
  console sends the range to the server. A selection names no window.
### Notifications (2026-10-14)

- **The bell panel accounts for every unit of the badge.** In production the badge read 309 and
  the panel listed 12 rows, all shadow hits. A "Needs you" block now sits above the events. It
  states each part of the count with its scope, and links to its list. Examples are "300 shadow
  hits are unread, all unread" and "2 verdicts need more info, last 30 days". The words match
  the Needs-you tile on the Dashboard. The parts add up to the badge. A
  part the server could not read says so.
- **The panel lists events only.** The block holds the leads and the shadow hits, so the panel and
  the Notifications page do not show them again as rows. `GET /notifications` takes
  `events_only=true` for this.
- **Show more loads more rows.** `GET /notifications` takes a `limit` from 1 to 200. The default
  stays 12. The cap of each source grows with the limit, so a larger limit returns more rows.
  The panel and the Notifications page load 20 more rows for each click.
- **Dismiss all replaces Clear all.** The confirm step states what happens. Dismiss all hides every
  event up to the moment the panel loaded. This includes the events that the panel did not load.
  It marks every unread shadow hit up to that moment as read on the server. Leads, alert groups
  with no verdict, verdicts that need more info and recommended actions are decisions, and they
  stay. An altered audit record stays too, because the server marks that notice undismissible.
- **Dismiss all marks only the hits it named.** The confirm step names a count of shadow hits,
  and the call sends that count. A sweep can commit a hit after the count was read. When the
  write would mark more hits than the count, the server marks none and answers 409
  `shadow_hits_changed`. The panel then asks the analyst to check the new count.
- **A new route marks the shadow hits read.** `POST /hunts/shadow-hits/read-all` takes a `before`
  time. It marks every unread shadow hit born at or before that time as read, in one write, and
  writes a `shadow_hits_read` audit record. A hit born later stays unread.
- **Each notification row carries its time.** The `at` field holds the moment the row describes,
  as ISO-8601 UTC. `GET /notifications` takes `after`, the time of the last Dismiss all, and
  leaves out the dismissible rows up to it. Hidden rows then take no place in the limit.
- **The Notifications page header states the loaded count.** It said "the 10 newest". It now says
  how many items loaded and whether more exist.

### Dashboard true positives (2026-10-13)

- **The outcome breakdown counts a group under its worst verdict.** A group took the verdict of
  the newest run of its rule. In production, the rule "GPL SHELLCODE x86 setuid 0" held one true
  positive and five later false positives on other sources. The breakdown read "True positive 0",
  and the true-positive tile read 1. The breakdown now uses the worst verdict, which the Alerts
  row already shows as a chip.
- **The Alerts list filters and sorts by the same verdict.** The "True positive" tile opens the
  Alerts list with that filter. The list now holds the group that the tile counted.
- **A run in flight and a pipeline fallback do not hide a verdict.** A group with a running
  investigation counts under the verdict it holds. A group whose newest run fell back still
  names an older true positive.

### Owner's pass 2026-10-07

- **One chat on every page.** The chat bubble on the investigation, host and hunt pages and the
  Dashboard chat panel are now one Ask soc-ai panel. The panel slides in from the right. It has
  the same width and header on every page. The button at the right end of the top bar opens it.
  The label names the object of the page, for example "Ask soc-ai about this host". The panel
  keeps one thread for each scope, states the scope at the top and has a switch to the general
  thread. The key `c` opens the panel, and Esc closes it. The Dashboard slot holds a card with
  the three starter questions. A lead page has a chat now, on the new routes `GET`, `POST` and
  `DELETE /api/v1/hunts/leads/{id}/chat`. The setting `general_chat_enabled` is now labelled
  "General chat".
- **The peer diagram and the hunt map use a graph library.** Both diagrams now draw through one
  `Graph` component on React Flow 12.12.0, with a d3-force layout. Each label shows whole, and no
  label overlaps another. The host page puts the host in the centre and its peers on a ring. The
  size of a peer and the width of its line show the connection events. A peer that an alert names
  is red. The hunt map joins each finding to the hosts it names, and a threat finding draws red
  lines. A node opens its page, and a hover card states its facts. "Reset view" fits the diagram
  to the panel. The investigation graph uses the same component and loads on demand.
The owner asked two questions: "What is the difference between hunt and promote?" and "What is
the user flow?" This section holds what changed on the screen.

- **A lead offers one verb.** The lead button reads "Hunt this lead". The lead page states the
  verb under its actions: "Hunt this lead. The hunt investigates what it finds and brings back the
  verdicts." The hover states what a hunt returns. It also states that a hunt takes no action in
  Security Onion.
- **"Open an investigation" is the manual control on a finding.** The hunt page shows it on a
  finding with no investigation. "Promote" is gone from the lead page, the lead row and the lead
  bar of the hunt page. The lead bar offers "Dismiss lead". The API routes keep their names.
- **A link to an investigation reads "View investigation".** "Open investigation" was one article
  away from "Open an investigation".
- **The lead timeline names the act.** The store keeps the decision word `promoted`. The timeline
  reads "dan opened an investigation on this lead", and the chip reads "investigation opened".
  The refusal of a closed lead uses the same words.
- **A flow strip names where each object sits.** The alert drawer, the investigation page, the
  lead page and the hunt page carry one line under the header. The line names each step of the
  flow and its state: done, current, next or not yet. A done step links to its object. The next
  step names the control that moves the flow, for example "Hunt this lead", "Acknowledge" or
  "Re-run investigation". The line wraps on a narrow window.
- **The chain of each object.** An alert reads Alert, Investigation, Verdict, Action in Security
  Onion. A lead reads Hit, Lead, Hunt, Investigations, Verdicts, Actions. A manual hunt starts at
  its objective. The Investigations step counts the findings with a finished investigation, for
  example "2 of 3 done". A failed run names "Re-run investigation" and never shows a verdict.
- **The strip reads the hunt investigation fields.** It reads `findingsInvestigated` and
  `findingsTotal` on the hunt. It reads `investigationId`, `verdict`, `investigationStatus` and
  `pendingActions` on each finding. An older server sends the `investigation` block of a finding,
  and the strip reads that block.
- **The landing page is the Overview.** The page title reads "Overview". Under the Needs you tile
  one sentence states the flow: "Alerts and sweeps come in. soc-ai triages, hunts, and
  investigates what the hunts find. You decide in Needs you. Your actions go to Security Onion."
  The "How this flows" link follows it. The tile shows no ellipsis while the count loads.
- **The chart draws both paths.** The "How this flows" chart draws the alert path beside the sweep
  path. Both paths end in an investigation, a verdict and an action in Security Onion. The chart
  uses the words of the controls: "Hunt this lead", "Open an investigation" and "hit". It defines
  the two verbs. The drawer title is "How this flows", the name of the link.
  `tests/test_hunting_flow_chart.py` keeps the console copy and the docs copy identical.
- **The guide states the flow.** `docs/WEBUI_GUIDE.md` opens with a section, "The flow". It names
  the alert path, the sweep path, the one queue and the two verbs. `docs/HUNTING.md` states hunt
  and open an investigation in two sentences in its lead section. Both state the rule: a hunt is
  not finished until its findings are investigated.
- **The tags have their own column.** The chips of a row sat beside its title. Each title
  started at a different place, and the list looked jagged. The chips now sit in one Tags column
  at the end of the row. The column has one width and one order on the Investigations list, the
  Alerts list, the Hunts table and the Dashboard recent list. The order is type, hunt subject,
  hunt kind, depth, synthetic evaluation, backtest replay, handled counts, dismissed, superseded,
  related runs and chat count. The title cell holds the title only, and the whole title wraps in
  it. Each table fits a window of 1280 pixels. A narrower window scrolls the table sideways.
- **The console shows the whole text.** The owner banned the ellipsis. A title, a rule name, a
  host name, an address and a notice no longer stop at "…". The text wraps in its cell. The
  console has no `truncate` class, no line clamp and no middle cut of a rule name. A loading line
  reads "Loading" or "Reading the leads" beside a spinner. A count in progress reads "counting". A
  sentence names the whole investigation ID, and the About panel names the whole commit.
- **The backend sends the whole text.** Titles, reasons, errors, doctor lines, bell lines and
  webhook bodies no longer stop at a character count with "…". A progress line such as
  "Searching" has no dots. A text that goes to the model keeps its bound, and the cut ends in
  "[truncated]". A database column or an external API keeps its bound too, with no ellipsis.
- **Two tests hold the ban.** `frontend/src/noEllipsis.test.ts` reads every console string. It
  fails on "…", on "..." and on a class that draws an ellipsis. `tests/test_no_ellipsis.py` reads
  every backend string. It fails on a string that ends in "..." or holds "…". Five model prompts
  keep a placeholder, and the test names each one with the reason.
### Hunts investigate their findings (2026-10-07)

- **A hunt investigates its findings.** After the report lands, the hunt opens one investigation
  for each finding that names an entity. A visibility gap, a failed query and a clean observation
  are not investigated. The actor is `system:hunt`. The investigation runs on the document the
  finding cites, else on the evidence of the lead. A finding with no document reads failed with
  that reason. The first range re-hunt reported a threat finding with two hosts and no citation,
  and a citation rule left it uninvestigated.
- **The lead pages read the hunt by its verdicts.** The lead list and the lead page label a hunt
  with the counts the hunt page prints, "2 of 2 findings are threats". A lead the hunt closed on
  those verdicts reads the hunt tail in its flow strip.
- **The hunt reads Investigating until the last one ends.** Two investigations run at a time, the
  highest severity first. The findings section reads "Investigating 2 of 3 findings". A failed
  investigation counts as ended. A cancel of the hunt stops its investigations.
- **The cap is a setting.** `hunt_findings_investigate_max` caps one hunt at 20 by default. A
  finding past the cap reads "Over the cap, open by hand." `hunt_findings_investigate` turns the
  phase off. Both apply live from the Config screen.
- **One investigation per subject.** A running or complete investigation of the same alert or the
  same subject from the last 7 days is reused. A re-hunt of a lead opens no second investigation
  for an unchanged finding. A failed run, a fallback and a backtest replay are never reused.
- **The outcome reads the verdicts.** A hunt reads "2 of 3 findings are threats" or "No threat
  confirmed". The bell reads "Hunt finished: 2 of 3 findings are threats".
- **The lead closes itself.** When every finding of a lead hunt has a verdict, the lead closes as
  promoted in the hand of `system:hunt`, with each verdict recorded. A finding with no verdict
  leaves the lead to the analyst.
- **Each finding card shows its investigation.** The card shows the verdict, the confidence word,
  the actions that wait and a link. The API carries `findingsInvestigated` and `findingsTotal` on
  the hunt, and `investigationId`, `verdict`, `confidence`, `investigationStatus` and
  `pendingActions` on each finding. Migration 0063 adds the columns.
- **The usage report counts them.** `soc-ai usage` lists the entry "Hunt finding investigation" and
  prints `hunt findings investigated: N`.

### Dogfood 2026-10-06, the investigation page

- **The ack card states its scope.** "Acknowledge alert" acknowledged every unacknowledged alert of
  the rule from the last 7 days on one click. The card now states the scope before the click, for
  example "Acknowledge 9 alerts of this rule from the last 7 days, on 2 hosts." A confirm step
  follows, with "Acknowledge this alert only". The receipt states the count. The group ack leaves
  an alert with a true positive or a needs more info verdict open. The new route
  `GET /investigations/{id}/actions/{index}/scope` returns the plan, and the execute route takes
  `{"scope": "group" | "alert"}`.
- **Every write asks first.** Escalate and Dismiss on a recommended action, the settled bar and the
  Alerts list Escalate have a confirm step. The escalate confirm says "Open one Security Onion
  case for this alert". The Alerts list confirm names the count of cases.
- **A dismissal is stored.** Dismiss goes to the server with the actor and the time. A reload and a
  second analyst see it. The card offers "Undo". The new routes are
  `POST /investigations/{id}/actions/{index}/dismiss` and `.../restore`.
- **An executed action names who and when.** The card reads "Executed by auto-ack at 03:12" or
  "Executed by <user> at <time>". When Security Onion shows the alert as not acknowledged, the
  ack card does not say executed. It offers the ack again and names the earlier write.
- **A replaced run says so.** "Request more info" and "Re-run" start a new run. The older page now
  shows "A newer run on this alert reached true positive (0.65). Open it." Its actions are off.
  The detail carries `supersededRun`.
- **An override replaces the headline and the actions.** The headline reads "Verdict set by
  <user>: <reason>". A true positive gets one escalate and no ack. The model paragraph folds
  under "soc-ai said before the override". A toast confirms the save. The dialog lists the
  verdicts as labels and preselects nothing.
- **Each entity is a link.** The ends of the alert, the Alert details, the Host context, the
  Entity scope and the entities the rationale names link to their pages through `EntityLink`.
- **The confidence has a word.** Under the number the card reads High, Medium or Low confidence.
  The tooltip names the thresholds, 0.80 and 0.70. The rule severity sits in its own row.
- **The open question comes from the rationale.** A run with no recorded question shows the
  sentence of the rationale that names the gap.
- **A slow document read shows a spinner.** After 2 s the drawer reads "Fetching the raw event
  from Security Onion".
- **A failed check folds.** A failed tool call reads "A follow-up check could not run" with the
  error behind a toggle. The OQL whitelist adds `system.auth.ssh.event` and
  `system.auth.ssh.method`. The parser maps the alert names the model sees, such as
  `event_action`, to their grid fields.
- **The headline names evidence in words.** Field paths move to the cited evidence chips. A tool
  id reads in words. The report prompt asks the model for a plain first rationale.
- **The chat acts.** "Resolve in chat" opens the chat and asks "What would resolve this
  verdict?". A starter chip asks on click. A proposal equal to the current verdict offers no
  Apply. A true positive proposal offers "Escalate to case" inline.
- **The Oracle row explains itself.** It reads, for example, "Oracle review: not needed.
  Confidence 0.70 is above the review band." With the Oracle off it says so. The failed run page
  no longer names `investigation_run_timeout_s`. The model reasoning is "Model scratch work",
  folded, with a note that it is not evidence.
- **A promoted investigation names its finding first.** The page shows "Promoted finding: F2,
  <title>" with its evidence and its hosts. The hunt prompt sits behind "Show objective".
- **The drawer moves to the next alert.** The drawer has "Next", and j and the down arrow open the
  next report. The drawer shows Alert details: rule, source, destination and user.
- **A running run names its step.** The page reads "Now <step>" and states how long runs on this
  grid take, from the median of the newest finished runs.
- **The page uses plain words.** The timeline groups read "Context gathered", "Intel look-ups", "Follow-up
  queries", "Checks", "Verdict" and "Oracle review". The page title is the rule name, and Delete
  moves to a More menu. An Alerts row that cannot count its handled alerts shows one "uncounted"
  chip in place of two "?" chips.
- **A backtest replay offers no write.** The settled bar does not render on a replay, and the
  closed actions of a replay read grey.

### Dogfood 2026-10-06, hosts and entities

- **Each entity is a link.** The new `EntityLink` component links a host, an address, a user or a
  domain to the page for it. A machine opens its page. Any other value opens the entity page.
  The investigation API sends an `entities` list with the type, the machine key and the link of
  each value the run names.
- **The entity page says who the value is.** The page states the type of the value: an internal
  address, an external address, a host name, a user account or a domain. It counts the open
  leads and the true-positive verdicts that name the value. It gives the first and the last
  sighting. A value with no record gets the sentence "soc-ai knows nothing about it yet." The
  leads and the observations on the value show for every type.
- **An address with no machine opens the entity page.** The `/entity` route sent each private
  address to the host page before it read anything. An address that no machine holds then
  opened the "never seen" card. The entity page now asks which machine holds the value. The
  "never seen" card links the entity page.
- **The palette finds users, domains, addresses and hunts.** The new route
  `GET /search/entities` searches the accounts that leads and observations name, the domains of
  the machines, the addresses that no machine holds, and the hunt ids and objectives. Each
  palette result has a second line, so two results with the same name read apart. A result set
  from the previous query no longer stays on screen after the query changes.
- **The host page opens on its open work.** The first lines state the open leads and their
  state, for example "Lead 11 waits on a decision. Its hunt found threats." The alert verdicts of
  the last 7 days follow, then the identity sentence. The sentence "Nothing else is known about
  it yet" shows only when the host has no open lead, no verdict and no identity fact. The leads
  and the observations sit above the peer graph.
- **The Alerts card names its two systems.** The card reads "Alerts raised · 7d". A second line
  counts the alert verdicts on the host. The card says that it always counts 7 days. The Peers
  panel no longer shows the verdict of the latest investigation.
- **The profile panel reads the profile setting.** With profiles on, a host with no profile reads
  "This host has too few events for a profile." The dossier API sends `profiles_enabled`.
- **The agent banner agrees with the header.** The banner "No agent reports from this machine"
  shows only when no agent ever reported. A late agent reads "The agent last reported 4 days
  ago." The header and the primary row of the address table show one last-seen time.
- **The Hosts search finds an address by its last parts.** ".31" and "2.31" find 192.0.2.31. A
  cut through the middle of a part still finds nothing.
- **Each summary card lists what it counts.** The Needs attention card reads "37 need
  attention: 34 out of date, 3 never built", and each number links the machines it counts. The
  list takes the filters `health=attention`, `health=stale`, `health=broken` and
  `conflict=yes`. The summary API adds `out_of_date`. A card at 0 opens an empty filtered list.
  The address view of broken builds is gone. A machine with no clean build states the sweep
  error on its row.
- **The Hosts list names its populations.** The role bar reads "across all 37 machines, quiet
  ones too" and groups the three buckets under "No confirmed role": weak guess, old guess and
  no role. The Role menu says which list its counts cover. The panel title reads "Showing 18
  active machines of 37. Show all." While a search is active, a line says that the cards count
  every machine.
- **A click anywhere on a Hosts row opens the machine.** The name link covers the row. The stale
  chip no longer stops the click.
- **A sweep failure reads as a sentence.** "192.0.2.46: TimeoutError:" now reads "The sweep could
  not read 192.0.2.46: the grid timed out." on the host page, on the Hosts list and in the sweep
  error lists.
- **The host page cards name their windows.** The Services card reads "Services · 30d" or
  "Services · last sweep", and says that the 24h and 7d buttons do not change it.
- **The host page explains its words.** A legend under the profile heading defines measured,
  learning, blind and stale. The evidence lines name records in words: "zeek.conn records"
  reads "network connection records". The observations panel says "a sighting counts half as
  much after 48 hours". The leads note defines a shadow lead. A lead card gives its weight at
  formation beside the weight at which a lead forms. A withheld role states its confidence on
  a scale of 1.00 with a word.
- **The facts counter and the identity sentence count inferred facts.** A guess that the
  resolver withholds for age or weak evidence counts, and the sentence says that part of it
  rests on old or weak evidence. A machine with no OS fact reads the OS its agent reports.
- **The Operator note form has one box.** The second Note box is gone from that form.
- **Small fixes on the host page.** A lead card says "alert" once. The role chip shows a mark
  and a help pointer for its tooltip. Three near-equal connection rates read as one number,
  and the tooltip keeps the three.
### Dogfood 2026-10-06, hunt page and analytics

- A hunt has one outcome on every surface. The API field `outcome` holds `threat_found`,
  `no_threat`, `no_answer`, `could_not_run` or `running`. The field `outcome_label` holds the
  words, and `outcome_headline` holds the reason or the gap. The hunt list, the hunt page, the
  lead pill and the bell read the same field.
- A hunt that could not run reads "Could not run" with a grey chip. A hunt that could not answer
  reads "No answer" and names the gap. A run that did not test its objective shows no confidence
  ring, no severity chip and no Promote button.
- The bell reads "Analytic could not run: <title>. <reason>." with the warn tone. The catalog runs
  of one sweep that share an outcome fold into one line. An agent hunt that ended in an error now
  reaches the bell.
- A catalog run reads "<analytic>, last 24 h". A lead hunt reads "Lead 6 hunt: domainadmin on
  SR-DC01" when the dossier names the host. The API field `title` holds the plain title.
- The hunt list holds the catalog runs. The row field `starter` reads `catalog`, and
  `kind=catalog` filters to them.
- A lead hunt page shows "Lead 6 waits on you." with Promote and Dismiss. Delete moves into a menu
  on every hunt page.
- The draft confirm box shows the title, the logic in one sentence, the YAML and the false
  positives. It states how many documents of the source finding the logic matches. It warns when
  the logic only repeats alert rule names. A second draft of one finding keeps the first id.
- The hunt page numbers the findings from F1. The version note of a drafted analytic uses the
  same number. A draft offers Discard.
- The approve box states the shadow record and the end of the shadow week. An approval before the
  end of the week asks a second confirm. The drawer names the end of the shadow week.
- A running hunt states its step, the usual run time on this grid and what it does now. Each search
  names what it looked for. A tool error of a known shape reads as plain sentences.
- The finding button reads Promote. The help line names the detection control only while
  detection authoring is on. The flow chart calls a hit a hit.
- The investigation API carries `promotedFinding`: the finding number, the title, the hosts, the
  attacker and the victim.
- The alert-only severity note reads "Severity held at medium. The finding cites alerts only. An
  investigation can raise it." An ATT&CK technique shows only beside a threat finding. The hosts
  panel reads "Hosts named" when the hunt found no threat. A step for the operator moves to the
  API field `operatorActions`.
- The Analytics tab explains "paused by soc-ai" and has a view for it. A candidate reads "Draft".
  An analytic that the loop has not run yet waits for the next sweep. The filters read Source,
  Method and Applies to. The Operate panel uses the same three method words.
- The origin chain summary reads as plain sentences. A tool citation on a finding reads in words.

### Added

- **The Dashboard panels move and resize.** The panels sit on a grid of 12 columns from
  react-grid-layout. Click Edit layout, then drag a panel by its handle or resize it from its
  bottom right corner. The arrow keys move a panel and Shift with an arrow key resizes it. Reset
  layout puts back the shipped layout, which is the arrangement from before the grid. soc-ai keeps
  one layout for each user account. With authentication off, the browser keeps the layout.
  Migration 0061 adds the `dashboard_layout` table.
- `soc-ai spec-replay` replays the tier 2 detectors hour by hour against the grid. It writes into a
  scratch store and reads the live store read-only. For each profile analytic it reports the hits
  per 100 host-days and the Wilson 95 percent upper bound. It also gives a verdict against the
  budget of one hit per 100 host-days. `--dry-run` prints the plan and sends no search. The profile build takes a
  time anchor, so the replay can build a past day.
- **`soc-ai spec-replay` measures the learned detectors too.** The replay runs the `model`
  evaluator beside the `profile` evaluator by default. `--evaluator profile` or
  `--evaluator model` runs one of them. Each analytic runs at its status on the live install. A
  detector in shadow writes shadow observations, and the replay counts a shadow hit as a hit. The
  report gives the evaluator and the status of each analytic. It folds the seven detector states
  into its state columns the way the analytic ledger does. The dry run names the analytics of
  each evaluator and estimates the searches of the detectors.
- **A shipped analytic can ship in shadow.** A spec file can declare `ships_as: shadow`. On the
  first catalog load, soc-ai writes a shadow status row and a version row that says the analytic
  shipped in shadow. The analyst approves it to live on the Analytics tab. A file without the
  field stays live. A later release that changes the field does not move a retired analytic or an
  analytic in shadow. Before this change, a shipped analytic went live on its first deploy,
  because nothing wrote a status row for it.
- **soc-ai can move a live analytic back to shadow.** The store function `demote_to_shadow`
  writes a version row with the system actor, the reason and the evidence. The observations that
  the analytic wrote stay as they are. A system actor can never approve an analytic to live and can
  never retire one. The store refuses both. The Analytics tab marks a held analytic "held by
  soc-ai". The drawer states the reason, and the version row shows a `soc-ai` chip with the
  evidence.
- **A live analytic that breaches its own limits moves back to shadow.** A spec can declare
  `fire_budget_per_day` and `precision_floor`. After each sweep, soc-ai reads the store and checks
  each live analytic that declares a limit. A breach moves the analytic to shadow with the numbers
  as evidence, and the bell shows the change. The precision compares two sets of hunted leads over
  30 days. The first set reached a promoted finding or an investigation. A hunt closed the second
  set clean. It counts only when 5 or more leads are decided. The window starts at the latest approval
  to live, so one breach causes one demotion. The new setting `analytic_self_heal_enabled` is on by
  default. An analytic with no limit never moves.
- **Learned detectors run in shadow.** An analytic gains a third evaluator, `model`, beside
  `match` and `profile`. A `model` analytic names a detector and its parameters, and the profile
  sweep runs it every hour. A hit is an observation with source `model`. It carries the
  statistic, the baseline value, the documents, an OQL query and a reason sentence. A detector
  states one of seven states for each entity it reads, and the sweep notes count them. A hit with
  no document is dropped and counted. Every `model` observation is shadow until the analytic
  lifecycle work lands. See `docs/HUNTING.md`, "Learned detectors".
- **`model-cross-plane-silence`.** One telemetry plane of a machine falls silent while another
  plane of the same machine keeps its expected count. The planes are the six host coverage planes
  and the sensor's network flows. Each plane is compared with the same hours of the week in the 4
  earlier weeks. A hit cites the last document of the silent plane and a document of the live
  plane. The detector is meant to replace `profile-connection-rate-collapsed` on machines that
  ship two or more planes.
- **`model-logon-chain`.** A session lands on host B. Within 15 minutes, B makes its first logon
  attempt to a third host outside its learned edge set. The edge set is learned over
  30 days from Windows 4624 logons of type 3 and 10 and from sshd Accepted lines. A hit cites the
  session document and the attempt document.
- `soc-ai validate-batch --local` runs a batch with no oracle grade and no cloud egress. The synth stratum still scores each verdict against the planted truth.
- `scripts/eval/run-arm.sh` runs one arm of the two-arm synthetic eval. It runs `synth-clean`, a local `validate-batch` with five repeats of every scenario, and `synth-clean` again. `SOC_AI_CLI` lets a second checkout run its own code.
- `scripts/eval/compare-arms.py` compares two batch directories. It prints the synth stratum recall and precision, the flip rate and the usage per run of each arm. It also prints the strict passes of each scenario and the change in input tokens.

- **The Oracle rule mode.** The setting `oracle_rule_mode` selects the rule that sends a verdict to
  the Oracle: `classic`, `shadow` or `uncertainty`. The default is `shadow`. In shadow mode the
  classic verdict-class rule decides. Each run also records an `oracle_shadow` event with the
  reason that the uncertainty rule would give. No Oracle call comes from that event. Detection
  tuning shows the tally of the last 7 days: what each rule sends, by reason, and the overlap. A
  replay of 30 days of production found 38 cases a month that only the uncertainty rule sends. The
  Oracle has never seen one of those cases. A shadow week shows the disagreement before the switch.
- **The Oracle route pauses after a usage limit.** When the gateway answers with a usage limit,
  soc-ai makes no Oracle call until the reset time that the message or the `Retry-After` header
  names. When neither names a time, the pause lasts one hour. Three server errors in a row also
  start a pause of one hour. Each escalation in the pause writes an `oracle_skipped` row with the
  reset time and keeps its local verdict. The doctor and the preflight gain an "oracle route" row.
  The bell gets one row for each pause, and the webhook gets one message. The new setting
  `notify_on_oracle_failure` is on by default. From 2026-09-10 to 2026-09-14, 69 calls went to a
  route at its weekly limit.
- **The proxy path takes a private ACME CA.** `scripts/tls-proxy.sh enable <domain> acme
  <directory-url> <root.pem>` puts Caddy on a certificate from an ACME CA on your network,
  for example step-ca or a Caddy `acme_server`. Caddy obtains and renews the certificate. No
  key leaves the CA. The script copies the CA root into `./certs/acme-ca-root.pem` and checks
  that the served chain ends at it. A new `acme_ca` snippet in the `Caddyfile` carries the
  directory URL and the root. Before this change, a fleet with its own CA had to copy a
  certificate and a key by hand at each renewal.
- **soc-ai can keep the store in PostgreSQL.** Set `SOC_AI_DATABASE_URL` to a
  `postgresql+asyncpg://` URL. SQLite stays the default. SQLite has one writer, and at
  corporate scale the scheduler, the sweeps and the console contend for it. The same
  migration chain builds both stores, and every timestamp stays naive UTC on both. The compose file
  has an optional `postgres` service under the `postgres` profile, and `./setup.sh` asks on a
  fresh install. `soc-ai store migrate --to <url>` copies every table of a store into an empty
  store in foreign key order, in one transaction. `--dry-run` counts the rows and lists each
  value that PostgreSQL refuses before the copy writes a row. On PostgreSQL, runbook search
  uses the keyword ranker and chat memory uses PostgreSQL text search. `soc-ai backup` refuses
  a PostgreSQL store and names `pg_dump`. Install the driver with the `postgres` extra. The
  container image includes it. See `docs/DEPLOYMENT.md`, "PostgreSQL".

### Fixed

- The investigation page waits at most 0.75 s for the live acknowledged state of its alert. It waited 3 s on every open while a slow grid answered an id lookup across the whole index pattern.

- A backtest replay never teaches the rule prior and never shows on a host or entity timeline. The fence of the replay reaches both readers.

- multidict moves to 6.9.1 for CVE-2026-104874. The dependency audit of the public mirror found it.
- **The console shows the whole hunt title.** The hunt page header cut the title at 80
  characters with an ellipsis. The header now wraps the title and never cuts it. The Hunts list,
  the scheduled hunts and the re-hunt result wrap an objective to two lines. The bell clamps a
  notice to three lines. A hover on each clamped title shows the whole text. The bell names a hunt
  by the whole head line of its objective. The API cut the objective at 80 characters in the
  middle of a word. The investigation page names its source hunt the same way. The API sent that
  objective cut at 160 characters. The Investigations list wraps a name that came from a hunt.
- **The store keeps the whole finding title.** The catalog writer cut a finding title to 60
  characters before the store. The development range held titles such as "Directory replication
  requested by a non-machin…". The hunt agent cut a model title at 90 characters. Both writers now
  keep the title whole under a safety cap of 500 characters. A finding from before this release
  keeps its cut title.

- The doctor row `index pattern coverage` reads a count that passed the probe budget as grid latency, with the node load as the thing to read. It told the operator to fix connectivity while the reachability rows of the same run passed.

- The doctor `tls` row reads the listening sockets, as the `authentication` row does. It named the configured host, which keeps its loopback default under the systemd unit that binds every address.
- The replay writes its report and its scratch store into a private directory, and the report files read 0600.

- **A blind analytic states why.** The blind reason now shows beside the blind count. The sweep
  notes, `soc-ai priors`, the journal and the analytic ledger carry it. The Analytics API carries
  it in the coverage of a profile analytic. After the deploy of 2026-10-04, the two connection rate analytics were blind on
  every host for 19 hours. The stored baselines held no hourly series, and no surface said so.
  Migration 0060 adds `prior_spec_runs.blind_reason`.
- **A change of the profile shape makes a build due at once.** Each profile row records its shape
  version. The code holds the current version as `PROFILE_SHAPE`. When no host row holds the
  current shape, `shape_due` in `soc_ai/dossier/profile_job.py` gives the reason a build is due
  now. The build reads each host whose rows hold an older shape, whatever their age, and its notes
  and the journal say so. Migration 0060 adds `entity_profiles.shape_version`.
- **`soc-ai spec-replay` says within budget only on enough host-days.** Within budget needs the
  Wilson 95 percent upper bound at or under the budget. A rate over the budget is over budget. The
  new verdict `not enough host-days` covers the rest, and the command exits with 4. The notes name
  the 381 host-days with no hit that a within-budget verdict needs. The range replay read 0 hits in
  7 host-days as within budget, with an upper bound of 35 per 100.
- The replay report names the evaluators it ran and the analytics it left out, in its notes. It runs
  the `profile` evaluator only. The two `model` analytics and the `match` analytics have no rate in
  the report.
- **`soc-ai priors` counts an unmeasurable entity as blind.** The coverage line and each row have
  the four columns of the trail. The CLI printed `unmeasurable=N` as a fifth column, and the journal
  said fewer blind entities than the store. The per-state note keeps the count of each detector
  state. Each row now states the status of its analytic from the effective catalog. A line
  names each profile or model analytic that the sweep did not run.
- The standard class shows `t_query_detections` to the loop. The not-found hint of
  `t_get_rule_content` names that tool, and each such case cost one `search_tools` call. 6 of the
  8 `search_tools` calls on the range eval of 2026-10-05 loaded it.
- The standard class now includes the Windows plane in two cases. In the first, a rule names WMI, DCOM, remote execution, lateral movement, an admin share, pass the hash or Kerberoast. In the second, the session of the alert itself carried DCE-RPC, SMB or Kerberos. The stage 1 eval lost the WMI remote execution scenario because the loop ran without the lateral-movement section.

- A `model` observation is shadow when its analytic is. The evaluator wrote every hit as shadow whatever the status, so an approval to live changed nothing. Both shipped learned detectors declare `ships_as: shadow`, a fire budget and a precision floor.

- A repeated synth plant now carries its own scope key. The renderer kept the bare scenario id that every scenario file writes. The anchor guard refused repeats 1 and up, and repeat 0 read every copy. `--repeats` measured nothing before this fix.

- **A failed Oracle call says what failed.** The `oracle_adjudication_failed` row carries the HTTP
  status, the error class and the gateway's message. soc-ai masks the gateway key and every
  credential value in the message. The reason `no_parseable_verdict` now means a 200 answer with no
  verdict in the body. Production recorded 23 weekly-limit HTTP 500 answers as unparseable.
- **An Oracle verdict changes the local verdict only with evidence.** The Oracle must cite an id
  that the local run retrieved beyond the alert. With the tool loop on, a successful tool call of
  its own also counts. Without evidence, the answer is an opinion on the run and the local verdict
  stands. The auto-acknowledge skips that run. The single-shot path had no such gate. On
  production, 6 answers changed needs_more_info to false_positive with no evidence, and soc-ai
  acknowledged 2 of those alerts.
- **The egress guard learns a host name from free text only in a host shape.** A name under 3
  characters, a path, a run of dots or a common English word stays where it is, as a label. It does
  not join the learned set. A refusal names the rule and the field that a learned name came from.
  With the code before this change, 4 of the 19 stored Oracle refusals still refused.
- **A hunt closes a lead only after it read its evidence.** A hunt can report a visibility
  gap, a failed tool call, an error, a partial read or a budget fallback. Such a hunt keeps the
  lead open under "Needs decision" with the reason. A clean hunt after a hunt that found a threat keeps the
  lead open too. On the range a hunt that could not read the alert documents had closed a lead
  with two critical findings.
- **Every lead decision stays in the history.** Dismiss, reopen, promote, hold and close by hunt
  append to a decision list. Reopen and promote clear the dismissal. Migration 0053 backfills
  the list and clears stale dismissals.
- **A promoted lead's verdict stays on its own host.** The alert observation that a promoted
  lead's investigation writes back no longer lands on another host's lead.
- **The host page joins the hostname.** Observations, leads and baselines keyed on a strong
  hostname now show on the host page of the address. A blind baseline row always states a
  reason.
- **A dossier sweep keeps a role through a partial read.** A served-port read can end in a timeout, a
  shard failure or a port set under half the previous build. Such a read keeps the previous role,
  services and management plane. The host reads "Stale read" and the sweep report counts it.
- **Served ports carry their transport and drop ICMP.** ICMP type numbers no longer read as
  TCP ports. A UDP service reads as udp.
- **The audit chain check reads the newest window first.** The console and the CLI verify the
  last 7 days by default. They stream one page at a time off the event loop, and they keep the
  newest records under the cap. Duplicate sequence numbers from concurrent writers are their own
  condition with exit code 3. The doctor and the preflight gain an "audit chain" row.
- **Egress counts state why they are unknown.** Each row carries a reason when the audit index
  cannot be aggregated. The doctor lists every egress destination.
- **The Analytics tab says when no sweep has run.** A green live dot no longer sits over an
  analytic that never ran. The prior trail records the status each analytic ran under. The
  catalog reads a profile analytic's runs from the prior trail, so a stale error from a past
  sweep no longer shows.
- **Credential values never reach a stored report.** A secret scrub runs before a rationale,
  summary, finding, open question or chat answer is stored and before an export. The key name
  stays and the value reads "[redacted]".
- **An NMI verdict always offers Request more info.** The settled bar never says settled on a
  needs-more-info verdict. The detail reads open questions from the transcript.
- **Cited event ids are links.** The headline, the summary, the validators step and chat
  answers render each cited id as a chip that opens the document. Coverage reads as a percent.
- **Re-run is off while a run is in progress.**
- **The investigation page shows the recorded failure cause.** A permanent cause and a
  superseded run drop the re-run advice. The bell lists only primary failed runs.
- **The investigation host context names each end of the alert.** The detail stores the
  detection type the Alerts grid derives, so a Sigma detection no longer reads "suricata".
- **An unknown alert id gets a 404 before a row exists.** The investigate route and the CLI
  triage command store nothing for an alert the grid does not hold.
- **The redaction preview runs the send path.** The preview tokenises user names the way the
  Oracle client does.
- **The MCP cases tool reads Security Onion 3.3 case documents.**
- **Config Apply keeps the applied value in the field.** The form remounts after the refetch.
- **Slow calls carry their own budget.** Security Onion writes wait 90 s, run starts 60 s, the
  chain check 150 s and the fitness check 90 s. A write that the console stops waiting for says
  the change may still land, and the next poll that shows it clears the notice.
- **The escalate response names its cases.** The toast links each case. Escalate has a visible
  control in the bulk bar and the drawer.
- **The Alerts filters live in the URL.** A reload keeps the window, the severity, the verdict
  and the hide-acknowledged state. A bad filter stops polling and shows the hint.
- **The empty state names the active filter.**
- **The Dashboard verdict tiles open the Alerts list in the same window.**
- **The bell and the health pill close on Escape and on a click outside.** The bell names its
  count. Tab order reaches the rows before Help.
- **With sign-in off the account menu offers no sign-out and no password change.** A status
  write without a session is refused.
- **The shell reads the session before it polls.** An unauthenticated visit sends no protected
  reads before the redirect.
- **The Notifications screen groups rows by their type and states its cap.** Clear all asks
  once.
- **The API refuses an unknown filter value with a 422 and the accepted values.** A junk value
  on a boolean, an enumerated or a bounded setting returns 400. Every error body under /api/v1
  carries a reason and a hint. A bad filter hint names the column and the token.
- **A plain fitness GET never probes.** Only a forced check runs the gateway probe.
- **The health endpoint reports the live probe state.** A probe over its budget reads "slow".
  A flip drops the preflight cache. The agent tools panel reads the live state. One probe
  budget serves the pill, Test ES and the doctor.
- **A backtest refuses unknown keys and keeps a refusal apart from the stored run.** With no
  escalated alert the agreement reads "not measurable". The finish time carries its zone.
- **The request body has a cap.** A body over 1 MiB gets 413.
- **The starters picker reads the Windows planes that exist.** A starter with missing telemetry
  sits under "Not applicable". A failed inventory read is cached for 60 s.
- **Draft an analytic asks first.** The click previews the draft and a confirm step stores it.
  A second draft for the same finding returns the existing analytic. The draft works from the
  stored finding when the grid is slow.
- **The hunt timeline settles with the hunt.** The findings synthesis step reads done, stopped
  or did not finish. A cancelled hunt says why once.
- **The Hosts screen filters withheld roles on the server.** Low confidence and stale are
  separate buckets. The summary and the filter read one source. A stale sweep counts as needing
  attention.
- **Service-discovery names and reverse names are not hostnames.** Broadcast addresses leave
  the census.

### Backtest replays (2026-10-06)

- **A backtest replay writes no observation and forms no lead.** A replay is a measurement on an
  alert that an analyst already closed. Before this change, the verdict of a replay wrote an alert
  observation like a live run. On the development range, a lead formed 74 seconds after the
  replay of the same rule. The store now writes no observation for a replay. At startup, soc-ai
  marks each lead that formed from replays only with the decision `formed_from_backtest`. The
  mark changes no status.
- **A backtest replay sends no notification and writes nothing to Security Onion.** The replay
  runs with auto-acknowledge off. The webhook and the bell skip it. The page of a replay shows
  each recommended action as not executable, and the execute route refuses it with
  `backtest_replay`.
- **The verdict of a replay is not the verdict of its alert.** The Alerts screen, the Dashboard
  true-positive tile and the auto-triage sweep read the live runs only. No other alert inherits
  the verdict of a replay. Before this change, an inherited false positive from a replay could
  acknowledge a live alert. A replay stands alone in the list and takes no primacy from a live
  run of its alert.
- **The Investigations list hides backtest replays by default.** On the development range, 12
  of the 14 true positives of one week were replays. The list and its header figures now count
  live runs only, and the header names the replays it left out. Turn on **Show backtest
  replays** to add them. A grey **Backtest replay** chip marks a replay on the list and on its
  page. `GET /api/v1/investigations` takes `include_backtest=true`. Each row carries `ranBy`, and
  the page carries `backtestReplays`.
### Dogfood 2026-10-06, hunts and leads

- **The leads come first on the Hunts page.** The page reads Needs you, Leads, Analytic hits,
  then Hunts. With no unread hit, Analytic hits is one line: "12 hits in 7 days. None waits on
  you. Show hits."
- **Show evidence lists the documents of a hit.** The hits route sends the document ids of each
  hit, and each id opens the Document drawer. A hit that stores no id has no button. It reads
  "Open lead 7 to read the documents."
- **A hit can be marked benign.** A live hit with no lead offers "Mark benign" beside "Hunt this
  entity". The reason comes from the lead dismissal list. A benign observation counts toward no
  lead, and a repeat keeps the mark. Migration 0062 adds the dismissal columns to
  `entity_observations`. The route is `POST /api/v1/hunts/observations/{id}/benign`.
- **A hit with no lead says why.** The hover states the rule in numbers: "One type at weight
  0.35. A lead needs 0.85 over 2 types, or 1.50 on one type." A removed analytic shows its title.
- **The lead page gives each hunt its answer.** Under "Hunts on this lead" each hunt states the
  first sentence of its narrative and what it could not check. A hunt reads "Lead hunt · 17 steps
  · 6 min · 0 threat findings". The id moves to the hover.
- **The lead pill states the worst hunt outcome on record.** A lead whose earlier hunt found a
  threat reads "Hunted · An earlier hunt found a threat" in red. The lead page adds "3 of 4 hunts
  found a threat. The newest hunt found none." The pill reads its words and colours from
  `lib/labels.ts`.
- **A promoted finding's verdict comes back to its lead.** The lead page lists the findings
  promoted from its hunts, with the verdict of each investigation. A strip asks to close the lead
  as promoted. `POST /api/v1/hunts/leads/{id}/close-promoted` closes it, and the lead leaves
  Needs you. `POST /api/v1/hunts/leads/{id}/keep-open` records the other answer.
- **The lead header says why this is a lead.** One sentence counts the observations by type, the
  host and the span. The weights and the z scores sit behind a Scoring toggle. A rate departure
  reads as a multiple: "That is 14 times the expected rate."
- **The lead title names the machine.** It reads "Lead 7 · `<name>` · `<address>` · `<role>`" from
  the hosts resolve route. Each profile observation names the count it measures.
- **The lead timeline has one order and one clock.** Observations, decisions and promoted
  findings read newest first. Each observation states its event window in UTC. A reopen names the
  hand and the cause.
- **A stale hunt says so.** "The hunt ran 17 days ago. 2 observations are newer than the hunt.
  Hunt again to read them."
- **The query of an observation has two acts.** "Copy query" copies it. "Hunt with this query"
  opens a hunt whose objective names the host and the hours. It names no tool.
- **Promote states why it waits, under the button.** An observation whose analytic was retired
  reads "analytic retired on 2026-10-06".
- **Dismiss opens with no reason chosen.** Four reasons join the list: "Authorized test or scan",
  "Duplicate of another lead or investigation", "The analytic logic is wrong" and "Lab or test
  host". After a dismissal the page states the store rule. The observations on the lead and their
  repeats form no new lead. A new observation can form a new lead at once. No time window
  applies.
- **A lead from a backtest replay carries a grey chip.** The timeline row reads the stored note.
- **New hunt states the range, the cap and the run time.** A time range control reads "The grid
  answers up to 30 days back." The line "A hunt takes 5 to 8 minutes." reads the run time of the
  last 50 finished hunts from `GET /api/v1/hunts/composer`. The starters name no tool. A builtin
  keeps its tool hint in the agent's prompt. A starter that does not apply states its reason.
- **Small fixes.** A note that ends in a stop reads one stop. The lead header counts hosts and
  accounts, not entities. The status column of the hunt list is 160 px wide.

### Dogfood 2026-10-06, labels, times and views

- **One map gives each verdict, hunt outcome and run status its label and colour.** The new
  module `frontend/src/lib/labels.ts` holds one label, one tone, one colour and one chip class
  for each stored word. needs_more_info reads "Needs more info" on every surface. A false
  positive is grey, because green means a clean hunt. An error, a cancel and a restart read
  "Failed". The tooltip names the cause.
- **The override select lists verdicts in words.** It printed the stored keys, such as
  `true_positive`. The Detection tuning column and the Runbooks verdict mix spell out "needs
  more info".
- **Confidence prints two decimals, with a word for the band.** `confidenceWord` returns High at
  0.80 and above, Medium from 0.70 to 0.79 and Low under 0.70. The bands follow the server. At
  0.80 the server keeps a malware verdict local after the investigation loop. Under 0.70 the
  Oracle reviews a verdict, and no false positive is acknowledged on its own.
- **One time formatter.** A relative time reads in days from 24 hours on, "4d ago". An absolute
  time reads "2026-10-01 08:18 EDT" in the browser zone with the zone named. A duration reads
  "3m 19s". Runbooks, Backtest, the Investigations list and the list freshness marker use it.
- **Saved views say why they are off.** With authentication off, the list toolbar shows the Save
  view control disabled. The line beside it reads "Saved views need a signed-in session. This
  deployment has authentication off."
- **The Investigations list names its window.** The list opens on all time when the newest run
  is older than 30 days, and a line says why the window is wider than 24 hours. A search with no
  match names its window and offers "Search all time".
- **A host-log alert names its machine.** The flow cell reads "on `<host>` · host log". It read
  an address, an arrow and a dash. The list API sends the machine as `hostName`.
- **A row with no verdict says why.** It reads "Running", "Failed. A later run replaced it.",
  "Failed. An earlier run holds the verdict." or "Failed. No run reached a verdict."
- **The not-found pages name the absence.** An investigation that does not exist offers "Back
  to Investigations". The page title and the top bar read "No such investigation" or "No such
  lead" in place of the id.
- **Chips and tooltips use plain words.** The run class chip reads "Depth: quick", "Depth:
  standard" or "Depth: deep", on every row or on none. The rule prior chip reads "rule history".
  The tooltips say auto-hunt, daily hit limit, minimum precision, draft and paused by soc-ai. An
  estate outlier reads "unusual across all hosts". The hunt map count reads "1 finding · 0
  hosts". The severity chip names a rule severity or a finding severity.
- **The estate model help names an extra package.** The Config help and the Diagnostics row said
  "the ml extra". They now say that the model needs an extra package that a deployment may not
  have installed, and that Diagnostics shows whether it is present.

### Dogfood 2026-10-06, the work count and the navigation

- **One "Needs you" count.** `GET /api/v1/needs-you` states five parts and their total: leads
  that wait on a decision, unread shadow hits, alert groups with no verdict, verdicts that need
  more info and pending recommended actions. The pending-action count is new. A part that soc-ai
  cannot read is null, and the total is then a floor.
- **The Needs-you tile leads the Dashboard.** It states the total with one link for each part. It
  takes the place of "Awaiting investigation", which said "queue clear" while 11 leads waited.
- **The sidebar badges state the parts.** Alerts counts the alert groups with no verdict.
  Investigations counts the verdicts that need more info and the pending actions. Hunts counts the
  leads and the unread shadow hits.
- **The bell states the same total.** Its header reads "11 need you · 8 events". The bell lists
  every open or hunting lead in the warn tone, with no 24 h window. Past five leads, one row
  states how many more are open.
- **The bell names each hunt by its outcome.** A hunt row carries an `outcome` field and a chip
  from `lib/labels.ts`. A run that could not run reads "Analytic could not run: <title>.
  <reason>." in the warn tone. A hunt that stopped on an error now reaches the bell.
- **A failed run files its error under "Error".** The timeline put the error step under
  Validators with a green check. The new group has a warning icon.
- **The Dashboard shows "…" for a window it has not read.** It showed "0" and "No alerts in the
  last 30d" while the 30d read ran.
- **A slow grid reads amber.** The banner reads "Elasticsearch is slow. Counts can be late." when
  the probe answered late. Each tile that reads the grid says "May be incomplete." Red stays for
  a probe that did not answer.
- **The true positives tile counts investigations.** It reads the count of the Investigations
  list query over the Dashboard window, and links to that list. It read 0 for 7 days while the
  list said 15.
- **Status shows a failed analytic run.** A row whose last run failed reads "last run failed 7h
  ago". The counters have legend lines. The panel states the analytic hits of the last 7 days.
- **The escalation list names the alert.** Each row names the rule and the host, and reads
  "Escalation sent 5 days ago. Security Onion has not confirmed a case."
- **The navigation names.** The groups read Analyst and Operator. Config reads Settings, and
  Operate reads Status. Notifications left the sidebar. The bell link "View all notifications"
  opens the page.
- **Breadcrumbs and help.** A lead page reads "Hunts / Lead 18", and Hunts stays lit. The Status
  page and an entity page have breadcrumbs. The help button opens the guide. The command palette
  offers the keyboard shortcuts and the guide.
- **The top bar.** The workspace switcher shows only when more than one workspace exists. The
  wordmark reads "soc-ai". `ShellContext.previousPage` holds the page the analyst left, for a back
  link.
- **The Alerts empty state.** An empty list offers "Show the last 7 days". On a plain landing an
  empty 24 h list reads 7 d and 30 d once and lands on the narrowest window that holds a group.
  The quiet-grid hint no longer says "The configuration is sound."
- **An alert group row shows its worst verdict.** The row counts the verdicts of its alerts, for
  example "1 true positive, 8 false positives". The worst verdict opens its investigation. Each
  event chip names its verdict, for example "True positive 0.62, 4d ago".
- **An alert group row names who is involved.** It shows the flow of the latest alert, the count
  of other sources and the machine or the sensor.
- **Settings, Diagnostics.** A "2 warnings" chip filters the doctor list to its WARN rows.
- **The layout toggle reads "Done" while editing.** A window under 1024 px says "Widen the window
  to move or resize panels."
- **An unknown address says so.** It reads "No page at this address." with a link to the
  Dashboard. It redirected to the Dashboard with no word.

### Dogfood 2026-10-06, the seams between the branches

- **The hunt list reads one outcome and one title.** A row reads the `title` the server writes. The
  status dot and the findings cell read the outcome from `lib/labels.ts`. A run that could not run
  is grey and states no finding count. A run that found a threat is red. The list compared the
  old codes `failed` and `gap`, so a run that could not run wore the green dot of a clean hunt.
  The status column is 220 px wide, so "No threat found, visibility gap" fits on one line.
- **The type chips include Catalog.** The analytic sweep records a run when an analytic cannot read
  its data. The bell links a folded sweep line to the chip.
- **The lead surfaces read the outcome labels.** A lead that the settle rule closed reads "Closed.
  No threat found." The pill and the hunt record read both outcome vocabularies through
  `lib/labels.ts`. The type chip states the lead rule. Two or more types form a lead at 0.85. One
  type forms a lead alone when its repeats reach 1.50. The weight hover reads "A sighting
  counts half as much after 48 hours." on the lead page and the host page.
- **The investigation page goes back to the page the analyst left.** The back link reads
  `previousPage` from the shell, with its search, for example "Back to Alerts" or "Back to Lead
  18". With no page before it, the link reads "Back to Investigations".
- **The Dashboard reads the status words of `lib/labels.ts`.** A recent investigation that runs
  reads "Running", and a run that stopped reads "Failed". The hover names the cause. Before this
  change, the rows read "Investigating" and "Error" from a second map.
- **A demotion reason reads the console words.** It reads "The analytic wrote 5 hits in 24 hours.
  Its daily hit limit is 3." and "Its minimum precision is 0.50." The spec fields keep their names,
  `fire_budget_per_day` and `precision_floor`.
- **A dismissed recommendation leaves the needs-you count.** The pending-action part reads the
  stored dismissal of the action card. An undo counts the action again. The console reads the count
  again after a dismissal and after an undo.

### Range console dogfood (2026-10-05)

- **"Hunt with this" shows on a `match` analytic only.** The hunt tool runs a `match` analytic as
  a grid query. It cannot run a `profile` or a `model` analytic, because the profile sweep runs
  those every hour. The drawer and the Analytics tab rows now say so on a live analytic of those
  types. Before this change, the control started a hunt whose first step failed.
- **A failed hunt step shows its reason.** The expanded step of a failed tool call starts with
  the failure and the reason the tool gave. The step of a failed analytic run read
  "result: live", which is the status of the analytic.
- **The investigation page reads the ends of an alert from the alert.** The endpoints chip
  shows the source address and the destination address. A host that reported the alert shows as
  "on" that host. It never sits in a direction slot. A grid node login failure with no
  destination read "source <host> to destination <source address>".
- **Config, Diagnostics lists every doctor row.** The new Doctor list shows each row with its
  status, its name, its detail and its fix line. It reads the newest stored result when the pane
  opens. Refresh runs the checks again. The Setup health card on the Dashboard shows FAIL and
  WARN only, so the INFO and PASS rows had no console surface.
- **The Analytic hits panel lists profile hits.** A departure that a profile analytic writes is
  now a hit, with its receipts when it is a shadow hit. The panel read "No analytic hit in the last
  7 days" while three live profile analytics had written ten observations. The Needs-you count,
  the bell, the shadow band and the hits list now read one shadow clause. An observation that no
  analytic wrote, for example an alert verdict, is not a hit on any of them.
- **A learned detector reads as a detector.** The drawer counts the runs of a `model` analytic as
  "detector runs". Its tooltip says that the detector reads the grid and builds its own baseline.
  The Analytics tab shows no baseline age for a `model` analytic, because the detector reads no
  stored host profile. Operate lists the `model` analytics under their own label, "Learned
  detectors".
- **The ship row of an analytic shows a neutral chip.** The version row that `system:catalog`
  writes when an analytic ships in shadow now shows "shipped in shadow". It showed the amber
  `soc-ai` chip of a demotion. The amber chip stays on a `system:self-heal` demotion.
- **The top bar names the machine.** On a machine page the top bar shows the machine name. The
  machine key, for example `agent:<id>`, shows in the tooltip only. The top bar showed the raw key.
- **The bell names the findings it counts.** A finished hunt notice reads "3 threat findings".
  It read "3 findings" beside a hunt page that counted 4 findings: 3 threat findings and 1
  observation.
- **The Hosts search box shows its whole placeholder.** The box sizes itself to the text
  "Search name, address, MAC, OS, role, agent". It cut the text at "OS".
- **The Hosts list says how old its rows are.** With automatic sweeps off, the line under the
  cards now dates the list: "the list shows the state as of" the last sweep. A row whose agent
  last reported more than 24 hours ago carries a "stale" marker. Its tooltip says that sweeps are
  off and when the last sweep ran. The list showed a last seen time of 3 days while the machine
  page showed live activity from 52 minutes before.

### Console verification (2026-10-05)

- **The Analytic hits list states its share and reads more.** The line under the list states
  the share, for example "50 of 148 hits". "Show more" reads the next 50 hits. The hits route
  takes an `offset`. Under All, the unread shadow hits now come first, then the live hits, then
  the read shadow hits. Production listed 50 of 148 hits with no note. The one unread shadow hit
  that Needs-you counted was not in those 50.
- **The blind reason uses plain words.** The coverage cell on the Analytics tab named the column
  and the gate of the code. It read "no connection_rate profile has been built for this entity"
  and "cannot apply role priors: role unknown or below the confidence gate (0.50 < 0.90)". It now
  reads "no connection rate baseline exists for this host yet." and "the role of this host is not
  known well enough. The confidence is 0.50 and the gate is 0.90." Every reason now opens with
  its count, for example "35 of 56 blind hosts". A reason that every blind host shares had no
  count.
- **The hold box names its controls.** The drawer of an analytic that soc-ai holds in shadow now
  reads "Then select Approve or Reject". It said "approve it to live or retire it" above the
  controls "Approve" and "Reject". The "held by soc-ai" chip tooltip uses the same words.
- **Operate shows the hold.** The Analytics card on Operate now shows the "held by soc-ai" chip
  on an analytic that soc-ai holds in shadow. It showed the "shadow" chip of an analytic that an
  analyst put in shadow. `GET /hunt-catalog` now holds the reason of the hold in
  `held_by_system`.
- **A hit card says when its analytic is gone.** A hit whose analytic the catalog no longer lists
  now shows the chip "analytic removed" and the analytic id as text. The card offers no Approve or
  Reject for it. The card showed the raw id as a link and a "live" chip.
- **The Hosts "as of" note states its time zone.** The note now reads, for example, "the list
  shows the state as of Oct 02, 2026, 08:10:28 AM EDT". The shared time formatter takes a `zone`
  option for a line that dates a list. The note gave the browser time with no zone.
- **The Hosts role chip keeps a guessed role whole.** A withheld role now shows the guess in the
  chip and the state words beside it, for example "security appliance" and "low confidence". The
  pair wraps when the Role column is narrow. One chip cut "low confidence: security appliance" to
  "security applianc".

### Tier 2 statistics (2026-10-04)

- **A rate departure is tested hour by hour.** The prior sweep reads the expected count for each
  hour of the week from the hourly series of the host. The dispersion of an hour is the larger of
  the pooled MAD and the square root of the expected count. A burst of one to four hours now moves
  the test. The median of the recent hours could not move for it. An hour with an expected count
  of zero and no spread is unmeasurable. A rate baseline from an older build is blind until the
  next build.
- **Zero hours stay in the rate baseline.** The build fills the hours with no document between
  the first hour and the last with zero. The three cells and the hourly series read them.
- **Novelty reads how many hosts in the estate know a member.** A new member that fewer than 3
  hosts know is estate-rare, and its observation is born at 0.6. A new member that more than 20 %
  of the profiled hosts know is estate-common, and it forms no observation. Two new settings hold
  the bars: `profile_estate_rare_hosts` and `profile_estate_common_share`. Migration 0057 adds the
  table `member_prevalence`.
- **One member new on 3 hosts in one sweep is one condition.** Each host gets a `scope_count`
  observation that states the spread and how many hosts knew the member before.
- **A member is known after two days of sightings.** A member the baseline saw on one day is new
  again. An investigation can confirm a window as a true positive. A member first seen inside that
  window is not known, and those hours stay out of the rate baseline.
- **A set at the cap of 200 members reports no novelty.** The analytic is blind on that host, and
  its note says "set full".
- **Peer groups read the role.** The refresh after each build writes the role on every profile row.
  A new member that most peers in the same confident role know is a role trait, and it forms no
  observation. The new profile test `rare_for_peers` writes a `rare_for_peers` observation for a
  member its peers do not know. No shipped analytic uses it yet.
- **An observation carries its evidence.** Migration 0057 adds the statistic, its value, the
  baseline value, up to 10 document ids and an OQL query to run again. The lead page shows them
  under each observation, with a "Run this query" link to the console. The host page shows the
  statistic. The hunt a lead starts reads each statistic and each query first.
- **The prior sweep takes a time anchor.** `run_prior_sweep(now=...)` reads, records and forms
  leads at a past hour. A replay over seven days with planted departures runs in the test suite.

### Host identity (2026-10-02)

The Hosts list showed one row per IP address. On production one proxy had 14 rows, one
workstation had 10 rows with no name, and 282 of 337 rows had no hostname.

- **One machine per device.** The sweep groups the addresses it finds into machines by five
  rules: agent, bridge and container, DHCP lease, unique short name, single address. A rule
  never moves an address that a stronger rule placed. Migration 0054 adds the `host_machine`
  table and the machine of each address. The per-address dossier stays.
- **The machine API.** `GET /api/v1/hosts` lists one row per machine. Search reads every name
  from any source, every address, every MAC, the OS, the role and the agent name. An address
  matches only exactly or by prefix. Each column sorts in both directions,
  and the address sort is numeric. `GET /api/v1/hosts/summary` counts from the same rows, so each
  card equals the list total of its filter. `GET /api/v1/hosts/resolve` and
  `GET /api/v1/hosts/{key}` name and describe one machine. The `/api/v1/dossiers` routes stay.
- **Joins read the machine.** The observations, the profile and the entity page of a host read
  every address and every name of its machine. The entity route returns `host_key`.
- **An agent name that is a public top-level domain stays.** Two agents on production carry a
  gTLD as their name, and search could not find either machine. The agent's own name and a DHCP
  lease hostname are no longer rejected as a bare TLD. A DNS name still is.
- **The sweep reads Security Onion 3.x DHCP leases.** SO 3.x writes `client.address`,
  `dhcp.assigned_ip`, `host.hostname` and `host.mac`. The sweep read none of them, and no lease
  named a host.
- **An address that only an agent reports counts the agent's documents.** It had 0 events, and
  the default view hid it.
- **The agent address list holds 256 values.** One agent reported 111 addresses and the cap of 40
  dropped real ones. A report that hits the cap writes a note on the run.
- **An address unseen for 30 days leaves the census.** `dossier_stale_address_days` sets the
  window. An address with a declaration stays. A sweep whose census failed removes nothing.

### Scale (2026-10-04)

A synthetic estate of 20,000 hosts ran through the sweeps. Five parts held only 500 or
10,000 hosts, and one step was quadratic.

- **The profile build covers every host.** The build read each dimension with one aggregation
  of 500 entities, and the other hosts got no profile. The build now reads the census hosts in
  batches of 500. One search per dimension serves a batch. A last read finds the hosts outside
  the census. A batch that the grid refuses for its bucket count splits down to one host.
- **The profile build skips a quiet host.** A quiet host keeps its rows. Its profile is younger
  than the dossier refresh interval, and its last activity is older than the window of its
  build. The run row states how many hosts the build skipped, read in batches and read alone.
- **`profile_build_workers` caps the batches in flight.** The default is 2. The setting applies
  without a restart.
- **The census reads past 10,000 addresses.** One census search holds 10,000 addresses per
  direction. When `dossier_max_hosts` allows more, the census reads the rest in pages. Before
  this change, half of a 20,000-host estate had no dossier.
- **The sweep logs each stage.** One line per stage gives the wall time and the searches. The
  refresh summary carries the same numbers. The profile build runs last, so it reads the census
  of the same sweep.
- **The machine clustering is linear.** The merge with the previous sweep took 102 seconds at
  20,000 hosts. It takes about 1 second now.
- **The census record and the role stamp write in batches.** The census record sent one SELECT
  and one flush for each address. It now reads 500 addresses in one SELECT and flushes once for
  each chunk. The role stamp sent one UPDATE for each changed row. It now sends one UPDATE for
  each role and each group of 500 rows. At 20,000 hosts the census record fell from 26.5 s to
  6.3 s, and the role stamp fell from 1.7 s to 0.7 s.
- **The prior sweep reads the whole estate.** The recent read of each dimension held the 500
  busiest entities. It now reads pages of 1,000 entities, up to a ceiling of 20,000. A read at
  the ceiling writes a note with the number, and the sweep scores no silent host for it. On the
  synthetic estate of 20,000 hosts, the silent server and the novel served port are now
  observations.
- **The agent inventory reads past 500 agents.** It reads pages of 1,000 agents, up to a
  ceiling of 20,000. Before this change, a network of 600 agents lost 100 of them with no note.
  At the ceiling the dossier run writes a note with the number.
- **The profile build reads every host outside the census.** The last read of the build held
  the 500 busiest hosts per dimension. It now reads pages of 1,000 hosts, up to a ceiling of
  20,000. A read at the ceiling writes a note on the run with the number. With an empty census
  of 2,000 hosts, the build now writes 21,081 rows. Before this change it wrote 8,059.
- **A scale harness runs in CI.** `scripts/scale/run.py` builds a synthetic estate and runs the
  sweep, the clustering, the profile build and the prior sweep against an in-process grid. A
  CI job runs 2,000 hosts and fails when a stage passes its budget of time, searches or memory.

### Tier 3 estate model (2026-10-04)

Most hosts in a corporate estate have no declared role. The estate model learns the peer groups
and scores each host against the estate. It runs in shadow only, and it is off by default.

- **The `ml` extra.** scikit-learn 1.9.1 and numpy 2.5.3 come in the optional extra `ml`, with
  five dependencies. The container image installs it, about 220 MB of site-packages. The
  dependency audit in CI and in the publish script reads the extras the image ships. The app
  imports the extra only when the estate model runs.
- **One behaviour vector per host.** The daily run reduces the stored profiles of each host to
  numbers. Each set gives its members and its documents per day. The other numbers are the active
  hours, the night share and the connection rate of each cell. One flag marks each plane, and one
  flag marks each declared role.
- **Learned peer groups.** k-means groups the vectors of each key space. The silhouette score
  picks k from 2 to 10. A group keeps its id from day to day. Migration 0059 adds
  `estate_model_fits` and `estate_peer_groups`. A host with no confident role reads its learned
  group as its peer group in the profile tests. This applies while the model is on and its newest
  fit is measured.
- **An estate outlier score with a stated reason.** An isolation forest scores each host. A host
  at 0.55 or more writes a shadow `estate_outlier` observation at 0.3 when three conditions hold.
  A feature departs from its group by 3 or more. Fewer than 5 other hosts act the same way. The
  grid returns a current document of the host. The summary names the top three features with the
  value of the host and the median of its peers.
- **The model file is trusted by its hash.** The fit writes a JSON file under
  `models/estate/` in the data directory. The store records its sha256, and the audit chain gets
  the hash as `estate_model_fit`. The run refuses a file whose hash the store does not record.
- **States.** Each fit is measured, learning, drifted or held. Drifted means two or more features
  have a population stability index above 0.25 against the previous fit. Held means more hosts
  qualify than the fire budget. Only a measured fit writes observations. A new fit is a
  challenger for 24 hours as a record only. The run scores once.
- **The doctor and the console.** The doctor row "estate model" states the state and the date of
  the last fit. The setting `estate_model_enabled` sits under Behavioural profiles. A daily loop
  fits under the single-flight slot of the dossier sweep.
- **Measured at scale.** At 20,000 hosts on the scale harness the fit takes 8.8 s and the run
  15.3 s. See `docs/HUNTING.md`, "The estate model".

### Tier 1 ladder (stage 1, 2026-10-04)

Production spent 163.4 million tokens on 2,051 scheduled triage runs in 30 days, with one true
positive. These changes put the cheaper rungs first and measure each run.
`docs/ARCHITECTURE.md` describes the ladder under "Budget classes and the ladder".

- **Every run records what it cost.** A triage run, a hunt and a lead hunt store the model
  requests, the input and output tokens and the tool calls. They also store the Elasticsearch
  searches, the wall time and the budget class. Migration 0058 adds the columns. A hunt now records its model
  usage. Before this change the store held none.
- **`soc-ai usage --days N` prints the cost per entry point.** The table gives the runs, the
  median and the 90th percentile of each counter, and the outcome shares. An older run reads its
  tokens and its tool calls from its stored events. A number the store does not hold prints as a
  dash.
- **A run has a budget class.** Cheap is one synthesis request with no loop and no Oracle.
  Standard is the loop. Deep is the loop with the whole prompt and every tool. The scheduler gets
  cheap only where a dispositive template cleared the alert. A round-1 verdict that is not a
  false positive, or that a verdict gate would change, escalates the run to standard. An
  analyst's Investigate, a re-run and a bulk selection are standard and always run the loop. The
  Deep re-run is deep. The Investigations list, the drawer and the page show the class as a
  chip.
- **The rule prior rung, in shadow.** The rule prior covers a scheduled alert with the verdict
  of its rule's latest model run when six safeguards hold. `rule_prior_mode` is `off`, `shadow`
  or `live`, and the default is `shadow`. In shadow the model runs as before, and the new
  `rule_prior_decisions` table records what the prior would decide beside the real verdict. In
  live a covered alert gets a rule-prior run with no model call, except a 2% random sample. A
  real run that disagrees suspends the prior for its rule. The Detection tuning panel shows a
  Rule prior column with a Clear button. A rule-prior run never acknowledges in Security Onion
  and never lends its verdict to a sibling alert.
- **The pipeline runs the web search the loop used to spend its turn on.** When an external
  indicator has no enrichment answer, the pipeline searches it before the loop and gives the
  loop the result. The loop spent its one tool turn on this search in 87% of production runs.

### Range dogfood (2026-10-05)

- **The doctor no longer calls an unmeasured model unfit.** A fitness leg that times out or
  cannot reach the model now reads WARN "could not measure", with the cause. The row gives no
  advice to replace the model. Only a measured capability failure reads FAIL. Each leg now carries a
  `cause` field, `timeout` or `transport`. The console chip and the audit record keep the old
  grade.
- **The auth-off start line states only what the app knows.** With `API_AUTH_REQUIRED=false`, the
  line said "loopback bind 127.0.0.1" on the systemd path, where uvicorn bound 0.0.0.0. The line
  read `SOC_AI_HOST`, and uvicorn holds the real bind. The line now names the bind only under
  `soc-ai serve`. Otherwise it says "The bind is the server's".
- **The doctor has an "authentication" row.** It reads on or off. When authentication is off, it
  lists the addresses that listen on `SOC_AI_PORT`, from `/proc/net/tcp` and `/proc/net/tcp6`. A
  listener other than loopback reads WARN. A table that soc-ai cannot read also reads WARN.
- **The estate model row keeps the last fit when the setting is off.** The row now states the
  date and the state of the last fit. Before, it read "off" with no trace of the fit.
- **`soc-ai estate-model show` and `soc-ai estate-model run`.** `show` prints the newest fit: the
  time, the state, the hosts, the groups, the outliers, the model file, the hash and the drift
  index. `run` fits once, now, with the guards of the daily loop. It runs when the setting is off,
  and it says so. It refuses in a demo.
- **HUNTING.md states what a learning fit records.** The States table said a learning fit
  records groups. Under 20 hosts the model does not fit, so the run records the fit row and no
  group. The doc now has a row for each learning case. The code stays as it is.
- **The About section names the commit.** `GET /api/v1/about` has a `commit` field, and the
  console About section shows it beside the version. The value comes from the `SOC_AI_COMMIT`
  setting, else from the image stamp. A build that recorded no commit shows none.
  `scripts/deploy-range.sh` now writes `SOC_AI_COMMIT` into the range `.env`, the way
  `scripts/deploy.sh` does for production. It keeps every other line of the file.
- **The CLI no longer opens with the grid TLS warning.** With `ES_VERIFY_SSL=false`, every CLI
  command printed the two-line elasticsearch `SecurityWarning` first. The CLI entry point now
  hides that one warning. The library and the server keep it. The doctor states the setting once,
  in a "grid tls" row under the elasticsearch row.
- **Only the service user can read the store.** The SQLite store held the password hashes at mode
  0644 in a 0755 directory. soc-ai now makes the store file and its WAL files mode 0600 and the
  data directory mode 0700. It tightens an older store when it opens it. `soc-ai restore` does the
  same for the store it restores. A PostgreSQL store keeps its data directory mode.
  `soc_ai/store/db.py` has helpers for the other files under the data directory:
  `make_private_dir`, `restrict_file` and `restrict_sqlite_files`. The systemd unit sets
  `UMask=0077`.

### Changed

- **The README is short, and the docs pages hold the detail.** The README went from
  269 lines to 79. It keeps what soc-ai is, one screenshot, a quick start, one line for each
  capability, the docs links and the roadmap chart. The rest moved into the quickstart, the docs
  home page, the console guide and the roadmap. The docs nav sections are now Installation,
  Operation, Design, Blog and Project.
- **The shipped prose follows the STE rules.** The docs pages, the blog posts, the Unreleased
  changelog and the console strings lost their remaining dashes, asides and rhetorical
  contrasts. The docs pages also split their long sentences and use plain-noun headings. The
  lead quality note now reads "A threshold moves only on a week of data."
- The three profile analytics that fire most declare a fire budget of three hits a day and a precision floor of 0.25. The seven day production replay read 1.8 to 13.4 hits per 100 host-days against a budget of 1. The self-healing hold moves an analytic past its budget to shadow with the numbers as evidence, and an analyst approves it back to live.

- **The Oracle reviews an uncertain verdict.** A verdict goes to the Oracle in three cases. Its
  confidence is from 0.4 to below 0.7. The decision template and the model disagree. A deep run
  ends needs_more_info. A confident verdict that the template
  agrees with stays local. The four Oracle settings narrow the rule and never add an
  escalation. `oracle_escalate_below_confidence` now caps the band, and its default is 0.7. The
  `oracle_escalation` audit row names the reason. A confident false positive on a malware rule no
  longer escalates. It escalated 48 times in 30 days on production, and the Oracle confirmed
  every audited one.
- **The standard loop gets the prompt and the tools the alert needs.** The prompt keeps the
  sections that the planes of the alert make useful. These are a flow, an external endpoint, an
  internal pair, host logs, a payload, a file hash, ICMP and a decoy. The other investigator tools stay registered and
  load with one `search_tools` call. On a flow to the internet the request carries 15 of 27 tool
  schemas and 34,948 of 40,018 prompt characters. The deep class keeps everything.

- **A drafted analytic describes a behaviour.** On the range a draft named one host and two
  domains, and it could fire on that case only. The drafter now keeps exact values only for
  stable discriminators. A check finds each clause that names the host, user, address or domain
  of the finding. On a pin, the model rewrites the draft once. A draft that still pins shows the
  pins in the confirm, in the drawer and as a "specific" marker on the Analytics tab. The dry
  run states how many distinct entities matched.

- **Three role priors become match analytics that read their events.** Each prior tested a
  different fact from the one its title stated. The new analytics read the Windows events they
  name. soc-ai removes the three prior files. The table in `docs/HUNTING.md` maps each old id to
  its new id.
  - `identity-defender-detection` replaces `prior-defender-adjudication-on-server`. It reads
    Defender events 1116 and 1117 on servers and domain controllers. The level follows the
    Defender severity. The finding quotes the threat, the path and the action. The old prior read
    new process names. On the development range it missed all 10 Defender detections and fired 73
    times on Defender updater files.
  - `identity-4719-audit-policy-change` replaces `prior-audit-policy-changed-on-dc`. It reads
    event 4719 on domain controllers and excludes computer accounts. The finding quotes the
    account, the subcategory and the change.
  - `identity-privileged-group-change` replaces `prior-privileged-group-membership-changed`. It
    reads events 4728, 4732 and 4756 on domain controllers when the group is privileged. An add
    to any other group does not match. The finding quotes the account, the group and the member.
- **A match analytic can carry a role gate.** The gate reads the dossier role of the scope host.
  A host in another role at confidence 0.9 or above is a non-match. A host with no confident role
  is not dropped. The sweep reports its documents as a coverage gap that names the host. Declare
  the role on the host page to decide it.
- **A match analytic can quote document fields in its finding and take its level from a field.**
  The observation summary carries the quoted fields too.
- **A Sigma draft from a hunt finding reads the Windows event fields.** The draft evidence now
  includes the event code, the provider, the channel and the fields the three analytics read.

## [1.5.2] - 2026-09-29

The TLS release. TLS has two paths. The proxy path is the production path. The direct path
validates the certificate and warns before it expires.

### Added

- **The proxy path.** `scripts/tls-proxy.sh enable <domain> [auto|internal|<cert.pem> <key.pem>]`
  puts Caddy in front of soc-ai in one command. The `caddy` service lives in `docker-compose.yml`
  under the `proxy` profile. `COMPOSE_PROFILES=proxy` in `.env` keeps it in every later
  `docker compose up -d`. There is no separate compose project. Caddy terminates TLS and renews
  the certificate. `SOC_AI_DOMAIN` names the site. `SOC_AI_CADDY_TLS` picks the certificate
  source: empty for automatic HTTPS from Let's Encrypt, `tls internal` for Caddy's own CA, or
  `tls /certs/proxy-cert.pem /certs/proxy-key.pem` for your own files. The Caddy container
  receives those two variables and no soc-ai secret. The script writes the settings, reads the
  compose network subnet into `PROXY_TRUSTED_IPS`, waits for the certificate and prints the trust
  steps for the internal CA. `disable` restores the direct path. `setup.sh` asks for the HTTPS
  domain.
- **The certificate inspector.** soc-ai reads the certificate and the key at start and states the
  subject, the issuer, the names, the validity window, the chain order, the key match and the
  SHA-256 fingerprint. It refuses a file over 256 KiB. It never stops the start: a bad file is
  an error in the log, the doctor, the bell and the webhook.
- **`soc-ai doctor` has a `tls` check.** PASS for a valid chain. INFO for a self-signed
  certificate, with the proxy path as the way to a trusted one. WARN 30 days before expiry, for a
  broken chain, for plain HTTP on a non-loopback bind with no trusted proxy, and for a trusted
  block that covers every address. FAIL for an expired or not yet valid certificate, a key that
  does not match, or a file that cannot be read. INFO on the proxy path, with the trusted
  addresses.
- **The Config screen has a TLS panel.** It shows the same record, the load time, and a
  "Check again" button that reads the files on disk. When the files on disk differ from the
  files loaded at start, it says so and names the restart command.
- **`GET /api/v1/config/tls`** returns the record for an admin, with `restart_required`.
- **A daily expiry check.** soc-ai compares the days left on the certificate it serves against
  30, 14 and 7. When the band changes it fires the `tls_expiry` notification and puts a row on
  the bell. A restart does not repeat the webhook: soc-ai keeps the last band it sent in
  `tls-expiry-state.json` in the data directory. A swap on disk without a restart keeps the
  alarm and notes the restart. `NOTIFY_ON_TLS_EXPIRY` turns the webhook off; the bell row stays.

### Changed

- **`PROXY_TRUSTED_IPS` accepts CIDR blocks.** A proxy in a container has no fixed address. The
  operator lists the Docker address pool. An IPv4-mapped IPv6 peer matches its IPv4 block. An
  entry that is not an address or a block trusts nothing.
- **One forwarded-header trust rule.** The HSTS header now follows the same trusted-proxy rule as
  the Secure cookie flag. Before this release, any client could add the header with a forged
  `X-Forwarded-Proto`. uvicorn's own proxy-header rewrite is off (`--no-proxy-headers` in the
  image command and the systemd unit), so soc-ai holds the one rule.
- **The container healthcheck tries HTTPS and then HTTP.** It passes on both paths.
- **The CSRF guard accepts the https origin a trusted proxy reports.** Behind Caddy, soc-ai
  receives plain HTTP while the browser's origin is `https://<host>`. The guard built the app's
  own origin from the request scheme and rejected every cookie-authenticated write from the
  console with `bad_origin`. A forged `X-Forwarded-Proto` from an untrusted peer is still
  rejected.
- **`pyjwt` moves to 2.15.1, `urllib3` to 2.8.0 and `virtualenv` to 21.14.1.** They close
  CVE-2026-101918, CVE-2026-102265 to CVE-2026-102272, CVE-2026-97688, CVE-2026-97689 and
  PYSEC-2026-4011 to PYSEC-2026-4014.
- **The systemd unit passes the same cipher list as the image.**
- **The docs describe both paths.** DOCKER.md, TLS paths, holds the proxy recipe with the three
  certificate sources, the network name rule, and the trust-block check. DEPLOYMENT.md holds the
  host Caddy recipe for a source install.


This release has two parts. The first part is the set of fixes made after 1.5.0. The second part
is a review of the full repository: the code, the tests, the installer and the documents. Each
change below has a test that failed before the fix.

### Security

- A `resolution` marker that the model writes into a triage report no longer turns a valid verdict into a pipeline failure. Every synthesis path strips the privileged field. The paths are round-1, loop synthesis, investigator report, Phase-D, budget-cut partial and self-consistency samples.
- A wire-string pivot value now needs the same distinctiveness as GATE C: no stop-words, whole-word from 5 chars, substring from 8. The old code accepted a short, generic SMB file name, Kerberos SPN or DCE-RPC string on the alert's own flow. Example: a file named `name` or `alert`. Such a string made an alert-only citation count as "grounded in a pivot". Doc ids and JA3, hash and cipher values ground as before.
- The hunt citation gate no longer counts a tool short-circuit payload as gathered evidence. Such payloads are errors, duplicate-call stops and prefetch hints. A domain or IP that the model only asked about can no longer ground or corroborate a finding.
- Phase-D targeted dispatch of `t_web_search` / `t_crawl_page` now applies the same effective internal-identifier sets as the interactive tools. These sets are the env config plus the discovered hosts and suffixes. A discovered internal hostname can no longer reach a search engine or a crawler through that path.
- **A port no longer hides an internal name from the egress guard.** The guard keeps internal identifiers out of a web search and out of a crawled URL. The old code stripped the port only before the IP check. The internal-suffix check and the known-host check ran on the whole token. As a result, `dc01.corp.local:443`, `finance-pc:445`, `10.0.0.5_` and `10.0.0.5:80:1` reached SearXNG or the crawl4ai target.
- The Oracle sanitizer now tokenises `winlog.computer_name`, `ntlm.server_nb_computer_name` and Zeek `kerberos.client` principals from tool results before egress. Before this release, a bare NetBIOS name or a `user/REALM` principal in an OQL hit reached the Oracle verbatim on the default configuration.
- soc-ai now canonicalises `ORACLE_INTERNAL_SUFFIXES` entries given without a leading dot or in mixed case to lowercase with a leading dot. Example: `acme.example` or `.ACME.EXAMPLE`. This is the form the identifier store produces. The old code matched nothing for such a suffix in the Oracle sanitizer and its residue detector. That applied on the CLI, eval and DB-less fallback egress paths. Internal FQDNs and emails under the suffix left verbatim.
- Creating a user and changing a role now require an authenticated admin session, even with `API_AUTH_REQUIRED=false`. Reset-password and token minting already require it. An anonymous caller can no longer persist an admin login that survives turning auth on.
- Bulk re-hunt and request-more-info now refuse any investigation whose anchor document was promoted from a hunt finding or lead. The old code refused only the promoted row itself. A re-investigation opened over that anchor can no longer be relaunched with Security Onion writes enabled.
- The Security Onion write guard now recognises promoted leads as well as promoted findings. The guard refuses or disarms a re-investigation, a re-hunt, an ack or a write over a lead's anchor document. This is the same treatment as a hunt finding's anchor.
- `soc-ai backup` now writes the archive with mode 0600, whatever the umask. It no longer packs the one-shot `bootstrap-admin-password.txt`. Before this release, a backup taken before the admin's first password change held the plaintext admin password and the signing key in a world-readable file.
- The login throttle now buckets IPv6 clients by their /64 prefix. A single host can no longer avoid the failed-login lockout by rotating addresses inside its own prefix. Example: SLAAC privacy addresses or delegated prefixes.
- The analytic drafter's retry prompt no longer echoes internal hostnames, users or IPs to the cloud model. With analyst redaction on, the drafter validates the first draft in label space before the guard restores real values. The same residue check sweeps the retry prompt and the first prompt.
- The MCP server now writes every read-tool call from an MCP client to the tamper-evident audit index. The server runs as `python -m soc_ai.mcp_server`. Each call lands as a `tool_call` / `tool_result` pair under an `mcp-*` session id with `user=mcp`. Grid queries and IOC lookups made over stdio now show in `soc-ai audit verify` like the agent's own tool calls.
- The Oracle privacy gate now re-fangs defanged identifiers in runbook text and case comments before sanitization. Example: `10[.]0[.]0[.]5`, `dc01(dot)corp(dot)local` and `hxxp://`. An internal IP or hostname written in IOC notation is now tokenised like any other. The independent residue gate re-fangs too, and it refuses egress if one remains.
- Config → Egress policy now lists the MISP lookup client and the opt-in GitHub release check. The console no longer reports `zero_egress` while either is configured.
- `POST /api/v1/login` now requires a `Content-Length` header and answers 411 without one. This closes the chunked-transfer bypass of the 8 KiB login body cap.
- soc-ai now creates the sidecar file for the bootstrap admin password with mode 0600 from the start. It replaces a stale copy. If it cannot lock the file down, it removes the file. The old code left the file readable.
- **Acknowledge and Escalate on a filtered queue write only to the rows on screen.** The host page's Alerts KPI narrows the queue to one host with an OQL filter. The rows and the counts honoured that filter. Before this release, the two group writes did not send it. Acknowledging three events for one host acknowledged every event of that rule in the window, on every host. Escalate could open cases for hosts the analyst never looked at.
- **`setup.conf.example` works as shipped.** Before this release, a copy edited the way its header says leaked each ` # comment` into the value. `API_AUTH_REQUIRED=true` and `LITELLM_VERIFY_SSL=true` came out as `false` in `.env`. `ES_HOSTS`, `CONFIG_SECRET_KEY` and `BOOTSTRAP_ADMIN_PASSWORD` became the comment text.

### Fixed

- **A lead settles when its hunt finishes.** A hunt that finds no threat now closes the lead. The lead moves to Closed. It reads "Closed. The hunt found no threat." with the chip "closed by soc-ai". The lead quality report counts it under "Closed by hunt", apart from the analyst's dismissals. A hunt that finds a threat still waits on the analyst. A hunt that saw only a visibility gap also waits on the analyst. A gap the hunt notes beside what it observed does not hold the lead. A hunt that could not run returns the lead to open, and the loop tries once more. A second failure leaves the lead on Needs decision as "Hunted · Could not run". A lead the analyst dismissed and reopened waits on Needs decision, whatever its hunt found. Hunt again starts a second hunt. A repeat of a type the hunt cleared joins the closed lead as history while its observations are still live. A new type reopens the lead. A lead an earlier release left in hunting settles at the next start. Before this release, a lead stayed in hunting after its hunt had finished. A hunt that found no threat left the lead on Needs decision for the analyst to dismiss by hand. A hunt that could not run left the lead there with no second try.
- **A served port is a connection the host received.** A served port is now a port the host receives connections on. On an endpoint network event, only an accepted connection counts. A port also needs two different peers or two different days before it counts, in the baseline and at novelty alike. A port at 32768 or above needs both. An observation's occurrence count now moves only when the sweep cites a document it has not cited before. The row states the two counts apart: "6 documents in the last 24 h" and "seen on 3 sweeps". A lead's weight caps each type at 1.7, twice the lead threshold. One type that repeats cannot carry a lead alone. The lead page shows the weight of each type against that cap. Before this release, the served-ports dimension of a host's baseline counted a DNS lookup and an outbound flow as a port the host served. A client read as a server, and a first outbound call read as a new service.
- **The profile builder recovers from a refused query.** The active hours and the connection rate of a host's baseline now build through one query over the estate, split into partitions. When the grid refuses the query for too many buckets, the builder doubles the partitions and tries again, up to 32. When the grid still refuses, the builder records both dimensions as unmeasurable with the reason the grid gave. The host page row reads "not measured:" and the reason. The Analytics coverage line reads "baseline unmeasurable:" and the reason. A dimension whose telemetry plane the grid does not carry reads blind on every host, never measured. The profile sweep now owns the age of the baseline. It rebuilds the profiles when they are older than the dossier refresh interval, floored at twice the sweep interval. The dossier schedule setting does not change this. The coverage line reads "baseline N h old". Before this release, only the dossier sweep built profiles. A deployment with the dossier schedule off scored a days-old baseline and reported it as current. Migration 0051 adds the columns.
- With `verdict_consistency_samples` > 1 on the investigator-emits-report path, each vote sample now starts with a fresh tool-call dedup tracker. Its pivots now run. The old code returned `duplicate_call` stubs from the primary run.
- soc-ai now withholds every benign template on an attack-class alert, so the investigation loop always runs. Before this release, a protocol-housekeeping template could close an alert with an attack classtype as false_positive with no tool run. This happened when the rule name mentioned NTP, STUN, QUIC or a DNSSEC record type. Example classtypes: attempted-dos, attempted-recon, attempted-admin.
- soc-ai now shrinks an oversized plain-dict tool result to the per-tool budget by clipping long string fields. Example: `t_get_event_raw` on a Suricata alert with a large payload. The result lists the clipped paths under `__clipped_fields__`. The old code passed the result through whole with only a `__truncated__` flag.
- `t_origin_chain` now refuses a zero, negative or over-cap `lookback_minutes` with an error. The old code ran a query that was empty by construction and reported the host as self-originated.
- soc-ai now sends a chat reply that asserts SMB or file-share activity with no SMB evidence in the turn back for regrounding. If regrounding fails, soc-ai redacts the claim. Before this release, the claim shipped verbatim under the "unverifiable specifics were removed" line while nothing had been removed.
- Executing an approved write action while Security Onion is unreachable now returns the structured tool error. The same applies to a model-supplied `null` string argument. The old code returned an HTTP 500. An unattended auto-ack batch no longer aborts on the first transport failure.
- soc-ai now rejects an Oracle verdict whose confidence is NaN, infinite or outside 0.0-1.0 as unparseable and keeps the local verdict. Example: a percent-style `85`. The old code clamped the value to a fabricated 1.0 confidence that could clear the auto-ack threshold.
- `POST /api/v1/dossiers/{ip}/override` now refuses `role` and `criticality` sent as `value_json` with 400 `not_a_json_field`. This matches the bulk declare. Before this release, a grade or role written that way rendered on the host card. It was invisible to the importance sort, the role facet and the Hosts flags cell.
- A hunt whose SSE client disconnects mid-run now lands as `error` at once. The route is POST /api/v1/hunts/chat/stream. soc-ai now shields the terminal write from the request's cancellation, as the investigation stream already did. Before this release, the hunt stayed `running` until the orphan reaper. `hunt_in_progress` blocked every follow-up action on it.
- Opening an evidence chip while the grid is down or slow now answers the same retryable 503 `grid_unavailable` card as the other console reads. The route is `GET /api/v1/events/{id}`. `WEBUI_GRID_TIMEOUT_S` bounds the wait. A query the grid rejects is a 400 `bad_query`. The old code hung for the Elasticsearch retry budget and failed with a 500.
- A failure resolving the caller right after auto-triage planning no longer leaves the single-flight slot held. Example: a busy SQLite. Before this release, the held slot made every later Bulk Investigate answer "already running" and stopped the scheduled sweep until restart.
- A reinstated shipped analytic now runs in shadow. The sweep runs it, it collects dry-run receipts, and the analyst can approve it to live on evidence. Before this release, it read 'shadow' in the console while the sweep never ran it.
- **A blank connection setting can no longer stop the next restart.** Before this release, the Danger Zone API stored an empty Security Onion host, username or password as an override. The same applied to an empty Elasticsearch host list and an empty LiteLLM URL. The override applied at the next start. The Security Onion credentials went blank, or Elasticsearch had no host and the service never came up. No API removed the override again.
- **Hunt again starts another hunt.** The route now returns the running hunt while it runs and starts a second hunt once the first has landed. The first stays as history. Before this release, a lead whose hunt had finished answered every Hunt click with the old hunt. Start another hunt never started one.
- **A reopened lead can be promoted again.** Before this release, Promote read the investigation id the lead kept as history and answered with it. A reopened lead never produced a new investigation. A lead whose investigation was deleted reported a promotion that linked to nothing.
- **Deleting a hunt releases what pointed at it.** Before this release, a lead left hunting on a deleted hunt could never be hunted or promoted again. It sat in Needs decision with nothing to decide. A fired catalog condition that pointed at the deleted hunt stayed suppressed with no report left to read.
- **A hunt's chat recovers from an unclean restart.** Before this release, a follow-up question on a hunt that was in flight when the process was killed stayed pending for ever. The panel spun, and soc-ai refused every later question on that hunt as busy.
- **A schema upgrade can no longer empty a table's children while reporting success.** Before this release, the migration runner upgraded on a connection with SQLite foreign-key enforcement on. Alembic's batch mode rebuilds a table by dropping the original. SQLite treats that drop as a delete of every row. The first column change on `host_dossier`, `users`, `runbook` or `leads` would have cascaded at startup. It would have deleted every dossier field, saved view, runbook embedding and observation-to-lead link.
- **The pcap fetch reports a tcpdump failure on the sensor as an error.** Before this release, the pcap fetch treated tcpdump exit 1 as an empty match and discarded stderr. A sudo rule that needs a password, an unreadable pcap directory or a port outside 0-65535 came back to the model as an empty capture. That was evidence of absence that was never gathered.
- **The pcap window has a ceiling.** Before this release, `t_get_pcap` accepted any `window_minutes`. One call could sweep the whole Suricata ring buffer through `sudo tcpdump` over SSH, one file at a time. A value past 10^12 raised out of a tool that promises never to raise.
- **The pcap file search no longer depends on the sensor's timezone.** Before this release, the window start went to `find -newermt` as a wall-clock string with no zone. The sensor read it in its own local time, while the end bound was an epoch.
- `/health` now runs at most one pcap sensor probe at a time. Before this release, concurrent dashboard polls against a cold cache each opened their own ssh login to the sensor. That made the endpoint slowest when the sensor was already unreachable.
- The notification webhook now retries a transient transport error with the same bounded backoff as a 5xx response. Examples: a connection reset or a timeout. The retry policy already documented this. Before this release, a single connection blip dropped the notification for the hour.
- The nightly quality detector no longer raises a spurious `fallback_jump` alarm for a fallback-rate jump that lands on the 0.30 threshold. The rule now uses the same float tolerance as the agreement rules. The old code raised the alarm through float rounding.
- Role priors on the process and logon dimensions now find the host's role. These dimensions are `process_names`, `process_parents` and `logon_users`. Before this release, the sweep keyed roles on the dossier IP while those dimensions key entities on `host.name`. Every role-scoped prior on them was blind on every host. Declaring the role in the console changed nothing.
- `profile-connection-rate-collapsed` now fires for a host that went silent. The sweep now scores a silent host as zero in the cells the recent window covered. A silent host is one with a measured rate baseline that the recent read did not see. This happens only when the plane returned some other host. With nothing seen on any host, the shipper is down, and one finding per profiled host would say otherwise. A silent departure carries no sample ids and cites the baseline it fell from. Before this release, the recent read returned only hosts with at least one document. The sweep never evaluated a host whose agent was killed or whose shipper stopped.
- The prior sweep now reports a dimension that no plane on the grid carries as blind. It records one blind result per prior and a note that names the probe field and the datasets it tried. The profile lane already did this. Before this release, the sweep reported the dimension as "no recent activity". The recent readers collapsed "no candidate dataset carries the field" into an empty read. The trail row for every prior on that dimension was all zeros and read as an all-clear.
- The dossier now stores the logon-user baseline it builds for a host as a host profile. The domain-controller logon priors and the host page can read it. On an estate with CIDRs configured, soc-ai no longer drops or purges a host keyed on its agent name as out of scope. The coverage fill never overwrites a measured logon set with an empty one.
- Re-triaging an alert as a false positive now closes the lead that alert formed on its own. soc-ai dismisses the lead and records the reason. soc-ai reshapes a lead that still holds other observations. The old code left an empty lead open in the queue for ever.
- **A corrupt threat-intel feed file no longer stops soc-ai from starting.** Before this release, `BlocklistDB.from_dir` guarded only against a missing file. A truncated or empty `threatfox.json` or a ThreatFox row with a null `ioc_value` raised out of `build_local_enrichment_context`. So did a hand-edited `internal_seed.yaml` with a bare `- 1.2.3.4` line, and a feed with non-UTF-8 bytes. The app lifespan, the MCP server and the eval harness call that function unguarded.
- **A feed file that holds no indicators no longer reads as a clean check.** Before this release, a refresh that saved an error page as `urlhaus.csv` parsed without error. So did an empty body, a `{}` ThreatFox dump and a header-only CSV. The feed counted as loaded. Every lookup rendered as "reputation checked, no hits" while no intel was on disk.
- `soc-ai blocklists refresh` no longer replaces a good feed file with an empty HTTP 200 body. The same applies to an HTML sign-in or WAF page and a JSON error document. The command runs the download through the real loader first. It discards a body with no indicators, keeps the previous file, and reports the feed as `FAIL` with a non-zero exit.
- The cloud-prefix refresh now rejects a Cloudflare body with no CIDR line. It also rejects an AWS, GCP or Azure document without its top-level prefix list. The old code wrote such a body over the good file. The refresh now writes all four prefix files atomically, through a temp file and a rename. A crash mid-write cannot leave a truncated JSON behind.
- Several reads in flight on one expired Security Onion session now cost one Kratos login. The first 401 replaces the session, and the other reads retry with it. The old code made one login per read, which fed Security Onion's login throttling.
- Blank `SOC_AI_TLS_CERT=` / `SOC_AI_TLS_KEY=` lines now mean "no TLS". `.env.example` ships them blank. `soc-ai serve` starts on plain HTTP, and `healthz`/`triage` target `http://`. The old code read a blank line as `Path(".")` and failed with an SSL error.
- `LOG_LEVEL` now accepts the lowercase uvicorn-style spelling and rejects an unknown name at config load. Examples: `debug` and `warning`. Before this release, a lowercase value booted uvicorn and then crashed the app in startup with `ValueError: Unknown level`.
- Blank `GREYNOISE_API_KEY=` / `SHODAN_API_KEY=` / `MAXMIND_LICENSE_KEY=` / `ABUSE_CH_AUTH_KEY=` / `NOTIFY_WEBHOOK_URL=` / `CRAWL4AI_TOKEN=` lines now read as unset. The Data Sources page no longer shows GreyNoise, Shodan host or MaxMind as configured while every lookup refuses with `not_configured`. `soc-ai doctor` now gives the abuse.ch registration hint. The old code offered a refresh that kept skipping.
- `POST /hunts/chat/stream` now starts its hunt through the Hunt Console manager like every other start path. A streamed hunt counts against the shared concurrency ceiling and gets 503 `could_not_start` when it is full. The analyst can cancel it from the console with `POST /hunts/{id}/cancel`. The old code answered that cancel with 404 `no_live_hunt`. A streamed hunt keeps running to a persisted report if the streaming client disconnects.
- Config: clearing a stored API key or the notification webhook URL now asks for a confirmation click. The flow is Clear -> Confirm clear / Cancel. This matches every other destructive action. A mis-click beside Replace no longer wipes a write-only secret.
- **A chat turn survives one dropped poll.** Before this release, a single poll that timed out or hit a connection blip ended the turn on screen while the agent worked. The typing indicator stopped. A "Could not reach the server" bubble appeared. The reply that the backend finished moments later stayed in the database until the analyst reopened the page.
- **The analyst can open a notification in the bell from the keyboard.** Before this release, each row in the bell dropdown was a plain block with a click handler. Tab moved from one row's Dismiss to the next and never onto the row itself. The only action a keyboard user could take on a true-positive notice from the bell was to dismiss it.
- **One lead starts one hunt, even when the click and the loop's wake land together.** The console writes the hunt row and waits for the first event before it answers. The old code marked the lead only after that answer.
- **The auto-hunt loop no longer stalls behind a page of leads that cite nothing.** The loop skips a lead whose observations name no document, and the lead stays open. Such leads collect at the head of the queue. A false-positive verdict that empties a lead adds to them.
- **Run the full check starts the battery again.** Before this release, the request that starts the full fitness battery sent its JSON body without a JSON content type. The browser labelled it plain text, and the server refused it. The button did nothing and said nothing.
- **Sign out no longer hangs on a stalled API.** Before this release, the sign-out request had no time budget, unlike every other call. When the backend accepted the connection and never answered, the click did nothing for as long as the server did not answer. The session stayed alive.
- **The full check shows its result without a reload.** Before this release, starting the full fitness battery from Config → Models & Reasoning showed "Full check: … 1 of 4…" with both buttons disabled. The display never moved on, even after the server had finished. Nothing polled for the result after the start. A refused start looked the same.
- **The fitness chip no longer grades one model and shows it beside another.** The fitness check grades the analyst model the server is running. Before this release, picking a different model in the dropdown ran the check anyway. The chip beside the new, unapplied pick showed the old model's grade. A slow check could land on the chip after the pick had moved on.
- **A migration that fails half-way leaves the store as it found it.** Before this release, the startup migration meant to run as one transaction. The SQLite driver opened a transaction only ahead of a data statement. Every CREATE and ALTER committed the moment it ran, while the version stamp was rolled back.
- **`soc-ai doctor` notices a store that never got its FTS index.** Migrations 0017 and 0018 skip the FTS5 tables on a Python whose SQLite lacks the module, and they never retry. A store first migrated there and later run on the shipped image kept its head but had no `runbook_fts` or `chat_memory_fts`. Runbook search used the legacy ranker. Chat memory returned nothing. Before this release, doctor said BM25 retrieval was on.
- **"My queue" in the command palette no longer opens the whole alert list.** Before this release, the palette sent `?view=myqueue`, a view the Alerts screen does not have. An unknown `?view=` fell through to every row with no preset chip highlighted.
- **A failed acknowledge, assign, release or status change no longer shows a green check.** Before this release, every "Failed to …" notice from the Alerts screen went out through the same helper as its successes. The notice showed as a green check that vanished after six seconds.
- **"Acknowledge N events" reports a failure.** Before this release, the per-event acknowledge awaited its write with no catch. A grid error or a demo refusal produced an unhandled rejection in the browser console and nothing on screen. The button re-enabled.
- **The row's Investigate button reports a refusal.** Before this release, Investigate, Retry investigation and the o/Enter/i keys resolved the representative event and started the hunt. On any refusal, they only closed the "Starting investigation…" drawer. Example refusals: a hunt already running, or the grid down.
- **A group whose events could not be fetched no longer reads as "No events in window."** Before this release, a rejected per-group event page was cached as an empty one. A grid error looked like an empty group. Collapsing and re-expanding the group never asked again until a filter changed.
- **The Alerts screen drops an event page fetched under an old filter.** Changing the range, the query or "Hide acknowledged" clears the cached event pages. Before this release, a page already in flight landed afterwards and was kept. Acknowledged or out-of-window events were listed as matching.
- **Leaving the Alerts screen while Bulk Investigate starts no longer leaves a status poll running.** Before this release, a start request that resolved after the screen had unmounted created its interval after the cleanup had run. That interval polled the auto-triage status every two seconds for the rest of the sweep.
- **The demo container stops when its mock Elasticsearch dies.** Before this release, the supervisor polled `kill -0` on the mock from a detached subshell. Once the app was PID 1, the dead mock stayed a zombie that `kill -0` accepts. The loop never ended, and the demo served empty grids while reporting healthy.
- **Secrets keep their value through `.env`.** Before this release, `setup.sh` wrote every value bare. Compose's env_file parser expands `$name` and drops ` #…`. A Security Onion password like `pa$sw #x` reached the container as `pa` right after the installer had checked the full password against Elasticsearch.
- **`scripts/setup-audit-index.sh` handles a role that carries a query.** Before this release, the script spliced the role body into Python source as a string literal. A document-level-security query, or any escaped character, was unescaped before `json.loads` saw it. The grant died with a traceback after step 1.
- **`sudo ./setup.sh` no longer leaves a TLS key the container cannot read.** Before this release, the generated `certs/key.pem` was `chmod 640` and owned by the user who ran the installer. The container opens it as uid 1000. Unless uid 1000 was the installing user, uvicorn died on the key. The container restart-looped behind a "Liveness check timed out" message.
- **The installer polls and prints the port that `.env` publishes.** The liveness poll and the summary now use the port read back from `.env`, as the starter-pack step already did. Before this release, a re-run that kept an existing `.env` with a different `SOC_AI_PORT` polled 8443 for three minutes and printed an 8443 URL.
- **The installer names a malformed `setup.conf` line.** `setup.sh` now stops with the file name and the offending key. Before this release, `export KEY=value`, a hyphenated key or a key with a space made bash abort. Bash printed its own `invalid variable name` one-liner before the installer had said anything.

### Changed

- `t_get_pcap` now caps `window_minutes` at 60 on both the interactive and Phase-D paths. The cap is the half-width around the alert. A model-supplied window can no longer sweep the sensor's whole pcap ring buffer.
- **`suggest_rule_tuning` caps its window at 365 days.** Before this release, the tool rejected a zero or negative `lookback_days` but accepted any larger value. An agent turn could run the tuning aggregation over the grid's full retention. The import-count probe behind an empty result ran over the same range.
- The alerts-page and auto-triage inheritance lookup now reads only the columns its callers use. The old code loaded every completed investigation's report, summary and rationale to pick the newest row per detection pair.
- The config_overrides module and model docstrings now state that the table holds Fernet-encrypted secret overrides and plaintext connection identity. They say to treat the table as sensitive in dumps and backups. The old docstrings claimed the table never holds secrets.
- **Decoding a fetched pcap no longer stalls the app.** The SSH fetch already ran in a worker thread. Before this release, the packet decode ran on the event loop. A capture at the 50,000-packet cap froze every open investigation stream and health poll for about half a second.
- **The security-audit test harness no longer uses a deprecated test-client feature.** Each audit role now has its own client whose cookie jar carries its session. The shared client stays anonymous for the unauthenticated checks.
- **A test checks every model against the migration chain.** The test migrates a fresh store and compares all of it with the ORM: columns, types, indexes, uniques and foreign keys. A model change without a revision, or the reverse, now fails in CI. Before this release, such a change surfaced as a missing column or an autogenerate that proposed dropping an index.
- **The bell's completed-runs poll no longer sorts every finished run.** `GET /notifications` bounds and orders completed investigations and hunts on `finished_at`. Before this release, the only index was on `created_at`. Each 15-second poll from every open tab walked every completed row and sorted it.
- **Counting unread shadow hits no longer scans the observations table.** The bell counts `shadow AND unread AND not retired` observations every 15 seconds, and the sidebar badge does the same every 60 seconds. Before this release, the table had no index that clause could use.
- **The wheel and the image no longer carry an empty `soc-ai.db`.** A zero-byte store had been tracked next to the package since 1.1.0 and shipped in every build. This release removes it. The ignore file now lists `*.db`, `*.db-wal` and `*.db-shm`, so a store with triage history cannot be committed the same way.
- **`alembic -x db_url=...` targets the store it names.** Before this release, the migration environment advertised the option but ignored it. A manual `upgrade` or `downgrade` run from any directory other than the repo root created and migrated an empty `./data/soc-ai.db`. It left the named store alone.
- **Migration 0041's header names its own revision.** Before this release, the header read `Revision ID: 0040 / Revises: 0039` while the code set 0041 / 0040. Every other version file already matched. A test now keeps them that way.
- **The docs no longer say `blocklists refresh` downloads the MaxMind GeoLite2 databases.** No command does. DOCKER.md, BLOCKLISTS.md, `.env.example`, the compose file and the Data sources note now describe the manual download of `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` into the MaxMind data directory. The troubleshooting entry for missing GeoIP no longer points back at the refresh.
- **The quickstart and the demo compose header open the console at `/app/alerts`.** The printed `/ui/alerts` URL has answered 404 since the retirement of the server-rendered console.
- **DOCKER.md's loopback recipe sets `SOC_AI_BIND`.** The old `SOC_AI_PORT=127.0.0.1:8443` form produced an invalid compose port mapping. The container reads the same `.env`, so that form also failed Settings validation before the app listened.
- **DOCKER.md offers `ES_CA_BUNDLE` for an Elasticsearch behind a private CA.** The old guide claimed Elasticsearch had no CA option and steered operators to `ES_VERIFY_SSL=false`.
- **DEPLOYMENT.md §7 says what a missing audit grant does under the shipped default.** Under `AUDIT_FAIL_CLOSED=true`, soc-ai aborts every acknowledge, escalate and comment until the `soc-ai-audit-*` grant lands. The guide no longer calls the failure "not fatal". The §10 symptom row says the write-back is aborted.
- **`.env.example` lists the `AUTO_TRIAGE_PER_TARGET_TIMEOUT_S` default of 1200.** A test now checks every commented default in the Timeouts & retries block against the code.
- **The Docker guide reads the bootstrap admin password from `bootstrap-admin-password.txt`** in the data volume. The old guide grepped a log that never receives the password. `.env.example` no longer states a wrong character count for the password.
- **HUNTING.md's command table names the required `--since` flag on `soc-ai spec-run`** and the `--until` / `--include-synth` options that shape the run.
- **The README no longer says no prebuilt image exists before the first release.** `./setup.sh --prebuilt` pulls `ghcr.io/nuk3s/soc-ai` pinned to the release version. `setup.sh` offers the source build if the registry refuses the pull.
- **The docs-site changelog page carries highlights for 1.2.7 through 1.5.0**, and a test keeps it at the shipped version. A test keeps the README badge the same way.
- **The pre-commit ruff hook is the ruff CI runs.** Before this release, the hook pin sat two minor versions behind uv.lock. Its `--fix` deleted the `# noqa: ASYNC240` comments the locked ruff still needs, and the pushed commit failed CI's ruff step.
- **Committing a change to `mkdocs.yml` no longer fails the pre-commit hooks.** The `check-yaml` hook is a safe YAML load. `mkdocs.yml` needs `!!python/name:` tags for superfences and the Material emoji index. Before this release, every nav edit needed `--no-verify`. That flag also skipped ruff and the private-key check.
- **`npm run lint` is gone from the frontend until an eslint setup exists.** The script called `eslint .`. eslint was not a dependency and had no configuration. The script failed on every checkout, or it ran the global eslint on the machine. It implied a lint gate that CI never ran.
- **CI audits the dependencies that ship, and Dependabot keeps every pin current.** A new `dependency audit` job runs pip-audit over the locked runtime Python set and `npm audit` over the SPA's production dependencies. A lockfile that carries a known advisory can no longer merge green.
- **CI builds the docs site strictly on every pull request.** Before this release, `mkdocs build --strict` ran only in the post-merge Pages deploy. A PR that renamed a page that the nav still listed merged green. It stopped the published site from updating.
- **CI holds `scripts/` to the same ruff gate as the package.** pyproject.toml already configured ruff for `scripts/**`, and the pre-commit hooks formatted it. Before this release, CI checked only `soc_ai/` and `tests/`. Two demo scripts were unformatted. The first commit that touched them carried unrelated formatting changes.
- **Every workflow job has a timeout.** Before this release, the docs build and deploy jobs and the GitHub Release job inherited GitHub's 360-minute default. One stalled install or `gh release` call could hold a runner for six hours. Through the `pages` concurrency group, it could queue every later docs deploy behind it.
- **The `mcp` dependency pin stays below 2.x.** mcp 2.x removes `mcp.server.fastmcp`, the one import the MCP server makes. FastMCP became `mcp.server.mcpserver.MCPServer`. A routine `uv lock --upgrade` could have taken the MCP server down with no `pyproject.toml` diff to review.
- **`pytest-vcr` is no longer a dev dependency.** Nothing in the suite records a cassette. respx and AsyncMock mock HTTP. Before this release, every `uv sync --dev` installed the plugin and every pytest run loaded it.
- **The test suite boots the app faster.** Before this release, every app boot ran the whole migration chain on an empty store and hashed the bootstrap admin's password at production bcrypt cost. That was about half a second of identical work per test, over a thousand times a run.
- **CI runs the backend suite in parallel.** Every test already owns its store. The suite chdirs each test into its own temp dir, and the data dir is relative. The `pytest` step now runs under pytest-xdist with `-n auto --dist loadfile`.
- The backend now depends on `pydantic-ai-slim[openai]`. The old dependency was the full `pydantic-ai` meta-package. That package pulled every provider SDK into the image and the lockfile. The lock drops from 211 to 132 packages. aiohttp, anyio, cryptography, mcp and the httpx2 pair move to their advisory-fixed releases. mcp stays below 2. `pip-audit` over the exported lock reports no known vulnerability.
- The frontend lockfile takes the non-breaking `npm audit` fixes: postcss, nanoid, browserslist and react-router 6.30.6. The rest needs a major upgrade to vite 8, vitest 5 and react-router 7. That upgrade waits for a release of its own.
- The ignore file, the image build context and the deploy scripts no longer name an editor tool's local scratch directory.
- `npm run typecheck` now runs `tsc -b`. The root tsconfig only holds project references. The previous `tsc --noEmit` therefore checked no file at all. CI's typecheck step passed on a tree the build rejected.
## [1.5.0] - 2026-09-23

1.5.0 is the hunting release. soc-ai now looks for the attacks that raise no alert. An analytic
finds a hit, hits on one entity form a lead, a lead starts its own hunt, and a hunt reaches a
verdict. The Hunts page holds that whole pipeline, and the Needs-you strip names the few things
that wait on you. The release also makes an investigation more accurate and restores every write
to a Security Onion 3.3 grid.

### The profile sweep runs in the app (2026-09-22)

- **The profile sweep needs no host timer.** The sweep compares each host with its own baseline,
  records what departs, and forms a lead from what accumulates. It ran from a systemd timer on the
  range. A container has no timer, so a Docker deployment recorded no profile observation and formed
  no profile lead. Nothing failed and nothing said so. An in-process loop now runs the same code
  path `soc-ai priors --record` runs, every 60 minutes, with a floor of 15 minutes. Two settings
  control it in Config → Hunting: "Run the profile sweep", on by default, and "Minutes between
  profile sweeps". Both apply live. The loop skips a demo, and it skips a sweep while Elasticsearch
  is down, because a sweep that cannot measure records that nothing departed. It does not wait for
  the dossier loop: a sweep with no baseline behind it reports what it could not measure as blind,
  as the command does.

### What the sixth dogfood round found (2026-09-22)

The four decisions in this release were read on the range through the browser, the API, the
database and the service log.

- **A reopened lead with a finished hunt waits on the analyst.** A reopen keeps the hunt, so the
  lead is open again with a hunt attached. That lead matched no tab: not new, because it names a
  hunt, and not hunting, because the analyst reopened it. The loop leaves a reopened lead alone,
  so nothing held it at all. The Needs-you count, the Needs decision tab and the sidebar badge now
  hold it under both settings, and an open lead whose hunt runs reads In progress.
- **A hunt-subject investigation is not the anchor alert's investigation.** A promotion anchors
  the pipeline's time windows on one cited document, so the row names that document. Every reader
  that grouped by the column read the run as the alert's: the alert's own investigation arrived as
  a superseded earlier run, and a false positive about the hunt's hypothesis would have read as
  the alert's verdict on the Alerts page. One rule now answers whose run it is for a row, for a
  grouping key and for a stored query, so no reader can answer it a different way. The two
  prefetch events also say that the subject is the hunt.
- **The related rows carry the state of their own hunt.** The Related leads panel read the stored
  status, which stays `hunting` after a hunt lands, so one lead read "In progress" in the panel and
  "Hunted" on every other surface. Each row now carries `hunt_status` and `hunt_outcome_label`, in
  one query for the page.
- **A lead that shares an entity is not a related lead.** Related leads answer one question: did
  this move to another entity? A dismissed lead and the lead that forms next on the same host
  share the analytic that formed them both, and the panel offered that successor as a relation.
- **The investigation timeline reads a hunt subject as one.** The context step said "Loaded alert
  context + enrichments" over the hunt's findings, and the template step said no pattern matched
  when the templates had not run at all. The steps now read "Loaded the hunt subject: N findings,
  M documents" and "Templates do not run on a hunt subject".
- **The hunt objective says that its related list is a snapshot.** The objective is written once,
  at the start of the hunt. The related list is computed on read. The line now reads "Related leads
  at the start of this hunt:", so a reader hours later knows which list it is.
- **The lead auto-hunt help names all four leads the loop leaves alone.** It named the dismissed
  lead only. The loop also leaves a reopened lead, a shadow lead and a lead that cites no document.
  Four replaces the three that entries below this one name.

### Leads are hunted, hunts are investigated, leads relate (2026-09-22)

The screens for the four decisions in the design for the hunting layer.

- **A new lead says that its hunt is coming.** soc-ai starts the hunt on a new lead by itself. The
  lead then waits on that loop and not on the analyst, and the strip still read "New", which is
  the word for a lead nobody has touched. The pill on such a lead now reads "New · hunt queued".
  The lead offers Dismiss and Promote. Hunt drops to a second act under the name "Hunt now",
  because the hunt is already coming and the button only makes it come sooner. The lead page reads
  the same words. The legend gains one sentence while the loop runs: "A new lead starts its own
  hunt." The note that said soc-ai starts no hunt from a lead is replaced while the loop runs,
  because it states the opposite of the truth. The strip reads the setting from the leads
  themselves. A lead that carries a queued hunt is a lead the loop has taken.
- **An investigation of a hunt names the hunt.** The right panel of the investigation page named
  the rule and the event. A hunt investigation has neither. The panel now reads "Subject: hunt"
  for such a run. It carries the objective, the findings the run read, a link to the hunt, a link
  to the lead when the hunt started from one, and the count of the documents the findings cite. A
  backend that sends the finding ordinals without their titles gets the ordinals on screen. The
  verdict block, the evidence and the citations are unchanged. The Investigations list carries a
  type chip "hunt" beside the detection type for such a run.
- **Promote waits on a hunt.** An investigation of a lead reads the hunt's findings. Promote on a
  lead with no finished hunt is now refused on the lead page, under the sentence "Hunt this lead
  first. The investigation reads the hunt's findings." A refusal from the server carries its own
  sentence, and the leads strip prints that sentence in place of its own "Try again."
- **A lead names the leads that relate to it.** One entity is one lead. A coordinated attack
  across entities is several leads, and no single one of them reads as a campaign. The lead page
  carries a Related leads panel. Each row names the entity, the lead, the reason the two are
  related, and the state of the related lead. An empty panel states "No related lead in the last
  7 days." The strip row carries a chip "+N related" that opens the lead page. A deployment whose
  API computes no related leads shows no panel, because an empty panel there would read as an
  answer nobody gave.
- **The Analytics tab counts what the lead rule produced.** The lead rule is a set of thresholds,
  and a threshold nobody measures is a guess. A Lead quality block sits under the analytics table.
  It states the rule and the noise floor rule in the server's own words, then counts per week the
  leads formed, hunted, with a threat finding, promoted, and dismissed under each reason. A second
  table counts the same per set of observation types. The reason columns come from the data, so a
  reason nobody used costs no column. A failed read states the failure, because "no leads" over a
  dead endpoint is a false all-clear.

### The screens after dogfood round 6 (2026-09-22)

The screen half of the sixth dogfood round.

- **A related lead wears the pill of its own hunt.** The Related leads panel built the pill from
  the stored status alone. A lead whose hunt had finished read "In progress" there and "Hunted" on
  the strip, on its own page and on the host page. The panel reads the whole row now, and the row
  carries the hunt status and the outcome label.
- **The leads note names the leads the loop leaves.** The note claimed a hunt on every new lead.
  The loop leaves a shadow lead, a reopened lead and a lead with no documents, so a shadow lead
  read "New" under a note that promised a hunt that never came. The note states the three
  exclusions, and such a lead carries the chip "left to you" beside its pill on the strip and on
  the lead page.
- **An investigation of a hunt reads in hunt words.** The breadcrumb read "Alerts / Investigation"
  over a run with no alert behind it, and it goes to Hunts now. The header carried the severity,
  the host and the peer of the first cited document, which is one of many the run read. It reads
  the first sentence of the objective and a link to the lead.
- **The related sentences name the alert rule.** The server joins two leads on four things. The
  chip and the reason column named three, and the reason an analyst read on the range was the
  fourth.
- **The lead page legend reads the setting.** The legend is a taxonomy of the deployment. The page
  appended "A new lead starts its own hunt." only when this one lead was queued, so every hunted,
  promoted and reopened lead read the legend without it.
- **Promote waits on a hunt on both surfaces.** The lead page disabled Promote on a lead with no
  finished hunt and said why. The strip row kept the button live, and the click returned 409.
- **The New pill stops offering Promote.** The server refuses a promotion until a hunt has
  finished. The pill names the hunt that starts on its own, the hunt by hand, and the dismissal.
- **The type chip states what a lead run is.** The chip on a lead run read "The detector that
  raised this alert, as the grid names it." No detector raised it.
- **The Subject panel counts findings from one.** The list read "Finding 0" over the first finding
  of the hunt. The stored ordinal is unchanged.
- **A promotion from the lead page says so.** The click left no mark, while the record already
  held the promotion and the running investigation. The page states "Promoted. The investigation
  is running.", links the investigation, and reads the lead again.
- **A lead title spaces the names of two entities.** The two names ran together under one dot.
- **The hunt page names a reopen.** The lead page ended a reopened dismissal with "Reopened." and
  the hunt page ended it without, though both render one timeline component.

### A hunt is investigated as a whole (2026-09-22)

- **An investigation of a hunt has the hunt as its subject.** Promotion used to start the
  ordinary alert triage on one cited document, so the scope collapsed from the hunt to one
  event. The investigation now reads the hunt: its objective, its narrative, all of its findings
  and every document those findings cite, up to forty, with the promoted finding's documents
  first and the rest newest first. A lead hunt also carries the lead's observations and the
  leads that relate to it. The verdict schema does not change. The prompt states what the three
  verdicts mean for a hunt: a true positive means the hunt's hypothesis holds as an attack or a
  compromise, a false positive means the findings have a benign explanation the evidence
  supports, and needs more info names the gap a tool call can close. The summary answers the
  hunt's objective in one paragraph.
- **The cited documents are the prefetched evidence.** They join the run's bundle before the
  first model call, so a verdict that cites one of them resolves against a document the run
  really holds. The evidence gate, the citation cap, the egress guard, the Oracle escalation and
  the session gate all run. Three do not. The decision templates each match an alert rule class,
  and a hunt has none. The unattended acknowledge has nothing to write to, because nothing in
  Security Onion holds a hunt. A hunt has no session, so the same-session prior has nothing to
  read.
- **Promoting a lead reads its hunt.** A lead with no finished hunt answers 409
  `lead_not_hunted` and names the way forward. Promotion is idempotent as before.
- **The investigation page can say what the run was about.** `GET /investigations/{id}` carries
  `subject` with the hunt id, the objective, the finding ordinals and titles, the lead id, the
  document ids and the observation ids. The list rows carry `subjectType`, which reads `alert`
  or `hunt`. The `kind` field is unchanged. Migration 0050 adds `investigations.subject_json`,
  which is empty on every alert run.

### A lead starts its own hunt (2026-09-22)

- **A lead that has never had a hunt starts one when it forms.** A lead is already several
  observations that crossed a threshold together, so the question "is this worth a look?" is
  answered by the time the lead exists. Before this the lead waited for a click, and a lead that
  formed overnight was still waiting in the morning. A loop wakes every 60 seconds and starts the
  hunt for each open lead that has no hunt, oldest lead first. The hunt is the lead hunt the Hunt
  button starts: the same objective, the same evidence block, the same type. The route and the
  loop now call one function, so the two cannot start different hunts. The loop starts the hunt,
  and not the sweep that forms the lead, because leads also form in the timer process that runs
  the priors, and that process cannot run an agent.
- **The loop leaves three leads alone.** A dismissed lead is never hunted. A reopened lead is not
  hunted again, because the analyst reopened it to decide again and Hunt again is their button. A
  lead whose observations cite no documents is skipped. Its hunt would have no evidence to read
  first and would search the grid from scratch. The skip is logged once an hour for each lead. The
  lead keeps its Hunt button in every one of these cases.
- **Two settings, both live.** "A lead starts its own hunt" (`lead_auto_hunt`) is on by default.
  Off restores the older behaviour, where a lead waits for an analyst to start the hunt. "Lead
  hunts at once" (`lead_auto_hunt_concurrency`) is 2 by default. It counts the hunts the loop
  started, so a hunt an analyst started by hand never blocks the loop.
- **The Needs-you strip counts what an analyst must act on.** With the loop on, a new lead waits
  on soc-ai and not on the analyst, so it leaves the count and the Needs decision tab. A lead
  whose hunt finished still waits, and so does a reopened lead. With the loop off the older rule
  holds. Each lead carries `hunt_queued`, which the New pill reads as "New · hunt queued".

### Related leads, and the lead rule instrumented (2026-09-22)

- **A lead names the open leads it may share a story with.** A lead spans the entities that one
  hit names. A coordinated attack does not, so an analyst who read one lead could not see the
  rest of the attack. The lead page now carries a Related leads list, and the lead row carries
  the count. A lead is related when it is open, when it formed in the last 7 days, and when it
  shares one of three things: the same analytic on an observation within 24 hours, the same
  external address or network in an observation, or the same ATT&CK technique. Each entry states
  the share in one phrase, for example "same analytic within 24 h", "same external address
  203.0.113.0/24" or "same technique T1558.003". soc-ai computes the list on read and stores
  nothing. A stored relation goes stale as soon as an analyst answers either lead. IPv4 compares
  on the /24, because two hosts that talk to neighbouring addresses usually talk to one place.
- **The objective of a lead hunt names the related leads.** The hunt reads them with the lead's
  own observations, and the objective asks it to state whether the leads are one campaign, with
  the evidence.
- **Every threshold in the lead rule states its derivation.** The lead threshold (0.85) and the
  single-type threshold (1.5) were derived from arithmetic, and each docstring gives the
  derivation. The hub limit (8) was set on the range on 2026-09-17 with no derivation on record,
  and the docstring says that. None of the three is yet validated against a miss.
- **`GET /api/v1/leads/quality` reports what the rule produced.** Per ISO week: leads formed,
  hunted, with a threat finding, promoted, and dismissed by reason. Per observation-type pair:
  formed, dismissed, and with a threat finding. A threat finding is the outcome the Hunts page
  paints as "Threat findings", read from the same function, so the two surfaces cannot disagree.
  A week with no leads is still a row, because a quiet week is a measurement. The report states
  the rule and the noise floor: a threshold moves on a week of data, never on a day.
- **`soc-ai leads --report` prints the same table.** It takes `--weeks N` (the default is 4). It
  reads the local store. It calls no model and queries no grid.

### The Security Onion login (2026-09-21)

- **The login uses the Kratos browser flow, which SO 3.3 requires.** Security Onion 3.3 stopped
  accepting a Kratos API-flow session token in an `X-Session-Token` header. The login still
  succeeded and SOC then refused the session on every call, with HTTP 401 and the server-side
  reason "Missing or invalid authorization header for bearer token". Every write to Security Onion
  failed that way: acknowledge, escalate, case creation and case comments. Reads were unaffected,
  because they read Elasticsearch with a different credential. soc-ai now logs in the way the
  Security Onion web interface does. It reads the login flow document, submits the credentials
  with the flow's CSRF token, and lets the cookie jar carry the `ory_kratos_session` cookie on
  every later request. The srv-token handling that writes depend on is unchanged, and the Kratos
  path prefix setting is unchanged.
- **One build works on every Security Onion release.** The setting "Security Onion login flow"
  (`so_login_flow`) takes `auto`, `browser` or `api`. `auto` is the default. It runs the browser
  flow, and falls back to the older API flow when the browser flow cannot complete: the browser
  endpoint is absent, the flow document holds no CSRF token, the login answers a 4xx that is not
  a credential rejection, or SOC refuses the cookie session on `/api/info` while it accepts the
  same account's API-flow session. A wrong password never causes the fallback, because the same
  password fails on both flows. soc-ai keeps the flow that worked for the life of the process, so
  a fallback costs one extra login and not one for every request. `browser` and `api` force one
  flow with no fallback. The setting applies at the next restart. One log line names the flow at
  the first login that Security Onion accepts.
- **A refused session backs off instead of logging in again.** A 401 made soc-ai drop the session
  and log in once more, on every request, with no ceiling. Over three days that made 32,420
  throttled logins, 75,800 warnings in Security Onion, and an audit index sixteen times its normal
  size. When SOC refuses a session that soc-ai has just established, soc-ai now holds the login.
  The hold starts at 30 seconds and doubles to a ceiling of ten minutes. One log line names the
  cause, and the next accepted call clears the hold.
- **A throttled login reads as a throttled login.** Security Onion sheds repeated logins by
  redirecting them to its own login page. soc-ai read that page as JSON and reported "Kratos login
  flow init failed: Expecting value: line 1 column 1 (char 0)". That message filled the log and
  described a login that never started, which hid the session refusal behind it. The message now
  says that SO throttled the login, and gives the status code.
- **The setup check names the cause.** On a 401 the check said the Security Onion API was unhappy
  and sent the operator to the user's role grants. The grants were correct. The check now says
  that SOC refused the session, and to check the SO version and the login flow. Its PASS line names
  the login flow in use. The header status indicator says the same.

### The Hunts page spine (2026-09-19)

- **One list holds every analytic hit.** The band on the Hunts page showed shadow hits only, so
  nobody could see what a real hit looks like. `GET /api/v1/hunts/hits` lists both halves from
  the last seven days: the live hits first, newest first, then the shadow hits, unread first.
  Each hit carries the analytic, its tier, the entity, the document count, the lead that holds
  it and the lead's status. A live hit has no read flag and carries `read` null, so nothing
  draws an unread dot on a hit nobody can read. The counts behind the filter chips are read over
  the whole window, not over the returned page. `GET /api/v1/hunts/needs-you` answers the one
  number the sidebar badge and the Needs-you strip show: the unread shadow hits plus the leads
  that wait on a decision. `GET /api/v1/leads` takes two filters named by what the analyst must
  do, `needs_decision` and `in_progress`. The existing shadow-hit routes are unchanged.
- **The catalog sweep writes the observation only.** A catalog hit made three records: a hunt
  row of kind `triggered` with a report, a finding inside that report, and the observation. The
  hunt list showed those rows beside the runs an agent made and the Hunt Console subtitle
  counted them as hunts. The sweep now writes the observation, and the setting
  "Record a hunt row for each analytic hit" restores the old write for one release. It is off by
  default and applies live. The catalog hunt rows described in the older entries here are the rows
  that setting restores. Rows written before this release stay in the database: the hunt list
  leaves them out by default and `?kind=triggered` still lists them. A visibility-gap row is not
  a hit and is unaffected, because a gap says the analytic could not see and silence there is a
  false all-clear.
- **An approval keeps the hit that earned it.** Two rules met and cancelled a hit. A hit was
  written shadow at birth and kept the flag for the life of the row. The hits surface then hid a
  shadow hit whose analytic had left shadow. Approving an analytic from its own hit card took the
  card off every hits surface, and no sweep could bring it back as a live hit. The flag on the
  observation now records the status the analytic had at the latest sighting. An approval changes
  no row, so the analyst keeps the shadow hit with its read state. The next sweep refreshes the
  row as a live observation and the card reads as a live hit. Retirement is the one status that
  hides a hit. A lead reads its shadow mark back from its observations, so a lead stops reading
  shadow once its analytics are live.
- **The status chip reads the analytic's current status.** The hits payload took `analytic_status`
  from the shadow flag on the observation row. That flag records the status the analytic had at
  the latest sighting, and it holds until the analytic fires again. A hit recorded in shadow
  therefore still read as a shadow hit after an analyst approved its analytic: the card wore the
  shadow chip and offered Approve analytic on an analytic that was already live. `analytic_status`
  is now the status the catalog holds, and a new `recorded_in_shadow` field carries the flag on
  the row. The card takes the status chip and the two analytic decisions from `analytic_status`,
  and the half, the border, the weight and the read state from `recorded_in_shadow`. A hit
  recorded in shadow whose analytic is live carries a dim "recorded in shadow" chip. The halves,
  the filters and the counts split on `recorded_in_shadow` as before, so the hit stays under Shadow
  until the next sweep refreshes it. The one flag the entry above describes now answers only where
  the hit sits, and no longer answers what the analytic is.
- **The bell counts what the page counts.** The bell wrote its own query for unread shadow hits.
  It counted a hit from a retired analytic that the hits list and the Needs-you count both hide,
  and it sent the analyst to a block that did not hold the card. One clause now answers "what is
  an unread shadow hit" for the hits surface, the Needs-you count and the bell. The bell row and
  the Notifications row link to `/hunts?hits=unread`, which sets the filter that holds the hit.
- **A lead says whether its investigation is still there.** `Lead.investigation_id` carries no
  foreign key, so a deleted investigation leaves the id on the lead. A promoted lead then offered
  Open investigation on a link that answered 404. `GET /api/v1/leads` and
  `GET /api/v1/hunts/leads/{id}` carry `investigation_exists`. The list answers it in one query
  for the page. The lead keeps its status, because an analyst promoted it and that decision holds.
- **An observation says whether its spec id names an analytic.** An alert verdict and a promoted
  hunt finding are recorded under a spec id that names the adapter. The lead timeline linked every
  observation to the Analytics tab, and those two opened a drawer that could not be read. The hits
  payload, the observations payload and the lead timeline row carry `analytic_exists`. It is true
  only when the id is in the catalog, so a renamed or removed analytic reads the same way.

- **The page says what each thing is, draws the flow, and folds.** The rebuilt page named a hit,
  a lead, a hunt, a schedule and an analytic, and it said what none of them was. One dim line
  under each section header now states it, and the lead page, the hunt page and the analytic
  drawer carry the same sentence under their own titles. Each line ends in a link, "How this
  flows", which opens the chart of the pipeline in a drawer: what an analytic finds, what forms a
  lead, what starts a hunt, what ends in a verdict, and what waits on the analyst. The address
  `?flow=1` opens the same drawer, and a tab change closes it. The four sections of the Hunts tab
  fold from a chevron in their header. A folded section keeps its title, its count and its
  definition, so it still says what it holds and how much. The fold is kept on that browser, and
  a Needs-you link opens the block it jumps to before it scrolls there.

### Investigation turns (2026-09-19)

- **A setting lets the investigator write the report itself.** The investigation loop gathers the
  evidence, then a second model call re-reads the transcript and writes the verdict. A turn audit
  of 41 runs found the second call added no new evidence in 40 of them, cited nothing in 78% of
  recent production runs, and reversed two correct verdicts on the range. With
  `investigator_emits_report` on, the loop writes the report and the second call does not run. It
  is on by default: on eleven range alerts with ground truth this path landed 31 of 31 correct
  verdicts against 30 of 31, 42 s faster. Every gate still runs on the report either way: the
  citation validation and cap, the confidence floor, the deterministic downgrades, the evidence
  gate, the Oracle escalation and the session gate. The stored `triage_report` event names the
  call that wrote it, `investigator` or `synth_round2`, so the two can be compared on real alerts.

- **The first-pass synthesis runs only when it can close the alert.** soc-ai ran a first-pass
  verdict on most alerts, then ran the investigation loop and replaced that verdict. On the
  production deployment the first pass ran 2,009 times and its answer was discarded 1,661 times.
  It now runs only when a dispositive decision template has already cleared the alert. Every
  other alert goes straight to the loop, which is the only path to a verdict on those alerts.
  This removes about 18 seconds and 8,000 tokens from each affected run. The verdict is
  unchanged: the loop never read the first-pass report. Turn on "Always run the first-pass
  synthesis" to get the old behaviour back.
- **A run that stops early reads the evidence it gathered.** With the first pass skipped there is
  no first-pass verdict to fall back on. A tool-call budget cut, and a concluding synthesis that
  fails, now write the verdict from the tool results that did land. A run that gathered nothing
  lands the honest failure report and stays retryable.

### Analytics, observations, leads and hunts (2026-09-18)

The Hunts page and the hunt catalog read as two products. One word did three jobs. This part
gives each noun one home.

- **Analytic.** One detection logic. The catalog reads two tiers: shipped analytics are YAML
  files, local analytics are rows. A local analytic starts as a candidate. An analyst moves it
  to shadow, approves it to live, or retires it. Every transition writes a version row with the
  spec text before and after. A shipped analytic can only be retired.
- **Observation.** One thing one analytic observed about one entity, with a weight that decays.
  Every source writes to one table: profile departures, catalog hits, triaged alerts (true
  positive 1.0, needs more info 0.5, false positive not recorded), promoted hunt findings.
- **Lead.** Observations on one entity that are worth examination together. A lead forms at a
  live weight of 0.85 across two or more types, or on a finding with no benign baseline, or on
  one type that repeats. A lead spans the entities a hit names and merges through them, never
  through a hub. A lead has a status: open, hunting, dismissed with a reason, promoted.
- **Hunt.** An analyst, a schedule or a lead starts a hunt. A lead hunt reads the documents
  that formed the lead before it queries. The catalog sweep no longer writes hunt rows.
- **Shadow hits.** A shadow analytic's hit brings receipts: the matched documents, a 30-day dry
  run, the overlap with live analytics, and the baseline for a profile analytic. A hit with
  incomplete receipts reads "could not run" and names the missing part. Shadow hits are visible
  in five places: a band on Hunts, the bell, the sidebar, a Dashboard card, and the hit list.
- **Screens.** Hunts has two tabs, Hunts and Analytics. A lead has a page with its timeline.
  An analytic opens to its outcome ledger and its versions. The host page lists its
  observations from every source. Operate's panel reads Analytics.
- **Agent.** The hunt agent runs a catalog analytic as a step with `t_run_analytic`. A starter
  can name analytics to run first. A threat finding offers "draft an analytic", which writes a
  candidate after a 30-day dry run.
- **Writing.** Every string a person reads follows Simplified Technical English. The model prompts
  ask for the same style.
- **Vocabulary.** The word type replaces kind in every label, legend and hint.
- **Fixed on the way.** The production Oracle refused every escalation because the credential
  redacter learned "n" and a shellcode dump as usernames. A hunt that timed out read
  "Complete · 1 finding". A hunt row for a lead ignored the lead's own documents.

### The release, as first written

Proactive hunting. Everything up to now waited for a person: an alert arrived, or you typed an
objective. This release is soc-ai deciding what to go looking for.

### The case for it, measured rather than argued

On the Security Onion grid soc-ai is developed against, measured on 2026-09-04, the grid's own
sensors had produced about 3.4 million documents. **3,940 of them are tagged as an alert**: about
a tenth of one percent. Exactly **two** datasets out of roughly seventy ever produce one. In the
48 hours before the measurement, live telemetry produced 17.

That is not everything on the grid, and this entry as first published counted everything: 56,158
alert-tagged documents out of 23,055,409, a quarter of one percent. That denominator was wrong for
the argument. About 19.6 million of those documents carry an import marker, and 18.8 million of
them are a single Windows event-log import: something somebody loaded, not something a sensor saw.
The numerator was mostly imports too. The gap between 56,158 and 3,940 is alert documents that
carry the same marker, because a replayed packet capture raises Suricata alerts like any other
traffic. A census of what the sensors saw has to leave imports out, and the figures above do. Live
counts grow every day, so the share is the stable number and the totals are not.

So an analyst working the alert queue is working a tenth of one percent of what the grid saw, and
hunting that starts from that queue inherits the loss. A full credential-abuse chain of DCSync,
Kerberoasting and AS-REP roasting was run against a real domain controller. It produced no alert
anyone would have seen at the time. The Sigma rule for it had been enabled for months; it did not
fire because the rule engine tails the stream and its cursor had already passed those documents. A
query has no cursor.

### Added

- **A hunt can now be a document rather than a conversation.** A hunt spec is YAML that compiles to
  one Elasticsearch query and runs with no model call at all. That is the whole point: hunting you
  can afford to leave running, instead of hunting you pay for each time you ask. Four ship in the
  box, covering DCSync, Kerberoasting, AS-REP roasting and decoy interaction.
- **Findings from a spec cannot be invented.** Nothing generative runs on that path. The title and
  the explanation come from the spec's own text, written by a person and reviewed before it shipped.
- **The catalog can run on a schedule** (`hunt_spec_sweeps_enabled`, off by default), and a
  condition it has already shown you does not come back. A finding fires once, not once per sweep,
  which on a one-analyst SOC is the difference between a useful signal and another thing to ignore.
- **Run it in shadow first.** `soc-ai spec-sweep --shadow` reports what every spec *would* have
  surfaced without recording anything and without spending the fire-once budget, so a week of
  watching does not leave a spec silent on the day you switch it on.
- **soc-ai can tell "nothing happened" from "I could not see."** Every spec declares what telemetry
  it needs. When that telemetry is absent the result is a coverage gap in your findings, never an
  all-clear, and a spec whose grid read came back partial reports that it could not see rather than
  reporting nothing found.
- **The Windows Security fields these detections turn on are now readable**, and classified for
  redaction in the same change, so adding a field is one reviewed decision rather than two that can
  disagree.

### Fixed

- **soc-ai could not see the busiest sensor on the network.** 632,523 documents carried their
  identity in a field it did not read, so an entire family of network telemetry went missing from
  the list of data soc-ai believes exists: the flow, DNS, TLS and HTTP records from the sensor
  watching the live segments. Any evidence found there was discarded as unidentifiable. It now reads
  the data-stream name as well.
- **A network sensor's hostname is no longer attributed to the machines it watches.** Two hosts with
  no agent of their own were each reported as the router observing them, because a network document
  names the box that shipped it rather than either end of the connection. Hosts with no agent were
  the worst case and the reason it went unnoticed: for them the sensor's name was the only candidate.
- **The investigator is no longer told its answers change something they do not.** The prompt
  promised that confidence would be capped if it reported its coverage honestly. Nothing had applied
  that cap for some time. Both the promise and the field it asked for are gone.
- **A field the query language refuses is no longer readable another way.** One tool would return
  the top values of a field the query language would not let you filter on.
- **The evaluation can now describe an attack that never became an alert.** Every scenario was
  required to open with one, so the case this release exists for could not be written down. Four
  scenarios now carry no alert at all, and the two types of scenario are scored separately, because
  a scenario the triage harness cannot run should never have counted against it.
- **Model-fitness battery runs are audited again.** Every one of them had been failing to write its
  audit record. The event kind was used at the call site and never declared, so construction raised
  and a `try` that exists to stop an audit failure killing a completed battery swallowed it. The
  battery ran; its trail did not.
- **An investigation kept working after it had the answer.** The loop stated its verdict on the
  first turn and then spent two or three more turns confirming it. Those turns were 79% of the
  time an alert took, and not one of them changed a verdict. The loop now stops as soon as every
  evidence item carries a citation and one fact supports the verdict beside one fact that tried to
  contradict it. A signature that claims malware still needs a tool result behind its verdict.
  Tools that cannot answer are no longer offered: the playbook lookup is registered only on a
  deployment that keeps playbooks, and the rule-text lookup only when the alert does not already
  carry the rule.

### Known gaps, stated plainly

- **There is no health surface for the hunt catalog.** A CI gate proves each spec still matches its
  own fixture; nothing yet says whether a spec still fires against a real grid, because no sweep
  result is persisted. Tracked as issue #56, along with a related and worse one: on a grid
  with no alerts to sample, the nightly quality evaluation writes nothing at all, so its trend
  quietly stops growing and no surface says why.
- **Nothing yet knows what normal looks like.** The analytics measure cadence, entropy and rarity.
  There is no peer-group or seasonal baseline anywhere, which is the next release's subject.

### Then: the catalog's own health

1.5.0 shipped hunting that runs without you and said, under its known gaps, that nothing could
tell you whether it was still running. This release closes that gap.

### Added

- **Every sweep leaves a trail.** Each spec writes one row per sweep, clean sweeps included, so
  "ran and saw nothing" is a fact on disk rather than an absence in the log. Shadow and backfill
  sweeps are marked as such and never count as a firing. Rows are kept per spec, so a catalog that
  grows does not shorten the history of the specs already in it.
- **The Operate hub shows the catalog.** A panel lists every installed spec with its level, when it
  last swept, when it last fired, and its 24-hour counts of fired, fresh and already-handled
  conditions. A spec that is blind is marked amber; one that errored is marked red with the reason
  on hover. The status line says whether sweeps are on, how often they run, how far back they look
  and when the last one landed. Sweeps that are switched on but have not landed a row in two
  intervals show amber, not green: the toggle being on is not the loop running. Backed by
  `GET /api/v1/hunt-catalog`.
- **Catalog hunts are marked on the Hunts list.** A type badge (manual, scheduled, catalog) sits
  beside each objective, and the list's presets filter by kind on the server
  (`GET /api/v1/hunts?kind=`), so a catalog hunt that fell off the first page is still found.
- **The demo carries a week of catalog sweeps.** Four specs, one blind by construction, one that
  fired two days ago into a catalog hunt, one transient error in the history, so the panel and the
  Hunts list's Catalog preset show the feature working rather than four empty rows.

### Fixed

- **The quality trend could not say that it had stopped.** On a grid with no alerts to sample the
  nightly evaluation wrote nothing, which was right, and then said nothing, which was not: the only
  record of the attempt lived in process memory, the card showed the last point as if it were
  current, and a month-old point looked like last night's. The trend now carries a freshness block:
  when the newest point landed, whether the nightly is scheduled at all, whether the trend is stale
  by two runs, and what the last attempt did and why. The card dates its newest point, names the
  last attempt, and marks a stale trend amber. A run that wrote nothing is also logged as a warning.
  The other half of issue #56, and it closes.
- **The CI leak gate had never run.** 1.5.0 said the check that keeps private identifiers out of
  the publishable tree was in CI. It was, and the job image had no `git`, so it raised before it
  scanned anything and every pipeline since had been red for that reason alone. The image now has
  git, and the gate fails with a message that says what is missing rather than a traceback.
- **A failed Refresh from the dashboard's stale line changed nothing on screen.** The stale notice
  was checked before the failed-refresh notice, so a Refresh that failed re-rendered the same line.

### Known gaps, stated plainly

- **The catalog trail is a table and a panel, not an alarm.** Nothing yet notices that a spec which
  used to fire has stopped, the way the nightly triage evaluation notices a regression. That needs
  weeks of rows to be meaningful and follows once they exist.
- **Nothing yet knows what normal looks like.** Unchanged from 1.5.0, and still the next release's
  subject.

### Then: what a day against the range found

1.5.1 was tested by its own unit suite and a seeded loopback stack. This is what happened when it
met a live Security Onion grid and a browser.

The catalog itself held up. It fired on a genuine honeypot interaction the grid had not alerted
on, reported the same condition once rather than on every sweep, and every number its read-model
publishes recomputes exactly from the rows underneath. What follows is everything that did not
hold up.

### Fixed

- **The 1.5.0 notes measured the alert queue over the wrong denominator.** They said 56,158 of
  23,055,409 documents on the grid were alerts, a quarter of one percent. About 19.6 million of
  those documents were imports, 18.8 million of them a single Windows event-log import, and most of
  the 56,158 alerts carried an import marker too. Over what the sensors actually produced, the share
  is about a tenth of one percent. The 1.5.0 entry, the README and both roadmaps now say so.
- **The DCSync spec could not see Get-Changes-All.** `identity-4662-dcsync-nonmachine` matched one
  replication right, DS-Replication-Get-Changes. A domain controller writes one 4662 per right it
  checks, and a later reading of the range found an attacking-account document carrying only
  DS-Replication-Get-Changes-All, the right that releases secrets, which that clause could not match.
  The spec now matches any of the three replication rights (Get-Changes, Get-Changes-All,
  Get-Changes-In-Filtered-Set); the machine-account exclusion, which carries all of the precision,
  is unchanged. The fixture plants each right alone, and a new CI gate requires every document from
  the expected actor to match on its own, because the journey score cannot see one missed document
  while a sibling carries the candidate. The range counts quoted in the spec were measured with the
  narrower clause and are now dated as such.
- **The panel said "Sweeps off" while the catalog was sweeping and firing.** The cadence, the
  look-back and the time of the last sweep were built only in the branch that renders when the
  scheduler is on, so an operator running sweeps by hand, which is what the panel's own hint tells
  them to do, saw a line that read as nothing running while the counts moved beside it.
- **A row could not say when its spec was last swept.** The time was on the wire and the row used
  it as a yes or no. The critical DCSync row read the same whether it was checked ninety seconds
  ago or last week, which is the one question this release exists to answer.
- **A shadow sweep made a spec look broken.** Shadow runs count toward fresh and never toward
  fired, by design, and the panel tells a new operator to run shadow first. So an ordinary new
  install read "fresh 2, fired 0" with nothing to explain it. Rows now say how many of their
  sweeps were shadow, and the counts name the window they cover on screen, not in a tooltip.
- **A catalog hunt showed 0.00 confidence in large type.** These hunts make no model call, so the
  absent value was being coerced to zero on the way out and rendered as a verdict. The detail
  endpoint now preserves the absence the way the list endpoint always did, and the page shows no
  dial at all. A model that genuinely scores 0.00 still shows it.
- **A finding mixed what matched now with prose written months ago.** Counts measured when a spec
  was authored sat in the same paragraph as this run's result, so they read as fresh measurement
  and would quietly go false as a grid grows. They are now labelled as the spec's own rationale.
- **The type filter on the hunt list was invisible to the address bar.** It reset on reload, could
  not be linked to, and the Operate panel's own link therefore landed on the unfiltered list.
- **`soc-ai spec-sweep --shadow` did not run.** The panel and the config console both print that
  exact command and it exited with an argument error, because the window was required and neither
  hint mentioned it. It now defaults to the configured look-back.
- **The scheduler and the command line disagreed about what one sweep covers.** Both widen a
  window narrower than the interval, but only the scheduler applied a floor to the interval and
  said so in the log. One function now computes it for the scheduler, the command line and the
  API, and the API reports the window a sweep will actually use rather than the raw setting.
- **No shipped command could see a planted evaluation scenario.** The four no-alert fixtures exist
  to prove the catalog finds attacks that raise no alert, and until now only a test could use
  them: `spec-run` and `spec-sweep` never passed the flag that reads the synthetic index. Both
  take `--include-synth` now, off by default, and a hunt recorded under it is marked as one.
- **Planting a scenario with nothing to triage wrote every document and then refused.** The check
  ran after the loop. It now runs first, and says nothing was planted.
- **Two empty states named the wrong thing**, one of them pointing at a control that would not
  have helped, and a catalog hunt's row showed its spec id where its title belonged.

### Known gaps, stated plainly

- **Two of the four shipped specs are no longer detecting what nothing else sees.** Security
  Onion's own rules for DCSync and Kerberoasting now fire on the same grid. The catalog's unique
  contribution today rests on AS-REP roasting and the decoy. Endpoint antivirus verdicts look like
  the strongest addition: on the range they are the only telemetry that caught a credential-dumping
  tool running on the domain controller, and like the decoy they need no threshold.
- **A grid census that counts documents does not ask what a document is.** On the range, one
  imported file split into millions of lines dominated every count, and soc-ai's inventory reads
  those indices the same way the census did. Not fixed in this release.

### Then: a fortnight of living with it

Nothing above had been run against a real deployment for longer than an afternoon. Between
2026-09-05 and 2026-09-14 it was: the home deployment against its own Security Onion, and the
attack range against its exploit chain, with every read and write exercised the way an analyst
would. That found more than the three iterations before it. The largest were a denominator and a
gate. Every prevalence, novelty and baseline figure had been computed over everything on disk, and
on the development grid 85% of that was imported packet captures, a baseline of somebody else's
network. Every population statistic now counts live telemetry only and says so. And the catalog,
which is where a detection's doctrine lives, could not be read by a triage: the same real DCSync
alert closed false positive one day and escalated true positive the next, both runs grounded,
because triage never learned that directory replication by a non-machine account has no benign
population to compare against. A spec can now declare that, and a triage that closes such a
detection benign on a volume argument is refused.

The rest is below, as it was written at the time. A recurring theme: a number that said one
thing and counted another, a surface that rendered the same whether the thing behind it was
healthy or dead, and a warning that could not be cleared. The home deployment's "pipeline errors
that never heal" and its recurring quality alarm turned out to be four distinct defects, each
fixed.

#### Fixed

- **A count nobody could take was reported as a count of zero.** The alert queue's "N
  acknowledged" chip comes from a filter aggregation on `event.acknowledged`. Elastic Defend
  writes its alerts to an index Elastic's own package maps `dynamic: false`, without that
  field or `event.escalated` beside it, so Security Onion's flags land in `_source` where no
  query reaches them and the aggregation answers 0 whatever the truth is. Measured on a live
  SO 3.2.0 grid on 2026-09-06 against a 16-event endpoint group: all 16 acknowledged, SO
  answered 200 each time, and a query for the flag still matched none of them. The row said
  "untouched" about a group an analyst had cleared, every single time.

  The write path already refuses to trust that query and reads the flag off each hit. A
  per-group count has no such option: a group can hold thousands of events and the console
  will not page them to draw one chip. It does the other honest thing instead. The aggregation
  now resolves each group's datasets alongside its counts, and a group holding documents on
  an index that cannot store the flag reports the count as unknown rather than as zero. So
  does a group whose dataset list came back truncated, because past the cap a blind dataset
  cannot be ruled out. A mixed group counts as unknown too: the number the aggregation
  returns there is a real undercount of unknown size, and an undercount reads exactly like a
  complete count.

  The row renders that as a faint chip carrying a question mark and the reason, next to where
  the green check would have been, and points at the expanded group. Each event carries the
  flag in its own document, which is the one place the answer still exists. A grid that
  answers is unaffected, including the ordinary case of a group with nothing acknowledged:
  zero is a real answer on an index that maps the field.

- **`/healthz` said `ok` about things it had never looked at.** The container healthcheck
  polls it and Docker prints the result beside the container as the word *healthy*. That word
  was read as a verdict on the product by people whose grid was unreachable, whose model
  gateway was down, or who had no analyst model configured at all. The endpoint had probed
  none of that. It never should: a liveness probe that failed on a dependency outage would
  have the orchestrator restart a container whose dependencies are merely down, turning
  somebody else's outage into a restart loop and taking away the surface that could have
  explained it.

  So the logic is unchanged and the wording is not. The response is a `LivenessResponse`, its
  status reads `alive` rather than `ok`, and it carries a `checks` field saying in plain words
  that nothing was probed and naming where the verdict does live (`GET /api/v1/health`, or
  `soc-ai doctor`). That sentence is on the wire and not only in a docstring because the two
  places this body is read are a paste of `curl` and `docker inspect`'s health log. The
  Dockerfile and compose healthchecks, `setup.sh`, `soc-ai healthz --help` and the deployment
  and Docker guides all say liveness where they used to say health, and each points at the
  doctor for the rest.

- **The verdict-quality alarm had no way to reach a human.** Its two channels were an audit
  record, which nobody reads unprompted, and the notification webhook, which is off by
  default and stays off on any install that has not opted into egress. So on a stock
  deployment the Quality card on the dashboard was the only surface where a regression in the
  verdicts this product exists to produce could be learned about. It is a card you have to
  already suspect something to go and look at.

  It is now a standing bell entry, on the same terms as every other standing condition here
  (a dependency down, a broken audit chain, a dossier conflict): read from the newest
  snapshot only, one indexed row, fail-soft, and never a probe on an endpoint polled every
  fifteen seconds. An eval that crashed is not reported as a verdict regression. "The grader
  could not run" and "the verdicts got worse" need different responses, and the bell separates
  them the way the card already did.

  The entry's id is the identity of the finding: the alarm's rule codes and the moment the
  condition started. It is not the id of the run that noticed it. The writer holds that start
  steady for as long as the condition persists, so one dismissal covers every night that
  re-observes the same condition, while a different code, or the same code raised again after a
  clean night, arrives undismissed. It is the id the Quality card was already minting for its own
  dismiss control, so clearing the alarm in either place clears it in both.

- **Ten nullable JSON columns stored an absence as the text `null`.** SQLAlchemy's `JSON`
  type serialises a Python `None` through `json.dumps`, so it lands as the two-byte string
  `null`. The column holds a JSON value where SQL NULL belongs. It reads back as `None`, which
  is why it survived: every assertion in the suite is spelled `row.col is None` and every one of
  them passed. SQL says the opposite of the truth. `WHERE col IS NOT NULL` matched every row in
  ten tables; `WHERE col IS NULL` matched none.

  Nothing was visibly broken, because every reader coalesces with `or []`. That is what made
  it worth fixing: the columns were a loaded trap for the first query that asked whether a
  lane held anything, and one subsystem had already stepped in it. A cleared dossier override
  stored that way would have read as still held forever, which is why the dossier store grew a
  per-statement workaround for three columns and never covered the two beside them. The fix
  now lives on the column type, where it cannot be skipped by a statement someone forgot to
  route through a helper.

  Existing rows are normalised by the migration rather than left alone, because a half-normalised
  table is a worse trap than a uniformly wrong one: the query that motivated the fix would work on
  this month's rows and silently skip everything older. The repair cannot take a legitimate value
  with it. A stored string `"null"` serialises with its quotes, so only the defect matches. The
  downgrade does not put the old representation back: a rewritten NULL and an original NULL are
  the same value, and restoring one would fabricate the other.

- **A quality snapshot could not say what was running when it was measured.** The nightly
  trend recorded agreement, fallback, errors and latency, and nothing at all about the
  instrument, so a bend in the line had nowhere to point. The published image is tagged
  `latest` and every build of one release carries the same version string, which means the
  version alone cannot tell two builds apart either.

  Each snapshot now carries three things. `app_version` and `code_commit` say which build ran;
  the commit is baked into the image at build time, because `.dockerignore` excludes `.git`
  and a container has no other way to know. `analyst_model` says which route the verdicts came
  out of. The failure this whole subsystem exists to catch is an inference-engine swap or a
  model bump, and neither of those changes a line of code. All three are visible on the
  Quality card and on `GET /api/v1/quality/trend`, and `/healthz` reports the commit too, so a
  bug report from a container install can name its build.

  Unknown stays unknown: an image nobody stamped records no commit rather than a guess, and
  rows written before this change are left as they are. A wrong commit is worse than a missing
  one when the entire point is attributing a regression to a change.

- **An empty threat-intel feed read as a clean answer.** The blocklist feeds have never been
  refreshed on either deployment and the data directory does not exist, so `BlocklistDB`
  loads nothing and every lookup misses. The only signal was a warning in the process log:
  the enrichment result carried no field saying so, which made "we checked and found
  nothing" and "we could not check" the same object. The timeline rendered that object as
  "no blocklist/MISP match" and three triages leaned on the phrasing to support a false
  positive.

  `IndicatorEnrichment` now carries `blocklist_sources`, the feeds that actually answered,
  and reads it back as `blocklist_checked` with three states rather than two, because there
  are three: unrecorded, recorded-and-nothing-loaded, and recorded-with-feeds. Collapsing the
  first two would have relabelled every archived enrichment as unchecked, which is its own
  false statement, so only an explicit "nothing loaded" changes any behaviour. The lookup
  also appends a line to `errors`, the same way the cloud tagger already reports that IPv6 is
  uncovered, so the model reads the distinction in prose as well as in a field.

  Every renderer of the empty case reads it. The timeline outcome says the blocklist was not
  loaded instead of reporting a miss, on an internal address too, because the curated
  internal-seed feed is the one that names known-bad internal hosts. The entity graph note
  says its unflagged nodes were never checked. The prefetch line stops implying that
  "enriched N indicators" means N reputation checks. The synthesizer gets a citable coverage
  bullet in the same shape as the endpoint-coverage gap, worded as neither exoneration nor
  guilt. The `clean_internal_traffic` template keeps its two locality grounds but no longer
  writes down a reputation check that did not happen, and `informational_external_unknown_asn`
  stands down entirely: its only ground beyond informational-and-allowed IS the reputation of
  an external address, so with no feed it has none. The synthesizer rubric no longer names an
  empty blocklist as positive evidence without qualifying it.

- **The field that answers the first question in Windows triage was not queryable.** A hunt
  asking whether an authentication was Kerberos or NTLM failed four queries with
  unknown-or-forbidden-field errors. `winlog.event_data.AuthenticationPackageName` is the
  field the range's own operating documentation names for separating management traffic from
  real users, and it is populated: counted over fourteen days on the range, Negotiate 20614,
  Kerberos 19984, NTLM 526, all on `system.security`. It is now queryable, along with
  `LogonProcessName`, `LmPackageName` and `winlog.logon.type`, the readable alias for the
  numeric logon type that was already admitted. Each is enumerated individually, never as a
  `winlog` prefix, for the same reason the existing entries are: a prefix admits several
  hundred leaves in one line, many of them carrying identifiers no redaction route
  classifies. Their values are public Windows constants but word-shaped, so unlike the GUIDs
  and hex masks already admitted they do not pass the egress value check on their own; each
  is allowlisted by path in the Oracle backstop so a Kerberos-versus-NTLM finding is not
  adjudicated with the package itself redacted.

- **A contains query on a keyword field matched nothing and said so quietly.** `field:~value`
  compiled to an Elasticsearch `match`, which is right on analyzed text and useless on a
  `keyword` field: the keyword analyzer emits the whole value as one token, so the query
  degenerates into an exact full-value comparison. `process.command_line` is keyword-mapped.
  Measured on the range on 2026-09-07 over seven days, all four counts in one aggregation:
  a `match` for a known command matched 0 documents, the analyzed `.text` sibling matched
  405, and the leading wildcard the validator refuses as too expensive also matched 405.
  A bare zero on the process command line is an absence a model reads as innocence.

  The substring search is not expensive here, so refusing it would have been the wrong kind
  of honesty: Elastic's Windows and endpoint integrations map an analyzed `.text` sibling
  alongside the keyword field, and the answer was one field name away. `:~` now asks both
  names in a single `multi_match`, phrase-typed when the value was quoted. The named field
  is never dropped, so a grid that maps the field as analyzed text with no sibling behaves
  exactly as before, and an unmapped sibling scores nothing rather than erroring. The set of
  names that can reach Elasticsearch stays the whitelist plus one fixed suffix per entry,
  because validation still runs on the field the caller wrote. The leading-wildcard refusal
  stands and now names the form that works.

- **Every "in the last N hours" question was answered over N divided by two.** The event
  query tool centres its window on the alert, so a 1440-minute request became twelve hours
  before the anchor and twelve after, and for a live alert the forward half holds nothing.
  Measured on the range on 2026-09-07, anchored on a real alert: a grid-wide 24-hour count
  came back 504 where the grid held 1061, and a one-host 48-hour count came back 81 where
  the grid held 113. Counting the grid over the effective half-windows reproduces 504 and
  81 exactly, so the window was the cause rather than a coincidence. The tool's description
  did say the window was centred, but for a live alert that is never what the caller means,
  and nothing checked the arithmetic afterwards: the citation validator resolves document
  identifiers, not numbers.

  These are two questions, so they now take two forms rather than one parameter that has to
  mean both. `window_mode="around"` is the default and is unchanged: the window stays
  centred, which is the right shape for "what happened around this alert", where the minutes
  before it are the setup and the minutes after are what followed. `window_mode="before"`
  puts the whole requested span behind the anchor, which is what a how-often question means.
  With no anchor at all there is nothing to centre on and both modes look back from now, as
  they already did. The result also carries a `window` block naming the mode, the two bounds
  and how far the window reached either side of the anchor, on the same reasoning as
  `counted`: a number handed over without its span gets the span the reader assumed. The
  Zeek pivot keeps the centred window with no mode at all, because it follows one flow and
  answers no prevalence question.

- **Every agent in a container ran without the query-language reference, and nothing said
  so.** The system prompts for triage, hunting and chat are assembled from
  `docs/OQL_PRIMER.md`, resolved as parent-of-package. The Dockerfile copied `soc_ai/`,
  `pyproject.toml`, `runbooks/`, two demo scripts and the built SPA, and never copied
  `docs/`. Measured inside the running container on 2026-09-07: the primer path did not
  exist and the prompt block was 971 bytes, all of it the fallback stub, whose text is
  "Primer file missing on disk; OQL is unavailable." So every investigator, hunt and chat
  prompt shipped a sentence telling the model the query language was unavailable in place
  of the field reference and the worked examples. The hunt flavor lost its examples twice
  over: the splice keys on markers the stub does not contain, so it never even read the
  hunt file, which was equally absent.

  Nothing surfaced it in any direction. The `FileNotFoundError` branch was annotated as a
  development-only safeguard and logged nothing. The test that checks the primer's splice
  markers reads the repository, which always has the file. No doctor check looked at a
  prompt asset, which is how the doctor reported fifteen passed and zero failures while it
  was true. The development range runs from source under systemd and has the file, so a
  week of dogfooding against the range could not have caught it and did not.

  `docs/` is now copied into the image WHOLESALE, the same way `soc_ai/` and `runbooks/`
  are, because naming the two files individually is the mistake that produced the defect:
  the next prompt asset added under `docs/` would silently not ship. `docs/img` and one
  internal subtree are excluded in `.dockerignore` instead, about 10 MB of screenshots and
  vendored guides that nothing reads at runtime.
  An audit of every path the application resolves outside its own package found exactly
  these two files missing; `runbooks/`, `frontend/dist` and `pyproject.toml` were already
  copied, and everything else a prompt or a tool reads lives inside `soc_ai/`.

  The absence is now loud in three places, because it was silent in all three. The app
  refuses to start when a declared prompt asset is missing, before the store, any client
  or any request: the standing rule that a false all-clear outranks a crash is about
  upstreams, where an honest degraded answer exists and can be handed to the analyst, and
  here there is none. The verdicts keep arriving and keep looking like verdicts. A missing
  file is knowable with two stat calls at boot, where an operator is already watching,
  rather than at the moment an analyst is trusting the answer. `soc-ai doctor` grows a
  `prompt assets` row that names which assets are present, which are missing, and what the
  absence costs; it FAILs rather than WARNs, since the WARN band is for things that
  degrade gracefully. And the fallback stub, which stays so the CLI and the doctor can
  still run inside a broken deployment to report it, now logs at ERROR every time it is
  produced.

  The regression gate replays the Dockerfile's own COPY directives into a scratch tree and
  imports the package from there in a subprocess, so it grades the deployed layout rather
  than the checkout. Real copies, never symlinks, since `Path.resolve()` follows a symlink
  back to the repository and would hand the checkout's answer back under a container's
  name. Its negative control drops the one COPY that carries `docs/` and asserts the
  defect reappears.

  Not a claim about accuracy, but the reason to look: on the deployed instance
  `t_query_events_oql` has run 3,870 times and 2,132 of those calls (55%) returned zero
  hits, with 173 more rejected outright. Every one of those calls was made by a prompt
  built from the stub, so the recorded history contains no primer-present period to
  compare against and cannot, on its own, attribute the rate to the missing file.
- **`rule_prevalence` printed a rate over the observed span under the words "while active".**
  Measured against a live grid: a rule with 438 fires on 17 of the 30 days it spanned reported
  `fires_per_day=14.612, rate_basis='observed_span'` and a summary reading "about 14.612/day
  while active". 14.612 is 438 divided by the span. While active it is 25.765. A second rule
  reported 8.555/day "while active" where the figure on its active days was 13.9. The number had
  been moved off the lookback window and onto the observed span, which was the right denominator,
  but the sentence kept its old adverb and so named a denominator that had not been used.

  Both quantities are real and they answer different questions, so both are now reported, each
  under its own name. `fires_per_day` is unchanged: fires over the span, with `rate_basis` still
  saying so. `fires_per_active_day` is the new field, fires over the days the rule actually fired
  on, and the summary prints the span figure as "across that span" followed by the active-day
  figure as "on the N days it fired". A rule that fired on every day it spans has one rate, not
  two, so the second clause is dropped when the numbers agree rather than printing the same
  figure twice.

- **`burst_fires_per_minute` divided the burst by the window that held it.** 335 fires clumped
  onto 4 days of a 25.4-day span came out as 0.01 fires per minute, and went into the JSON the
  model reads under a name that says burst. It is the same window-over-burst error that had just
  been taken out of the daily rate, alive one field along: when the fires sit on a handful of
  days inside a long span, most of that span is silence, and dividing by it describes the gaps
  rather than the episodes.

  The shared burstiness test now reports `fires_fill_span`, and the per-minute figure is emitted
  only when the observed span is the episode. A day histogram has no sub-day timing in it, so
  there is nothing honest to put in its place and nothing is offered; `fires_per_active_day`
  carries the magnitude instead, and the summary says both that the span is mostly silence and
  what the rule did on the days it fired. The one-episode burst is unchanged: 1531 fires in 59
  seconds still reports 1560.2 a minute.

- **`rule_prevalence` called a rule it had never queried "first-seen".** The query was pinned to
  `suricata.alert`, so every Sigma rule, Zeek notice and endpoint rule came back
  `observed: false, total_fires: 0, noisiness: "first-seen"` regardless of how often it had
  fired. On a live grid the Sigma rule "Security Onion - Grid Node Login Failure (SSH)" had
  fired 48 times over seven days and reported as never seen; a Zeek capture-loss notice with 841
  firings reported the same. The narrow scope was deliberate and the module docstring said so.
  The output did not: "first-seen" is a claim about the network, and the reading a model takes
  from it is the exact opposite of the truth.

  The query now covers every dataset that carries a detection (Suricata alerts, Sigma alerts,
  Zeek notices, endpoint alerts) and resolves a rule name across `notice.note` as well as the
  ECS and legacy fields. It stays an allowlist rather than dropping the dataset filter, because
  `windows.sysmon_operational` populates `rule.name` with Sysmon's operator-supplied config tag,
  which is not a detection. Comparability is handled by naming the source instead of narrowing
  the search: a rule name belongs to one engine in practice, `fires_by_dataset` breaks the total
  down whenever it does not, and the summary then says outright that the total pools sources
  whose firing rates are not comparable. The noisiness thresholds were set against IDS volume, so
  the summary names the source the count came from. When nothing matches, `searched_datasets` and
  the summary both say where the tool looked and that it did not look anywhere else.

  Widening surfaced the same defect shape one field over. Sigma and Zeek docs keep their
  addresses outside `source.ip` and `destination.ip`, so the cardinality aggregations returned 0
  and the summary read "0 source hosts / 0 dest hosts" for 841 real detections. Zero distinct
  hosts over a non-empty match is a missing field, not a measurement, so those counts are now
  `None` and the sentence says the docs carry no address. The `noisy` bucket needs host spread to
  be measured; where it cannot be, the bucket is withheld rather than awarded on an untested
  condition, and the summary says which test could not be applied. Where spread is measured
  nothing changes.
- **The host address on an alert row was the shipper's, not the host's.** On a host-shaped
  detection Security Onion nests the originating document under `event_data`, and the endpoint's
  own address sits at `event_data.host.ip` while the address of whatever forwarded the log to the
  grid sits under the beats input metadata. The resolver read only the beats path. On the range's
  DCSync detections that meant the row named `sr-dc01` and showed the log-forwarding host's
  address, and an investigation pulled a host dossier for the forwarder believing it had the
  domain controller. The neighbouring host *name* resolver already preferred the nested field,
  which is how the name and the address on one row came to describe two different machines.

  The nested endpoint address is now tried first and the beats path kept as a fallback, since on
  an agent that ships its own logs the two are the same machine. That field is an array of every
  address the host claims, in interface-enumeration order, and it lands on the row as a live pivot
  to `/entity/<ip>`, so the first entry is no longer taken blindly: loopback and link-local are
  skipped when anything else is on offer. One endpoint on the measured grid reports a routable v4,
  a link-local v6 and two container-bridge addresses. Nothing beyond those two is ranked, because a
  bridge address is still an address that host answers on.

- **A planted evaluation fixture reached the live alert queue as a critical detection, and the
  guard that let it in then hid the evidence needed to recognise it.** The synthetic kill switch
  excluded documents carrying a scenario marker at the top level of the document. Security Onion's
  Sigma pipeline re-nests the whole originating document under an `event_data` envelope, so the
  marker lands one level down and the exclusion missed it. Measured on the range on 2026-09-06:
  56,162 alert-tagged documents survived the exclusion and 2 of them carried the marker in the
  nested position. Those two were a planted DCSync fixture, and they presented as a critical Sigma
  alert in the queue.

  The chain compounds from there, and the second half is the worse one. The underlying event does
  carry the marker at the top level, so it is excluded from every query the agent can run. A triage
  of that alert made fifteen tool calls, got zero results from every corroborating query, exhausted
  its budget, stated that the account's purpose could not be independently verified, and issued
  false positive at 0.60 anyway. The absence was the guard's, not the network's, and nothing in the
  run could tell the two apart. Because the group verdict applies to the whole group, three genuine
  DCSync events on the real domain controller then read "inherited, same detection" under a
  false-positive badge.

  Two changes. The exclusion now names every position the marker is known to occupy, top level and
  under a detection pipeline's envelope, and is built in one module that every read path calls; the
  alerts queue, the dataset inventory and the two host-dossier passes each carried their own copy
  naming the top level only, and now do not. Adding a pipeline is one line. A wildcard field
  expansion would need no list at all and finds the same two documents, but it costs 219ms against
  9ms on the same query and returns no clauses and no error when it matches no mapped field, which
  is the same silent nothing this guard exists to prevent.

  And an investigation whose own subject the guard hides now refuses instead of investigating. The
  anchor is fetched by document id, so it is the one read in a run that does not pass the exclusion
  clauses, while every pivot after it does; that combination cannot produce evidence, only zeros.
  The refusal happens before the first pivot, names the scenario, and yields no verdict at all
  rather than a low-confidence one, because a disposition on a fixture is still a disposition and
  still counts. The same check catches a batch-eval run handed a sibling scenario's alert id.

  Negative control, measured on the same grid: the three genuine DCSync detections on the real
  domain controller carry no marker in either position, survive the widened exclusion, and are
  investigated unchanged. The `suricata.alert` class did not move (56,107 before and after); the
  `sigma.alert` class went from 55 to 53.
- **A shellcode rule was being acknowledged unattended, and the classification table already
  knew why.** Measured on the deployed instance: 156 unattended acknowledgements across two
  `GPL SHELLCODE` rules, three of them after the classtype description fix went live and the
  most recent today. All four arms of the high-stakes guard missed the alert. Its Suricata
  category, "A system call was detected", normalizes correctly to `system-call-detect`, and
  neither the routing map in the classifier nor the attack-classtype set the escalation guard
  uses had an entry for it; "shellcode" is not one of the malware signal tokens; and the
  severity, medium at score 2, is under the severity arm.

  The hole was not a missing token, it was a table with a silent default. The classification
  table enumerates all 43 of Suricata's classifications and the routing map had an opinion about
  20 of them; the other 23 fell through to "unknown", which reads as no opinion and spends as
  safe. The map now covers the same ground as the table: every classification is either routed
  to a class or named in an explicit unrouted set, and a test fails if a new one arrives with
  nobody having decided what it means. What makes a rule high-stakes is therefore the
  classification its author declared, read through the one table the codebase has, rather than a
  substring found in the rule's name. The token list stays where it earns its keep, on alerts
  that carry no classification at all, and is deliberately not where new signals get added: it
  also drives benign-template routing across the whole decision layer, so a token added to close
  an auto-ack hole would change verdicts for every rule whose name contains it and would still
  leave the next unrouted classification open.

  Negative control: the six classtype values actually measured on the production grid, in the
  description form the sensor writes, are still eligible for unattended acknowledgement. A
  widening that switched the feature off would be a different defect, not a fix.

- **One call site kept comparing a raw classtype, so an exemption could never fire.** The gate
  that downgrades a true positive resting on nothing but the host's alert history has an
  exemption for the case where the focus alert is itself attack-class. It lower-cased the raw
  classtype and tested it against a set of shortnames, and the field carries Suricata's
  classification description, so on live data the comparison never matched. The consequence is
  the inverse of the auto-ack hole above and comes from the same root cause: the exemption never
  fired, and genuine attack-class true positives were downgraded to needs-more-info. The
  comparison now runs through the same normalizer every other classtype comparison uses, and a
  sweep found no other site reading the raw field for anything but display. Two assertions in
  the quality-spine suite that compared the raw value on synthetic fixtures now normalize too:
  the scenarios render shortnames, so those assertions passed while standing for code that
  could not match a sensor.

- **The daily audit-chain alarm reported one break out of many, and could not be cleared.** The
  scheduled verification ran and correctly found a break. It named a single sequence number. The
  window it scanned held 41 distinct duplicated sequence numbers across 51 extra records, some
  positions claimed by four writers. An operator could not tell a single collision from a
  widespread one, and could not see the fact that mattered most: all 41 fall before the fix that
  stopped the forking, so the honest reading is that the damage is historical and bounded.

  Every channel now carries the blast radius as well as the first break: how many positions are
  claimed more than once, how many records that is beyond the first at each, the most writers at
  any one position, how many records no longer match their own hash, and the oldest and newest
  timestamps among the records involved. That last one is what says whether anything has broken
  since. Counted per epoch, because sequence numbers restart at zero on every process incarnation,
  and only over the epochs that actually failed, since an intact one censuses to zero by
  construction. The same sentence goes to the bell, the notification webhook and
  `soc-ai audit verify`, so the three cannot disagree.

  The alarm also could not be dismissed. It lived only in application state and the bell entry's id
  embedded the detection timestamp, so every run minted a new identity: an undismissable danger
  notification every day until the forked stretch aged out of the seven-day window, which was
  several days away. The id is now the identity of the FINDING, in the same shape every other
  standing alarm here uses. What goes into it is the safety argument: the break types present, so
  dismissing a known historical fork can never suppress a record being edited; the newest record
  involved in any break, so anything that breaks afterwards re-raises; and the count of records
  that no longer match their own hash, so a further alteration re-raises even when the type is
  already showing. The duplicate counts are deliberately excluded, because a rolling window sheds
  old records every day and keying on them would re-raise the same scar every morning.

  A finding that includes an altered record is not dismissible at all: it carries no dismiss
  control and "Clear all" steps over it. A duplicated position is what a second writer leaves
  behind and an operator can reasonably acknowledge a bounded historical scar; a record whose
  content no longer matches its own hash is someone changing the record of a decision, and one
  click should not be able to sweep that away. None of this touches the reporting: the audit record
  and the webhook still fire on every run for as long as the chain does not verify.

- **Sigma and host detections reached the agent with every pivot field empty, and one benign
  verdict then silenced the rule everywhere.** Security Onion's Sigma pipeline does not merge
  the document a rule matched into the alert it writes: the detection's identity goes at the top
  level and the whole originating document is nested under `event_data`. `SoAlert.from_es_hit`
  read only the top level. Measured on 55 `sigma.alert` documents from a live grid, not one
  carried a top-level source address, destination address, host name, host address, user name,
  process id, file hash, community id, event action, event category or message, while 48 carried
  a nested source address and 53 a nested host name. The alert queue already knew about the
  nesting and worked around it for the host column alone.

  The model and the queue now read through one shared envelope reader. Precedence is
  top-level-wins, decided on the three fields that are present at both levels: `event.module`,
  `event.dataset` and `tags` disagree on every one of those documents, because the top level
  names the Sigma detection and the envelope names the log it fired on. Letting the envelope win
  would relabel every Sigma alert as the dataset it matched, so the fields that name the
  detection are not unwrapped at all and only the fields that describe what happened are.

  The worse half was the clustering. Auto-triage keyed each cluster on rule plus both addresses,
  a missing address degraded to the empty string, and the result was that every address-free
  detection of a rule shared one key, for all time, on every machine. On the same grid 100 of 208
  investigations carried that key, and one Sigma rule held a false positive and a true positive
  under it at once, so whichever landed last answered for the other everywhere. The key now
  carries the host, but only when both addresses are empty: a flow seen by two sensors carries
  two host names and must not split, while a detection with no flow has no other subject. When
  even the host is unknown the key names nothing at all, and a verdict is no longer handed along
  it. Every legacy row keys there, so none of them inherits onto anything any more; the
  in-flight duplicate guard is untouched, because a coarse stop is safe where a coarse verdict
  is not.

- **One tile, three denominators.** "True positives · 24h" was labelled for a 24-hour window,
  counted detection groups, and carried a subtext counting investigation runs over thirty days.
  Read in two tabs at the same minute on 2026-09-07 the tile said one and the investigations
  list said three, and nothing on the tile said the two were counting different things: one
  detection group with a standing true-positive verdict against three true-positive runs.

  Every number in the tile now names what it counts. The headline figure reads "1" over "of 3
  detection groups", which is the denominator the neighbouring Events tile already uses, so a
  reader can see immediately that it is not a count of runs. The needs-info clause sits beside
  it because it counts the same groups over the same window. The pipeline-error clause moves to
  its own line carrying its own unit and window, "runs, last 30d", because it is neither.

- **A deployment with authentication off gave the same caller three different identities.**
  `GET /api/v1/me` invented "analyst" so the sidebar had a name. Every write recorded
  "anonymous". Saved views refused outright. So assigning an alert group to yourself stored an
  owner the identity endpoint did not recognise: the row grew an avatar and an owned chip, and
  the Mine filter stayed at zero and always would. Both names render "AN" as initials, so
  nothing on screen gave it away. The feature did nothing while appearing to succeed.

  The two halves get different answers, because they are different problems. Ownership works
  once the caller has one identity: `/me` now reports the same name every write on that
  deployment is recorded under, so claiming a group and filtering for it agree. Saved views
  genuinely need a user row, which an unauthenticated deployment has none of, so they still
  refuse. What changed there is that the refusal is now visible. `/me` carries `signed_in`,
  false for a token caller and for an open deployment alike, and the four list screens render a
  disabled "Save view" control with the reason beside it rather than nothing at all. Rendering
  nothing is what taught an analyst the feature did not exist.

  A deployment WITH authentication behaves exactly as before: the signed-in user is reported as
  themselves, ownership records their username, and saved views work.

- **The pipeline-error tile promised a count the list it opens could not reproduce.** The tile
  counted runs after excluding the ones an operator had dismissed and the ones a later run had
  already superseded. The list behind its link applied neither exclusion and offered no filter
  or marker for them. Watched live on 2026-09-07 the tile read nine, then eight, then seven
  while the list sat at twenty, and a run dismissed seconds earlier rendered exactly like a
  counted one. Twelve of those twenty were superseded and three were dismissed, so the gap was
  most of the list.

  `GET /api/v1/investigations` takes an `error_state` of `live` or `handled`, and the deep link
  carries `errors=live`, so both surfaces read the same number off the same query. One query
  cannot make the split, because "superseded" is a fact about an alert's whole run group and not a
  column on the row, so the server decides it per row over one capped read and counts the
  partition it returns rather than the wider filter set. When that read is not the whole set the
  response says `partial`, and the tile renders its count as a floor instead of reading as exact.
  The list grows a three-way control naming which half is on screen, defaulting to the half the
  tile counted and one click from all of them, and every dismissed or superseded row is marked
  as such wherever it appears. An unknown `error_state`, like an unknown verdict, is dropped
  rather than refused, so a mangled link widens the query instead of wedging the screen.

- **The header connection pill stayed green through a hung Security Onion.** The pill covered
  Elasticsearch and the model gateway only. It never covered the Security Onion web API, which
  is the path every acknowledge, escalate and case write travels, so on 2026-09-07 it read
  "connected" in the same frame as a page reporting the grid could not be read, and again beside
  a setup-health card saying the Security Onion check had timed out. This is the product's one
  always-on trust indicator, which makes it the worst place in the app for an optimistic answer.

  `/api/v1/health` now carries a third component, `so`, probed on the same short TTL and the
  same single-flight lock as the other two, so the pill's colour cannot disagree with its own
  dropdown. The probe issues `GET /api/info` through the shared auth client the write endpoints
  already hold, which means it exercises the live session rather than logging in afresh every
  fifteen seconds, and it classifies what went wrong the way the Elasticsearch probe does:
  refused, timed out, shedding load, or credentials rejected. An API that answers with a 401,
  403 or 5xx counts as down, because that is exactly what the next acknowledge will get. The
  dropdown lists Security Onion as its own row, the dashboard's connection banner names it, and
  a down API becomes a standing bell entry like any other dependency. A payload with no `so`
  field, which is what an older server sends, still reads as "not reported" rather than "down".

- **The alerts-filter check compared totals, so it passed while a whole alert class was
  invisible.** Measured on the deployed instance on 2026-09-06: the configured
  `event.dataset:suricata.alert` matched 1,892 documents in 24 hours and the broadest
  alternative, `tags:alert`, matched 1,896. Every ratio and margin the check applies reads that
  as a rounding difference, and it PASSed. The four documents between them were Security Onion's
  Sigma engine, whose host-behavioural detections the configured filter matches none of and
  never has: 397 of them over thirty days, none of which reached the triage queue, the alerts
  console, or any hunt that reads the alert plane. Zero coverage of a class is a different
  failure from a filter that is merely narrower, and no ratio between two totals can express it.

  Each label probe now also breaks its matches down by `event.dataset`, a terms aggregation on
  the size=0 count the check already ran, so no extra round trip. The check now WARNs whatever
  the totals say when an alternative finds a class the configured filter finds none of. The
  message names the class rather than the shortfall, because "your filter is narrower" is not
  something an operator can act on and "the queue has never seen a sigma.alert" is. The remedy
  stays a widening: the recommended value is the configured filter ORed with the label that
  covers the most invisible documents, never that label on its own. A class list the grid cut
  short (`sum_other_doc_count` above zero) proves nothing, so the comparison stands down rather
  than raising a false alarm on a healthy grid.

- **`soc-ai doctor` graded the environment file, not the configuration the app runs.** Saved
  console settings live in `config_overrides` and are applied over the environment-loaded
  settings at startup, so the two diverge in ordinary use. On the deployed instance
  `ORACLE_MODEL` is one model in the file and another in the database; the running app uses the
  second, while the doctor probed the gateway for the first. It also meant the alerts-filter
  row would go on reporting a filter the operator had already fixed in the console, which is the
  one place its own hint sends them. The CLI path now applies those overrides before running the
  checks, in the same order the app uses, and says on the config row how many it applied. Reading
  them is fail-soft in every direction: a fresh install has no store yet, and `check_store` is
  the row that reports a missing or broken one. A caller that passes its own settings (the in-app
  preflight) already holds the live singleton and is untouched.

  The filter hint now also says which of the two places wins, because it sends the operator to the
  console while the value on that instance lives in a file. A console save applies immediately
  and outranks the file; an edit to the file while an override exists changes nothing, and a
  sentence offering two equal-looking options gave no way to know that.

- **A triage that died was announced nowhere, and could not be cleared.** On the deployed
  instance 188 investigations of real alerts ended in an error status with no verdict, no
  rationale, no summary and no report, over ten weeks. Not one had been acknowledged, and no
  surface in the product had ever mentioned any of them: the Dashboard's pipeline-error count
  matched only the E1.2 fallback marker, which is stamped from a report these runs never wrote;
  the notification bell listed in-flight runs and completions and nothing else; and the dismiss
  endpoint refused anything that was not fallback-marked, so even a count that had included them
  could never have been worked down. A monitoring product that fails loudly is fine. This one
  failed silently, and the alerts behind those runs sat unacknowledged and unqueued with nobody
  able to see it.

  One rule now stands behind all three surfaces: the run displays as an error and carries no
  verdict. The `pipeline_error` verdict filter matches those runs as well as fallbacks, so the
  Dashboard tile and the list its deep link opens both reach them; the bell announces each one as
  "Triage failed, no verdict", capped at three so a gateway outage cannot become the whole panel;
  and the terminal-failure panel in the drawer now carries the same Dismiss control the fallback
  panel has always had. A dismissed run stays dismissed: the bell reads the acknowledgement stamp
  in its own query, and the tile applies the exclusion it already applied to fallbacks.

  Cancelled and interrupted runs are deliberately outside all of it. An operator asked for the
  cancel, and a restart orphan stays re-huntable so auto-triage picks it up again; counting
  either would be a nag about work that needs none. An errored run that did reach a verdict is
  outside it too, being reachable under that verdict. The bell's status filter now grades a row
  by its DISPLAY status, so a complete run with a blank verdict is reported as the failure it is
  rather than as "Verdict untriaged".
- **The investigator gathered the evidence and the handoff threw it away.** The investigator queries
  the grid and writes what it found into a transcript, one fact per line with the tool, path or
  document id that supports it. The synthesizer reads that transcript and writes the verdict, and
  its citation list comes out empty. On the deployed instance 1,187 of the 3,379 runs that produced
  both a transcript and a report lost between six and thirteen evidence strings that way, a median
  of eight, and 713 of those reports were then acknowledged in Security Onion as verdicts resting on
  nothing. The evidence was never missing. It failed to reach the report, and every surface
  downstream read the absence as an absence of grounds: the citation gate, the drawer, the analyst.

  The transcript's evidence is now carried into a report that cited nothing, next to the
  template-grounds adoption and ahead of it: where a dispositive template and a real investigation
  are both available, the run's own retrieval is the better answer to what the verdict rests on.
  Three properties keep this a carry rather than a manufacture. It only fires when the report cited
  nothing, so the model's own citations are never overwritten or padded. Every bullet goes to the
  resolver unfiltered, so one that does not resolve lowers coverage exactly as a fabricated citation
  would, and nothing is dropped to flatter the number. It also requires the loop's real message
  history, because without it the tool-citation resolver falls back to a substring match against the
  transcript's own text, and a bullet carried out of that transcript would resolve itself. That last
  one is the way this change could have been worse than the bug, so it has a test of its own.

  Measured on 400 of the affected production runs, the carried bullets resolve at a mean coverage of
  0.996: 3,075 strict resolutions against 15 that fail. The grounds were real and structurally
  checkable the whole time. Practically, that means the citation gate added alongside this stops
  refusing the acknowledgements it should not have been refusing, and the timeline says which
  findings the verdict was recorded against.

- **Automatic acknowledgement wrote back verdicts that cited nothing.** The gate on the unattended
  write asked four questions: is the toggle on, is confidence above the threshold, did the run
  retrieve anything, is the alert high-stakes? None of them asked whether the report supported
  itself. Nothing downstream asked either: the confidence cap deliberately stands down when there
  are no citations to measure, because a ratio over an empty set is undefined rather than bad, so an
  uncited verdict keeps its full confidence and clears the threshold. On the deployed instance 1,315
  of 3,696 completed runs shipped a report that cited nothing and 834 of them were acknowledged in
  Security Onion, at a mean confidence of 0.77.

  The citation state is now a refusal in its own right, alongside the others. An uncited report is
  not acknowledged, and neither is one whose citations were all measured and none of them resolved.
  That second case is the worse of the two, because the report named its grounds and not one of them
  could be tied to anything the run retrieved. Partial coverage still acknowledges: the question is
  whether the verdict rests on something, not on everything, and the confidence cap already prices
  the shortfall. Measured against the recorded history, 834 of the 2,768 acknowledgements would have
  been refused on this bar alone, and 714 of those had retrieved something, so the retrieval bar
  above would have let almost all of them through. The control that matters holds: 1,776 of the
  2,768 both retrieved and cited, and every one of them still fires. The verdict itself is
  unaffected, and the drawer now says why the ack is waiting for a person instead of leaving two
  identical-looking cards to behave differently.

- **The second acknowledge path was forty times larger than the one that was repaired, and nothing
  could see it.** Auto-triage inheritance hands one investigation's false positive to every sibling
  alert on the same rule and address pair and acknowledges them in Security Onion. On the deployed
  instance's own audit index that path had written 110,693 acknowledgements since 2026-07-07, every
  one recorded `ok`, against 2,768 from the direct auto-acknowledge that the evidence bar was added
  to. It creates no investigation row and emitted no acknowledge event of its own, so it appeared on
  no surface in the product and the bar did not reach it.

  It now applies the same bar, closing the inheritance gap an older entry here records as open.
  The bar reads the recorded run rather than a live message history: a verdict is only lent
  to a sibling alert when the investigation behind it made a successful tool call, dispatched a
  Phase-D tool that returned discriminating data, or the Oracle called a tool in its own loop. The
  content test is one function now, shared with the live reading, because two implementations of
  "did this run retrieve anything" is how the two paths came to disagree. It fails closed: if the
  store cannot answer, nothing is written. Measured against the recorded history, a 24,000-write
  sample across July, August and September says 16.4 percent of the acknowledgements inherited a
  verdict from an investigation that had retrieved nothing, so roughly 18,100 of the 110,693 would
  have been refused. The verdicts are untouched and still read as confident false positives. They
  stop authorizing unattended writes.

  On the amplification: the inheritance key is `(rule, source ip, destination ip)`, and the sample
  says the key is not the problem. 24,000 writes fall into 393 clusters and none of them is a
  both-endpoints-empty catch-all, so no cluster is collecting unrelated traffic. The fan-out is a
  time integral rather than a batch: one verdict covers every future alert on that exact pair for
  the whole inherit window, which is a median of 11 acknowledgements per investigation, 146 at the
  90th percentile and 945 at the largest. The 27 sources that had retrieved nothing were among the
  loudest, averaging 145 writes each and reaching 790. The key is not being changed.

  Two records come out of every write now. An `auto_ack_inherited` audit record carries
  `inherited_from`, so an acknowledgement can be walked back to the reasoning that authorized it.
  The `ack_alert` records already written name the alert and the user string and nothing else. An
  `inherited_ack` row lands on the SOURCE investigation, which puts the running total somewhere
  durable and answers the question in the direction an analyst asks it: what has this false positive
  I closed three weeks ago been acknowledging on my grid since? One row per source, updated in
  place. The sweep runs every few minutes and the largest fan-out on record is 945, so a row per
  sweep would bury the investigation's own timeline under its aftermath. The auto-triage status
  reports the all-time total alongside the per-sweep count, and says why acknowledgements were held
  back.
- **A tool divided a 59-second burst by 30 days and handed the model the answer as a background
  rate.** A lateral-movement alert asked `rule_prevalence` for its signature's base rate. The tool
  returned 1531 fires, 51.033 per day, "occasional", with a `first_seen` and a `last_seen` 59
  seconds apart in the same dictionary. Checked against the grid, all 1531 documents fall in one day
  bucket, from one source host to one destination host, on a single source port, inside one TCP
  session. It is one burst, and the tool's docstring told the agent the per-day rate was the number
  to weigh. The run closed the only real intrusion in that window as a false positive at 0.85 and
  recommended acknowledging it.

  The error scales with how bursty the detection is: the reported rate is wrong by the ratio of the
  lookback to the burst, here about 43000 to 1. On the deployed instance, of 3798 recorded
  `t_rule_prevalence` results that claimed a rate, 270 divided by a window the data occupied less
  than 5% of, and 227 of those by a window it occupied less than 1% of. The worst was four fires at
  one instant divided by 90 days. Most of the tail understated rather than overstated, which pushes
  a bursty rule toward "rare" and toward escalation, so the fabricated number has been distorting
  triage in both directions rather than only closing cases.

  The rate is now computed over the span the fires actually occupy, and no per-day rate is emitted
  at all when that span covers under 5% of the window or the fires are clumped onto under a quarter
  of the days they span. `fires_per_day` is null there and `rate_basis` names the denominator when
  there is one. Both conditions are needed: 700 fires on day 1 and 800 on day 29 span 93% of a
  30-day window and are still two episodes. Offering a substitute number would invite the same
  mistake, so none is offered.

  Burstiness becomes the signal instead of the thing that gets erased. A new `burst` noisiness
  bucket, plus `is_burst`, `observed_span_seconds`, `active_days`, `span_fraction_of_window` and
  `burst_fires_per_minute`; source-port cardinality is now queried too, because one port is one
  session. Against the same alert the tool now returns: "fired 1531x in 59s on 2026-09-01 - one
  burst, 1 active day of the 30d window, from 1 source host / 1 dest host / 1 source port, and
  nothing before or after it. That is a single episode, not a background rate, so no per-day rate is
  reported."

  Guarding the inverse error mattered as much. A span-based rate alone would call 12 fires in six
  hours 48 a day and label a small clump background noise, so `noisy` and `occasional` now require
  the window average to agree with the span rate before either is claimed. The lookback-normalised
  figure survives only as that floor and is never reported. A rule that genuinely fires steadily
  across the window reports the same steady rate it always did, which is the control the change is
  pinned against.

- **A burst also cleared the bar for recommending the signature be muted.** `suggest_rule_tuning`
  reads the same alert count and its volume floors carry the same assumption, that the alerts
  recurred. The 1531 fires clear the mute bar by 15x, so with three of them acknowledged the tool
  would have recommended muting the signature that fired on the intrusion. It now asks for the span
  and the day histogram as well, and a burst can be surfaced but never muted. A separate defect in
  the same function: the heuristic counted `fp + tp + nmi` as its data points, and on the
  Elasticsearch path `nmi` is every alert nobody has touched, which made the floor satisfiable by
  volume alone and produced the line "investigated 1531x" about a rule no analyst had opened. The
  count is now the dispositioned alerts only.

- **A packet flood was reported as the most perfectly periodic beacon on the wire.** When every
  packet in a flow shares a timestamp the mean inter-arrival gap is zero. `_compute_inter_arrival`
  guarded that division by returning a coefficient of variation of 0.0, which its own docstring
  tells the reader means a perfectly periodic beacon. `cv` is `None` there now: unmeasurable rather
  than perfect. `beacon_profile` already carried a local guard for this case; `decode_pcap` did not.

- **`origin_chain` looked after the activity it said it looked before.** Every sentence the tool
  emits reads "in the N minutes before the activity", and its empty branch is the load-bearing claim
  "nothing was observed driving this host, so its behavior appears self-originated". It borrowed
  `query_events`' anchored time filter, which centers the window on the anchor, so at the default 30
  it read 15 minutes before and 15 after. A driving session 20 minutes earlier fell outside the
  window while sessions that happened after the alert were counted, named as peers, and offered as
  the closest preceding one. Re-running the lateral-movement alert, a verdict cited the tool for
  "inbound SSH sessions from admin before/after ... consistent with an admin-managed update push";
  the only session was six minutes after the alert. The tool now builds its own
  `[anchor - lookback, anchor]` window and drops any post-anchor hit alongside the existing
  direction guard. Centering stays in `query_events`, where the caller did ask for context around an
  alert.

- **`host_summary`'s DNS counts were a sample presented as a window.** `top_peers` and `top_ports`
  are aggregations over every matching document; `top_dns` is a tally over the 200-document sample,
  and all three sat side by side in the identical `{value, count}` shape next to a full-window
  `event_count`. On a busy host that reads short by three orders of magnitude. The key is now
  `count_in_sample` and `top_dns_sample_size` travels with it.
- **Every Elastic Defend document failed validation, so no hunt finding anchored on endpoint
  telemetry could be promoted.** `SoAlert.event_action` was typed `str | None`. ECS says
  `event.action` may be an array and Elastic Defend writes one: on the measured range every
  `endpoint.events.*` document carries `["start"]`, `["end"]` or `["start", "end"]`, which is
  175,812 of 919,839 documents in a 24h window, 19%. On the deployed grid the same planes are
  3,074,734 of 5,952,745 documents, 52%. Promoting such a finding produced an investigation that
  errored at its second timeline entry with zero tool calls and zero pivots: `1 validation error
  for SoAlert / event_action / Input should be a valid string / input_value=['end']`.

  Pydantic enforces the annotation by refusing the whole document, so one array field cost the
  reader every other field on it. `event_action` now reads through the same `_first` helper the
  neighbouring `event.category` has always used, and so does every other scalar attribute on
  `SoAlert`, `SoCase`, `SoDetection` and `SoPlaybook`. Elasticsearch has no array type and
  guarantees nothing about arity on any field, so enumerating the fields that "can" be arrays only
  postpones the next outage; the guard is a test that wraps every leaf of a realistic document in
  a list and asserts the model still parses it, which fails the moment a new scalar attribute is
  read without narrowing. Narrowing does drop the tail of a genuinely multi-valued field, and that
  is the smaller cost: the untouched document is still on `alert.raw`, whereas a refused one is
  unreadable in full.

  Three things fell out of the sweep. `zeek_ssh_auth_success` was computed as `bool(value)` on the
  raw read, so a list-wrapped `False` reported a FAILED SSH authentication as a successful one, and
  the same held for `zeek_ssl_established` and `zeek_dns_rejected`. `tags` had the asymmetry
  inverted: annotated `list[str]` and built with `list(...)`, so a grid writing the scalar
  `"alert"` produced the five tags `a`, `l`, `e`, `r`, `t`, silently and with no error. And the
  regression test guarding the behavioural-summary pivot used a list-where-a-scalar-is-expected
  document as its needle, which this fix makes valid, so the needle moved to a shape that still
  fails.

  The failure looks different to each caller, and the difference matters. On the promotion path it
  is LOUD: the prefetch retry wrapper deliberately does not retry a validation error, the
  orchestrator has no fallback for a failed prefetch, and the investigation lands `status=error`
  with the pydantic message in its timeline. On the best-effort pivots it is an ABSENCE: the
  behavioural-summary pivot catches every exception and returns `[]`, and auto-triage's
  inherited-acknowledgement pass logs a warning and skips the alert. Those read as "no such
  evidence" and "nothing to acknowledge" rather than as a parse failure.

- **The ambient inventory listed datasets and told the model to query them a way that matches none
  of their documents.** The "data available on this grid" block is rendered into the model's prompt
  as ground truth, and it said to ask for any listed plane with `event.dataset:<name>`. On the
  measured grid 374,688 of 919,845 documents in a 24h window, 41%, carry no `event.dataset` at all.
  Five `network_traffic.*` planes there are named only by `data_stream.dataset`, and one of them,
  the flow records, is the largest plane on the grid. The census was taught to find those planes
  earlier, so they appeared in the list. The filter the block implied still matched none of their
  documents. The model was handed a plane and a way of asking about it that returns nothing.
  This is the asymmetry that hid an entire network-metadata plane before, resurfacing one layer up:
  fixed at the census, still wrong at the prompt.

  The census is the only part of the program that knows which of its two aggregations produced a
  row, and it was discarding that when it merged them into one ranked list. `DatasetInfo` now
  carries the `identity_field` it was found under and exposes a `predicate`, and the block renders
  that predicate at the head of every line: `event.dataset:zeek.conn` for a plane that has one,
  `data_stream.dataset:network_traffic.flow` for a plane that does not. Nothing is inferred at
  render time, so a mixed grid gets the right filter on every row instead of one guess applied to
  all of them.

  A model that learns the right field from the block still meets tools that assume the other one.
  `t_describe_dataset`, `t_field_values` and `t_first_seen` now match a dataset name under either
  field, through one shared filter builder. Before this,
  `t_describe_dataset("network_traffic.flow")` answered "no documents", which reads exactly like
  the plane not existing.
- **Two alerts from one TCP session reached opposite verdicts, and nothing in the product could see
  they were the same session.** Twenty-eight minutes apart on the range: one true positive
  recommending escalation, one false positive recommending acknowledgement. Same source, same
  destination, same port, same community id, same fifty-nine second window. The second run's own
  prefetch matched a benign template and closed it with no tools. An analyst working the queue top
  down meets the false positive first, acknowledges on the product's recommendation, and never
  reaches the row saying the same session was lateral movement.

  The finest key an investigation row carried was `(rule_name, src_ip, dest_ip)`: no ports, no
  protocol, and a match only when the rule name matched too. So two sessions between one pair looked
  identical, and two alerts on ONE session looked unrelated. Migration 0038 adds the community id,
  which is the hashed five-tuple, stamped off the enriched alert exactly as the endpoints already
  are.

  Before synthesis the pipeline now asks whether a completed investigation already covered this
  session, and puts the answer into the prompt as a constraint rather than as context. It is
  resolved ahead of the decision-template fast path, because a template can close a case with no
  tools and a constraint arriving after that has arrived too late. A true positive on the session
  also forces the investigation loop, and deliberately not behind `memory_enabled`: that flag
  governs whether the model is shown resemblances it may weigh, and this is a contradiction inside
  one conversation.

  A deterministic gate has the last word, downstream of the Oracle and of the auto-acknowledge. It
  does not adopt the earlier verdict, because a gate that can promote a verdict is a gate that can
  invent one. It refuses the close: `false_positive` becomes `needs_more_info`, the acknowledge
  recommendation goes, and the note names the prior investigation. Both timelines carry the relation
  whether or not the verdicts end up disagreeing, so the analyst is told the two alerts are the same
  session either way. A true positive on a different session between the same two hosts changes
  nothing, and neither does an alert with no session behind it.

- **The Alerts footer and the preset chips counted rows the analyst had already filtered away.** A
  list showing one row was captioned "59 detections", and every preset chip carried the same 59.
  All of it was measured against the array the grid returned, before the severity facet, the verdict
  facet and the hide-acknowledged toggle were applied, so the caption described a list nobody was
  looking at. A count under a list is a claim about that list.

  The header and footer now count the rows on screen, presets included. The chips are counted after
  the facets and before the preset, which is what a chip badge means: how many rows clicking it
  would produce. Each chip runs the same match the list itself uses rather than a second copy that
  can drift, so the All chip and the footer can no longer disagree about the same list.

- **A configuration override that failed validation was written onto the live settings anyway, and
  bricked every later change.** `validate_assignment` runs the model validators after the field has
  been set, and pydantic does not put the old value back when one of them raises. So the assignment
  "failed", the key was correctly reported as not applied, and the rejected value was sitting on the
  settings object all the same. From then on every `setattr` re-ran the same validator and failed
  too, which meant every subsequent hot apply on that instance was refused with a message naming the
  setting that was stuck rather than the one the operator was changing. One bad value took
  configuration down and misdirected whoever tried to work out why.

  `POST /config/setting` and the Danger Zone save already prove an assignment on a copy before
  committing it. The shared apply path does the same now: each override is assigned to a throwaway
  copy first, and only a copy that validates gets the assignment for real, so a rejected value
  leaves the previous one in place. This covers the startup replay of stored overrides too, which
  is where a single bad row used to poison every override after it.

- **An escalate reported success for an alert it put on no case, and wrote that claim into the
  ledger.** Pressing escalate on a range investigation answered `{"status": "executed", "detail":
  "Case created: ..."}`. What Security Onion actually did was create the case, accept the attach,
  and attach nothing: the alert was not on that grid at all. The attach is query-shaped, so
  Security Onion rebuilds a search from the fields it is given and answers 200 with `{"count": 0}`
  when the search matches nothing, and soc-ai read the status code instead of the count.

  Two things went wrong at once and the second is the worse one. An empty case is now sitting in
  the queue wearing a title that reads like a real incident. And the escalation ledger, which
  exists so a second press cannot open a duplicate case, recorded the alert as escalated to that
  case, so the machinery would have refused to open the case actually needed. A duplicate-prevention
  record is only worth having if it is true.

  `escalate_to_case` now keys `alert_linked` on the count Security Onion reported rather than on its
  status code, and a 2xx whose body carries no count at all is treated the same way: an attach
  nobody observed is not a link. Nothing is stamped escalated over an attach that did not happen.
  The execute-action route reports the three outcomes as three different sentences (attached and
  stamped, attached but not stamped so the alert still reads untriaged in Security Onion's own list,
  or not attached at all) and only counts an escalate when the alert was genuinely linked. An
  unattached escalate takes a bare ledger claim instead of a resolved row, which reads as "soc-ai
  tried, outcome unknown" and is reconciled against the grid's case links on the next group press.
  Both the single-alert response and the group escalate name the empty case id, because closing or
  reusing that case is something only the operator can do.

  Reachable from the shipped product, not just from a test: the demo investigation ships with a
  pressable escalate card, and the same path runs on any live alert whose document rolled over or
  was deleted between a group scan and the write.
- **A pipeline error raised while the LLM gateway was unreachable told the operator to go and check
  Elasticsearch.** The fallback that records a failed run worked out which dependency had failed by
  reading the exception string. A refused gateway connection arrives as `ModelAPIError:
  "Connection error."` with nothing in it naming LiteLLM, so the ambiguous connect arm fell through
  to the grid branch and both the error event and the stored `pipeline_fallback` report carried
  "elasticsearch / Security Onion unreachable. Verify the SO grid is online and ES_HOSTS in
  soc-ai's .env points at the right node." Reproduced with a healthy grid and the gateway pointed
  at a closed port: the run landed a `needs_more_info` fallback whose only piece of guidance sent
  the analyst to the one dependency that was working.

  The phase already answers the question without guessing. The synthesizer runs, round 1, round 2,
  the loop synth and its partial-report variant, have no tools registered on them, and the
  investigation loop's tools each catch their own grid failure and hand the model a structured
  result, so no Elasticsearch exception can leave any of those phases. Phase-A prefetch is the
  mirror image and only ever reads the grid. Both surfaces now attribute by call site, and only a
  phase that could genuinely be either falls back to the string matching. The same outage now reads
  "the LLM gateway did not answer: soc-ai could not open a connection to it. This phase makes no
  Elasticsearch call, so the grid is not the problem."

  A gateway that never accepted the connection is a different fault from one that answered and
  could not reach its own backend, so the two now have separate remedies; the LiteLLM markers in
  the error string still separate them.

  The same misattribution ran in the other direction and is fixed with it: an Elasticsearch connect
  timeout inside prefetch renders as "Connection timed out", matched the generic timeout arm, and
  was reported as "LiteLLM gateway slow or unreachable", which prefetch never calls. A genuine grid
  outage still reads exactly as it did, verified byte for byte against the unfixed build.

- **The opt-out for partial Elasticsearch results was also switching off the report that the read
  was partial.** `es_fail_on_partial_results=false` is a reasonable answer to a chronically red
  shard: keep working off the shards that still answer rather than failing every query on the ones
  that do not. It reached the health probe through the same `ElasticClient.search` path, so an
  operator who set it had also, without being asked and without being told, turned off the one
  surface whose job is to say the grid is half-read. Reproduced against a grid answering HTTP 200
  in 7ms off 2 of 4 shards: `/api/v1/health` returned `es.ok: true` with the detail "readable", the
  topbar stayed connected, and the bell, which derives its dependency-down entry from that same
  probe result, had nothing to say. The operator who accepted short answers had bought silence
  about the cause along with them.

  The probe now reads with `require_complete=True`, the existing per-call opt-out from the opt-out,
  so it reports a partial read whichever way the setting is left. What a query does about a partial
  read stays the operator's call; whether anyone is told is not. The same grid now answers
  `es.ok: false`, `kind: "partial"`, naming the two failed shards and the shard reason, and the
  bell carries "reading only part of the grid".

  Two more consumers had the same conflation, and both are health surfaces rather than queries.
  `soc-ai doctor`'s `elasticsearch` check took the half-read grid's zero count at face value and
  reported "the events pattern matched no documents", with the remedy "check
  EVENTS_INDEX_PATTERN": a config diagnosis for a shard fault. `check_index_pattern_coverage` did
  the same, reporting "matches no suricata/auth/syslog events" with "wrong pattern or an idle
  grid", and it already had a `GridPartialResultsError` arm written for exactly this case, plus a
  docstring claiming it inherited the guard. The opt-out had made both the arm and the claim dead.
  Both checks now require a complete read, the coverage arm is reachable again, and the
  `elasticsearch` check gained a partial-read result of its own so a grid that answered in
  milliseconds is not filed as "unreachable" with a connectivity remedy. The coverage arm's hint
  moved from "fix Elasticsearch connectivity first" to shard health, for the same reason.

  The config console's help text for the setting now states the scope, so an operator can see what
  they are and are not turning off before they turn it off.

  A census of the remaining `ElasticClient.search` call sites that omit `require_complete=True`
  found the same exposure across a long tail of surfaces whose answer is a claim about absence or
  coverage rather than ordinary query data: grid inventory and dataset discovery, the alerts
  console's "quiet network" reason, the dossier's identity-retraction pass, auto-triage's degraded
  mark, and several agent tools whose own docstrings promise to distinguish "could not look" from
  "nothing there". None of those are changed here. Each needs its own answer to what the caller
  should do with a short read, and a blanket `require_complete=True` would hand an error page to
  the operator who deliberately asked for the opposite.

- **Triage was closing exploitation attempts as false positives without looking anything up, and
  acknowledging them in Security Onion.** On the deployed instance, 13 of the last 60 recorded runs
  reached a verdict with zero tool calls. All 13 matched `clean_internal_traffic`, all 13 settled
  false positive at 0.85 to 0.90, and all 13 were auto-acknowledged. Nine were the same alert: "ET
  HUNTING Potential Forced OGNL Evaluation - HTTP Body", an exploitation-attempt signature against
  an internal HTTP service, recurring daily since 2026-08-22 and closed unread every time. Three
  independent things had to be wrong for that to happen and all three were.

  **A decision template was seeding the verdict on network locality alone.** The template's grounds
  were that both endpoints were private and no blocklist named either of them. Blocklists never
  name an RFC1918 address, so the second ground is vacuous, and the first is true of every
  east-west flow on a flat network including an exploit landing on an internal service. Templates
  exist to make routine traffic cheap and turning them off would be a real cost, so the fix is a
  distinction rather than a deletion: a candidate is now `dispositive` or `provisional`. A
  dispositive template reads what the rule DETECTED, which is why STUN/QUIC keepalives, DNSSEC
  record queries and NTP keep the zero-tool fast path: the protocol's ordinary operation is the
  entire content of the alert and no retrieval would change the reading. A provisional template
  reads a property of the endpoints, or the absence of a reputation hit. It still reaches the
  synthesizer as a prior and still steers routing, but it cannot close a case.
  `clean_internal_traffic` and both external-reputation templates are provisional, and so is
  `policy_violation_internal`, whose second leg is the same locality test. The default is
  provisional, so a template added later does not inherit the fast path by forgetting to think
  about it. Registration order also moves `clean_internal_traffic` last: it matches any internal
  pair, so from fifth position it shadowed all three housekeeping templates on east-west traffic,
  which is why two production RRSIG alerts matched it instead of `dns_dnssec_housekeeping`.

  **The citation gate reported full coverage of an empty set.** `total: 0, valid: 0,
  coverage_ratio: 1.0` was the audit line beside a verdict that had cited nothing, on a
  vacuous-truth reading: no citation failed to resolve, so nothing is missing. That reads as full
  coverage and satisfies any coverage threshold a consumer might write, which is the empty-list
  bypass the 2026-07-30 review found in the evidence gate, in a second place. A ratio over an empty
  set is undefined rather than one, so it is reported as 0.0 with an explicit `vacuous` flag, and
  the timeline says the report offered no citations instead of quoting a number for citations that
  do not exist. The confidence cap skips the vacuous case on purpose: 41 of the 47 runs that DID
  call tools also emitted no citations, so shaving there would have coerced most of the grid to
  `needs_more_info` while telling nobody anything. Whether an uncited verdict may stand is the
  evidence gate's question, and it asks about retrieval.

  **The hard evidence gate treated a confident template as a substitute for retrieval.** Any benign
  candidate at 0.8 or above counted as "strong, rule-grounded" and settled the alert, which is why
  no `evidence_gate_downgrade` appears anywhere in 180 recorded runs. The exemption is keyed on the
  template's authority now, not on how sure it sounds, and it also requires the grounds to be on
  the record: a dispositive template lends its own `cited_evidence` to a report that cited nothing,
  so the analyst sees the reason the alert was closed rather than an empty list, and a report with
  no citations and no retrieval settles nothing whatever matched.

  **And automatic acknowledgement fired on all of it.** Confidence was the only quantitative
  condition on an unattended write to Security Onion, and a template supplies confidence without
  supplying evidence. Auto-acknowledge now needs a retrieval behind the verdict as well: a
  successful tool call, a Phase-D dispatch, or a tool call in the Oracle's own loop when the
  Oracle's verdict is the one being written. The verdict is untouched, so a template-settled false
  positive still reads as a confident false positive on the console and waits for a person; the
  run records `auto_ack_skipped` with reason `no_investigation` so the pending ack explains
  itself. This is deliberately independent of the two fixes above, so a future exemption added to
  the evidence gate is one step away from a write rather than zero.

  What to expect on the deployed instance: internal east-west alerts get an investigation instead
  of a locality anchor, which on the measured window is 13 more runs out of 60 entering the loop
  and the other 47 unchanged, because they already called tools. The daily OGNL alert stops being
  acknowledged unread. Alerts that a housekeeping template genuinely disposes of still settle with
  no tool calls, and now cite what they settled on.

- **No classtype guard in the product had ever matched a live Security Onion alert.** `classtype`
  is parsed from Suricata EVE's `alert.category`, and EVE writes the classification's DESCRIPTION,
  not its shortname. Every table keyed on it used shortnames: the alert classifier's map, the
  attack-classtype set that withholds a benign template from lateral movement, the auto-acknowledge
  high-stakes guard, and three decision templates. Across 180 recorded runs the field held nine
  distinct values and all nine were descriptions, among them "Attempted Denial of Service",
  "Attempted Administrator Privilege Gain" and "Malware Command and Control Activity Detected". A
  "GPL MISC Teardrop attack" carrying the denial-of-service description was auto-acknowledged
  twice, because the only arm of the high-stakes guard still working was Security Onion's own
  severity and that alert reads low. It stayed invisible for the same reason the Kerberoasting gap
  did in August: the synthetic eval scenarios render the shortname, so every test agreed with the
  code and nothing compared either against the grid. Classtype comparisons now go through one
  normalizer built from Suricata's own `etc/classification.config`. The mapping is exact, so an
  unrecognized value passes through rather than being guessed at, which leaves a local ruleset's
  own classifications alone and keeps shortnames idempotent. Reviving these guards also revives
  `policy_violation_internal`, which had never fired either.

  Not closed by this: the auto-triage sweep's inheritance path can still acknowledge a cluster from
  a prior false positive without applying the retrieval test, because the stored investigation row
  does not record whether that run retrieved anything. Closing it needs a schema change.

- **Elastic Defend endpoint alerts wore a Suricata badge.** `_kind_for` returns the generic `alert`
  for an alert-labelled document from a dataset it does not map, and the frontend coercion then
  turned that into `suricata`, the first detector the SPA's union happened to hold. On the measured
  grid that was 37 of the 40 alerts in the 24 hour queue: endpoint detections from an Elastic Agent,
  carrying no network flow at all, presented as network-sensor hits. The badge named the wrong tool
  and implied the wrong kind of evidence behind it. `alert` is now a kind the SPA understands, with
  a colour that belongs to no detector, and an unrecognized kind falls back to it rather than to
  Suricata. The investigation drawer's own kind chip is the shared badge now instead of a hand-rolled
  one that painted every kind in Suricata's blue.

  The kind is also what the console posts back when a group is expanded or acknowledged, so it can
  in principle steer a write. It did not steer this one: the group query branches on exactly two
  kinds, `notice` and `unnamed`, and everything else takes the same rule.name-scoped default, so the
  mislabelled groups resolved to a byte-identical query and no acknowledge or escalate ever landed
  on a document set the analyst had not seen. That equality is now asserted, alongside the two kinds
  that genuinely differ, because it stops holding the moment a third kind gets its own branch and at
  that point an upstream coercion would silently redirect a write.

- **The severity on an alert row was invented, and the row's own filter disagreed with it.** A
  shared coercion turned any severity outside the four-value ladder into `low` before the SPA saw
  it, so the 37 Elastic Defend endpoint alerts and 3 OpenCanary honeypot hits that were the entire
  24 hour queue on the measured grid arrived badged Low. Filtering that queue to Severity=Low then
  returned nothing, because the filter is a term query on `event.severity_label` and none of those
  documents carry the field. The screen showed a value its own control could not select, and it
  presented the three highest-signal alerts on the range at the lowest severity the product has. An
  absent severity is now reported and rendered as `unknown`: a badge with its own label, its own
  off-ramp colour and a hollow dot, because a filled dot on the same ramp as the four rungs reads as
  a position among them. The Severity filter offers it as an option, `?sev=unknown` survives the
  deep-link allow-list, and Acknowledge and Escalate accept it, so a queue narrowed to those alerts
  is one an analyst can act on rather than one they can only look at. The severity sort groups them
  at the end in either direction, the convention the confidence sort already used for a null;
  ranking them below Low would have put them back where they were hiding. The Dashboard's severity
  breakdown draws a bar for them, which it previously could not: they were counted in the group
  total and omitted from the four bars, so the bars under-read and the numbers beside them did not
  add up to the count above. `SeverityTag` no longer indexes its colour map unguarded either, which
  is what turned one unrecognized severity into a blank screen instead of one odd badge.

- **Auto-triage could not reach a single alert in the queue it was pointed at.** The alert-queue
  repair put 40 rows back on the console and the sweep half of it went on reading nothing, because
  the sweep asks for one severity at a time and every one of those asks is a term query on
  `event.severity_label`. None of these documents carry that field. Measured in-process on the
  deployed host over 24 hours: critical 0 groups, high 0, medium 0, low 0, no label 3 groups over 40
  events, which was the entire queue. An operator who ran the doctor, watched the filter check pass,
  counted 40 rows and turned the scheduler on got zero targets and nothing that said why. An alert
  with no `event.severity_label` now has a severity of `unknown`, which is a selector of its own and
  not a fifth rung: the query is `must_not exists` on the same field the console reads, so the row
  and the sweep are talking about the same documents. Every severity band carries it, at every
  floor including `critical`. A floor is a comparison and there is nothing to compare an absent
  label against, so the only two choices are to sweep those alerts or to drop them without saying
  so, and dropping them is the whole defect. Nor is there a number to fall back on: ECS defines
  `event.severity` as the source's own, and the three sources measured on one grid do not share a
  scale. Security Onion's Suricata pipeline writes 1, 2 and 3 next to the labels low, medium and
  high (3,907 documents over 30 days, one number per label, no exceptions); Elastic Defend writes 99
  out of 100 and no label; OpenCanary writes nothing at all. Reading 99 as a rung would be picking a
  scale on the shipper's behalf and would still leave the honeypot hits with nothing. The ladder part
  of a band is unchanged in content and in order, held by a negative control that pins the
  critical-then-high prefix and a second that pins the query a labelled severity is selected by,
  because most of the grid's history does carry a label. The degraded-run label for a failed
  unlabelled read says "alerts with no severity" rather than "severity unknown", which would read as
  not knowing which query failed.
- **Pressing escalate on a group twice opened two Security Onion cases for the same alert.** The
  guard added for this read `event.acknowledged` and `event.escalated` off the alert document and
  skipped anything carrying either. Attaching an alert to a case does not write either flag:
  `POST /api/case/events` creates a related document on the case and touches the alert not at all.
  So the guard held for alerts something else had already acknowledged, which is the case where a
  duplicate was never in question, and did nothing at all for an alert that had just been escalated.
  Measured on the range on 2026-09-06 against an 18-event Elastic Defend endpoint group holding
  exactly one unwritten alert, two presses six seconds apart: both answered
  `{"escalated": 1, "already_escalated": 17}`, and the grid ended with two cases whose related
  documents both point at the same alert. Cases are not something an operator can quietly undo.
  Whether an alert is on a case is now a fact soc-ai records rather than infers. A new
  `alert_escalations` table (migration 0037) holds one row per escalated alert with a unique index
  on the alert id, and the row is claimed BEFORE the case is opened, so a second press and a second
  operator both collide on the insert rather than on the case. A read-then-write check could not do
  that and neither could the grid, whose case index is a refreshed read: the second of the two
  measured presses was six seconds behind the first and the case it would have had to see was not
  visible yet. Behind the ledger, Security Onion's own case links are queried for the alerts of a
  press, which is the only source that sees a case opened from Security Onion's console or by
  another soc-ai instance; that query is best-effort, because letting it fail the escalate would
  trade a recoverable gap for an outage, and a degraded read raises rather than answering "no case"
  since the caller uses absence to decide it may open one. The single-alert escalate an analyst runs
  from an investigation writes the ledger too, so a group press covering the same alert can skip it
  without having to reach the grid at all. Re-verified live after the change: three presses on a
  20-event group produced one case, and a press on an alert carrying two cases opened before the
  ledger existed opened no third one. Known and not addressed: a single-alert escalate and a group
  escalate racing on the same alert in the same instant can still both open a case, because only the
  group path takes a claim.
- **The message after a group escalate was false in both directions at once.** It reported
  "17 events already escalated, not opening a second case" on a press where not one of the seventeen
  had a case, and reported the one alert that really did collect a second case as a clean escalate.
  The count behind it was every alert the press skipped, and the press skipped on acknowledged OR
  escalated, so a dismissal and a case were the same number. They are now separate facts with
  separate sources: `already_escalated` counts only alerts a case was withheld from, `already_acked`
  counts alerts Security Onion had already acknowledged, and `unresolved` counts alerts an earlier
  escalate claimed and never came back from, which are neither escalated nor safe to escalate and
  are left alone rather than folded into a count that would be wrong either way. The strip now reads
  "Opened no cases for X · 1 alert already on a case, no second case opened · 17 alerts already
  acknowledged in Security Onion, skipped". The API field `already_escalated` has narrowed. It no
  longer counts acknowledged alerts.
- **An alert soc-ai escalated still read as untouched in Security Onion's own alert list.** Security
  Onion's console makes three writes when an analyst escalates; soc-ai made the first two and left
  the alert unflagged, so the analyst working that list had nothing to tell them the alert was
  already case work and escalated it again. The escalate tool now makes the third write,
  `POST /api/events/ack` with `escalate: true`, which closes the gap an older entry here records as
  open. That also acknowledges the alert, and it is not a separable choice: measured on a live
  SO 3.2.0 grid on 2026-09-06 with one variable changed per probe,
  `escalate:true, acknowledge:true` set both flags and `escalate:true, acknowledge:false` set
  neither, so Security Onion applies the acknowledge value to both and there is no request shape
  that stamps escalated alone. The console behaves the same way and taking an alert that is now case
  work out of the triage queue is the right outcome. The write is best-effort and is only attempted
  once the alert is actually attached: the case exists the moment Security Onion answers the create,
  so raising on a flag would make the caller retry and open the duplicate, and stamping over a
  failed attach would hide a live alert behind a link that is not there. A flag that would not stamp
  is reported in `mark_error` with `marked_escalated: false`.
- **A decoy interaction was auto-closed on a volume baseline, which is the reasoning a decoy exists
  to defeat.** An OpenCanary honeypot recorded an inbound SSH interaction from an internal router
  and triage returned false_positive at 0.9: "This is routine east-west management traffic: over
  the prior 72h the router made 358 SSH connections to internal hosts (111 to one host)." The
  honeypot's own log, the authoritative record of what touched it, held 17 documents over its whole
  retention, of which exactly two came from that source, ever, both of them this interaction; in
  the hour that supplied 101 of the 111 claimed connections it logged no SSH events at all. The
  count is fixed separately. This is about the route. The catalog spec for this detection says in
  its own text that nothing has a legitimate reason to talk to a decoy, because it advertises
  services that exist only to be touched, sits in no DNS zone and serves no workload, so unlike
  every other detection there is no benign population to separate from and therefore no threshold,
  no baseline and no tuning. Triage built a baseline and concluded routine, and that route
  generalises to a miss: "the router talks to this host a lot, so a decoy hit from the router is
  routine" auto-closes an intruder pivoting through the router. Correcting the number would not
  have been enough. A second run on the same alert closed it at 0.85 by a different argument,
  naming the decoy, noting the absence of a credential attempt and still calling it routine
  internal east-west traffic. So the refusal is on the verdict class rather than on the prose,
  which pattern-matching would have missed. A false_positive on an alert from a deception sensor is
  now coerced to needs_more_info with confidence capped at 0.4; a true_positive and an already
  unsettled verdict pass untouched, since the concern is closure, not escalation. The spec's own
  false-positive list, an authorised scanner and the operator's own validation, says both are still
  worth seeing, so needs_more_info is where they belong rather than an automatic close. The
  decision template got there first and is fixed at the same choke point: `clean_internal_traffic`
  seeded false_positive at 0.85 before a single tool ran, on the sole ground that both endpoints
  were internal, which a decoy interaction always is because the decoy sits inside the network it
  protects. Benign templates are now withheld for the whole class in `match_decision_template`, so
  a template added later cannot reintroduce the anchor by forgetting a guard. The refusal also runs
  on the Oracle path, because it is what sends the case there: capping a refused decoy at 0.4 puts
  it under `oracle_escalate_below_confidence`, so the Oracle gets asked exactly the question the
  local path just declined to answer benign, and the parity block previously re-ran only two of the
  deterministic downgrades. The same reasoning shape threatens the non-machine DCSync spec, whose
  precision also comes from an exclusion that leaves no benign population; that one is not gated
  here and is noted as open.

- **A count that did not say what it counted was read as the wrong unit, and closed an alert.**
  `t_query_events_oql` ran `source.ip:<router> AND destination.port:22 | groupby destination.ip`
  over the events index and returned `total: 358` with bucket `doc_count` values, an empty `hits`
  list and nothing saying what had been counted. The triage run wrote that up as "the router made
  358 SSH connections to internal hosts (111 to one host)" and closed a honeypot alert on it. The
  arithmetic was right and the sentence was wrong: measured on the development range on 2026-09-06,
  348 of the 358 documents were periodic packetbeat flow records, 3 were endpoint network events
  and 2 were the honeypot's own log. A flow record is re-emitted per interval, so one session
  yields many documents, and the 106 documents naming the honeypot carried 19 distinct source ports
  in two hourly buckets across the whole three-day window. Two bursts, described as a routine. The
  events index is a superset of every sensor on the grid, so this is not one query's problem: any
  count drawn from it can span datasets the reader never considered, and a bare integer under a key
  called `total` takes the unit of whatever question was asked. Every OQL result now carries a
  `counted` block naming the unit, the index pattern and the dataset composition of the documents
  behind the number. The composition is read from `data_stream.dataset`, falling back to
  `event.dataset` on grids without data streams. On this grid `event.dataset` was absent from 348
  of the 353 documents, which is why the field that names the most of them is the one reported. The
  reserved aggregation is stripped before the result is handed over, so a model that asked for one
  `groupby` still sees exactly one. Two test doubles had encoded "a request carrying aggregations
  wants no hits" and returned empty reads once every query carried one; both now answer the way
  Elasticsearch does, which the hunt-journey test caught and the demo mock did not.

- **A hunt spec could report a clean grid while deleting every document it was written to find.**
  The earlier fix in this release made a `none` clause also require the field it reads, because a
  `must_not` over a field a document does not carry excludes nothing and a spec whose precision
  came from excluding machine accounts lost that exclusion on an Elastic Defend copy of the same
  event: 78 candidates, 74 of them the population the exclusion existed to remove. The
  precondition inherited the same requirement, and the stated safety net was that a grid where
  every copy lacks the field returns zero on the precondition and reads blind rather than clean.
  That net only fires on total absence. Windows writes no `winlog.event_data.SubjectUserName` on a
  network logon at all, because the subject is the null SID, so a field can be sparse inside the
  dataset the spec is written against. Measured on the development range over 2026-09-05, with
  soc-ai's own compiler and one query per row, on a reconstructed 4624 spec excluding machine
  accounts: 10,844 documents in the precondition and 5,240 in the detection before the presence
  rule; 182 and 0 after. 182 is greater than zero, so the run was not blind, and it reported an
  all-clear over 5,240 documents that matched its positive clauses. Nothing in a document
  distinguishes a field absent because this is a different-schema copy from a field absent because
  Windows does not populate it for this type of event, so the compiler no longer guesses either
  way. The exclusion still requires its field, and the documents that requirement removes are now
  counted by their own query and reported as a coverage gap: neither matched nor silently dropped,
  and a run holding one of them is not clean. A spec author who knows what absence means on their
  data declares it on the clause with `absent: match`, and one who wants a single copy of a
  double-shipped event pins `event.dataset` in `all`; there is deliberately no declaration for
  "treat it as excluded", since that is the silent drop. The precondition stops inheriting the
  exclusion's field, because a document missing it is inside the population and undecidable rather
  than outside it, and subtracting it from the denominator is what let the run call itself clean.
  It still inherits the fields the `all` block reads by value, which is what keeps the duplicate
  copy out. Both failure modes are held by negative controls: the 4648 case is asserted unchanged
  in both engines, and a property test says no document the tree returned before the presence rule
  may now be neither matched nor counted. The four shipped specs do not change meaning, and their
  fixture counts are identical for matched documents, candidates and scope keys, with no undecided
  documents in any of them; on the live grid the two specs with exclusions read the same either
  way (4662: precondition 86, detection 3; 4769: precondition 5393, detection 1), because every
  document their positive clauses match carries the field their exclusions read. Known and not
  addressed here: a positive clause on a field the second copy lacks is still a decided non-match,
  so a spec whose whole discriminator sits in an `any` block is blind to that copy without saying
  so.
- **A sweep that found nothing to surface recorded nothing, whatever else the run was holding.** A
  seeing run can be un-clean with no candidates in three ways: documents it could not decide,
  documents it matched and could not group by scope, and documents the bucket ceiling left out.
  `candidate_findings` writes a visibility-gap finding for each, and the sweep's early return asked
  only whether a candidate had survived the gate, so none of them ever reached a hunt, a
  notification or the trail. The un-clean run now gates on the same visibility-gap scope a blind
  run uses, so it reports once and re-reports on transition, and the gap is stripped before the run
  is rebuilt so it cannot render as a finding about an entity called "visibility-gap". Two things
  that turned up on the way: the gate's already-handled count was including the gap, and the sweep
  suite's own fixture returned a detection total of 2 against an empty bucket list, so every case
  in that file called clean was really a run holding two unattributable documents. Nothing noticed,
  because a run with no candidates recorded nothing.
- **The empty-queue explanation recommended an undocumented label and no value.**
  `GET /api/v1/alerts/empty-reason` ranks the alert labels by how many documents each matched and
  names the winner. Ties went to whichever label `ALERT_LABEL_CANDIDATES` listed first, an order
  written for the doctor's output rather than for a recommendation, and that put `tags:alerts` ahead
  of `event.kind:alert`. The plural is measured but its mechanism is unconfirmed, this module's own
  docstring says so, no Security Onion pipeline is known to write it, and it is a strict subset of
  what the product ships as its default. A tie now goes to a label the shipped default already
  unions. The sentence also ended at "Change WEBUI_ALERTS_QUERY in Config → Queries", which leaves
  the analyst where they started, so it now names one exact filter: the configured filter widened
  with the label that beats it, the same superset rule `soc-ai doctor` follows, through the same
  helper. The unparseable-filter branch had the same gap with nothing to widen, and now names the
  shipped default. A label that genuinely wins on count is still named with its number, tie-break or
  not: a route that refused to say `tags:alerts` at all would hide the larger figure on the grid
  this was measured on, which is the same defect one preference deeper.
- **An alert with no rule name had no row in the queue and no place in the count.** The alerts
  console buckets alerts on a terms aggregation over `rule.name`, and a terms aggregation has
  nowhere to put a document that does not carry the field, so those documents produced no bucket,
  no row and no count while still matching the filter. Measured on 2026-09-06: the shipped filter
  matched 38 documents over 24 hours and the console could show at most 35. The three it dropped
  were OpenCanary honeypot alerts, which on the range this was measured on are the one surface
  nothing benign touches, so the alerts that disappeared were the highest-signal ones present. The
  numbers to catch it were already on screen and in `soc-ai doctor`, in different places and never
  compared. A sibling aggregation in the same request now picks up exactly the documents the terms
  aggregation cannot see and groups them by `event.dataset`, the most specific thing still true of
  an alert with no rule name, with a bucket of last resort for one carrying no dataset either. Those
  rows come back under a new group kind, `unnamed`, because expanding or acknowledging a group posts
  its kind back and every other kind resolves the group's name against a name field these documents
  do not have; coercing it to a detector kind would have produced a row that counts three and
  expands to nothing. Re-verified against the live grid after the change: 39 matched, 36 in named
  buckets, 3 unnamed, so the rows now add up to what the filter matched. No row is invented when
  every alert has a name, which is pinned by a test: a permanent empty "(no rule name)" group is
  the kind of row an analyst opens once and never opens again.
- **The Dashboard's setup-health card said "All checks passing" while two checks were warning.**
  `GET /health/preflight` reports `status` as FAIL-driven, matching the exit code `soc-ai doctor`
  returns on the CLI, so a grid whose only problems are WARNs answers green with a non-zero
  `warned`. The card read `status` and nothing else. Measured on a live deployment on 2026-09-06:
  `{"status":"green","failing":0,"warned":2}`, while one of those two checks was warning that 34
  alerts on the grid never reach the triage queue. The count was already on the wire, in the same
  response, and nothing read it. The card now goes green only when both counts are zero, names
  warnings in their own words and their own colour rather than in the failing count's, and fetches
  the admin-only detail rows for a warning as it already did for a failure, so an admin sees which
  check and what to do rather than a bare number. The analyst view keeps its counts-only boundary.
  The route is unchanged: its `status` still means what the CLI means by it, and reusing that as
  "is anything wrong" was the client-side mistake. Two checks were warning, not one, so this was
  never specific to the new alerts-feed-filter row.
- **The doctor's remedy for a filter that hides alerts could hide different alerts.** The new
  `alerts feed filter` row warns correctly and then said "Set
  `WEBUI_ALERTS_QUERY=event.kind:alert`", naming the label that found more instead of a filter that
  keeps what the operator already has. On the grid measured on 2026-09-05 the two labels had zero
  overlap: `tags:alert` matched 2 documents, `event.kind:alert` matched 34, and the 2 carried no
  `event.kind` field at all. Those 2 were that grid's DCSync detections, the highest-value alerts
  on it, so pasting the hint verbatim would have dropped them and left a queue that looked healthier
  than before. The product already ships the right answer, a union of both labels, and the check now
  recommends the operator's own filter ORed with the label that beats it, which is a superset by
  construction. `soc-ai doctor` on that grid now says
  `Set WEBUI_ALERTS_QUERY=tags:alert OR event.kind:alert`. No parentheses are added because `OR` is
  OQL's lowest-precedence operator, so a compound filter such as `tags:alert AND host.name:x` widens
  correctly as written and the value stays pasteable; a test pins that on the compiled query rather
  than on the string, since a grammar where `OR` bound tighter would turn this widening into a
  narrowing. Only the best alternative is added, so a grid spreading alerts over three disjoint
  labels converges over two doctor runs instead of being handed a filter with labels it has no
  alerts under. A filter the query builder cannot parse has no coverage to preserve and would not
  survive an `OR`, so that branch recommends the shipped default instead of the last candidate in
  the list. The default is now one named constant that the field default, the doctor and the alerts
  console all read, with a test that fails if they drift apart.
- **Bulk acknowledge re-acknowledged the same alerts on every press and reported success every
  time.** Acknowledging a detection group fetched one page of events the hide-acknowledged filter
  had not excluded, acknowledged up to 199 of them, and left the rest for another press. That works
  only where an acknowledged event drops out of the next query. On Elastic Defend's endpoint alert
  index it does not: `.ds-logs-endpoint.alerts-default-*` is mapped `dynamic: false` and carries no
  `event.acknowledged` field, so Security Onion writes the flag into `_source` where no query can
  reach it. Measured on 2026-09-06 against a 16-event endpoint group: all 16 acknowledged, Security
  Onion answered 200 to each, and the very next fetch with the same filter returned the same 16 ids.
  A group larger than the cap could therefore never empty, and the answer said only "capped", which
  the console rendered as an invitation to press again and finish. It never finished. Suricata
  alerts in the same measurement behaved correctly, which is why the gap survived: the index the
  console was mostly pointed at hid its acknowledged events, and the one that did not was the newer
  source. The fix reads the flag off the document instead of asking the query for it. Events
  Security Onion already records as acknowledged or escalated are skipped rather than rewritten, the
  scan pages past them up to a bound of 2000 documents, and the answer now carries two numbers
  instead of one flag: how many are left, and how many the grid will keep listing no matter how many
  times the button is pressed. The same skip is applied to group escalate, where a repeat press was
  worse than wasteful: it opened a second Security Onion case for every alert the grid still
  listed. What an operator sees now, on the endpoint index: the first press acknowledges the group
  and the rows stay, because the grid cannot hide them; the second press says the alerts are already
  acknowledged in Security Onion and writes nothing. On every other index the behaviour is
  unchanged, and a group over the cap now reports the real number outstanding (measured: 1,332 left
  of 1,531) rather than a bare flag. Not fixed here, because it is not ours to fix: the endpoint
  alert index still cannot hide an acknowledged alert, so the group keeps its count. That is an
  index mapping on the grid.
- **Escalating an alert to a case, and commenting on a case, both posted to a route Security Onion
  does not serve.** `escalate_to_case` posted to `/connect/case` and `add_case_comment` to
  `/connect/case/{id}/comment`. `/connect/` is not a Security Onion route at all: it is an nginx
  alias that rewrites to `/api/`, and Security Onion only renders that alias when the grid carries
  the licensed `api` feature. On a grid without it, every case write soc-ai made was answered by
  nginx's own 404 page, so cases were readable and not writable, and the tools reported an error
  that named a path the operator could not find in any Security Onion document. Acknowledge had
  already been moved to the web API in an earlier release; these two were left behind. Settled
  against the live grid rather than by pattern-matching the old paths: Security Onion serves its own
  console's Vue sources unminified, so the routes its Escalate button calls can be read directly,
  and each candidate was then exercised end to end. `POST /api/case/` returns the new case document,
  `POST /api/case/comments` takes `caseId` and `description` in the body and returns the stored
  comment, and `POST /api/case/events` attaches an alert to a case by its `soc_id`, answering 202
  once the attach is queued. The per-case path shape the old code assumed, `/api/case/{id}/comment`,
  404s. Escalation is now the two writes the console itself makes, create then attach, and the
  result says which of the two happened: a failed attach reports the case id with `alert_linked`
  false rather than raising, because the case already exists by then and a retry would open a second
  one. Not fixed here: soc-ai does not stamp `event.escalated` on the alert, which the console does
  as a third write, so an escalated alert still shows as unescalated in Security Onion's own alert
  list even though a case now references it.
- **Acknowledging an Elastic Defend endpoint alert failed, because the ack carried a scope filter
  the alert could not match.** Security Onion's `/api/events/ack` ANDs the body's `searchFilter`
  with the `eventFilter` that pins the document by id, so a scope naming one alert label silently
  excludes every alert written without it. soc-ai sent the literal `tags:alert`, which held only
  while the feed showed nothing else. Widening the feed's default to include `event.kind:alert`
  made the gap reachable: Elastic's package pipeline writes Defend endpoint alerts, they never
  reach the pipeline that derives Security Onion's tag, and they carry the ECS field instead.
  Measured on a live grid on 2026-09-05, one variable changed per probe in the same session:
  `tags:alert` acknowledged a tagged Sigma alert (200, one document updated) and refused a Defend
  endpoint alert (400, still unacknowledged), and a permissive scope acknowledged that same
  endpoint alert (200, one document updated). Security Onion returns the same bodyless 400 for an
  expired token, a zero-match filter and an already-acknowledged alert, so nothing in the response
  said which of the four it was, which is why this was settled by experiment rather than by
  reading. The scope is now permissive. The id pin is what narrows the write, and it is not
  advisory: the same probe run over a window holding roughly fifteen documents updated exactly one,
  and a wide-window acknowledgement across a 23-million-document grid also updated exactly one.
  The scope is deliberately not derived from `webui_alerts_query` either, since the feed unions
  that setting with other sources and an operator who narrows it would narrow their ack scope with
  it, rebuilding the same defect one config edit later. `_EVENT_ID_RE` already rejects an empty or
  malformed id before any HTTP call, so an acknowledgement cannot go out unpinned. Known and not
  fixed here: on that grid `event.acknowledged` is written into the endpoint alert's `_source` but
  is not an indexed field on `logs-endpoint.alerts-*`, so an acknowledged Defend alert still reads
  as unacknowledged to any query, including the console's hide-acknowledged filter and its
  per-group acknowledged counts. That is an index mapping on the grid, not something soc-ai writes.
- **A visibility gap could only ever be reported once, whatever happened afterwards.** The sweep
  records a blind or errored spec run on a `visibility-gap` scope so the gap reports once instead of
  on every sweep, and its own comment says the gap re-reports on transition: blind, then seeing,
  then blind again. It did not. Nothing in the gate retired a terminal row, so the first coverage
  gap a spec ever recorded was the last one it could record. Probed rather than reasoned about:
  blind reports, seeing clears the run flag, blind again reports `blind_reported=0` and records no
  second hunt. This bites hardest on a deployment that already logged a gap for the decoy spec
  before it was fixed to read a quiet honeypot as clean rather than blind, because the report it
  will need the day that honeypot really dies has already been spent on the bug. A live sweep that
  carries no gap candidate now retires the spec's gap, since that call is the spec saying it can see
  its plane again, and a later gap is news. Migration 0035 adds `hunt_spec_state.retired_at`.
- **A visibility gap on a grid returning partial results re-fired every sweep.** The same path, the
  opposite symptom, and live before this change. The gap fingerprint carried the reason string, and
  an errored run's reason is the exception text: a partial-results error names how many shards
  failed, and an Elasticsearch API error frequently names a concrete backing index whose generation
  changes at each rollover. A grid failing two shards and then three produced two fingerprints for
  one outage, so the gate treated the second as a new thing to say. The gap is now keyed on its
  scope rather than its fingerprint, so while a spec's gap is open a change of reason is a change of
  detail on the same gap. Stabilising the reason strings was the alternative and is the weaker fix:
  it holds only until somebody adds an error message with a request id in it, and no test could
  notice.

- **An exclusion stopped excluding when the same event code arrived from a second dataset.** A host
  running both the winlog integration and Elastic Defend ships every Windows security event twice.
  The `system.security` copy carries the full `winlog.event_data` tree; the `endpoint.events.security`
  copy carries the same `event.code` and none of it. An Elasticsearch `must_not` over a field a
  document does not have excludes nothing, so a spec whose precision comes from excluding machine
  accounts lost that exclusion entirely on the duplicate. Measured on the development range on
  2026-09-05: event code 4648 arrived 154 times, 77 from each dataset, and not one endpoint copy
  carried `SubjectUserName`. Compiled as the clause form then was, that spec returned 78 candidates
  of which 74 were the machine accounts the exclusions exist to remove. That is 98.7% false
  positives from a clause written correctly. A `none` clause that reads a value now compiles to
  "has the field and does not match it", and the in-memory evaluator says the same. Positive
  clauses never had the problem, because a term query cannot match a field that is not there. None
  of the four shipped specs was exposed, by luck of which event codes Elastic Defend subscribes to,
  and each reads at least one `winlog.event_data` field in a positive clause; their detections are
  unchanged in meaning. The two engines used to agree here and agree on the wrong answer, which is
  why the CI coverage gate could not have caught it: a missing field makes the in-memory clause
  False, so `not any(...)` admitted the document exactly as `must_not` did.
- **A spec on a dual-sourced event code reported double the documents it examined.** The same
  duplication inflated `precondition_docs`, which a catalog finding states in prose: "the spec could
  see. Its precondition matched N documents". A precondition of `event.code 4662` alone counted both
  copies. Schema presence is now a scope in the same sense as the provenance and synth scopes, so it
  is applied to both queries: the precondition requires every field the detection reads by value.
  That also keeps the exclusion fix above from becoming a silent miss. Narrowing the detection with
  nothing reporting the narrowing is how an all-clear gets invented, and now a grid where every copy
  of an event lacks the field returns zero on the precondition and the run reads BLIND, a stated
  coverage gap, rather than clean. Fields read by an `op: exists` clause are left out, because there
  the presence is the detection: inheriting it would collapse the decoy spec's precondition into its
  detection and make a honeypot that only ever booted read blind instead of clean. `any` fields are
  left out too, since alternatives cannot all be required at once. The three Windows identity specs
  now count the copy that carries their fields, which on a grid shipping both copies is half what
  they counted before; the decoy is unchanged. Running all four fixtures, no detection moved: same
  matched documents, same candidates, same scope keys. The only number that moved is s1's
  precondition, 6 documents to 5, and the one it dropped is the duplicate the fixture now plants.
- **The dataset census counted an imported file as live telemetry.** It applied the synthetic-data
  kill switch and nothing else, so `so-import-pcap` and `so-import-evtx` loads and replayed corpora
  were counted as sensor output. On the measured grid the default 24 hour window was clean only
  because the last bulk import had landed thirty hours earlier; at 48 hours 91.3 percent of every
  document was backfill, and the host dossier deliberately widens the window and walked into it.
  The visible damage was recency: the census reported the newest Suricata alert as five hours old
  when the sensor had been dead for three days, because the document it read had an import marker
  and a file path under an import directory. Volume and recency are now measured over live
  telemetry alone, using the same provenance filter every hunt spec query already applies.
  Imported documents are not hidden. A grid that holds imported evidence is a real situation and
  suppressing it is its own kind of lie, so imports are counted beside the live figures and a plane
  with backfill and no sensor behind it reads "no live events, 18.8M imported" rather than
  vanishing or masquerading as a working sensor. `last_seen` can no longer be satisfied by an
  import, the ranking is by live volume so one imported file cannot outrank every sensor, and the
  host dossier now gates its identity searches on live planes only: resolving a host out of an
  imported event log names it after whatever the import contains.
- **A hunt template required a dataset that cannot exist.** "Suspicious PowerShell / LOLBins"
  declared `endpoint`. Elastic Defend has no such data stream: process execution is
  `endpoint.events.process`, loaded modules are `endpoint.events.library`, and so on. Availability
  is an exact string match against the grid census, so the template reported missing telemetry on
  every Elastic Defend deployment there has ever been, including the measured grid, which carries
  20,760 process documents and 13,719 PowerShell documents in a day. It now requires
  `endpoint.events.process`, and a startup re-seed refreshes the value on grids that already have
  the row. The other six builtins were audited against Security Onion's own ingest pipeline names
  and Elastic Defend's data streams and were all correct: `zeek.conn`, `zeek.dns`, `zeek.kerberos`,
  `zeek.smb_files`, `zeek.rdp` and `zeek.dce_rpc` are all names Security Onion writes. A test now
  checks every declared name against that vocabulary, so the next one is caught before it ships.
- **The biggest plane on the grid was listed thirty-second.** The dataset census runs two
  aggregations, one over `event.dataset` and a fallback over `data_stream.dataset` for the
  documents that carry no `event.dataset`, and it appended the second list to the first instead of
  ranking them together. Each list arrives sorted by count, so the result was two orderings glued
  end to end. On the measured grid that put `network_traffic.flow`, 39 percent of every document
  there and the only surviving network-metadata sensor, below a dataset holding two documents. The
  inventory says most-populated-first and the model reads it as a ranked list, so it is now one
  ranking over both censuses, with ties broken on the dataset name so an unchanged grid reads the
  same way twice.
- **The count of documents a spec could not decide never reached the screen built to catch a spec
  gone dark.** The repair that landed with this release counts documents an exclusion could not be
  evaluated against, marks the run not clean and reports it on the command line, in a hunt, in a
  notification on the transition sweep and in a database column. The Hunt Catalog panel on the
  Operate hub, whose own source says a spec gone dark "would otherwise read as clean", could not
  read any of it: `GET /api/v1/hunt-catalog` carried no such field, so a spec discarding thousands
  of documents an hour rendered "fired 0, fresh 0, handled 0, last swept 2m ago", which is exactly
  what a healthy quiet spec renders, from the second sweep onward forever. That is not a gap the
  existing counters could close, because a run that discards everything matches nothing, buckets
  nothing and fires nothing, so every counter on the row is honestly zero. The newest sweep's
  undecided count now travels from the trail row through the read model and the route to a marker
  on the spec's row, in the amber the blind and shadow markers already use, with the count on the
  chip and the remedy in its tooltip. It is the newest sweep's fact rather than a 24h rate, like
  `blind` and the last error beside it, so a spec whose grid started carrying the field again loses
  the marker on its next sweep instead of wearing it for a day. Measured against a live deployment
  before the change: the route returned no undecided field at all, and the word appeared nowhere in
  the API, the web layer or the frontend. A healthy spec growing a marker would be the worse
  failure of the two, so that is what the negative controls pin, on the store, the route and the
  panel.
- **The finding about undecided documents named a field that every one of them carried.** The
  sentence joined all of a detection's exclusion fields and said the documents "carry no value for"
  them. The compiled query requires only that at least one is missing, so the claim is false as
  soon as a spec has two exclusions on two fields. Measured on the range on 2026-09-06 with a
  reconstructed two-exclusion 4624 spec over 24 hours: 6,138 undecided documents, every one of them
  carrying `user.name` and none carrying `winlog.event_data.SubjectUserName`, so the first field
  the sentence named was present on all 6,138 documents the sentence was about. The cost is not
  only accuracy. The remedy the product offers is a per-clause declaration, so an analyst told
  those documents lack a field can add `absent: match` to the wrong clause, watch the number stay
  where it was, and conclude the gap is handled. The undecided query now carries a named `filters`
  aggregation, one bucket per exclusion field, so it comes back with how many of those documents
  were missing each field at no extra round trip, and the finding names only the fields something
  was actually missing. With one field, which is both shipped specs with exclusions, the sentence
  is unchanged. With several it names each with its own count and says "at least one", because a
  document can lack two fields and be counted in both. If the grid returns no breakdown the finding
  falls back to the weakest claim the query itself guarantees rather than naming a field as absent
  on no evidence. The gated rebuild the sweep composes its findings from carries the breakdown too,
  which is where a fix like this usually goes missing.
- **The split that keeps a spec's old measurements from reading as fresh ones never fired on a
  visibility-gap finding.** A catalog finding's detail is the spec's prose, written and reviewed
  when the detection was authored, followed by what this run found. An earlier fix in this release
  set the two apart on the hunt page. It found the seam by matching the sentence a candidate
  finding ends with, "Matched N documents for ...". No gap finding contains that sentence, so a
  blind spec, a spec that could not evaluate its exclusions, a spec whose matches grouped nowhere
  and a spec the bucket ceiling truncated all kept rendering as one paragraph. On the range every
  catalog finding is currently a visibility gap, so in practice the split fired on nothing. It is
  also the case where the authored prose misleads most: the run saw nothing, so every number on
  the card was measured by the author, once, on a grid that has moved since. The seam is now data
  rather than a pattern. The composer appended the second half, so it knows where the first one
  ends, and it sends that half as its own field with the candidate's document count beside it; the
  page reads both instead of parsing prose, and the count under the citation chips stops being
  scraped out of a sentence. The prefix is checked rather than trusted, because two fields of one
  stored record can disagree and cutting on a prefix the detail does not start with would drop
  text: a mismatch renders whole. `detail` still carries both halves for every other reader of a
  report, and the old tail match survives for hunts recorded before the field existed and for
  nothing else. A model's finding has no authored half, sends no such field, and is still never
  carved up.

#### The alert queue was empty for the wrong reason and nothing said so

`WEBUI_ALERTS_QUERY` decides what the triage queue contains. It defaulted to `tags:alert`. On a
grid that had just started producing real endpoint alerts, measured on 2026-09-05 over 24 hours,
that filter matched 2 documents. `event.kind:alert` matched 25. The 22 in the gap were Elastic
Defend behavioural alerts naming hosts and accounts nobody had reviewed, and they were invisible:
`GET /api/v1/alerts` returned one group, and a hunt run against the same grid concluded that no
malicious indication was found, partly because the alert plane it consulted was empty.

The filter being wrong for one deployment is a tuning problem, and it was already documented as
tunable. The defect is that nothing checked the configured filter against the grid, so an empty
queue caused by asking the wrong question was indistinguishable from a quiet night. This project's
own rule is that a false all-clear outranks any 500.

**The default is now `tags:alert OR event.kind:alert`**, and the two halves are there for different
reasons. Security Onion's ingest pipelines derive `tags:alert` from `event.dataset` for Suricata,
Sigma/ElastAlert, Wazuh and Strelka, and set `event.kind` on none of them; it is the base filter of
SO's own Alerts page, and moving to ECS alone would have emptied the queue on a stock grid rather
than filling it. Elastic Defend endpoint alerts never pass through that pipeline. They are written
by Elastic's own package pipeline and carry ECS `event.kind:alert` and no SO tag. The union is a
superset of the old default, so no grid sees less than it did.

**`soc-ai doctor` gained an "alerts feed filter" row.** It counts what your filter matches over the
last 24 hours against what each known alert label would have matched over the same window, through
the alerts console's own query builder so the numbers are the feed's numbers rather than an
approximation. It warns when your filter finds nothing an alternative finds, or far less than one,
and names the alternative. A grid where no label finds anything is quiet rather than misconfigured
and passes with that said out loud, because a row that fires on every idle grid is a row nobody
reads. It also appears in the Dashboard's setup-health card and, row by row, in the admin preflight
detail.

**An empty alerts feed now explains itself.** When the console has nothing to show it can say which
of the two it is: the grid is quiet, or your filter matched nothing while other alert labels did.
The second query only runs when the result is empty.

If you set `WEBUI_ALERTS_QUERY` explicitly in `.env`, your value is untouched. Run `soc-ai doctor`
to see how it scores against your own grid.
- **The decoy spec called a quiet honeypot a coverage gap.** `decoy-opencanary-interaction`
  required an OpenCanary document inside the sweep window before it would trust its own empty
  result. OpenCanary writes a record when its service starts and then nothing at all until
  something touches the honeypot. There is no heartbeat, so the precondition measured "was the
  decoy touched recently" rather than "is the decoy reporting": on a live grid, a run over a window
  with no interactions returned `blind: true, precondition_docs: 0` and recorded a finding reading
  "no telemetry. The spec's precondition matched nothing, so this is a coverage gap rather than a
  clean result." The decoy was healthy and its silence was the good outcome, so that sentence was
  false. It is the invariant the catalog is built on pointed the wrong way: blind-is-never-clean
  exists to stop an absence of visibility being read as an all-clear, and here an all-clear was
  read as an absence of visibility, which teaches an analyst to ignore the one marker that exists
  to be believed.
- **A spec can now say how far back its precondition looks.** `precondition_lookback_minutes`, and
  the decoy sets ninety days: long enough to outlast the reboot cadence of a machine that is
  deliberately left alone, short enough that a decoy whose shipper dies goes blind a quarter later
  rather than never. The detection still covers only the sweep window, so nothing reports ninety
  days of findings. This is per spec rather than a wider window for everything, because the
  opposite case is shipped and the catalog's own acceptance test depends on it: a domain controller
  with Directory Service Access auditing on writes 4662s continuously, so silence there means the
  auditing was switched off and blind is the correct reading. The three identity specs declare no
  look-back and compile byte for byte as they did, all four detections are unchanged, and the four
  spec-journey fixtures produce the same candidates on the same scope keys. Nothing was switched
  off either: a grid where the honeypot was never deployed holds no document in any window and
  still reads blind, which is covered by a test. The window start is shifted rather than the end,
  so a precondition can only be asked about more ground than its detection and never less, and a
  blind report now names the window it was blind over ("no telemetry in the 90 days to now")
  instead of a window it never asked about.

#### The tamper-evident audit trail was forking, and nothing was checking it

`soc-ai audit verify --days 3` on the deployed instance: TAMPER DETECTED, break at sequence 109667,
in the epoch that is still being written to. Not a window artefact. A composite aggregation over
seven days of the audit index found 41 duplicated sequence values across 51 extra documents, with
one sequence claimed by four records. The duplicates share a `prev_hash`, which names the shape
exactly: two writers continued the chain from the same point.

```
109667  19:07:01Z  enriched_alert_context  prev=88b058b2a2ee
109667  19:07:04Z  host_dossier            prev=88b058b2a2ee
```

The chain head was held in memory and guarded by an `asyncio.Lock`. That lock is real and it
works. In a reproduction against a real Elasticsearch, twelve concurrent tasks in one process
wrote 180 records with no duplicate at all. But it covers one logger object in one process, and
there was never only one. The nightly quality alarm built a second `AuditLogger` while the
server's was alive a few objects away. The nightly evaluation is documented as a host cron entry,
which writes from a separate process entirely. And a write whose acknowledgement never arrived
left the head unknown, after which the recovery read fell into Elasticsearch's near-real-time
window and returned a head older than the record it was trying to find. Three routes to the same
fork. The same reproduction with three OS processes instead of one: 60 duplicated sequences, 120
extra documents, chain broken.

The sequence is no longer claimed in memory. Each record is created at a deterministic `_id` derived
from its sequence with `op_type=create`, so the grid arbitrates: the first writer to reach a
position gets it, and every other writer is refused with a version conflict, reads back the run of
ids around the refusal with a realtime multi-get, and claims the next free position. Allocation and
persistence become one atomic operation, which is what closes the window. It also settles the
unacknowledged write without guessing, since the next claim on that sequence either conflicts (it
landed) or succeeds (it did not). A refused claim backs off briefly before retrying, because the
writer that lost a race is a round trip behind the one that won it and would otherwise be lapped on
every attempt. Same three-process reproduction after the fix: no duplicates, chain verifies.

Two smaller repairs came out of the same path. A head re-read now only ever moves the head forward,
since a near-real-time search can legitimately answer with a sequence older than the one already
held. And the index-template install moved inside the chain lock: outside it, the first writer paid
for the install while the writers behind it went ahead, so the earliest-timestamped record carried a
higher sequence than records written after it. The verifier fetches timestamp-ascending and starts
a new epoch at every sequence zero, so it split one healthy chain in two and reported both halves
broken. Measured on a test grid: 180 records, zero duplicates, TAMPER.

**Nobody was ever going to notice.** The verification existed from v1 as a CLI command and an admin
diagnostic, and the only way to learn that the current epoch was broken was to press a button nobody
presses. A scheduled verification now runs the check on its own: daily, over a seven-day window, on
by default. Every other background job here defaults off because it spends money or changes state.
This one is a bounded read of one index. A break goes to three places: an audit record, in the
chain it is reporting on; the notification webhook, at critical severity; and a standing entry on
the in-app bell, which is the only one of the three that works on a stock install, because
notifications are off by default. It is deliberately not transition-gated the way the quality alarm
is. A standing break is a standing claim that the decision record cannot be trusted, and going
quiet about it would read as resolved. A verification that could not run is logged and never
alarmed: "we could not check" is not "we found tampering", and conflating them is how an operator
learns to ignore the alarm.

**"TAMPER DETECTED" was also one sentence for several different facts.** A position claimed twice by
two concurrent writers and a record whose content was edited after the fact both printed "a record
was edited, reordered, inserted, or deleted" and nothing else. Verification now classifies the
break as a duplicated position, a missing position, a missing head, a relink or altered content,
and carries one plain sentence with it. For a duplicated position it reports whether every copy
still matches its own hash, which is exactly the test that separates a concurrency fork from an
alteration: two writers each write a record that is internally sound, and an edit does not. The
type and its sentence appear under the CLI verdict, in the admin verify-chain response, and in the
alarm.

The break already on the deployed instance is not repaired by any of this and is not repaired
silently by anything else. See `docs/AUDIT-CHAIN.md` for what it is, how to tell it from a
real alteration, and the three options for what to do about it.

#### Known gaps, stated plainly

- **The nightly quality evaluation has never contained a true positive.** It samples the live
  alert queue and plants no ground truth, so it measures the grader's opinion of benign traffic.
  If the analyst model began calling real intrusions benign, agreement would go up. The alarm now
  says this outright when a batch holds no positive verdict; planting one per batch is the fix.
- **The backtest still reads soc-ai's own acknowledgements as the analyst's false-positive
  labels.** The escalate half is fixed by ledger; the acknowledge half has no ledger yet.
- **About twenty Elasticsearch reads still inherit the partial-read opt-out** and make an
  absence or coverage claim on a short read. The health surfaces are fixed; each of the rest needs
  its own answer to what a partial read should mean there.

## [1.4.0] - 2026-09-04

The trust release. Four arcs, one subject: whether soc-ai's judgement can be checked rather than
taken on faith. After the 1.3.2 security audit closed the ways soc-ai could be abused, this makes its
judgement measurable, and closes the deterministic half of that audit's most serious finding.

### The hunt journey became measurable

- **soc-ai can now measure whether it actually finds the attacks it should.** The evaluation harness
  has always been able to plant synthetic attacks and check the verdict on a single alert. It could
  never check the thing soc-ai is really for: taking a plain-English hunt across the network,
  surfacing a finding, promoting it to a full investigation, and reaching a verdict. That whole
  journey can now be scored, and when it falls short it says **which step broke** — the hunt found
  nothing, the finding cited no usable evidence, or the investigation reached the wrong verdict —
  rather than just failing.
- **Synthetic runs are unmistakable.** Anything produced from planted evaluation data is marked as
  such in the database and carries a "Synthetic — evaluation data" badge everywhere it appears: hunt
  and investigation lists and detail pages, notifications, the command palette, the dashboard. A
  planted attack can never be read as something that really happened on your network. Evaluation runs
  are also kept out of a host's real history entirely, so they cannot alter what soc-ai says a machine
  has been up to.
- **The evaluation refuses to run if a planted document ever reached a real index**, rather than
  quietly measuring against contaminated data — and it now refuses just as firmly when it cannot read
  the grid completely enough to be sure, instead of reporting a clean result it did not earn.
- **The actions soc-ai recommends are now scored.** Every scenario has always declared which action a
  correct triage should suggest; that expectation had never actually been checked.

### Verdicts must rest on evidence the run retrieved

- **A verdict must now rest on evidence soc-ai actually retrieved.** Previously the checks confirmed
  that evidence had been *gathered*, never that it *supported* the conclusion — so a single successful
  lookup was enough to let a confidently-wrong true positive stand, including one steered by text
  planted in the network traffic being analysed. A true positive whose decisive indicator appears in
  nothing the run actually retrieved is now held back for review instead of escalated, and its
  recommended actions are withdrawn. Where the evidence is partly there, confidence is reduced rather
  than the verdict discarded — a sound judgement is never thrown away over formatting.

  This closes the fabricated-indicator case. It does not settle every case: an attacker who plants a
  real value in their own traffic still passes it, and the broader question of whether a conclusion
  genuinely follows from its evidence remains open work.

### The detection quality pass

Work on the backlog the trust release produced, before the version was cut. Most of what follows is
repair to soc-ai's ability to *judge itself*: the pass found seven separate places where a scenario
rendered perfectly and measured nothing, and four of those were introduced by earlier fixes to the
evaluation itself.

- **An attack can no longer be dismissed as benign without looking.** Two scenarios — a thousand-file
  share sweep followed by a 3.2 GB archive, and a remote WMI execution followed two seconds later by
  a PowerShell download — were both closed as routine internal traffic with **zero tool calls**. The
  guards covered attack signatures and malware rule names, but not the deliberately-informational
  analytics rules that behavioural detections actually use. soc-ai already refused to *escalate*
  without looking; it now refuses to *dismiss* without looking, which matters more, because a missed
  intrusion is quieter than a false alarm.
- **The cloud second opinion was reasoning with no evidence in front of it.** Its transcript was
  assembled from text message parts only — and every tool returns structured data, so **every tool
  result was silently dropped**. It once overrode a fully-cited local verdict while complaining that
  "no file hash, signature, or service name is actually present in the evidence." That was literally
  true of the payload it had been handed. Its scepticism was rational; it was being starved. This
  affected every escalation in production.
- **soc-ai can tell "nothing happened" from "nothing was watching."** On a host outside an endpoint
  rollout it would probe for process telemetry, get nothing back, retry across field shapes and wider
  windows, and burn its entire budget — then report a hedged verdict that read as uncertainty about
  the attack rather than a gap in coverage. It now states the gap plainly and spends the budget
  elsewhere. Runs that exhausted their budget fell from six in twenty-six to one.
- **Correct verdicts were being recorded as misses.** Citations naming genuinely retrieved evidence
  could not be resolved when the evidence sat under an IP address key, because the resolver split
  paths on dots and an address contains dots. Coverage collapsed, a confidence penalty fired, and
  sound detections were scored as false negatives.
- **The physical index name is no longer queryable.** It served no purpose in any query soc-ai makes,
  and it let a search select documents by storage location rather than content. Operators pasting an
  index filter copied from Security Onion will now get a clear error pointing at `event.dataset`.

  Alongside these, the scenario catalogue nearly doubled (13 → 25), so no single case swings the
  measurement by more than six percent.

### The Oracle checks its own claims, behind a boundary that is complete by construction

Until now the cloud second opinion adjudicated from a sanitized case payload and nothing else — a
review formed entirely from what the local run had happened to write down. It can now run the same
read-only tools the investigator has, with its arguments desanitized before execution and its results
re-sanitized on the way back. Off by default (`oracle_tools_enabled`).

- **A class-changing Oracle verdict now requires the Oracle to have looked.** At least one successful
  tool call in its own loop, or the disagreement is recorded on the adjudication event and the local
  verdict stands. A zero-tool *agreement* still lands, because it adds confidence rather than flipping
  anything.
- **Egress flipped from block-known-bad to allow-known-safe, and this is the load-bearing change.**
  Building the tool loop proved the wire gate was a blocklist. A bare internal name like `filesrv` or
  `PDC01` has no regex shape, so the residue sweep could only catch it through values the sanitizer's
  harvest recognised, and the harvest is keyed on field paths — an open set. Five commits each closed
  one missed category (generic-key envelopes, single-label names on domain fields, non-ECS Windows
  event leaves), which is the argument that a sixth was always possible. Now any scalar from a field
  the harvest does not classify is masked before the model can see it, on the initial payload and on
  every tool result. The cost is utility, not privacy: an unclassified value arrives opaque rather
  than as a stable token, so the Oracle cannot correlate it across fields.

### A measurement that knows its own noise floor

- **Each scenario can run N times** (`--repeats`), reporting per-scenario stability, macro-averaged
  recall, and a scenario-bootstrap confidence interval. This exists because a test-retest on code that
  provably could not affect the outcome moved strict recall by 0.235 and flipped 6 of 25 scenarios
  between pass and fail. A single batch cannot distinguish a fix from a coin flip, and it no longer
  claims to.
- Adjudication and the eval judge moved to `claude-opus-5`.

### Fixed in this release

- **A network sensor's hostname is no longer attributed to the hosts it watches.** Found on a live
  attack range: two agentless targets were each reported as the router that observed them, because a
  Zeek or Suricata document's top-level `host.name` names the box that *shipped* it. Any host with no
  agent of its own was liable to inherit its sensor's identity — including in the stored host dossier,
  where the wrong name would persist. Host identity from a document is now accepted only when the
  document is about that host.


## [1.3.2] - 2026-08-26

An adversarial security audit of the whole product, and the fixes it earned. Four attacker positions
were tested — someone who controls the telemetry soc-ai ingests, a logged-in analyst gone rogue, a
stranger on the network, and anything that could carry your data out of the building. Every finding
below came with a working reproduction before it was fixed.

### Fixed

- **A hunt that runs out of budget no longer sends your objective to the model unredacted.** When a
  hunt exhausted its request budget, tool budget, or timeout, the partial-report step wrote its summary
  from the raw objective — internal IPs and hostnames included — even with redaction on. Every other
  step on that path was redacting correctly, which is what made it hard to see.
- **A detection drafted from an attacker's own traffic can no longer quietly exclude them.** Field
  values from telemetry were spliced into the drafting prompt as trusted ground truth, so text planted
  in a payload could steer the rule into skipping the attacker's address — and the checks still passed
  it, because the "would have fired" count measured a different query than the rule you exported. The
  telemetry is now fenced off and treated as data, the two are cross-checked, and the console shows you
  the query the count came from.
- **A citation now has to name evidence that was actually retrieved.** Citations were confirmed by
  looking for the reference anywhere in the gathered text, so a string planted in a DNS lookup could
  pass as a document that was never fetched. Verdicts and hunt findings now resolve citations against
  the evidence itself — document IDs, sensor-computed hashes and fingerprints, and detector-assigned
  labels — while anything an attacker composes freely cannot stand in as a source.
- **Redaction now covers every place that talks to a model.** Three paths sanitized without running the
  fail-closed check, which mattered because that check catches bare Windows hostnames and
  credential-style usernames that sanitizing alone does not. The optional runbook-embeddings tier sent
  queries and runbook text to the gateway with no redaction at all.
- **A bad password from one person no longer locks out everyone else.** Failed logins accumulated
  against the whole site and were never cleared by a successful one, so on a shared network connection
  a handful of typos could refuse valid credentials for fifteen minutes. `PROXY_TRUSTED_IPS`, which
  tells soc-ai how to identify individual clients behind a proxy, is now documented.
- **Group acknowledge and escalate now refuse what they cannot honour.** An unrecognized severity was
  silently dropped rather than rejected, which quietly widened an acknowledgement to every severity in
  the group. Unrecognized filter values are now refused outright.
- **A promoted hunt finding cannot be acknowledged or escalated in Security Onion by a side door**, and
  re-investigating one no longer produces a record that could.
- **Metrics are no longer readable by anonymous visitors on the public demo**, and resetting a user's
  password now requires being signed in.


## [1.3.1] - 2026-08-25

A critical dogfood of the 1.3 journey before it went public — a live walk of hunt → promote →
investigate → draft, plus correctness and performance passes. The fixes below all land before the
first public 1.3 release.

### Fixed

- **The Draft-detection button no longer times out before the rule arrives.** The request carried the
  20-second budget meant for database reads, but drafting a rule takes 16–44 seconds on the analyst
  model — so the button reliably failed while the server finished a good draft and threw it away. The
  client now waits long enough, and the server has its own 150-second budget that returns an honest
  "took too long" before the client gives up.
- **A detection can only be drafted from a confirmed true positive.** The two draft buttons had drifted
  apart: the hunt-console button would draft a rule from any finding — including one whose investigation
  concluded *false positive* — while the investigation screen required a confirmed true positive. Both
  surfaces and both API routes now enforce the same rule: investigate and confirm the finding first.
- **Drafted rules are grounded in the events that were actually seen.** The drafter used to receive only
  the finding's prose and a list of document IDs, never the events themselves, so it could invent field
  values the UI then called "grounded." It now reads the cited events and keys the rule on their observed
  values, and refuses to draft when nothing resolves on the grid.
- **"Rule structure valid" and the would-have-fired count now match what you export.** Editing the rule
  in the review box no longer leaves a green validity badge and a firing count describing the *original*
  draft — once you edit, the pane says the checks reflect the pre-edit rule until re-checked. The badge
  was also renamed so it no longer implies the rule is guaranteed to load in Security Onion, and Sigma
  field names are now checked against the same allow-list the query engine uses.
- **The would-have-fired dry run is anchored to when the activity happened**, not the last 30 days from
  now, so a rule drafted from older evidence no longer reports a misleading zero. Over-broad rules that
  match everything now surface as "not specific enough to dry-run" instead of a reassuring huge count.
- **Exported rules carry their origin.** The copied/downloaded `.yml` now names the hunt and finding it
  came from and marks soc-ai as the author, so a rule pasted into Security Onion can be traced back.
- **A drafting failure returns an honest error, not a raw 500** — a slow or unavailable analyst model
  now maps to a clear "model unavailable / timed out, retry" instead of an opaque server error.
- **`first_seen` no longer floods a hunt with false "novel" destinations** when the baseline window has
  no data (a young grid, short retention, or a coverage gap): it says novelty could not be determined
  instead of calling every established destination brand-new.
- **Beaconing analysis stops ranking a burst of identical timestamps as the strongest beacon** (a
  zero-interval burst is not a cadence), and internal destinations are now excluded in the query rather
  than after hauling them back and discarding them — so the external candidates the tool exists for are
  no longer crowded out.
- **Plainer, more discoverable copy across the journey**: the "citation gate stripped this finding"
  tooltip is gone; the investigation toolbar's "Export" is now "Export decision record" so it doesn't
  compete with the Sigma "Download .yml"; a completed hunt points the way to promote → investigate →
  draft; and when detection authoring is off, a confirmed finding shows a quiet "enable it in Config"
  link instead of nothing.

### Performance

- The polled hunt-detail endpoint and the triage prior-outcomes memory no longer deserialize whole
  investigation report blobs to read a handful of scalar fields; the detection dry run makes one grid
  round trip instead of two.

## [1.3.0] - 2026-08-25

The hunting release: three capabilities that compound. A confirmed hunt finding
becomes a first-class investigation; behavioral-analytics tools surface the
findings worth confirming; and a confirmed finding becomes a drafted detection
you review and export.

### Added

- **Promote a hunt finding into its own investigation.** A finding you want to
  pursue becomes a full investigation with the hunt as its provenance. It
  anchors on the finding's own cited telemetry — the exact event the hunt
  surfaced — so the verdict is grounded in what you were looking at rather than
  re-derived from scratch. Hunt-kind investigations never write back to Security
  Onion (no ack, escalate, or auto-close), and re-promoting the same finding
  returns the existing investigation instead of a duplicate.
- **Behavioral-analytics hunt tools.** Four tools the hunt agent can call, each
  bounded to a candidate set before the model sees it: beaconing by inter-arrival
  regularity, high-entropy DNS query names, a DCE-RPC operation histogram with
  dangerous/rare flags, and first-seen external destinations measured against a
  trailing baseline. Each cites the underlying events by ID, so a finding can be
  confirmed against real telemetry and carried into a promotion. A "DCE-RPC abuse
  / DC attacks" hunt template ships alongside them.
- **Draft a detection from a confirmed finding (export-only).** A confirmed hunt
  finding can be turned into a Sigma rule: soc-ai drafts it grounded in the
  finding's evidence, checks it against the Sigma schema, and runs a
  would-have-fired dry run over your grid so you see how many events it matches —
  with a few sample IDs — before you trust it. You review and edit the rule, then
  copy it or download a `.yml` to paste into Security Onion yourself; soc-ai never
  writes a detection to the grid. Off by default — enable `sigma_authoring_enabled`
  in the config console.

### Changed

- **A usability pass across the deployed app.** Notification badge counts, the
  Ask panel's chip-submit, middle-ellipsis truncation for long names, host results
  in the command palette, window-derived hunt stats, hosts defaulting to the
  active filter, GUID-hostname rejection, OS-family labels, and alert-event
  bucketing.

### Fixed

- **A chat turn can no longer hang after its answer exists.** The post-answer
  tail (grounding check, redaction, save) ran with no deadline of its own; a
  stalled save left the turn pending with the reply already written. The tail
  now has a 20-second bound and a timeout message that says what actually
  happened instead of blaming the question.
- **The grounding check stops reading security prose as hostnames.** Terms like
  "C2-style" and "Cloudflare-fronted" qualified as artifacts and burned both
  regrounding attempts on every reply that used them; a hyphenated token now
  counts only when backticked or shaped like a real machine name
  (all capitals and digits).
- **The audit chain stops crying tamper over its own restarts.** A chain-head
  recovery bug (fixed 2026-08-17) reset the hash chain to genesis on every
  process restart for eight weeks; prod's trail carries 134 of those
  legitimate boundaries, and verification used to report the whole thing
  broken at the second one. Verification is now epoch-aware — each restart
  checks as its own chain — and an all-clear spanning more than one epoch
  renders amber, never the green full-success line, because cross-epoch
  linkage is not provable. `soc-ai audit verify`, the verify-chain endpoint,
  and the Diagnostics control all now name which epoch a real break falls in,
  tally the blast radius ("1 of 134 epochs broken"), and say the thing an
  operator actually needs: whether every epoch after the newest break verified
  intact — suppressed under a capped scan, which cannot make claims about the
  chain's newest end in either direction.

## [1.2.9] - 2026-08-19

The front-door release: the path from `git clone` to a first verdict on your
own alert is now engineered with the same care as the verdicts themselves. The
installer asks how you'll reach a model and redacts the cloud route by
default, the doctor names each silent trap with its fix attached, Config opens
on eight decisions instead of 109, and an Operate hub gives the trust
instruments one page that says what each proves.

### Added

- **The installer asks how you'll reach a model — and the cloud route
  redacts by default.** `setup.sh` forks local (primary) vs. cloud API key;
  route 2 sets `ANALYST_CLOUD_REDACTION=true` and prints exactly what
  egresses before the first hunt runs; a junk route answer fails loudly
  instead of silently defaulting.
- **The quickstart leads with a working demo, not a wall of config.**
  `docs/quickstart.md` opens with a five-minute, no-SO, no-LLM local replay
  (`docker compose -f docker-compose.demo.yml up`, plus a hosted twin) before
  asking for a single Security Onion or LLM credential.
- **Day one turns the lights on instead of leaving them for an admin to
  find.** `setup.sh` now prompts for auto-triage (a 5-minute schedule, ≤25
  targets/sweep, high-severity+) and the 10-runbook starter pack — both
  default to yes — plus an optional MaxMind GeoLite2 key for GeoIP/ASN
  enrichment.
- **Setup doesn't stop at "the container is up."** A doctor preflight
  (`python -m soc_ai doctor`) runs automatically once the stack reports
  healthy, and the runbook starter pack installs itself through the admin API
  (`POST /api/v1/runbooks/starter-pack`) — a fresh box is triage-ready, not
  just running.
- **Doctor gained three checks, each with a fix attached to its failure.**
  The SO audit write grant (`_has_privileges`, no canary writes, graded per
  privilege), index-pattern coverage (catches the `.ds-*` narrowing trap and
  reports a partial match honestly rather than pass/fail), and layered
  DNS/TCP/TLS upstream reachability, with a hint scoped to whichever layer
  actually failed.
- **A local LLM stack is one file away.** Optional `docker-compose.llm.yml`
  runs a pinned Ollama + LiteLLM profile on the app network for the local
  route; `docs/LESSER_MODELS.md` gained a "Standing one up" walkthrough.
- **CI now catches doc drift that used to ship silently.** The README's
  version badge and the quickstart's internal links are checked against
  `pyproject.toml` and the doc tree on every run — a stale badge or a dead
  link fails the build instead of waiting for a reader to find it.
- **The 30-minute clone-to-verdict bar is now a release gate, not a claim.**
  `scripts/first-verdict-timer.sh` times `setup.sh --auto` plus the wait for
  a real completed verdict and reports pass/fail against the 1800-second bar;
  `setup.sh --env-only` plus a pytest harness cover the installer's config
  generation (both LLM routes, the day-1 prompts, junk-input handling), so
  the installer itself is under test.
- **The sidebar now reads like an analyst tool.** Navigation splits into
  Investigate (the analyst loop) and a collapsed-by-default Operate group;
  nothing moved routes, only shelves. Detection tuning stays one click from
  alert-group context, where noise nominations originate: a Tune rule link
  on each group row jumps straight to Config → Detection tuning.
- **Config opens on eight decisions, not 109.** Day-1 settings render up
  front; the rest folds behind per-section Advanced reveals. Settings search
  still finds everything and expands whatever it lands on. The day-1 set is
  snapshot-tested at ten or fewer.
- **An Operate hub presents the trust instruments.** One page names what
  each proves: model fitness, verdict quality, the audit chain, backtest
  replay, diagnostics, runbooks. No more scattered peer screens.
- **The Dashboard carries a persistent setup-health card.** Wave 1's doctor
  checks (minus the expensive fitness probe) feed a cached preflight API:
  green when clean, named failures with fixes for admins, honest counts for
  analysts. A Re-check button forces a fresh read past the cache; if the
  attempt itself fails, the card says so plainly instead of going quiet.
- **The audit chain is now verifiable from the console.** Config →
  Diagnostics (what the Operate hub's audit-chain card points to) runs a
  real chain walk on demand and reports one of four honest outcomes: intact,
  partially verified (capped short of the full chain), tampered at a named
  sequence number, or couldn't verify. A capped scan never gets the green
  check; only a full, clean one does.

## [1.2.8] - 2026-08-17

The degraded-grid release: what soc-ai says when Security Onion is down,
saturated, stalled, or answering with half its shards is now as engineered as
what it says when everything works. The rule the whole release enforces: a
false all-clear outranks any loud error — a blind sensor must never be
reported as a calm network. No breaking changes; seven migrations (0024–0030),
applied automatically on upgrade.

### Degraded-grid honesty

- **A partial read is no longer a complete read, anywhere.** Elasticsearch
  answers 200 having read only some shards; the client used to discard
  `_shards`/`timed_out`, so every surface reasoned from a partial view as if it
  were whole. Partial reads now raise, every route answers 503 with the shard
  story, and the diagnostics probe and topbar health pill detect the state
  instead of reporting green. Opt-out for exploratory reads:
  `es_fail_on_partial_results`.
- **An outage can no longer dismiss identifier suggestions.** The discovery
  scan's public-suffix retirement — the one irreversible write in the product —
  now requires that the sub-queries feeding that signal succeeded AND observed
  events; and it is gated per signal, so one persistently failing unrelated
  sub-query no longer suppresses retirement forever.
- **A sweep that could not read the backlog is not an empty backlog.**
  Auto-triage cycles that land zero because the grid refused are marked
  degraded, durably; a refused (429) sweep no longer records as
  "Last batch · 0 investigated"; a malformed query is answered as a bad query
  (400) instead of accusing the grid of an outage.
- **A backtest cannot mistake an outage for a bad model.** An unreadable
  window is reported as unreadable rather than "no dispositioned alerts";
  a run that loses the grid mid-flight no longer scores unread rows as model
  disagreement; and the failure note now survives onto consoles that have run
  a backtest before.
- **A hunt with no successful grid read cannot land as a clean sweep.**
  Includes closing the retry hole where a deduplicated retry of a failed query
  counted as a success, and the all-rejected case, which is labelled a query
  problem — not grid health.
- **The buttons an analyst clicks while the grid is sick answer instead of
  crashing.** Investigate, group ack/escalate, find-alert and bulk re-hunt
  return honest 503/400s (nothing acknowledged before a failure is reported),
  and bulk re-hunt stops burning one grid timeout per row against a dead grid.
- **The server produces the outage verdict, not the browser.** The routes that
  used to hang until the SPA gave up at 20 s (Test ES, auto-triage, backtest,
  model-fitness) answer within the console grid budget with a definitive
  diagnosis; an ES 429 reads as "overloaded — retryable", never as "check your
  query".
- **The audit chain cannot report intact from a half-read index.** Verification
  of a partial read is answered as *unverifiable* — never a pass, and never a
  tamper claim — and chain-head recovery at write time is guarded against the
  same state, so a stalled grid can no longer manufacture a future false
  tamper verdict.
- **The screens stop asserting numbers they never obtained.** Alerts renders
  em-dashes, not zeros, when its query failed; the Dashboard no longer prints
  "queue clear" under an unknown count; failed actions say so on screen; a
  scan that is running, or that came back blind, says which — for every role.

### Added

- **`GET /api/v1/dossiers/sweep-health`** — a non-privileged projection of
  sweep health (`running`, `degraded`, `last_run`, `error_count`; never the
  raw failure strings), so non-admin analysts see "the sweep came back blind"
  instead of "the sweep hasn't run yet" over a sweep that ran and died.
- **A degraded-grid dogfood harness.** The demo mock grid gains five
  runtime-switchable states (healthy, down, half-read, saturated, stalled) —
  strictly opt-in, off in the packaged demo — and a capture script walks every
  screen and action in each state.

### Fixed

- **The hosted demo's Config screen renders its read lock as policy, not as an
  outage.** The demo refuses admin-gated reads (a security fix: the public
  demo used to answer the user table and which secrets were set); that refusal
  now reads "Read-only demo" instead of an alarm-red failure card.
- **A Send button that did nothing.** The chat draft was restored twice on
  mount, so text typed before the second restore was silently replaced and the
  send dropped. Type, press Send, nothing — no request, no error. Fixed at the
  source.
- **Opening an investigation whose Oracle run redacted something answered
  500.** The redaction record is per-category counts; the detail page expected
  a sentence. Every investigation the egress guard had actually protected was
  unopenable; the counts are now phrased ("1 IP address and 2 hostnames
  redacted before the second opinion").

### Added

- **A Dashboard assistant that answers you instead of handing you off.** The
  "Ask soc-ai" box on the landing screen used to prefill the Hunt Console and
  navigate away, so "what datasets do I have?" became a multi-minute background
  job. It is now a chat: it answers in one turn using the investigation chat's
  read tools, at roughly the same latency. Each analyst gets one rolling thread
  that survives navigation and restarts; **Clear** discards it. When a question
  needs a sweep, the agent does not start one. It writes the hunt objective from
  what it just looked at, says what the sweep would settle, and puts a **Start
  hunt** control in front of you. It has no write tools and cannot change a
  verdict. New setting `general_chat_enabled` (Config → Models & Reasoning →
  Agent, hot, on by default) switches it off without a restart. That matters if
  a shared analyst model is already busy with the triage backlog: this is the
  one agent that sits on the screen everyone lands on. New endpoints
  `GET`/`POST`/`DELETE /api/v1/chat`, migration 0025,
  and the flag rides on `GET /api/v1/about` so a disabled deployment hides the
  box rather than failing the first question someone asks.
- **soc-ai knows what a host is.** Every internal address was only an address:
  "10.0.0.5 is probing SSH" read as unremarkable internal noise, where "the
  hypervisor running your SIEM and your backups is probing SSH" would have been
  escalated on sight. Same events, opposite urgency, and the whole difference is
  asset knowledge the product did not hold. A sweep now builds a durable record
  for each internal host out of telemetry already in Elasticsearch — hostname,
  OS, the services it answers on, a behavioral baseline, and an inferred role
  (hypervisor / domain controller / security appliance / server / workstation /
  network device / IoT) — and the agent reads it through `t_host_dossier` and a
  prompt block on every investigation, chat and hunt. Classification is
  rule-based and deterministic, never model-written: an ordered port-set table
  with peer-count and hour-spread preconditions, so one inbound SSH connection
  can no longer promote a laptop to "server". A dossier is context and never
  evidence — it is marked system-inferred in the prompt and cannot satisfy the
  evidence gate, because "this is probably a hypervisor" is a conclusion, and a
  conclusion must not unlock a confident verdict the way an observation does.
  What you declare and what the system infers are stored in separate columns
  and resolved at read time, so an override survives every later sweep
  structurally rather than by convention; the builder keeps observing an
  overridden host anyway, so three consecutive builds that disagree with your
  value earn one prompt, then at most one per 14 days, with "keep mine"
  snoozing on a backoff capped at 90 days. Thirteen hot settings under
  Config → Host dossier. **The schedule (`dossier_schedule_enabled`) is off by
  default** — a sweep is hundreds of hosts times several Elasticsearch round
  trips, so you choose when it runs; `POST /api/v1/dossiers/refresh` (admin,
  single-flight) runs one now, and `dossier_context_enabled` takes the dossier
  back out of prompts while leaving the data building. Reads are
  `GET /api/v1/dossiers`, `/dossiers/{ip}`, `/dossiers/conflicts` and
  `/dossiers/summary`; overrides are admin-gated and audited. Migration 0024.
  The record reaches you through the agent, the API, and the Hosts screen
  below.
- **The agent asks who was driving an internal host before it blames the
  host.** On 2026-08-05 soc-ai attributed SSH username-probing to an internal
  host and stopped there, while the events it had already pulled included a
  `zeek.ssh` record showing a different machine opening an SSH session to that
  host seconds earlier. The real actor was one pivot away and never got named.
  `t_host_summary` cannot answer this by construction: its peer list is
  a volume-ranked aggregation over 24 hours, so a two-second session is
  invisible beside thousands of routine events, and an aggregation carries no
  ordering — "immediately before" is not expressible in it. The new
  `t_origin_chain` lists remote-access sessions inbound to a host in the window
  before the activity, time-ordered, and names the closest preceding one as the
  likely driver. It matches SSH, RDP, WinRM and SMB by dataset or by well-known
  port, because a short session often lands as a bare `zeek.conn` with no
  protocol log at all. Both answers are load-bearing: a session found means the
  host is a waypoint and attribution belongs upstream, and no session found
  means it acted on its own, which is usually the more serious finding — so an
  empty result is reported as a result rather than a shrug. The tool alone would
  not have changed the outcome above (`t_host_summary` was available, and was
  called twice), so investigator doctrine now makes the pivot a precondition for
  attributing hostile behavior to an internal host.
- **A Hosts screen that says what a machine is and what it is doing right now.**
  The dossier had no screen: what the sweep concluded reached you only through
  the agent or the API, and `/entity/10.0.0.5` showed traffic with no idea whose
  traffic it was. `/app/hosts` lists every host the sweep knows, with a search
  box, role and lane filters, and a queue of the fields where the sweep
  disagrees with something you declared. `/app/hosts/<ip>` is the host itself:
  a banner naming the machine and its role, four counters (services, accounts
  seen authenticating, connection volume, alerts over seven days), a peer graph
  and a volume chart, then the twelve two-lane field cards. An internal address
  opened from anywhere in the console — an alert, the peer graph, a saved
  `/entity/` link — lands here. Identity and activity have different freshness
  rules and the page keeps them apart: identity comes from the last sweep and
  still renders with Security Onion down, activity is read off the grid on the
  request that draws it, over 24h or 7d. When the grid is unreachable the
  activity half says so and the rest of the page carries on, rather than
  reporting a quiet host. New endpoint `GET /api/v1/dossiers/{ip}/activity`
  (analyst; three aggregations, nothing cached). Declaring a value, accepting
  the sweep's, "keep mine" and Rebuild now stay admin-only.
- **The host list opens with four numbers about the whole network.** That list
  is one SQL page of a table capped at 5,000 hosts, so nothing on the screen
  said how large the network was, how much of it had a name, or whether the
  host-log agents were reaching it. Counting the fifty rows on screen would
  have described a page while reading as the network, which this project has
  shipped twice. `/app/hosts` now leads with four counts and one new endpoint
  behind them, `GET /api/v1/dossiers/summary` (analyst; three aggregate
  queries, nothing per-host): hosts held and how many have no clean build,
  hosts whose name the resolver will assert, hosts where an agent on the
  machine reports about itself, and disagreements waiting on a decision. Two of
  those are defined carefully. **Named** applies the resolver's own confidence
  floor and staleness window in SQL, so a stored name the resolver withholds is
  not counted and the number agrees with the Hostname column under it.
  **Reporting** counts the observation rather than the resolved value, so
  declaring a hostname yourself does not hide that the machine is shipping
  logs. The strip dates itself from the newest host build and says when
  automatic sweeps are off, because they are off by default and the counts are
  otherwise only as fresh as your last Rebuild. A summary that cannot be read
  shows dashes rather than zeroes; a refresh that fails over good numbers keeps
  them and marks them stale.
- **The sweep names the hosts only DNS can name.** Hostname was blank on most
  rows — 122 of 147 on the network this was built against — because the lanes
  that name a machine need it to announce itself: a DHCP request, an NTLM
  exchange, a log agent. A printer, an appliance or a VM that answers nothing
  does none of that. Those are the addresses an analyst has least context for. One aggregation per sweep now reads what the network's own DNS answers
  call each internal address and takes the name a majority of answers agree on.
  Contention is left unresolved on purpose: two names tied means no name, and a
  name spread across several addresses of one family is a service record rather
  than a machine, so a round-robin VIP claims none of its members. It sits at
  the `telemetry` rung, below anything the machine says about itself, so an
  agent's or a DHCP client's answer still wins the field — and the name shows
  its weight ("214 A/AAAA answers over the window") so you can judge it. A host
  DNS names also becomes a row in its own right, which is how the quiet machine
  finally gets a dossier. Mined names are proposed to the internal-identifier
  list as muted suggestions, so a name that would otherwise leave the box in the
  clear can be accepted into the redaction vocabulary.
- **The agent is told which machine an address is, on every surface that names
  one.** The dossier block reached the investigation pipeline and stopped there,
  and only for the alert's own source and destination — so a hunt objective
  about `10.0.0.5`, a chat question about it, and any other address in the same
  alert group all went to the model as bare numbers. The investigation block now
  covers every internal address in the group (bounded at eight), and the hunt
  planner, the hunt console's seed, the investigation chat and the Dashboard
  chat each carry the same identity lines for the addresses their own text
  names. Free-text surfaces only describe hosts the sweep already has a record
  of: a "no dossier for this address" line about an address the analyst or the
  model just typed would put that address into the corpus the grounding check
  reads, letting it vouch for itself. `dossier_context_enabled` still takes the
  whole thing back out of every prompt.

### Changed

- **"Estate" is now "network".** The word appeared on screens and in the
  dossier's own prose; the product says network. Nothing on the wire moved: no
  setting, route, JSON field or database column ever carried it. This is labels
  and documentation, and no configuration needs changing. If you alert on
  soc-ai's own logs, one thing did move: a failed census records `census pass: …`
  on the run row and logs `dossier: census aggregation failed`, where both used
  to say `estate`. An alert keyed on the old text stops matching and needs
  re-keying.

### Fixed

- **The Investigations list is a query now, not a page pretending to be one.**
  `GET /api/v1/investigations` fetched the newest 100 rows and the screen
  filtered them in the browser, so once one outcome saturated those 100 —
  on the live deployment, 98 completed false positives — every older failed
  run was unreachable under any filter: selecting Status=error searched the
  same 100 completed rows and found nothing, while 107 errored and 2
  interrupted runs sat in the table. Filtering, counting and paging now run
  in SQL (`rows` + `total` + `limit` + `offset`, the host-list shape): the
  time range, the Status multi-select and the Verdict multi-select (including
  the synthetic "Pipeline error") are WHERE clauses, the header figures come
  from server-side counts over the same filter set instead of a tally of the
  visible page, and the table pages at 50 rows with an exact "X–Y of N".
  Status filtering matches the status a row *renders* with, so a run that
  finished without a verdict is found under Error, where the table shows it.
  A retry's `isPrimary` is decided over its alert's whole run group — never
  over whatever matched the filter — and the screen shows a retry top-level
  whenever its primary is not on the page, which retires the pipeline-error
  and needs-more-info promotion special cases by generalizing them.
  The Dashboard's "N pipeline errors" KPI moves onto the same footing: it
  used to count fallbacks in the newest-100 sample, which read "0 pipeline
  errors" over a store holding 19 the moment the list started telling the
  truth. It now runs the exact query its deep link opens (the 30-day
  pipeline-error filter) and applies its documented exclusions — dismissed
  and superseded runs — over that full match set, so the tile counts the same
  query the list runs, minus the dismissed and superseded runs it deliberately
  excludes. Past the 500-row page the tile reads "500+" rather than quietly
  undercounting.
- **Auto-triage no longer ignores every detection that has no IP.** The
  scheduled sweep clustered alerts by `(rule, source.ip, destination.ip)` and
  dropped anything missing an endpoint, tallying it as a `no_ip` skip. Sigma
  process, file and endpoint rules carry no `source.*` or `destination.*` at
  all, so that whole detection class was seen and discarded on every five-minute
  sweep — forever. On the live deployment every investigation of such an alert
  had been started by a human; the scheduler had never once picked one up. A
  missing endpoint now degrades the cluster key to empty instead of dropping the
  event, which keeps the dedupe that clustering exists for (one investigation
  per rule per sweep, not one per event). The alert table also names the machine
  on these detections, falling back to the endpoint document's own
  `event_data.host.name` where Security Onion nests it, and shows the agent's
  address on a second line; the address is deliberately kept out of
  `source.ip`/`destination.ip`, which mean flow endpoints. And a blank endpoint
  in an alert row is no longer a live link to an entity page for an em-dash.
- **The dashboard's untriaged count leads somewhere that can hold it.**
  Clicking the Untriaged tile opened `/investigations?verdict=untriaged`, which
  was empty by construction: an alert group nobody has investigated has no
  investigation row, and cannot get one while it stays untriaged. The tile read
  "1" and the destination read "no investigations". It now opens the Alerts list
  — the same endpoint counting the same unit — carrying the dashboard's time
  range and un-hiding acked groups, so the destination holds exactly what the
  tile counted. The Investigations screen's "Untriaged" verdict filter is gone
  for the same reason; a run that ended without a verdict is still reachable
  through the Status filter's Error and Interrupted options.
- **The nightly quality alarm tests for a regression instead of firing inside
  its own noise.** `agreement_rate` is a handful of oracle grades, five by
  default, so as a rate it moves in 0.2 steps. Comparing it against a median of
  other such rates alarmed roughly one night in eleven at the deployment's own
  healthy agreement — near-certain to page spuriously within a month, which is
  what it did. The detector now pools the trailing month's grade counts into a
  single baseline and runs an exact binomial test against it. A night has to be
  both statistically unlikely (2% or less under that baseline) and worse by the
  operator's `quality_alarm_drop` before it fires, a budget of about one false
  alarm per fifty graded nights. Add-one smoothing keeps a flawless month from
  making the next single disagreement look impossible, so one flipped verdict
  still cannot page anyone on its own. That was the job of the sample-size floor
  this replaces, which bought the guarantee by pinning `quality_alarm_drop` to
  0.20 and silently ignoring any lower value an operator set. Migration 0026
  records the grades behind each rate (`n_yes`, `n_partial`, `n_no`,
  `n_classified`); rows written before it fall back to the old median rule
  rather than going quiet. The Quality card now shows the composition ("3 agree
  · 2 partial", since a partial critique costs the same as a flat disagreement)
  and, on an alarm, the path to the eval bundle holding the oracle critiques
  that settle it.
- **Nightly eval bundles survive a container recreate.** They were written to a
  path relative to the container's working directory, which is not a volume, so
  every `docker compose up -d` deleted every bundle — and with them the oracle
  critiques that are the only evidence for or against an alarm on the quality
  trend. On 2026-08-07 a recreate destroyed the artifacts for both of that day's
  alarms while they were being diagnosed. Bundles now land beside the data dir
  (`/var/lib/soc-ai/evals` in the packaged layout, `./evals` on a host install),
  and the run logs a warning and keeps going if that directory is not writable
  instead of failing the nightly. **Upgrading a Docker install adds a fifth
  named volume, `soc_ai_evals`**: `git pull && docker compose up -d --build`
  picks it up from the repo's compose file, but a hand-maintained compose file
  needs the mount added by hand. Bundles written before the upgrade are lost in
  that recreate. The upgrade note is in `docs/DOCKER.md` under "Updating".
- **The web UI no longer freezes when Elasticsearch goes down.** Backend routes
  that talk to the grid can hang for about ninety seconds against an
  unreachable Elasticsearch (client timeout times retries), and no frontend
  request had a timeout at all. Polls stacked until they exhausted the
  browser's six connections per origin, so widgets reading only the local
  database froze too, and screens you had not visited yet could not fetch their
  code. The degraded-mode banner that exists to explain exactly this was itself
  stuck behind the queue. Every request now carries a 20-second timeout, a poll
  will not start while its predecessor is still in flight, each health-probe
  leg is hard-bounded at five seconds (a timeout is the down verdict), and the
  health cache is single-flight, so N cold polls no longer launch N parallel
  hanging probes. The banner arrives in seconds instead of a minute and a half.
  The notification bell also carries a standing entry for each dependency that
  is currently down (Security Onion / Elasticsearch, the LLM gateway), read
  from the warm health cache — the notifications path never probes
  Elasticsearch itself, so it keeps working precisely when Elasticsearch is
  what is broken. A dismissal holds for the duration of that outage.
- **The agent is made to fix an ungrounded claim instead of publishing it with
  a caveat.** The narrative-grounding validator has always detected per-event
  facts an answer asserted that appear in no tool result, and has only ever
  appended a warning. On 2026-08-05 a chat answer asserted a successful
  authentication to overturn a correct true-positive verdict; the validator
  flagged that exact claim as ungrounded, and the answer shipped anyway —
  caveat attached, verdict flipped. Detecting a fabrication and then publishing
  it is not a guardrail. The finding now goes back to the agent as a correction
  naming the offending claims, with two permitted resolutions: call a tool that
  establishes the claim and cite it, or remove the claim. Hedging the claim is
  not a third option, because a softened fabrication is still a fabrication.
  `chat_regrounding_attempts` (Config → Agent, hot, default 1) bounds it; each
  attempt costs a full turn against `chat_turn_timeout_s`, and 0 restores the
  warn-only behavior. The caveat is still the terminal fallback for an agent
  that will not comply, so nothing got weaker.
- **A hunt query written as `field:(a OR b)` no longer matches nothing and
  then reports that as a finding.** The OQL grammar rejected the Lucene-style
  value group at the parenthesis, and the analyst model writes that shape
  constantly — 23 of 47 parse failures in one 4,000-event window on the live
  deployment. Each rejected query became zero coverage, and the hunt reported
  the absence with confidence: one live hunt concluded a term appeared nowhere
  on the grid on the strength of queries that could not have matched. Value
  groups now parse and expand to one term per value under a single `OR`. Bare
  terms (`... AND somename`) stay unsupported, since implicit full-text would be
  guessing at what was meant, but the parse error now states the contract it
  will accept — `field:value`, `AND`/`OR`/`NOT`, both parenthesis forms,
  `message:term*` for full text — because that error string is the agent's only
  channel for correcting itself.
- **A long chat turn no longer looks the same as a hung one.** A turn that
  called several tools showed a bare typing indicator until it finished, so a
  thorough answer and a wedged one were indistinguishable, and analysts stopped
  waiting on the good ones. The dock now names the current step under the dots
  in analyst language ("Querying events · 3 steps"), updated as each tool
  starts. It rides the poll that was already there: no new endpoint, no
  streaming connection, nothing extra to get through a reverse proxy.
- **A hunt objective longer than a paragraph is accepted.** The cap was 2,000
  characters, and a brief that names scope, exclusions and the behaviors to
  look for runs past that easily. It came back as a bare 422 with nothing the
  analyst could act on. The limit is now 12,000 characters across the console,
  schedules and templates, which all take the same analyst-written text. It is
  still bounded, because the objective is prepended to the agent's prompt and
  an unbounded paste would eat the context budget. The objective box is a
  textarea rather than a single-line input: four rows, scrolls and resizes,
  Shift+Enter for a newline (Enter still launches), a counter past 80% of the
  limit, and a client-side maximum mirroring the server's so the UI cannot
  compose a request the API will reject.
- **The dashboard's verdict tiles and severity bars are links.** Both were dead
  numbers. A verdict tile opens the Investigations list filtered to that
  verdict over 30 days — deliberately wider than the dashboard's own window,
  which closes the gap where a standing needs-more-info count had no age bound
  while the list it should have pointed at defaulted to 24 hours. A severity
  bar opens the Alerts list filtered to that severity (`/alerts?sev=`, a new
  URL parameter), since severity belongs to the alert group rather than to an
  investigation.
- **A superseded needs-more-info run is reachable under the needs-more-info
  filter.** The Investigations list groups runs by alert group and shows the
  newest as the visible row, so a run left at needs-more-info that a later run
  superseded disappeared from its own filter: the newer row did not match, and
  the older one was folded underneath it. That filter now promotes the matching
  run to the visible row, which the pipeline-error filter already did.
- **A chat reply that lands while you are on another screen is not lost.** The
  investigation chat took a one-shot snapshot of its thread when the screen
  mounted and only began polling once you sent a message, so a reply that
  completed while you were elsewhere existed only in the database — navigate
  away and back and it was gone, along with any sign that a turn was still
  running. The screen now syncs the thread on mount, restoring both a finished
  reply and the typing indicator for a turn still in flight.

## [1.2.7] - 2026-08-05

The lesser-model release: soc-ai now adapts to whatever analyst backend is
behind the gateway by configuration and measurement instead of code changes,
and failed pipeline runs explain themselves. No breaking changes; two
migrations (0022, 0023).

### Added

- **A model fitness battery.** The Config console's fitness check gains an
  on-demand second tier: "Run full battery" probes the selected analyst model
  under every structured-output configuration (tool, native, prompted,
  tool+required) through the real synthesizer contract, shows per-config
  usable rates and timings, and — when a configuration strictly beats the
  baseline — offers a deterministic, explained recommendation ("native: 4/4,
  7.0x faster than tool mode") that one click stages into the normal config
  Apply flow. Runs as a background task with live progress (minutes on a CPU
  tier); the last result persists per model with its age (migration 0022);
  every run lands a `model_battery` audit event. Never auto-applies.

- **`soc-ai model-probe`.** A contract probe for candidate analyst backends: it
  runs the real synthesizer agent N times against a canned scenario and tallies
  outcomes into failure classes (`schema_retry_exhausted`, `http_5xx`,
  `timeout`), reporting which backend actually served via the gateway's own
  attribution headers. `--min-ok` makes it CI-gateable. The first command to
  run before pointing prod at a new or lesser model.
- **Per-backend adaptation knobs.** `synthesizer_output_mode`
  (`tool`/`native`/`prompted`) selects how the no-tools synthesizers obtain the
  TriageReport — `native` uses server-side guided decoding (`response_format`
  json_schema), which removes both schema wobble and the tool-call parser from
  the path. `analyst_tool_choice_required` lifts the historical forced-`auto`
  workaround per backend. Both default to today's exact behavior.
- **Backend attribution on success.** Usage events now carry `served_backend`
  (api_base, deployment, attempted fallbacks) like error events already did, so
  verdict quality can be sliced by backend after a fallback window.
- **A lesser-model runbook.** `docs/LESSER_MODELS.md`: the recorded failure
  taxonomy, the knob for each failure shape, the timeout ladder, and the probe
  workflow.
- **Select-type settings in the Config console.** Fixed-choice settings render
  as dropdowns with server-supplied options and save-time membership
  validation; the two new knobs are registered in the Agent section, both
  hot-apply.
- **A daily fitness cache.** The quick fitness check is cached per model with
  a 24h TTL, so opening the Config page renders the stored grade instantly
  with its age; "Check fitness" forces a fresh measurement, and "Run all
  checks" runs fitness plus the full battery in one click.

### Fixed

- **Failed pipeline runs are diagnosable instead of silently terminal.** Every
  terminal failure path (timeout, cancel, crash) now persists an error event
  with a hint; the auto-triage per-target cap can no longer pre-empt the more
  informative whole-run backstop (and is floored against misconfiguration);
  gateway/backend failures are no longer misattributed to Elasticsearch in
  operator hints, and bare gateway 5xx responses now carry a hint at all; the
  round-2 loop synthesizer gets a real schema-retry budget; error and usage
  events record which backend actually served the call (`served_backend`), so
  an aliased or fallback-routed model can no longer misattribute a failure.
- **Citations the model actually writes now resolve.** The citation validator
  recognizes the reference shapes the analyst model emits, ending a class of
  spurious needs-more-info coercions.
- **The model-fitness check no longer cries wolf.** Its per-leg and total
  budgets were internally inconsistent and sized below a reasoning model's
  real latency, producing intermittent false "unfit" grades on a healthy
  model; budgets are now consistent (pinned by test) and a probe timeout
  reports the legs that completed plus where it stopped, instead of nothing.
- **The battery recommendation is honest about applied settings.** When the
  current knob values already match the recommendation, the panel says so
  instead of offering a no-op Apply.
- **Weak-model output-shape wobble no longer burns schema retries.** Verdict
  formatting variants ("False Positive", "false-positive") fold to canonical;
  a bare string citation wraps into a list; a bare recommended-action object
  wraps into a one-element list; null sentinels on those fields become empty.
  Packaging only — synonyms, prose, and unknown action tools still fail.

## [1.2.6] - 2026-08-01

An About page and a ground-up restructure of the Config page. No schema changes.

### Added

- **An About section.** Config → System → About shows the running version, the
  license, and links to the GitHub repo and releases; a quiet version line in
  the sidebar footer deep-links to it, and the command palette gains an "About
  soc-ai" entry. The running version was never visible in the UI before.
- **An opt-in update check.** `GET /api/v1/about` serves the build metadata, and
  `POST /api/v1/updates/check` (admin) compares the running version against the
  latest GitHub release. Off by default and faithful to the zero-egress posture:
  no outbound call of any kind until an admin enables `update_check_enabled`
  (under Privacy & Egress), manual-only with no polling, the version compared
  locally so nothing about the deployment is sent, and a clean inconclusive
  result — never a crash, never a leaked host — when GitHub is unreachable or
  returns something unparseable.
- **Settings search.** A filter box over every setting's label, key, and help
  text plus the section names and Danger Zone entries; a hit jumps to the owning
  section with the exact row flashed. The command palette gets the same corpus:
  typing a settings concept ("inherit", "egress") now lands on the setting
  instead of "No matches".

### Changed

- **The Config page is master-detail.** It was one ~36-screen scroll of all 31
  sections; the section nav now drives a pane that renders only the selected
  section (~2 screens). Every existing deep link still works, the last-visited
  section and collapse state persist per operator, and every section is
  reachable from the nav at laptop viewport heights.
- **The Apply bar names its changes.** Each staged edit is a chip (tooltip shows
  old → new); clicking a chip returns to the owning section with the row
  flashed, and each chip can be discarded individually — no more committing
  "Apply changes (3)" blind.
- **Internal identifiers are a real table.** The auto-detected identifier lists
  gained a per-kind filter, first-25 paging with "Show all", and bulk
  select-and-act (enable / disable / dismiss, confirm-gated) — replacing an
  unpaginated wall of hundreds of rows.

## [1.2.5] - 2026-08-01

A visual refresh of the alert workspace, a code-review remediation across the
1.2.x line, and a batch of dogfood fixes from the live deployment. No schema
changes.

### Added

- **Toast notifications.** Transient events (a triage finishing, a bulk action
  landing, a background poll failing) surface as dismissable toasts instead of
  inline banners that pushed the page around as they appeared. The Notifications
  page gained a "Clear all" that dismisses every entry at once.
- **Freshness indicators on live surfaces.** The Alerts, Notifications, and
  Entity screens show when their data last refreshed and raise a stale notice
  when a background poll stops landing, so a wedged poll is visible instead of
  passing for quiet.

### Changed

- **Alert workspace redesign.** Colors, spacing, and radii come from CSS
  custom-property design tokens rather than scattered literals. The filter bar
  and the bulk-action bar now share one row that morphs on selection instead of
  stacking a second bar and shifting the table below it. Activity indicators are
  consolidated and per-row feedback moved to toasts.
- **Consistent error and retry states.** A failed load shows an explicit retry
  control instead of an empty panel, and open modals hold focus and block
  background scroll while they are up.
- **Review remediation across the 1.2.x line.** A full code review produced 58
  findings; the fixes tightened request-auth scoping, the scheduler's
  storm-protection window, and reverse-proxy header parsing, among others,
  without changing a public contract.

### Fixed

- **DNS-SD / SRV service records no longer pollute the internal-domain
  inventory.** The internal-domain-suffix auto-detector ingested mDNS service
  types (`_dns-sd._udp.local`, `_printer._tcp.local`) and a doubled suffix as if
  each were a host's own domain. Underscore-prefixed service labels (RFC 6763 /
  RFC 2782) are now filtered before any suffix or bare host is recorded.
- **The alerts table stops shifting when a row is selected.** The morphing
  filter/bulk row is pinned to a fixed height, so selecting an alert no longer
  nudges the table below it.
- **The notification bell opens immediately.** Opening the bell used to hang for
  seconds while it fetched; it now renders from cached state and refreshes in the
  background. Further dogfood fixes landed for the config console, chart
  accessibility, and the command palette.

## [1.2.4] - 2026-07-24

A dogfood patch: four rough edges found during an analyst shift on the live
deployment. No schema changes.

### Fixed

- **Scheduled hunts no longer look active while they are paused.** A per-schedule
  "on" pill in the Hunt Console read as running even when the global
  scheduled-hunts switch was off, so nothing actually fired. The console now shows
  a banner that links to the setting and marks each row "on (paused)" while the
  global switch is off. `GET /api/v1/hunt-schedules` returns the master-switch
  state alongside the schedules.
- **The triage pipeline recovers from a transient grid blip.** A momentary
  Elasticsearch or Security Onion transport error during the prefetch step used to
  end the investigation in a manual-recovery error state. That step now retries
  with backoff on transient transport errors only; a genuine "alert not found" or
  a validation error still fails fast, without a fabricated verdict. Tunable via
  `prefetch_max_retries` and `prefetch_retry_base_delay_s`.
- **The nightly quality-regression alarm stops crying wolf on small samples.** At
  the default sample size of five, a single flipped verdict moved the agreement
  rate by exactly the alarm threshold, so one disagreement always paged. The alarm
  now scales its floor to the sample size and needs at least two flips to fire.

### Changed

- **The config console groups each external service with its own settings.**
  Turning an integration on now sits next to where you enter its key. The MISP URL
  is editable in the console beside the MISP key, the crawl4ai token moved from the
  Danger Zone to the ordinary API-keys panel, and help text that pointed at `.env`
  for settings the console already owns was corrected.

## [1.2.3] - 2026-07-23

A targeted fix: per-alert verdict inheritance now honors the configured inherit
window.

### Fixed

- **Per-alert verdict inheritance respects `webui_inherit_window_days`.** The
  alerts feed's rule-level inheritance fallback had no age bound, so an alert
  could display a verdict inherited from an investigation far older than the
  configured window — and never be re-triaged. The per-alert fallback is now
  bounded by the same window as the pair tier; the rule-group standing badge
  still reflects the rule's last disposition regardless of age.

## [1.2.2] - 2026-07-23

A security and correctness patch from a full code review of 1.2.1. Sixty-nine
findings were fixed across the agent, tools, API, oracle redaction, store, and
frontend, plus a decision-template fix that spares a high-volume class of benign
informational alerts from a redundant investigation loop. No new features and no
schema changes.

### Security

- **The evidence gate requires real evidence.** A data-free tool call (a
  zero-hit query, a clean-internal enrichment) no longer satisfies the hard
  evidence gate, and a verdict grounded only in a prefetched IOC hit must agree
  with that hit. This closes several ways a verdict could settle without a
  genuine investigation.
- **Auto-acknowledge is opt-in and bound to the investigation.** The unattended
  false-positive acknowledge path defaults off, honors the same attack-classtype
  guard as oracle escalation, and executes only against the alert the analyst
  approved — never a target chosen by model output.
- **Oracle redaction gaps closed.** The cloud-egress sanitizer now redacts
  Windows profile and UNC paths, single-label hostnames written with a trailing
  root dot, and defanged indicators in web-search queries, and it masks the full
  length of a multi-word secret. The eval path threads the operator's configured
  internal hosts and suffixes through its own sanitizer and residue gate, and
  never re-sends a rehydrated (desanitized) critique to the cloud.
- **SSRF hardening in the page-fetch tool.** The internal-range guard rejects
  carrier-grade-NAT (100.64.0.0/10) and every non-global range, and DNS
  resolution runs off the event loop so a slow or hostile resolver cannot stall
  the server.
- **Audit trail.** Windowed chain verification no longer false-positives "tamper
  detected" on a normal deployment, and the redactor masks the whole multi-word
  secret value.
- **Auth and session hygiene.** The CSRF origin allowlist no longer trusts the
  Security Onion grid origin; an admin password reset revokes previously minted
  API tokens; unauthenticated login bodies are size-capped; the CLI warns when a
  bearer token would ride over unverified TLS; and the bootstrap admin password
  is written to a `0600` file instead of the log.
- **Denial-of-service caps.** Hunt and investigation chat, alert-action batches,
  auto-triage batches, OQL group-by and count stages, and the always-on triage
  time windows are now bounded so a single caller — or the model — cannot
  overload the app or the Elasticsearch cluster.
- **Supply chain.** Container base images and the compose quick-start pin by
  digest or explicit tag, and the GitLab CI `uv` install is version-pinned.
- **Frontend.** The markdown renderer rejects protocol-relative link and image
  URLs.

### Fixed

- **Benign informational alerts skip the redundant investigation loop.** The
  benign decision templates now judge the external endpoint regardless of flow
  direction, so a server-side observation (a TLS certificate, JA3S, or banner)
  whose external counterparty is the connection *source* is recognized without a
  full tool-driven investigation.
- A batch of correctness fixes across advisory-action idempotency, group-ack
  semantics, chat-turn isolation, redaction case-folding and word boundaries,
  runbook full-text search, tool-result clamping, and frontend polling and error
  handling. The per-commit history has the full list.

## [1.2.1] - 2026-07-21

A quality patch: the two failure modes behind the dashboard's "pipeline
errors" KPI are now self-healing or fully diagnosable, hunts regained their
telemetry-first latitude, and the docs caught up with the code.

### Added

- **Public roadmap.** `docs/ROADMAP.md` tells the release story with a
  you-are-here graphic and an honest list of what ships dark behind
  default-off switches. Linked from the README and the docs site nav.
- **Hunting-flavored OQL examples.** Hunts (and hunt follow-up chat) get
  telemetry-first worked examples (dataset scoping, first-seen destinations,
  cadence measurement) in place of the alert-triage primer examples;
  investigator and alert-chat prompts are unchanged. The examples are also a
  docs page (`docs/OQL_HUNT_EXAMPLES.md`).

### Fixed

- **Schema-retry pipeline errors self-heal.** The most common pipeline error
  (the analyst model emitting a nested report field as a JSON-encoded string,
  burning every retry identically) is now tolerated at the schema layer:
  stringified containers are decoded in place, and strings that aren't valid
  JSON still fail loudly. Retry exhaustion, when it does happen, records each
  attempt's validation cause on the error event and the report, so the KPI
  drilldown says exactly what went wrong.
- **Budget-cut investigations land real verdicts.** When the tool budget or
  wall clock cuts an investigation short with no settled round-1 verdict, the
  gathered evidence is replayed through a partial synthesizer (the same
  pattern hunts use) instead of discarding it for a generic fallback.
- **Hunt corroboration gate credits telemetry found via OQL.** The gate now
  partitions OQL results per document: a Zeek record found through the broad
  lens corroborates a high-severity finding, while alert documents still
  cannot corroborate the claim they raised. Generic hunt sweeps no longer
  re-disposition alerts; triage owns the alert stream.

### Docs

- Accuracy pass across the whole set: retired every shipped-feature-described-
  as-future claim (runbook retrieval, API auth, external TI, tuning
  suggestions, the web console itself), caught the docs changelog up from
  1.0.6 to current, fixed stale version strings, and rewrote the dev roadmap
  as a reality ledger.

## [1.2.0] - 2026-07-16

A dogfood-driven release: a full analyst shift on the live deployment produced
fourteen findings, and this release fixes all of them plus the follow-ups.

### Added

- **Pipeline errors are now clickable and dismissible.** The Dashboard's
  "N pipeline errors" note deep-links to the pre-filtered Investigations list;
  each fallback run's detail page has a **Dismiss** button beside Re-run
  (`POST /investigations/{id}/dismiss-error`, new `error_dismissed_at` column,
  migration 0021). A fallback run superseded by a successful re-run no longer
  counts — re-running *is* the fix. The pipeline-error filter also surfaces
  superseded (non-primary) runs instead of hiding them under their primary.
- **Deep re-run.** Re-running a "heuristic · no tools" verdict used to repeat
  the fast path. `POST /hunt` gained a per-run `deep` flag that forces the
  full tool-driven loop, and the drawer offers **Deep re-run** whenever the
  completed run made zero tool calls.
- **⌘K entity search.** The palette now searches investigations (rule name,
  src/dst IP, id → permalink) and alert groups in addition to screens and
  actions — typing a rule fragment or an IP finds the thing you're looking at.
- **Completion notifications.** The bell lists last-24h completed
  investigations (verdict + tone) and finished hunts (finding count) as
  durable, dismissible items with permalinks — the badge can no longer
  advertise something the panel can't show, and a 17-minute hunt now tells
  you when it lands.
- **Detection-tuning suggestions are surfaced.** A Dashboard panel shows the
  count of pending mute recommendations (`GET /detection-tuning/summary`) and
  links to Config → Detection tuning; a verdict that cites the rule-tuning
  tool gets a direct "review the suggestion" link. Previously the
  recommendations sat unseen while auto-investigate kept spending runs on
  rules already known to be benign noise.
- **Pending acks explain themselves.** When auto-ack was armed but held back
  (high/critical severity or exploit-class guard, or below the confidence
  threshold) the pending action says why (`auto_ack_skipped` event).
- **Scheduled-maintenance panel.** `GET /maintenance` + Config → System →
  Scheduled maintenance show the observed facts of the host cron jobs: backup
  archives in the data volume (name / size / time) and blocklist-feed
  freshness — with an honest "cron has not run" cold state.
- **Verdict quality is schedulable from the UI.** The nightly micro-eval core
  was extracted from the CLI (`soc_ai/eval/nightly.py`) and is now runnable
  three ways sharing one single-flight slot: the existing `soc-ai
  eval-nightly` CLI (unchanged flags/exit codes), a **Run now** button on the
  Dashboard's Verdict-quality card (`POST /quality/eval/run` + status
  polling), and an in-app scheduler (`eval_nightly_enabled` +
  `eval_nightly_hour_utc`, Config → Quality) that runs once per UTC day and
  defers to a snapshot that already landed.

### Fixed

- **The recommended-action ACK is group-scoped.** Executing "Acknowledge
  alert" acked one event while the settled bar acked the whole group — the
  queue never shrank after "Executed ✓". It now acknowledges every unacked
  event of the detection (same contract as `/alerts/ack-group`), reports the
  count, and the Alerts list hides the group optimistically while the ES
  aggregation catches up (re-surfacing on newer events).
- **The Oracle is never consulted on a pipeline-fallback run.** A mechanical
  failure placeholder carries `needs_more_info`, which tripped the escalation
  gate and burned heavy-model tokens on "Oracle did not return a verdict".
- **Chat's unverified caveat is scoped when tools ran.** The blanket "not
  backed by a tool result" no longer contradicts a visible tool-call footer;
  it names the specific ungrounded artifacts instead. Zero-tool turns keep
  the blanket wording.
- **The settled-action bar is suppressed on fallback runs** — no more
  "VERDICT SETTLED — TAKE ACTION" directly under "this run failed before
  reaching a verdict".
- **Markdown renders where markdown is shown.** Model-reasoning traces render
  through the Markdown component; runbooks open in rendered preview (Write
  one click away); runbook list excerpts strip markdown syntax.
- **Filtered-empty investigation lists say so** instead of rendering a blank
  table when every match was tucked under a filtered-out primary.
- Executed-action attribution shows the real username (was hardcoded
  "analyst"); backtest results show when they ran; console-started hunts read
  "kind: manual"; auto-triage skip counts explain themselves ("74 verdict
  inherited · 9 already triaged"); Notifications/Backtest/Runbooks got their
  missing breadcrumbs; icon-only chrome buttons got aria-labels.

## [1.1.1] - 2026-07-11

### Added

- **Re-hunt and multi-select on the Hunts page.** A hunt can now be re-run
  directly: a "Re-hunt" button on the hunt detail (prominent on failed /
  interrupted hunts, a quiet secondary action on completed ones) and a per-row
  re-hunt icon on the hunts list. Re-hunt is a **clean re-run of the objective as
  a fresh hunt** — it does NOT seed the prior hunt's narrative (that would poison
  a re-run of a broken hunt); because the objective hash matches, the fresh run
  automatically gets the "vs last run" diff. The hunts list also gained
  Investigations-style **multi-select** (a checkbox column + header select-all)
  with bulk **Re-hunt selected** and **Delete selected** actions and an
  expandable "Started N · M skipped" result panel. Bulk re-hunt is **throttled**
  — it starts only the first few hunts and returns the rest as `queued` — so a
  large selection can't launch many concurrent hunts at the single model route.
  New endpoints `POST /hunts/rehunt` and `POST /hunts/bulk-delete`.
- **Host summaries now infer OS from telemetry-domain evidence** (Apple / Windows
  / Linux / Android) when no User-Agent is available, so an OS-specific compromise
  claim can be checked against what the host actually is. `t_host_summary` gained
  an additive, evidence-bearing `os_hint` (`{os, confidence, signals, basis}`)
  derived from the vendor telemetry the host queried / SNI'd — the DNS/TLS traffic
  a modern TLS-only device leaves even with an empty User-Agent. A User-Agent guess
  stays primary and the hint corroborates it (or notes a conflict); the hint only
  becomes `device_os_guess` when there is no UA. "Linux" is only ever inferred from
  positive distro telemetry, never from the absence of other families — so a "Linux
  backdoor" alert on a MacBook is now contradicted by the host's own Apple traffic.

### Fixed

- **Hunts no longer assert compromise from alert titles alone.** A high/critical
  threat finding now requires corroborating evidence beyond the detector alert
  that raised it (a decoded payload, a measured beacon cadence, a blocklist/MISP
  or enrichment hit, host prevalence, or a host artifact) or its severity is
  capped — citing the Suricata alert that IS the claim no longer satisfies the
  gate. The hunt prompts now require reading the signature and confirming the
  host's OS before claiming an OS-specific implant (Apple/icloud telemetry means
  macOS/iOS, not a "Linux backdoor"), and treat a solicited ICMP echo reply that
  merely matches a heartbeat signature as an uncorroborated false positive.
  Budget/timeout-truncated hunts are now marked low-confidence (their overall
  confidence is clamped and their threat findings capped), and the exploration
  model's own reasoning — where it had already debunked the false positive — is
  fed into the partial-report write-up so a loud alert title no longer overrides
  it.
- **Hunts that hit their exploration budget now produce the partial report
  instead of erroring.** Exhausting the tool-call budget always left the
  transcript ending in unexecuted tool calls, which the partial-report
  synthesizer refused to replay — every budget-capped hunt errored and its
  gathered evidence was discarded. The transcript tail is now repaired (each
  unexecuted call closed out as "not executed — hunt budget exhausted") before
  synthesis. The default hunt budget was also raised from 60 to 90 tool calls
  to match current model behavior — the 2026-07-08 inference-engine change
  roughly doubled per-hunt tool appetite, making the old cap a wall every
  hunt hit.
- **Bulk investigation re-hunt is now throttled like the hunts side.** Selecting
  many investigations to re-hunt started every one at once against the single
  model route; it now starts only the first few and returns the rest as `queued`,
  the same concurrency cap the hunts page already had (a real incident showed
  simultaneous runs all hitting the wall-clock and producing garbage). The cap is
  checked before the per-row alert-name lookup, so it also bounds those queries.
- **Interactive investigations now honour the whole-run wall-clock timeout.** The
  `investigation_run_timeout_s` backstop was only enforced on background hunts; a
  slow-but-progressing interactive "Investigate" run could exceed it because only
  the per-turn timeout applied. The whole-run cap now lives in the shared recorded
  runner, covering the interactive SSE path and the background path in one place.
- **`soc-ai <command>` works inside the Docker container.** The image builds with
  `uv sync --no-install-project`, which never generated the `soc-ai` console entry
  point, so documented commands like `docker exec soc-ai soc-ai backup` and
  `soc-ai blocklists refresh` failed with "executable not found". A small wrapper
  now ships on the image PATH so the CLI (backup/restore/blocklists/audit/doctor)
  works in-container, matching the from-source install.

### Changed

- **Container logs are now size-capped** (`json-file`, 5 × 50 MB) so an always-on
  triage loop plus the healthcheck can't grow the log unbounded and fill the disk.
- **Prebuilt (`--prebuilt`) installs pin the image tag.** `setup.sh` resolves the
  release version and writes `SOC_AI_IMAGE_TAG` into `.env` instead of tracking the
  mutable `:latest`, so an upgrade is a deliberate re-pin, not a surprise pull.
- **Guided install collects the abuse.ch key and offers blocklist scheduling.**
  `setup.sh` now prompts for `ABUSE_CH_AUTH_KEY` (blank to skip) so URLhaus / Feodo
  / ThreatFox actually seed, and a cron example (`scripts/cron.d/`) refreshes
  blocklists on the Docker deployment (previously only the host-venv systemd timer
  did). `docs/DOCKER.md` gained a backup-scheduling recipe and a "back up before
  upgrading" step.
- **`.env.example` no longer weakens the secure audit default** (`AUDIT_REDACT`
  ships commented so installs inherit the code's redact-on default) and documents
  the timeout/retry knobs for discoverability.
- Frontend build stage moved to Node 22 (Node 20 is end-of-life); `vitest` bumped
  to 3.2.7 for a dev-only advisory (GHSA-5xrq-8626-4rwp).

### Security

- **The audit hash chain can now be verified.** The tamper-evident chain already
  existed, but nothing let an operator check it — the whole point of the property.
  Added `soc-ai audit verify` (CLI) and an admin-gated
  `GET /api/v1/config/audit/verify-chain`; both page the audit index and report
  whether the chain is intact or where it broke.
- **Agent-rendered markdown pins a link allow-list in code.** The shared renderer
  for all agent output now applies an explicit URL transform (http/https/mailto +
  relative only) rather than relying on react-markdown's library default, closing
  a latent stored-XSS vector should that default ever change. Agent output is
  derived from attacker-influenced data.
- **OQL pipe-splitting tracks single- and double-quoted strings**, so a `|` inside
  a single-quoted value can no longer smuggle a spurious pipe-stage break through
  the read-only query boundary.
- **Startup warns loudly when `API_AUTH_REQUIRED=false`** — with auth off the admin
  gate is a no-op (secret edit, user/token creation are open); the warning is
  escalated when the bind is non-loopback.
- **Supply-chain hardening for CI.** Third-party GitHub Actions are pinned to commit
  SHAs (the tj-actions compromise class), workflows run with least-privilege
  `permissions`, and the public-mirror leak scan now hard-fails instead of warning.

## [1.1.0] - 2026-07-10

The measurement release. 1.0.8 built the honesty machinery; 1.1.0 makes it
continuously measured (nightly quality trend with a regression alarm),
inspectable down to the span (highlighted redaction previews), and fed by your
own institution's knowledge (a real runbooks workspace, history-distilled
drafts, chat-transcript memory). Plus the ops floor a self-hosted tool owes
you: one-command diagnosis, WAL-safe backups, published container images, and
an install hardened by literally role-playing an impatient analyst on a bare
box.

### Added

- **Runbook drafts distilled from your own history.** The Runbooks page lists
  rules with three or more completed investigations and no covering runbook;
  one click turns the observed verdicts, rationales, and analyst chat into an
  org-specific DRAFT runbook. Drafts are excluded from every agent retrieval
  tier until you approve them, the distillation call honors the analyst
  egress redaction end to end, and every promotion is audited.
- **`soc-ai backup` / `soc-ai restore`.** WAL-safe snapshots via SQLite's
  backup API — safe while the app runs — with a manifest, the signing key and
  sensor trust anchors included, and re-downloadable caches excluded unless
  `--full`. Restore refuses to clobber an existing store or a running app
  without an explicit `--yes`, and refuses archives from a newer soc-ai
  outright. Copy-paste docker command blocks in docs/DOCKER.md.
- **Continuous quality measurement (`soc-ai eval-nightly` + the Verdict
  quality card).** A nightly micro-eval investigates a few real alerts through
  the normal pipeline and trends the results locally (new `quality_snapshots`
  table, pruned to 90 rows), so a silent verdict regression — e.g. after an
  inference-engine swap — bends a sparkline on the dashboard instead of going
  unnoticed. Two honest modes, never blended: **oracle-graded** (agreement
  rate; one cloud call per alert, the default only when `oracle_enabled`) and
  **zero-egress local** (fallback/error rates, verdict distribution, latency
  p50 — no oracle at all; the card labels which mode measured each point). A
  regression against the trend's own trailing same-mode median (agreement drop
  > `quality_alarm_drop`, error rate > 30%, or a fallback-rate jump) fires a
  `quality_regression` audit event plus the opt-in notification webhook, and
  red-flags the card. Scheduling stays on the host (cron → `docker exec`, see
  docs/DOCKER.md); new admin-editable settings `quality_nightly_n` and
  `quality_alarm_drop` live in the config console's Quality section, with
  `GET /api/v1/quality/trend` as the admin read-model.
- **A first-class Runbooks page** (`/app/runbooks`, in the sidebar): search,
  markdown editor with preview, tags and linked rules, multi-file `.md` import
  with lenient front-matter parsing, and embed-status chips when the semantic
  tier is on. Ships with a **starter pack of ten vendor-neutral SOC runbooks**
  (`runbooks/starter-pack/`) loadable in one click — idempotent, never
  overwrites your own. The old Config section is now a compact signpost.
- **Chat-transcript memory (context, never evidence).** When investigation
  memory is on, synthesis also recalls relevant excerpts from past analyst↔AI
  chats (investigation and hunt threads) via a new local full-text index.
  Excerpts are hard-framed as context only — user statements are labeled as
  unverified operator opinion on every line, transcript-grounded citations are
  rejected by the evidence gate, and excerpts ride the full egress-redaction
  path. New hot setting `memory_include_chat` (effective only with
  `memory_enabled`).
- **`soc-ai doctor`** — one command that checks the whole dependency surface
  in ~15 seconds: config, database + migration head, FTS5 availability,
  Security Onion and Elasticsearch auth vs reachability, gateway + configured
  models, the model-fitness probe, egress posture, and blocklist freshness —
  each with a concrete fix hint. `--json` for automation; the bug-report
  template asks for its output.
- **Published container image on GHCR.** Every `v*` tag now builds the
  Dockerfile (linux/amd64 + linux/arm64) and pushes
  `ghcr.io/nuk3s/soc-ai:{version}` + `:latest`, gated on the full CI suite
  passing first (`.github/workflows/release.yml`). `./setup.sh --prebuilt`
  (or `docker compose pull soc-ai && docker compose up -d`) runs the published
  image with no local build; `SOC_AI_IMAGE_TAG` pins a version. Plain
  `docker compose up`/`up --build` still builds from source, unchanged — note
  the compose image name is now `ghcr.io/nuk3s/soc-ai` (was `soc-ai:latest`),
  so the next `up` on an existing install rebuilds once under the new name.
- **Contributor surface.** A root `CONTRIBUTING.md` (dev setup, the exact CI
  gates, the browser-smoke how-to, and privacy-first scope guidance citing
  the safety model), structured GitHub issue forms (the bug form asks for
  `soc-ai doctor --json` output), and a PR checklist mirroring the CI gates.
- **Runbook retrieval upgraded to full-text search, with an optional semantic
  tier.** Runbook lookup (both the agent tool and the console) now uses SQLite
  FTS5/BM25 ranking — built into the SQLite already shipped, zero new
  dependencies, zero egress; installs whose SQLite lacks FTS5 fall back to the
  previous scorer transparently. For large corpora, a new "Retrieval (RAG)"
  config section can point `rag_embed_model` / `rag_rerank_model` at your
  OpenAI-compatible gateway (both off by default): embeddings are stored
  locally, retrieval blends keyword and semantic hits, and a "Re-embed
  runbooks" button (plus `POST /api/v1/config/rag/reembed`) refreshes the
  index. The egress-policy page lists the retrieval gateway as a destination
  when enabled.
- **Investigation memory (opt-in, off by default).** With `memory_enabled` on,
  verdict synthesis sees up to `memory_max_items` prior verdicts for similar
  alerts — matched deterministically (same rule + source/destination overlap,
  most-specific match first, `memory_window_days` window), no embeddings, no
  new services. Prior outcomes are explicitly framed as context, never
  evidence: they cannot be cited, fallback-produced verdicts are excluded, the
  block passes through the analyst egress guard, and a `prior_outcomes`
  timeline event records exactly what was recalled. Leave it off until you've
  evaluated anchoring effects on your own alert mix.
- **Analyst-path redaction preview.** The redaction preview panel gains an
  "Analyst path" tab: pick any past completed investigation and see exactly
  what a cloud analyst model would receive — the rebuilt synthesis prompt,
  original vs redacted under your current identifier config, with per-category
  redaction counts and an explicit banner when analyst redaction is currently
  off. Read-only, nothing is sent anywhere
  (`GET /api/v1/analyst/redaction-preview/{id}`).

- **Redaction previews highlight exactly what was redacted.** Both the Oracle
  sample and the Analyst path preview now mark every internal value (amber, in
  the original pane) and every opaque label (green, in the sanitized pane),
  with hover tooltips naming the counterpart and a per-category span count.
  The replacement pairs come from the sanitizer's own mapping, filtered to
  what the preview actually redacted — never the whole identifier config.

### Security

- **DNS-SD / mDNS hostnames now redact correctly.** Service-record names with
  underscore-led labels (`_service._proto.<your-suffix>`) escaped the
  redaction pattern at every layer; the fail-closed egress gate caught one in
  real eval traffic and refused the send — investigating it showed the
  detection was partly luck, and a sibling form would have leaked silently.
  The pattern now accepts underscore-led labels at all three declaration
  sites, and a 640-case property test pins the invariant: anything the
  residue detector flags, the redactor must have caught first.

### Changed

- **The Config page is organized into six sections** (Models & Reasoning,
  Triage & Workflow, Retrieval & Memory, Privacy & Egress, Data & Enrichment,
  System) with a two-level nav, and the section highlight now tracks clicks
  correctly — the old scroll-spy could light the wrong row after a jump.
- **The Runbooks page uses the full screen**: searchable list on the left,
  editor filling the rest of the viewport, stacking on narrow windows.
- **RAG model settings are dropdowns** fed by your gateway's model list, with
  an explicit "(off)" and an "Other…" escape hatch for unlisted ids.
- **Config page section navigation snaps instantly** instead of a slow smooth
  scroll.
- **Hunt template affordance reads positively**: templates your grid can run
  are highlighted; ones needing missing telemetry keep their flag (wording
  inverted from "dimmed").
- **Machine-generated hunt titles stay short**: the agent is instructed to
  keep finding/chart titles to ~8 words, a deterministic 90-character clamp
  backstops it, and the hunt page wraps to two lines before ellipsizing.
- **The app loads faster**: route-level code splitting cut the initial
  JavaScript bundle from ~1 MB to ~214 kB; screens load on first visit.
- **Banner wording corrected** to match the safety model: "can run on
  self-hosted models" and "nothing leaves your network without your consent".
- **The demo dataset exercises every headline feature** (failed retries,
  pipeline-fallback chips, hunt diffs, redaction preview with highlighting,
  runbooks, assignment states, memory recalls) and the README screenshots are
  regenerated from it.

### Fixed

- **`./setup.sh --prebuilt` no longer strands you when no published image
  exists.** A failed registry pull now explains itself and offers to build
  from source in the same run, the README leads with the always-working
  command, and the health-check timeout points at `soc-ai doctor` before raw
  logs. Found by re-running the whole install on a bare Rocky Linux 10 box
  with an analyst's patience: clone to healthy container in 43 seconds.
- **An open tab now survives a redeploy.** Previously a deploy replaced the
  app's content-hashed chunks and an already-open tab could go blank on its
  next navigation (stale chunk → 404 → the whole page unmounted) until a hard
  refresh. Now: a failed chunk load auto-reloads the page exactly once (never
  loops), an error card inside the still-mounted shell backstops anything
  else, `index.html` is served `no-cache`, and the app checks for a newer
  build every minute (and on focus) — showing a "soc-ai was updated — reload
  for the latest" banner instead of silently running old code.
- **The browser E2E now actually runs in CI.** The `browser-smoke` GitHub
  Actions job referenced tests that were excluded from the public repository,
  so it failed on every run. The Playwright smoke and the demo-stack harness
  it drives now ship publicly (all demo data is RFC 5737 TEST-NET fiction).
- **Alerts-queue layout fixes** from a full visual audit: action buttons no
  longer overlap the "last seen" column on assigned rows, the assignment
  state chip no longer clips ("OWN…"), the severity tag no longer touches the
  source IP, and the destination port is no longer printed twice — which also
  fixes the source/destination entity pivots, which previously navigated to a
  port-suffixed value the entity page could not match.
- **The analyst redaction preview's "events missing" state no longer logs a
  browser console error** — it is a normal 200 response with a status field
  instead of an HTTP 409, and the panel shows the server's explanation for
  both non-previewable states.

## [1.0.8] - 2026-07-07

Trust, workflow, and threat-hunting release. This one is about honesty (the UI
now tells you when a verdict came from the fallback, not the model, and when a
hunt finding isn't backed by evidence), analyst throughput (assignment states,
keyboard triage, bulk transparency), a much deeper Hunt Console (scheduling,
templates, charts, run-to-run diffing, per-entity pages), and a hardened,
inspectable egress boundary (fail-closed redaction + a policy page).

### Added

- **Model-fitness check on the config page.** A probe reports whether the
  configured analyst model and context window are actually large enough for
  reliable triage, surfaced as a config chip — so an under-provisioned model is
  caught up front instead of showing up as silently poor verdicts.
- **Assignment / triage states for alerts.** An analyst can take ownership of an
  alert and move it through owned → in-review → done. Every state change is
  audited, so a shift handoff shows who has what and where it stands.
- **Keyboard-driven triage on the Alerts screen.** `j`/`k` to move, `o` to open,
  `a` to ack, `e` to escalate, `i` to investigate, `x` to select, and `?` for
  the shortcut cheatsheet — full-speed keyboard triage without leaving the list.
- **Opt-in notification webhooks** (`webui_notifications`, off by default). When
  enabled, soc-ai can POST a notification to a secret webhook URL on the events
  you choose; with the feature off there is zero outbound traffic. Useful for
  wiring triage events into chat/on-call without adding a cloud dependency.
- **Scheduled hunts.** A hunt objective can run on a recurring schedule
  (`hunt_schedules_enabled`) instead of only on demand, so recurring threat
  hunts run themselves and land in the console for review.
- **Hunt template library.** A curated set of starter hunt objectives you can
  launch with one click, so common hunts don't have to be re-typed from scratch.
- **Run-to-run hunt diffing.** A completed hunt is automatically diffed against
  the previous completed run of the same objective — new, resolved, and
  persisting findings are called out, so you see what *changed* since last time.
- **Charts in hunt reports.** The hunt agent can render charts from its
  findings, and each chart must cite the evidence behind it (uncited, empty, or
  runaway charts are dropped) — visual summaries you can still trace to data.
- **Per-entity pages.** `/app/entity/<host-or-ip-or-user>` gives every entity a
  single page aggregating the hunt findings that name it, so you can pivot from
  a name to everything the system has seen about it.
- **Feedback distillation for detection tuning.** Analyst overrides roll up
  per-rule into suggestions for which detections are noisy or miscalibrated.
  Nothing is auto-applied — a rule that has ever produced a true positive is
  never suggested for suppression — it's decision support, not an auto-action.
- **Egress-policy page.** A config page that shows exactly what categories of
  data can leave the box under the current settings, plus best-effort 7-day
  egress counts, so the trust boundary is inspectable instead of implied.
- **Cloud egress sanitizer for the analyst model** (`analyst_cloud_redaction`,
  opt-in, off by default). For deployments that point `analyst_model` at a
  cloud provider: every payload sent to the analyst model — enriched alert
  context, prompts (investigation, hunt, chat), and all tool results — has
  internal IPs/hostnames/usernames replaced with stable opaque labels
  (`IP_01`, `HOST_02`, …) using the same reversible redaction tunnel as the
  Oracle path; model outputs (verdicts, rationales, reasoning traces, hunt
  reports, chat replies) are label-restored before storage/display, and tool
  arguments coming from the model are restored before hitting Elasticsearch so
  the agent loop keeps working. Costs some verdict quality (the model reasons
  over opaque labels). See `docs/SAFETY_MODEL.md` → "Cloud analyst models".

### Changed

- **Fallback verdicts are now labelled as fallbacks.** When the deterministic
  pipeline (not the LLM) produces a verdict — because the model was unavailable
  or failed a gate — that verdict carries an explicit `pipeline_fallback`
  marker, gets its own chip and filter in the UI, and is excluded from the
  model-accuracy KPI. You can always tell whether a call was the model's or the
  fallback's, and the accuracy number reflects only the model.
- **Alerts show their last triage attempt.** Each alert badge now surfaces the
  most recent attempt (including reruns), so a rerun is visible rather than
  silently overwriting the prior result.
- **Bulk actions explain what they skipped.** Bulk rehunt and the auto-triage
  sweep now report per-item skip reasons instead of silently passing over
  alerts, so a bulk run is auditable at a glance.
- **Hunt findings must cite evidence.** A finding (or chart) that doesn't cite
  real supporting evidence is dropped by a citation gate rather than rendered —
  the console shows substantiated findings only.
- **Auto-acknowledge of high-confidence false positives is now ON by default**
  (`auto_ack_fp_enabled`). Both gates are unchanged — the confidence threshold
  (default 0.7) and the high-stakes guard (critical/high-severity or
  malware/exploit-class alerts are never auto-acked) — and every unattended ack
  is audited. Set `auto_ack_fp_enabled` to false (env or config console) to
  require a human click for every acknowledgement. Existing installs with a
  saved config-console override keep their setting.
- **Inherited verdicts now acknowledge their alerts.** An auto-triage sweep
  that skips a cluster because it inherits a qualifying false-positive verdict
  (same rule + source + destination within the inherit window) now acks those
  events in Security Onion. Previously the inherited verdict was display-only
  and the alerts lingered unacked forever.

### Security

- **Analyst-model redaction now fails closed.** Before any payload is sent to a
  cloud analyst model, the composed string is re-scanned for un-redacted
  internal identifiers; if residue is found, the request is blocked
  (`egress_blocked` audit event) and the deterministic fallback verdict is used
  instead of leaking. Redaction is no longer best-effort — a redaction miss
  stops the egress rather than letting it through.

### Fixed

- **The same flow is no longer investigated twice minutes apart.** The sweep
  planner now sees pairs with an in-flight investigation — the pair-verdict
  check is complete-only by design, so a newer event id in the same cluster
  used to launch a duplicate investigation while the first run was still
  executing (most visible with a short `webui_inherit_window_days`).

### Removed

- **The dead approval-gate machinery.** `POST /approve` (both the legacy
  prefix-less route and `/api/v1/approve`), the in-memory `ApprovalGate`
  (plus `GET /sessions/{id}`, which only listed its pending tokens), the
  `pending_approvals` field on `/healthz`, and the `socai_pending_approvals`
  metric are gone. Nothing could create a pending approval since the
  synth-first pipeline landed — the agent recommends write actions in the
  report and the analyst executes them through the actions API
  (`POST /api/v1/investigations/{id}/actions/{index}/execute`), which remains
  the single audited write path (`execute_write_tool`). Historical
  `approval_request`/`approval_required` events still render in old
  investigation timelines, permanently non-actionable.

## [1.0.7] - 2026-07-04

### Fixed

- **Acknowledge / escalate writes to Security Onion no longer fail after ~10
  minutes.** SO 3.0 expires its CSRF (srv) token 600 seconds after login and
  signals an expired token with a `400`, which the previous 401-only refresh
  never caught, so any write more than ten minutes after login (and every
  unattended auto-ack) failed. The token is now refreshed proactively and on a
  `400`, so ack, escalate-to-case, and auto-ack work for the life of the session.
- **Investigation timeline reads cleanly.** Tool-call rows show a short, plain
  title (`Host summary: 10.0.0.5 — 699 events`) instead of raw JSON; a disabled
  online lookup shows a neutral `skipped` line rather than a configuration notice;
  write actions group under Decision, not Tool calls; the full result stays in the
  row's expander.
- **The "Model reasoning" panel now appears on every investigation**, not only the
  ones that ran the deep investigation loop.
- **Source → destination no longer truncates** on the investigation view or the
  investigations list.
- **The acknowledge action reflects an alert that was already acknowledged**
  (elsewhere, or by an earlier run), and advisory-action executions are persisted
  so a reload never re-offers an escalate that already opened a case.
- **The hunt agent writes valid OQL** — the primer and parser errors now state the
  exact supported pipe stages (`groupby`, `sortby`, `head`, `count`) and that there
  is no `fields`/projection stage, ending a class of parse failures.
- Comma-separated environment values for the Oracle privacy gate and
  `PROXY_TRUSTED_IPS` load correctly instead of failing settings validation at
  startup.
- Phase-D targeted evidence tools (the Elasticsearch-query family) no longer fail
  to dispatch; several evidence-gate and audit events that were being dropped are
  now recorded.
- `X-Forwarded-Proto` is trusted only from a proxy listed in `PROXY_TRUSTED_IPS`,
  matching the existing `X-Forwarded-For` rule, so a client cannot forge the
  `Secure` cookie flag.
- A batch of web-console correctness fixes: idle polling no longer freezes the live
  views, terminal statuses render correctly, and a duplicate-key warning in the
  API-token list is gone.

### Added

- **Self-consistency vote on the final verdict**, off by default
  (`VERDICT_CONSISTENCY_SAMPLES=1`). Set it to 2–5 to run the final synthesis
  several times and majority-vote; a split lands the new `inconclusive` verdict.
- **CLI authentication:** `soc-ai triage` / `healthz` accept `--token` (or
  `SOC_AI_API_TOKEN`) and a `--verify` / `--cafile` TLS option, so the CLI works
  against the shipped secure default.
- A documentation-accuracy check in CI that keeps the agent-tools reference and the
  audit-event list in sync with the code.
- The online-enrichment tools (Shodan, GreyNoise, CVE lookup) register only when
  `ALLOW_ONLINE_ENRICHMENT` is on, so the agent never spends a tool call on a
  disabled lookup.

### Security

- Dependency updates clearing known CVEs: starlette, python-multipart, pyjwt,
  aiohttp, cryptography, idna, joserfc, and pydantic-ai.

### Changed

- The web API implementation was reorganised into a package of route modules
  (internal refactor; every endpoint path and response is unchanged).
- Documentation pass across the README and guides for clarity, and the console
  screenshots were regenerated against the current UI.

## [1.0.6] - 2026-07-03

### Removed

- **Retired the Tampermonkey userscript** ("Hunt with AI" in the Security Onion
  alerts view). soc-ai is now driven entirely from its own web console at `/app`
  (open a detection and **Investigate**, or sweep the queue with auto-triage) and
  the Hunt Console — no browser extension to install or keep updated. The API's
  cross-origin (CORS) support remains, config-gated and off by default, for
  programmatic clients and integrations. Existing userscript installs keep calling
  the API until you remove them; nothing server-side changed.

## [1.0.5] - 2026-07-03

Patch: a scheduler fresh-boot fix and green public CI.

### Fixed

- **Auto-triage scheduler fires its first sweep on a freshly-booted host.** The
  "last swept" marker used a `0.0` sentinel compared against `time.monotonic()`,
  whose epoch is arbitrary and near-zero right after boot — so on a fresh host the
  first enabled wake read as "just swept" and skipped the sweep for up to one
  interval. It now uses a `None` sentinel, so the first enabled wake always fires.
  (Also fixes a CI test that was green only on long-uptime machines.)

### CI

- Workflows updated to Node 24-native action versions (`actions/checkout@v6`,
  `actions/setup-python@v6`, `actions/setup-node@v6`,
  `actions/upload-pages-artifact@v4`), clearing the Node 20 deprecation warnings.

## [1.0.4] - 2026-07-03

Slow-stack resilience + detection release: bounded timeouts everywhere, a
malware-label payload gate, stronger hunts, and a settled-verdict action bar.

### Added

- **Wall-clock timeouts for a slow stack.** Dedicated, tunable knobs bound every
  long-running path so a slow gateway degrades gracefully instead of hanging:
  `hunt_run_timeout_s` (a hung hunt concludes with a grounded PARTIAL report, not
  an error), `hunt_chat_turn_timeout_s`, `investigation_run_timeout_s`, and a
  per-turn `investigation_turn_timeout_s` on every primary investigator/synthesizer
  model call (a hung turn concludes with the round-1 verdict from evidence already
  gathered).
- **Stronger hunts.** The hunt agent now plans inventory-first (uses only datasets
  that actually exist), reasons about correlation patterns (kill-chain sequencing,
  cross-host attacker-indicator fan-out, beacon/DNS-tunnel decisiveness), and ships
  prominent lateral-movement + behavioral OQL recipes (Kerberoasting, PsExec,
  completed-SSH, RITA beacon / DNS-tunnel summaries).
- **First-run "not connected" banner.** The Dashboard shows a clear banner when
  Security Onion / the model gateway is unreachable, instead of silently-empty lists.
- **Settled-verdict action bar.** A completed investigation always offers
  Acknowledge / Escalate even when the agent recommended no actions, backed by a
  new `POST /alerts/escalate-group` endpoint (same auth/CSRF as ack-group).
- **Reliability metrics.** `investigation_fallback_verdicts_total` and
  `investigation_zero_tool_verdicts_total` in `/metrics` — early warning for
  fallback-verdict rate and QVOD-style zero-tool escalations.

### Changed / Fixed

- **Malware-label payload gate.** A `true_positive` on a malware-signalling rule
  name is coerced to `needs_more_info` (→ investigated) unless corroborated by a
  concrete IOC hit or a cited decisive typed pivot value (JA3/hash/SPN/RPC) — the
  rule label alone is not corroboration (the BPFDoor false-escalation pattern). The
  solicited-ICMP defense and real tool-evidence still stand.
- **Fast-path reputation for domains.** The cheap fast-path now reputation-gates an
  external destination *domain* (SNI/Host/DNS, port-stripped), not just external
  IPs — an unknown or blocklisted domain forces the full investigation.
- **Sharper citations.** A citation resolves semantically only on a distinctive
  token (stop-word filtered, length/word-boundary checked), so a verdict can't
  "cite" the bundle by echoing a generic word — while short domains/IPs still
  resolve.

## [1.0.3] - 2026-07-03

Dogfood + detection + resilience release: 11 dogfood fixes from live use, a docs
site, operator runbooks, and one-click "request more info", plus dataset-agnostic
grid discovery, behavioral-summary detections (beaconing + DNS tunneling), and a
sweep of resilience / effectiveness / performance / flow hardening (from
autonomous sessions).

### Added

- **The agent discovers what's in your Elastic.** Dataset-agnostic grid
  inventory (ambient, TTL-cached) plus on-demand `describe_dataset` /
  `field_values` tools, so hunts and chat reason over whatever datasets a
  deployment actually ships — not a hardcoded Zeek list. Network-only today,
  host-log ready.
- **Behavioral-summary detections.** When the deployment surfaces a derived
  connection/DNS summary (e.g. RITA-style beacon scoring or a DNS-tunnel
  aggregate), the agent reads it as decisive evidence: a periodic beacon profile
  (regular timing + constant payloads) or a high-entropy, TXT/NULL-dominant DNS
  channel is now a `true_positive` on its own, even behind an ET HUNTING /
  Informational alert. These per-host rollups carry only `source.ip` (not a
  `community_id` or `host.name`), so a dedicated IP-keyed prefetch pivot fetches
  them alongside the five typed pivots — otherwise the decisive signal never
  reaches the agent. Verified on the synth eval: a Cobalt Strike beacon that read
  as a false positive on the alert alone now escalates once the beacon profile is
  in context.

- **Operator runbooks.** A local runbook store (Config → Runbooks) the triage
  agent can cite: the `lookup_runbook` tool searches your own guidance
  (rule-link > tag > keyword) and grounds verdicts in it. Purely local — never
  written to Security Onion.
- **One-click "request more info."** A `needs_more_info` investigation can be
  re-launched with its open questions threaded in as a focus hint, so the fresh
  run targets the gaps instead of re-deriving from scratch.
- **Chat about a hunt.** Hunts now have the same follow-up chat thread as
  investigations (read-only — a hunt chat never acks or escalates).
- **Canned hunts.** Six one-to-three-click preset hunts for routine, high-payoff
  sweeps (beaconing, new-external-service, rare-process, etc.).
- **Documentation site.** A Material for MkDocs site (quickstart, config, hunts,
  backtest, security posture) published via GitHub Pages.
- **Delete hunts** from the Hunt Console.

### Changed / Fixed

- **Internal-identifier discovery no longer over-claims.** A single-label suffix
  is treated as internal only if it is not a public TLD (fixes "the entire `.com`
  is internal"), and per-device Windows mDNS `<guid>.local` names are dropped
  instead of flooding the identifier list.
- **Auto-ack of false positives now leaves an audit trail** and its coupling to
  investigation completion is documented (a benign FP is acked when the
  investigation that judged it completes, not on a separate schedule).
- **Timezone-correct "when."** Investigation/hunt/runbook timestamps serialize
  with an explicit UTC offset, fixing the "a 1-hour-old run shows 8h ago" skew
  (the browser was parsing naive UTC as local time).
- **Inheritance is legible.** An inherited verdict shows which investigation it
  came from and when; re-running an investigation now correctly clears the
  "inherited" pill on that alert.
- **Alerts grid** uses the space between IPs and verdict for timestamps, a
  copyable short alert-id, and a "fired N×" count.
- **Config apply is explicit.** A sticky "Apply changes (N)" bar with dirty-state
  tracking replaces the ambiguous auto-apply.
- **Hunt UI** brought to parity with investigations (collapsible sections,
  confidence ring, consistent panels).
- **Hardening (self-review):** runbook content + list fields are size-bounded and
  the runbook search working-set is capped; a second hunt-chat turn is rejected
  while one is still pending (no orphaned pending rows).
- **Auto-triage can't be stalled by a hung run.** Each investigation in a sweep
  is bounded by a wall-clock backstop (`auto_triage_per_target_timeout_s`); a
  hung LLM stream is now counted as a failure and the sweep moves on instead of
  wedging behind it.
- **Oracle retries use full jitter.** The second-opinion path's backoff is now a
  randomized draw (matching the primary transport), so many concurrent
  investigations don't retry in lockstep and re-hammer the gateway as it recovers.
- **Confidence floor is stricter.** The "grounded catch" confidence floor now
  fires only on a cited decisive pivot *value* (a JA3/hash/SPN/…), not the mere
  presence of a correlated pivot id — a raise has to be earned by real signal.
- **Recall: decisive Zeek evidence surfaces.** SSH logins, low-and-slow exfil
  duration, Kerberos/SMB/DCE-RPC lateral chains, and the beacon/DNS aggregates
  above are extracted and cited rather than silently dropped before the agent
  sees them.
- **Follow-ups on any verdict.** Residual open questions (and the focused
  "request more info" action) now show on `true_positive` / `false_positive`
  investigations too, not only `needs_more_info`.
- **Faster bulk re-investigate.** The re-hunt endpoint fetches all target
  investigations in one query instead of one round-trip per id (was an N+1).
- **Quieter UI.** The Investigations re-investigate/delete status line
  auto-dismisses; idle screens stop polling at terminal state.

## [1.0.2] - 2026-07-02

Trust + reliability release: make the pipeline resilient and the trust story
provable (from an autonomous review + direction-brainstorm session).

### Added

- **Model reasoning visible on every investigation.** A collapsible "Model
  reasoning" panel surfaces the agent's per-turn `<think>` traces (previously
  captured but dropped by the timeline) — the "show your work" explainability an
  analyst needs to defend a verdict.
- **Signed decision-record exports.** The audit export now carries a real Ed25519
  detached signature + public key (verifiable by an external auditor with the
  public key alone), alongside the existing sha256 checksum. New
  `GET /decision-record/public-key`.
- **Benign synthetic eval scenarios + escalation precision.** The synth catalogue
  gained a benign (false-positive) class, so the eval now reports precision and a
  true-negative rate — answering the "does it call obvious FPs malicious?" test,
  not just recall.

### Changed / Fixed

- **Resilient LLM gateway transport.** The primary model path (investigator /
  synthesizer / hunt / chat) now retries transient gateway failures (429/502/503/
  504 + connection/read/timeout) with jittered exponential backoff, honoring
  Retry-After — parity with the Oracle path. Bursty gateway 502s previously
  errored investigations, hunts, and eval batches outright.

## [1.0.1] - 2026-07-01

Highlights: the **Hunt Console** and a **backtest harness** land, and a full
correctness / security / performance review hardened the engine.

### Security

- **`web_search` refuses all internal identifiers, not just RFC1918 IPv4.** A
  shared internal-identifier guard (also used by `crawl_page` and online
  enrichment) now blocks internal FQDNs, known internal hostnames, IPv6, and every
  non-globally-routable IP class (CGNAT, benchmark, loopback, link-local) from
  reaching public search engines.
- **API tokens are bound to their creator's account** — disabling the operator who
  minted a token now rejects that token, matching session auth.
- HSTS is emitted behind a TLS-terminating reverse proxy (honors
  `X-Forwarded-Proto`); the login throttle and rate limiter are proxy-aware via an
  opt-in `PROXY_TRUSTED_IPS`; chat input is length-capped; the Oracle
  redaction-preview endpoint is admin-gated; the decision-record export is
  described honestly as an integrity checksum (not a signature).

### Fixed

- **Hard evidence gate restored.** The zero-tool-verdict gate was silently
  defeated by a part-type miscount (the model's own text/reasoning counted as
  "tool evidence"); it now counts only real tool results, so an ungrounded
  true/false-positive correctly falls back to `needs_more_info`.
- **Investigations and hunts conclude gracefully at their budget** instead of
  erroring with no result — a hunt that reaches its exploration budget now
  synthesizes a grounded partial report.
- Background worker tasks are cancelled on shutdown (no use-after-close on the ES
  or DB clients); several unbounded per-rule queries are now bounded; MaxMind
  lookups no longer block the event loop; the web console stops polling once a
  hunt/backtest is idle and no longer races stale responses.

### Added

- **Hunt Console — network-wide, objective-driven hunting.** Give it a hunting
  objective in plain English and it turns the same read-only agent loose across
  many hosts and a time window, then reports **findings + a narrative** mapped to
  MITRE ATT&CK — rather than a single-alert verdict. Read-only (no acks, no case
  edits), runs on a bounded budget, and lands a grounded partial report if cut
  short.
- **Backtest harness — "prove it on my last N days."** Samples your already-
  dispositioned Security Onion alerts, replays soc-ai's triage against them, and
  scores agreement, false-positive-toil cleared, and a prominent **missed true
  positives** count — so you can measure the assistant before you trust it.
- **In-UI admin config console** — Oracle toggle, data sources, agent tools, API
  tokens, detection tuning, and the Oracle **redaction preview**, applied without
  a restart where possible.
- **Internal-identifier discovery + management.** soc-ai now learns a
  deployment's internal identifiers from its own Security Onion data instead of
  assuming them. A new admin **Internal identifiers** config section manages
  internal domain **suffixes**, bare internal **hostnames**, and internal
  **subnets (CIDRs)** as a single list of detected / manual / muted / always-on
  entries with provenance (host + event counts, last-seen). A background
  discovery job (a config-console **schedule toggle** (in-process scheduler)
  plus the `discover-internal-identifiers` CLI and a **"Scan now"** button)
  infers candidates from
  Elasticsearch: domain suffixes and hostnames tied to internal hosts, and
  RFC1918 subnets seen in traffic but not yet in `internal_cidrs`.
  - High-confidence internal domain/host identifiers are activated automatically
    (the fail-safe direction for egress redaction is to over-redact); a **public
    registrable domain is never auto-activated** (suggestion only). **CIDRs are
    suggest-first** — discovered subnets are always muted suggestions, because a
    CIDR is two-directional and changes triage classification; the operator
    un-mutes to activate.
  - The merged effective set (env/reserved config ∪ active − muted) feeds the
    Oracle egress sanitizer (suffixes/hosts) and the internal-vs-external IP
    classification (CIDRs, applied consistently across triage downgrades and
    Phase-A enrichment). Reserved special-use suffixes (`.lan/.local/.internal/
    .corp`) are always redacted and cannot be muted away (defense-in-depth);
    behavior is unchanged for deployments with no managed entries.
- **Config console surfacing.** Non-secret operational settings that were
  previously env-only (model/index/alerts-query patterns, agent tuning, the new
  discovery knobs) are now visible and editable in the admin config console with
  a source badge and hot-apply/restart indicator. Secrets remain set/unset-only.

### Fixed

- Removed a hardcoded lab-specific internal domain from the eval sanitizer's
  default suffix list — it was redundant (`.lan` already covers it) and a
  developer-environment leak. Internal domains are now discovered/configured per
  deployment rather than assumed.

## [1.0.0] - 2026-06-23

The first public release. Highlights:

### Added

- **React web UI (`/app`)** — a single-page console for the full triage loop:
  alerts grouped by detection, an investigation drawer + permalink with a live
  timeline, entity graph, host context, recommended actions, and a scoped chat.
  Served directly by the backend.
- **Agentic investigation loop** — the agent investigates with read tools
  (event/Zeek search, IP/domain/hash enrichment, PCAP fetch + decode, playbooks,
  cases, web search) and synthesizes an evidence-cited verdict; a human approval
  gate guards every write action.
- **Oracle second opinion** — optional escalation to a stronger cloud model with
  field-aware egress sanitization.
- **Config console** — admin settings (hot-applied), user + API-token
  management, and a Fernet-encrypted secrets Danger Zone.
- **Upstream health indicator** — live ES / LLM / PCAP status, including a
  detector that flags a broken sensor-PCAP user and points to the fix.
- **Tampermonkey userscript** — "Hunt with AI" from inside the SO web UI.
- **Docker** — multi-stage image (builds the SPA) + compose for `docker compose up`.

### Security

- API auth (session cookie or bearer token), CORS scoped to the SO host, OQL
  field-whitelist validation, and secret-safe logging/rendering throughout.
- **Oracle egress redaction — free-text credential usernames.** Usernames that
  appear only in a free-text field in an explicit credential context
  (`user=jdoe`, `username: svc-bak`, `DOMAIN\jdoe`) are now tokenised before the
  payload is sent to the cloud second-opinion model; previously such a name
  could egress verbatim. Universal built-in accounts and public emails are left
  intact. The independent residue gate gained a matching check and fails closed
  on any miss. The client now warns once when the Oracle is enabled but no
  organization-specific internal names are configured, and
  `oracle_internal_suffixes` is threaded from the active settings so a runtime
  override is honored. Credential usernames are redacted in place only (not
  globally propagated) so a free-text match cannot corrupt a public IOC.
- **Oracle redaction — ReDoS hardening.** The suffix-FQDN and email redaction
  patterns had unbounded quantifiers that could backtrack catastrophically on a
  long hyphenated run in attacker-controlled free text (e.g. `payload_printable`).
  Quantifiers are now bounded to DNS/RFC length limits — multi-second worst case
  reduced to milliseconds, with no change to matching for valid hostnames/emails.
- **Security-audit hardening pass.** A full audit (no critical findings — the
  human-approval gate is unbypassable by the agent, OQL→Elasticsearch is
  injection-proof, and the SSH/PCAP path is argument-injection-safe) drove a
  round of edge hardening:
  - **SSRF**: the `crawl_page` host guard now resolves DNS and checks every
    resolved address against private/loopback/link-local/reserved ranges, not
    just the hostname string (closing the resolve-to-internal and octal/hex-IP
    bypasses).
  - **ReDoS**: bounded the quantifiers in the eval-path sanitizer (the prod
    Oracle path was already bounded).
  - **MISP over TLS** is now verified by default (`MISP_VERIFY_SSL`, optional CA
    bundle) instead of hardcoded-insecure.
  - **Tamper-evident audit log**: records are hash-chained (`seq`/`prev_hash`/
    `hash`) with a verify path; SO-mutating writes fail **closed** when the audit
    write fails (`AUDIT_FAIL_CLOSED`, default on); the approver identity is
    resolved and recorded; redaction defaults on and covers soc-ai's own secret
    shapes (`scai_`, bearer, session token, `password=`).
  - **CSRF**: cookie-authenticated state-changing requests now require a
    same-origin (or allowlisted) `Origin`/`Referer`; bearer-token (userscript)
    requests are exempt.
  - **Login throttle** (per-IP/username lockout), **security response headers**
    (nosniff / DENY / no-referrer / HSTS), **CORS fails closed** when
    unconfigured, **leading-wildcard OQL** is rejected (grid-DoS guard),
    **SSH known-hosts** persist (key-swap detection), and auto-ack of false
    positives is **capped** to low-stakes alerts (a prompt-injected verdict can
    no longer auto-acknowledge a malware/exploit/high-severity alert).

[Unreleased]: https://github.com/nuk3s/soc-ai/compare/v1.6.0...HEAD
[1.6.0]: https://github.com/nuk3s/soc-ai/compare/v1.5.3...v1.6.0
[1.5.3]: https://github.com/nuk3s/soc-ai/compare/v1.5.2...v1.5.3
[1.5.2]: https://github.com/nuk3s/soc-ai/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/nuk3s/soc-ai/compare/v1.5.0...v1.5.1
[1.0.0]: https://github.com/nuk3s/soc-ai/releases/tag/v1.0.0
