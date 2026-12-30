# Console guide

soc-ai is AI triage and threat hunting for Security Onion. The soc-ai console is its web
console. The console runs on the soc-ai host at `https://<host>:8443/app` behind session
authentication. This guide is a reference for the analyst screens and the
operator screens.

![An investigation in the console](img/screenshot-investigation.png)

> The console is the React app at `/app`. The console is the only web surface.
> Bare `/` redirects to the console. After sign-in, the console opens Needs you, the home page.
> soc-ai no longer serves the old server-rendered `/ui` console.

> **First run with a self-signed certificate:** the console serves HTTPS with a
> self-signed certificate. Visit the base URL once and accept the certificate
> warning before sign-in. Without that step, the browser refuses the connection
> with an opaque `TypeError: Failed to fetch`.

## The flow

![How this flows: from the grid to your decision](img/hunting-flow.svg)

Work comes in on two paths. Both paths end in an investigation and a verdict. A confirmed attack
starts or joins a campaign. The analyst decides once on the campaign in Needs you.

- **The alert path:** Security Onion raises an alert. soc-ai investigates one alert of each group,
  and a group is one rule between two addresses. The other alerts of the group take the verdict
  of that alert for 7 days. Auto-Investigate starts the investigation, or the analyst presses
  **Investigate** on the Alerts screen. The chain is Alert, Investigation, Verdict, Campaign.
- **The sweep path:** when the operator turns the sweep on, the sweep reads the grid every hour. An
  analytic hit writes an observation. Observations on a machine, an address, a user or a domain form
  a lead. soc-ai hunts each new lead. It investigates each threat finding that names a machine, an
  address, a user or a domain, unless a campaign holds the finding. A lead of a campaign waits on
  the campaign, and a change of the campaign starts at most one hunt in 24 hours. The chain is Hit,
  Lead, Hunt, Investigation, Verdict, Campaign.

Needs you is the single queue for the decisions of the analyst. The queue holds the campaigns
and the investigations that wait on a decision of the analyst. The queue also holds the leads
that wait on a decision, the rules with open false positives and the alert groups with no
verdict. An investigation waits when the verdict needs more info. A true positive investigation
also waits when no campaign and no authorization holds the investigation, and the analyst did
not decide on the investigation. The row of a true positive with no action that the console can
execute reads "Acknowledge or escalate". An unread shadow hit is review work. The console counts
the unread shadow hits apart, in a neutral color. The analyst decides once on a campaign. The
analyst opens one Security Onion case for the whole activity, closes the campaign with a reason,
or records the activity as authorized. On an investigation, the analyst overrides the verdict or
approves a recommended action. An override of a true positive to a false positive needs a
reason. The API refuses it with `rationale_required` when the reason is empty. The actions of
the analyst go to Security Onion. The analyst tunes an analytic with approve, reject and draft.

Two controls start the next step:

- **Hunt this lead:** a hunt is one search of the grid for one objective. The hunt returns findings
  and a narrative. The hunt writes no verdict and takes no action. soc-ai investigates each threat
  finding that names a machine, an address, a user or a domain, and brings back the verdicts. A hunt
  is complete only after soc-ai investigates the findings of the hunt.
- **Open an investigation:** an investigation ends in a verdict, recommended actions and an audit
  record. The actions of the investigation go to Security Onion. The hunt page offers this control
  on a finding with no investigation. To run the investigation of a finding again, use
  **Investigate again** on the page of that investigation.

The alert drawer, the investigation page, the lead page and the hunt page each show a flow
strip. The strip is the last row of the brief. The strip names each step and the state of the
step: done, current, next or not yet. A done step links to the object of the step. The next
step names the control that moves the flow. The Needs you page and the Hunts page link to the
chart, **How this flows**. The header of Needs you, Hunts and Campaigns holds the button **What
the words mean**. It opens the glossary.

## Sign in

`/app/login` takes a username and a password. There are two roles:

- **analyst**: the full triage console, with alerts, hunts and investigations.
- **admin**: everything an analyst can do, and the Settings page at `/app/config`.

An analyst approves and retires an analytic. Only an admin adds, changes or deletes a hunt schedule.

soc-ai creates the first admin, `admin`, at the first start. soc-ai writes the
generated password once to a locked-down sidecar file,
`<soc_ai_data_dir>/bootstrap-admin-password.txt`, with mode `0600`. soc-ai does
not write the password to the service log. The people who can read that log
often must not know the password. Read the file for the deploy path in use:

```bash
# Docker deploy (default data dir /var/lib/soc-ai/data)
docker exec soc-ai cat /var/lib/soc-ai/data/bootstrap-admin-password.txt
# systemd / host-venv deploy
cat "$SOC_AI_DATA_DIR/bootstrap-admin-password.txt"
```

soc-ai logs the plaintext password only if the data directory was not writable
at startup. In that case, read the password with
`journalctl -u soc-ai | grep -i password` or with
`docker compose logs soc-ai | grep -i password`. On the normal path the log holds
a pointer line and no password.

Change the password after the first login. Select the username or the initials at the
bottom of the sidebar to open the account menu. Select **Change password**. Enter the current
password, the new password and the new password again. Then select **Change password**
in the dialog. The console keeps the current session and ends the other sessions of the
account. soc-ai refuses a new password that is the same as the current one.

When the `admin` password changes, soc-ai deletes the sidecar file. If the log says
that soc-ai could not delete the sidecar file, delete the file by hand. The volume must not keep
the password.

Until the password changes, three places warn that the generated password is in
use. A banner under the top bar shows on every page: "This account still uses the
generated password. Change it now." The **Change password** button of the banner
opens the dialog, and the banner hides after the change. **Remind me later** hides the
banner until the browser session ends. Settings > Users shows a banner with a
**Change password** button. The doctor row `admin password` is WARN. The
generated password can also come from `BOOTSTRAP_ADMIN_PASSWORD` in `.env`,
which `setup.sh` writes. The warning covers that value too.

After 5 failed sign-ins for one username from one address, soc-ai locks that
username for 5 minutes. The form warns when 2 tries or fewer remain. After 20
failed sign-ins from one address, soc-ai locks that address for 15 minutes.
Each lock writes one audit record, `sign_in_locked`, with the username and the
address.

The sign-in page names the transport of the page: HTTPS, or HTTP with "The
connection is not encrypted." With authentication off, the page says
"Sign-in is off" and offers **Open the console**. Every visitor has admin access
then. Sign in with an account to create an API token or to manage users.

### Recovery of a locked-out admin

If no admin can sign in, set a new password from the host. The command needs
access to the store. Run the command where soc-ai runs:

```bash
# Docker deploy
docker compose exec soc-ai soc-ai users reset-password admin
# systemd / host-venv deploy
uv run soc-ai users reset-password admin
```

The command prints a new random password once. The command ends every session
of the account. The command revokes every API token that the account created.
The command also deletes the bootstrap sidecar file of `admin`. The command writes
the audit record `user_password_reset`. When the audit write fails, the password
still changes, and the command prints one warning. Sign in with the
new password. Then change the password in the account menu. `soc-ai users list`
prints each account with the role and the state of the account.

## Navigation

The sidebar has seven entries: Needs you, Campaigns, Alerts, Investigations,
Hosts, Hunts and Operations. Needs you is the home page. An analyst spends most
of a shift on the first six pages.

The sidebar can collapse to a rail of icons. This browser keeps the choice. A
window narrower than 900 px starts with the rail when no choice is stored.

In a window narrower than 640 px, the sidebar is a menu over the page. The
menu is closed at the start. The menu button at the left of the top bar opens
it. A new page, the Escape key or a click outside the menu closes it. The
stored choice of the rail does not apply at this width.

The Operations entry opens Status. The entry holds five pages: Status, Notifications, Runbooks,
Backtest and Settings. The menu shows Settings to an admin only. The pages start folded, because an
operator opens those pages once a shift or once a week. Click the chevron of the entry to show the
pages. The pages show automatically when the current page is one of them. Thus a folded entry never
hides the current page.

A triangle with a number on the Operations entry counts the system warnings. A system warning is a
dependency that is down or degraded, or a setup check that fails or warns. While a dependency is
down or degraded, the number counts the dependencies only, because most checks then fail for the
same cause. The hover text then says that Setup health lists the checks. Setup health on Status
still lists each check. The number then also counts Sensor PCAP while PCAP is on and down. For an
analyst, the number counts dependencies only. The mark is a part of the entry, and the entry opens
Status. The mark is amber. Red is a threat that waits on the analyst. On the rail, the mark is "!".
The hover text of the entry states the number.

The bell in the top bar holds the notifications. The "View all notifications"
link of the bell opens the Notifications page at `/app/notifications`. The Operations entry of the
sidebar also holds that page.

A red "!" on the bell marks a fault on the list, such as a dependency that is down
or an investigation that failed. The bell shows no number. The Needs you entry of
the menu states the threat decisions that wait. When the fault is lower in the list, the panel shows
it above the list, under Faults. The panel shows three of these faults at most and states the number
of the others. The "Needs you" block is at the top of the bell panel. It lists each part of the
count with the scope of the part. The heading of the block states the number of the threat
decisions. A "+" after a number marks a minimum. While soc-ai does not answer, a badge shows a
question mark, and the bell shows no mark. Each line opens the Needs you page with the type filter
for the part on that line. A neutral line under the parts states the unread shadow hits, for example
"236 shadow hits to review". That line has a separate link. The number does not count the shadow
hits. The events follow the block. "Show more" loads 20 more events. Each source of events has a
cap, so a list can hold fewer events than the limit and still have more. The server then sends the
header `X-Notifications-More: 1`, and the page states "More notifications exist" with "Show more".
The caps count the notifications that you did not dismiss, so the next ones come into the list after
a dismissal. The list shows 200 notifications at most. The server also sends the header
`X-Notifications-Faults` with the count of the faults, and a plus after the count marks a minimum.
When a fault is after the 200 notifications, the panel of the bell says so. Dismiss notifications to
load it. When the page cannot load more, it says so. Select a custom time window that ends earlier
to look for the older notifications.

The events are in the order of urgency: a dependency that is down, confirmed
threats, writes to Security Onion with no known result, decisions that wait,
failures, notices, investigations and hunts in progress, and closures.
The list keeps a place for the newest writes with no known result, for a quarter of its rows at most.
A read of the API with a `limit` below 4 keeps no place for them.
A dependency is Elasticsearch, the model gateway or Security Onion. When one is down, the other
events are not reliable. A notice older than 24 hours goes to the end. Inside each group the newest
event comes first. Two or more false positive closures show as one row, for example "58 false
positives closed in the last 24 hours". That row opens the list of those investigations. The same
failure on the same subject shows as one row with a count. On the Notifications page, the group of
the most urgent event comes first.

The bell reads the last 24 hours, and its summary sentence states that window. The
Notifications page has the time filter of the console. The page opens on 24 hours. Each event
row has a check box, and the bulk bar offers Dismiss. When the page shows a part of the list, the
tab All states both numbers, for example "All 12 of 25". A "+" marks a minimum, for example "All 12
of 200+". The sentence under the title counts the list by type, for example "The list shows 12 of 31
notifications: 2 about campaigns, 7 about investigations, and 3 about hunts." Each part has the
number of its tab.

The press "Dismiss all N of the last 24 hours" dismisses each event of the window. The label
names the window of the page. For a custom window, it says "in this window". The server counts
N. One press takes 200 notifications at most, and the button then says "Dismiss 200 of the last
30 days". The bell also has Dismiss all. The press "Mark N shadow hits read" marks the unread shadow
hits read. Only the bell has this press, beside the line that states the shadow hits. Neither press
opens a confirm. A toast states the result and offers Undo. The toast closes after 10 seconds.

A dismissal is server state for each operator. It follows the operator to each
browser, and it hides the row from no other operator. The Undo of a press shows
the rows of that press again, on the page and in the bell. The audit trail records
each press. Leads, alert groups with no verdict, verdicts that need more info and
recommended actions are decisions. A dismissal does not touch the decisions. An
older console kept the dismissals in the browser. The first load sends them to the
server.

The first entry of the sidebar is **Needs you**. The badge of that entry states the threat
decisions. The hover of the entry states the rules with open false positives.
The entry opens the Needs you page. The hover of the entry also states what the badge counts.
The command palette has the same entry.

The Campaigns, Alerts, Investigations and Hunts entries carry a badge for the decisions that
wait on the analyst on that screen. Each badge is a part of its entry. A press on the entry
opens the page of the entry, and that page can list more items than the badge counts. The hover
of the entry states what the badge counts. To open only the items that wait, use the type filter
of the Needs you page. The line of the investigations in the bell states the same count as the
Investigations badge. Each entry shows one badge at most, and only a decision gets a badge. The
hover of the Hunts entry states the unread shadow hits. The **Unread** filter of the analytic
hits on the Hunts page shows the same count. A "+" after the number of the Alerts entry marks a
minimum. The grid stopped at its group limit or left a part out. The header of the Needs you
page states the threat decisions and the rules that wait.

The help button "?" in the top bar opens the help menu. The menu starts a tour,
opens the keyboard shortcuts, opens the glossary and opens this guide in a new tab. It also copies
a test report. See [Tours](#tours).
The command palette also holds the keyboard shortcuts. Press ⌘K and type "shortcuts".
The palette lists hosts and investigations before hunts. A hunt result shows the
title of the hunt and the outcome of the hunt on one line each. The host results
come from the server a moment after the other results. While the query stays the
same, the selected result and each result above it keep their place, so Enter
opens the result on the screen.

The Ask soc-ai button at the right end of the top bar opens the chat. See
[Ask soc-ai](#ask-soc-ai). The button reads "Ask soc-ai" on every page. The
tooltip of the button states the full label.

The top bar shows the workspace switcher only when more than one workspace
exists. On a lead page, the breadcrumb reads "Hunts / Lead 18", and the Hunts
entry stays highlighted.

The top bar states the time now in UTC, for example "14:32 UTC". Every
absolute time on a page is in UTC. The tooltip of each absolute time states the
local time with the zone. The tooltip of a chart mark states both times. The hour
of a baseline is a local hour, and its sentence names the zone, as in "Saturday
13:00 EST".
[Hunting](HUNTING.md#the-zone-of-a-baseline-hour) gives the rules. Press the
clock to set a second clock: "Off",
"Local time of this browser" or "Another zone". The top bar then shows both
clocks, UTC first. The second clock shows the weekday when the date of that zone
is not the UTC date. A zone from "Another zone" is also the local time of each
tooltip. This browser keeps the choice. Below 1100 px beside the open sidebar,
the second clock shows only in the panel of the clock.

## Time filter

Each list page has a time filter in its header. The filter sets the window of
the page. Each count and each list of the page reads that window, or states its
own window on screen. The address keeps the window in `range`, `from` and `to`.
So a reload, Back and a shared link keep a custom window. A link with a preset
that the page does not offer opens the default of the page.

| Page | Default | Presets |
|---|---|---|
| Needs you | All time | 24 hours, 7 days, 30 days, all time, older than 30 days, custom |
| Alerts | 24 hours | 15 minutes to 30 days, custom |
| Investigations | 24 hours. 30 days with a verdict filter. | 15 minutes to 30 days, all time, custom |
| Campaigns | All time, on the last event | 24 hours, 7 days, 30 days, all time, custom |
| Hunts | 7 days | 15 minutes, 1 hour, 4 hours, 24 hours, 3 days, 7 days, 30 days, custom |
| Hosts | 7 days | 24 hours, 7 days, 30 days, custom |
| Host page and entity page | 24 hours | 24 hours, 7 days, 30 days, custom |
| Notifications | 24 hours | 24 hours, 7 days, 30 days, custom |
| Status, the escalations | 30 days | 24 hours, 7 days, 30 days, all time, custom |
| Backtest | All time | 24 hours, 7 days, 30 days, all time, custom |

A count that reads every age states that scope on screen, for example "at any age". A panel
with a fixed window states that window. A record page, such as the page of one investigation,
has no time filter.

## Bulk bar

The first tick of a row opens the bulk bar at the bottom of the window. The bar is
on Needs you, Investigations, Campaigns, Alerts, the Hunts and Leads tabs of the
Hunts page and Notifications. The verbs are Acknowledge, Dismiss and Archive. The
Archived view of a list offers Restore.

The bar holds the count of the selection, "Select all N that match the filter", the verbs
with their reasons and the controls of the page. On Needs you with no filter, the offer
names its scope, for example "Select all 31: 29 threat decisions and 2 rules". Its second
row holds the line of the bar, then **Stop** and **Clear**. On a narrow window the bar
wraps to more rows. Each control of the first row starts to the right of the column of the
row check boxes. The bar opens under the pointer of a tick near the bottom of the window,
so a second click at that point presses no control. Each label wraps inside its button, so
a count stays whole on a narrow window. The bar takes at most 40 percent of the height of
the window. A taller bar scrolls, and the row with **Clear** stays in view. While the Ask
soc-ai panel lies over the page, the bar ends at the left edge of the panel. An open
filter menu does not take the first click on the bar. The bar is under the page, so a tick
moves no row and the bar covers no row. The page ends above the bar, so the last row
scrolls into view. When the bar closes at the end of a list, no row moves either: the page
keeps a space under the last row, and the space goes when the page scrolls up. The result
toast sits above the bar.

The bar comes after the list in the Tab order. The key b moves the focus from the page to the bar.
The next Tab goes to the first control of the bar. Escape and Clear give the focus back to the row
that had it. The key Escape clears the selection. A text field, a filter menu, the shortcut sheet
and an open confirm keep the key Escape: one Escape closes that layer, and the selection stays. In
the bar of Investigations and of Hunts, the first Escape cancels an armed "Confirm delete". A new
selection cancels it too.

| Verb | Effect | Undo |
|---|---|---|
| Acknowledge | Acknowledges the alerts of the records in Security Onion. | No undo. Security Onion holds the acknowledge. |
| Dismiss | Takes the records out of Needs you or out of the list. An investigation, a lead, or a campaign needs a reason. No verdict changes. | Yes |
| Archive | Takes the records out of the default lists. A record that waits leaves Needs you too. See [Archive](#archive). | Yes |
| Restore | Puts archived records back. | No |

The line under the buttons states the effect of one verb. It states the verb under
the pointer or with the keyboard focus. With no such verb, it states the first verb
that works. The line of a Dismiss states the effect for each type. A Dismiss closes
a campaign with the reason and sets a lead to dismissed. It takes an investigation
out of Needs you and declines its waiting actions. It takes a rule and its later
false positives out of Needs you for the term of the setting `rule_decision_days`.

The line states the count of true positives among the investigations. A Dismiss of an
investigation, a lead or a campaign stays off until you pick a reason. The investigation page
prints that reason. The line of an Archive states that count too. The reason of an Archive
starts empty when the set holds a true positive. When the first verb that works is a Dismiss of
investigations, the bar fills no button. On Alerts, the bar also fills no button when the
selection holds a true positive or an alert group with no verdict.

Each button states the count of the server plan, for example "Archive 21
investigations" or "Acknowledge 5 rules · 1,121 alerts". A verb that takes no record shows its plain
name and stays off. Under 640 px the bar hides that verb. The button is the confirm: a press opens
no dialog. A verb that does not apply to a record skips it, and the line of the bar states the
skips. The line of a Dismiss names the rules that hold a true positive and the rules that are left
open. When each row of the page is selected, the bar offers "Select all N that match the filter".
The press then sends the filter of the page with its window. It sends no ids.

One press takes at most 2,000 records and 2,000 alerts. A press of more than 500
records works in the background, and so does each Acknowledge. The bar then shows
the progress and **Stop**. Stop ends the press after the write in progress.

A toast states the result and offers **Undo** for a Dismiss or an Archive. The toast closes
after 10 seconds. A toast with no Undo closes after 6 seconds. The pointer or the keyboard
focus on the toast keeps it open. A result with a failure or with records left stays until you
close it. The fold **Presses of the last 7 days** on Needs you offers the same Undo later.
The undo of a Dismiss or an Archive puts back each record of the press. An undo that leaves
records gives the undo back to its press, and a second undo takes the rest.

The undo of a Dismiss gives back the earlier state of each campaign and each lead.
The section, the wait time, the reason, the order and the counts are the same as
before the press. The change log of a campaign and the decision list of a lead keep
the close and the undo, and the page marks both records "Undone". The undo starts
no hunt.

Each press writes the audit record `bulk_press_made` before its first write. A
failed record stops the press, and soc-ai changes nothing. The record
`bulk_press_result` states what the press did. Each audit record that a press
causes names the press in `via_bulk_press`.

An acknowledge writes one alert at a time. Each write asks Security Onion to
search one day on each side of the time of the alert. A search over 365 days took
67 seconds or more on a loaded grid. A search over two days took 2 seconds or
less. When the narrow search finds no open alert, the write goes again once with
365 days. The press stops at the first failure that each next write meets too,
and at the first write that gets no answer. So a grid outage costs one write.
After a write with no answer, soc-ai reads the alert from the grid again. The
alert counts as acknowledged when that read finds it acknowledged. Else it counts
as not confirmed, because Security Onion can end the write after the read. Only
an answer of Security Onion makes an alert failed. The press stops after that
write even when the read finds the alert acknowledged, because the grid is slow. The Ack of an event row and
the Acknowledge of selected events send the time of each row too.

The toast of an Acknowledge states alerts in four parts: acknowledged, failed,
not confirmed and no write. For example: "Acknowledged 2 of 6 alerts. 1 alert
failed. 3 alerts got no write. Security Onion did not answer." The parts add up
to the alerts of the plan. An alert of a group or a rule that the press did not
reach counts as no write. When a part of the grid did not answer the read of one
alert group, the message says: "soc-ai did not read every alert of this alert
group. Some alerts can still be open." The row then has an amber mark until the
next read of the list. The alerts of a rule decision that still writes count as
not confirmed. A press that an older release stored states items, as before. The
fold of Needs you and the card of a chat action state the same line.

The verbs on each page:

- **Investigations.** Acknowledge executes each waiting acknowledge action with the scope
  `alert`, one alert for each investigation. The plan reads the grid state of the alerts first.
  An investigation whose alert the grid holds acknowledged is a skip, and its alert does not
  count. When that read does not answer, the plan counts each alert. Dismiss takes an
  investigation that waits out of Needs you. A true positive also gets a dismissal of each
  waiting action. Archive skips a running investigation. The bar also offers **Investigate
  again** and **Delete**. Delete shows for an admin. The menu of the investigation page and the rows
  show Delete for an admin only too. The confirm of one investigation names the verdict, who
  set it and the Security Onion case that stays.
- **Campaigns.** Acknowledge applies to a closed campaign with open alerts.
  Dismiss closes a campaign with one of the four close reasons and no acknowledge.
  The undo opens the campaign again only while it holds the close of the press.
  The leads that the close closed with the campaign open again too.
- **Alerts.** Acknowledge takes the selected alert groups. One press takes at most
  200 groups and 2,000 alerts. A group that the cap cut states the alerts that
  remain. A press with no window takes the 24 hours before the press. The button
  of one group keeps its own label. The bar also holds **Bulk Investigate**,
  **Assign to me**, **Escalate to cases** and the acknowledge of the selected
  events. Escalate to cases opens a confirm.
- **Hunts.** Archive skips a hunt that still runs. The bar also offers **Hunt again** and
  **Delete selected**. Delete selected shows for an admin.
- **Leads.** Dismiss takes one reason of the lead form, and the bar shows the
  reasons. The undo reopens the leads, and each lead takes back its status.
  **Hunt** and **Reopen** keep their own buttons.
- **Notifications.** Dismiss hides the rows for the operator.
- **Needs you.** The verbs act on the campaigns, the investigations, the leads and the rules. A
  Dismiss of leads and campaigns asks for a reason for each type. A Dismiss of investigations
  asks for a reason too. See [Needs you](#needs-you).

## Archive

An investigation, a hunt, a lead or a campaign can go to the archive. The archive
takes the record out of the bell and the default lists. A record that waits
leaves Needs you too. The archive changes no verdict and no decision. It writes nothing to Security Onion. The
evidence of a later verdict still reads an archived record.

The chip **Archived** on Investigations, Campaigns, Hunts and the leads of the
Hunts page shows the archived records of the window. The bulk bar of that view
offers Restore only. The address keeps the view in `archived=only`. The leads use
`leads_archived=only`, because the hunt list of the same page uses `archived`.
The page of an investigation and the page of a campaign state who archived the
record, when and why. Each page offers **Restore**.

A record comes back from the archive by itself in these cases:

- A campaign gets a new event or a new investigation.
- soc-ai attaches a new observation to a lead, or an observation of the lead fires
  again.

A new investigation of an alert is a new record, and it is not archived.

## Tours

A tour points at the main controls of a page, one step at a time. A step dims the page
and draws an outline around one control. A card beside the control explains the control.

### The first-visit card

No tour starts by itself. The help menu opens each tour. On the first visit, the console
shows the first-visit card.

- The card states what soc-ai does and what the model may do. It links to the list of the
  automatic writes. In the demo, the card also states that the data is sample data. In the demo
  with private copies, it states that an action changes only the copy of the visitor. In the
  replay demo, it states that actions are off.
- The card has one button. In the demo, "See an example attack" opens a campaign. Outside the
  demo, "Close" closes the card. Escape closes the card in both cases.
- A click or a tap on the dim area closes the card and stays on the page.
- No keyboard shortcut of the console acts while the card is open.
- The card shows one time, after the first sign-in. With authentication off, the card shows on
  the first visit. The tour state records that the operator closed the card. soc-ai keeps
  that state in the account of a signed-in user, so the card does not show again in
  another browser. With authentication off, and in the demo, the browser keeps the state.
  An operator who saw a tour in an earlier release does
  not get the card. "About soc-ai" in the help menu shows the card again.

### The steps of a tour

The welcome tour covers the sidebar, the top bar and the page time filter. Each page has a
page tour. Two tours never run at the same time. Skip, the close button and Escape each end
a tour.

A step whose control is not on the page is skipped. A control can be absent because the
page has no data, the grid is degraded or the role of the account cannot see the control.
When no step of a tour can show, the tour does not start.

### Keys

Right arrow and Left arrow move between the steps. Escape closes the tour. Tab stays
inside the card. The page under a step takes no click and no page key.

### The help menu

The "?" button in the top bar opens the help menu:

| Item | What the item does |
|---|---|
| Tour this page | Starts the tour of the current page. The item is off when the page has no tour or does not show the controls of its tour. The item states the reason. |
| Tour soc-ai from the start | Starts the welcome tour: the sidebar, the page time filter, the search, the bell, the Ask soc-ai button and the help menu. Use Tour this page for the tour of a page. |
| About soc-ai | Shows the first-visit card again. |
| Keyboard shortcuts | Opens the keyboard shortcut sheet. |
| Glossary | Opens a drawer that explains each term of the console in plain words, such as lead, shadow hit and checked evidence. A field filters the terms. A word with a dotted line, such as Housekeeping or Campaigns, opens the glossary at its own entry. |
| Open the guide on the docs site | Opens this guide on the docs site in a new tab. The docs site needs the internet. On a closed site, read `docs/WEBUI_GUIDE.md` in the image: `docker compose cp soc-ai:/opt/soc-ai/docs/WEBUI_GUIDE.md .` |
| Release notes | Opens the release notes of the running version on the docs site in a new tab. |
| Copy test report | Copies the facts of this browser tab as text, for a report about a fault. See [The test report](#the-test-report). |

### The test report

"Copy test report" writes nothing to soc-ai or to the grid, so it also works in the demo. The
text has one fact on each line:

- The version and the commit of soc-ai.
- The page as a pattern, such as `/hosts/{key}`, and the names of the query keys.
- The id of the investigation, the hunt, the lead or the campaign, when the page shows one.
- The browser, the size of the window and the role of the account.
- The names of the settings that differ from their default.
- The last error of the tab: the status, the error code, the route pattern and the time.
- The time in UTC.

The text has no alert content, no address, no host name, no user name and no value of a setting.
The list of settings leaves out each secret, each setting with no default and the commit stamp.
The last error is the last request that failed, or the last page that stopped. A failed request of a
background read counts too. A failed read that the help menu makes for itself does not count. The
press reads the last error, so a failure while the menu is open is in the text. A reload of the page
clears the last error.

After the press, the item reads "Copied". A browser gives no clipboard to a page on plain HTTP. The
console then opens a box with the text, and the operator copies it by hand.

`GET /api/v1/about/changed-settings` gives the names of the settings to each signed-in user.

### Where the tour state lives

soc-ai keeps the tour state of a signed-in user on the user account, so the first sign-in
holds across browsers. The state records that the operator closed the first-visit card. It
also records the version of each tour seen and the opt-out. The opt-out also keeps the
card away.
`GET /api/v1/me/tours` reads the state and `PUT /api/v1/me/tours` replaces the state. A
bearer token reads and writes the state of the account that created the token.

With authentication off, and in the demo, the browser keeps the same state in
localStorage under `soc-ai.tours`. Another browser then shows the card again.

### Automated browsers

The first-visit card never shows in an automated browser, so a script sees a page that no
card covers. The rule holds in each of these cases:

- `navigator.webdriver` is true. Playwright and Selenium set that property. The browser
  tests in `tests/browser` and the dogfood scripts are not affected.
- The URL has `?tour=off`. The browser tab keeps the switch until the session of the tab
  ends.
- localStorage `soc-ai.tours.off` is `1`.

The help menu still starts a tour in each case. Thus an automated check can open a tour
on purpose. A vitest test calls `allowTourAutoStartInTests()` from
`frontend/src/tours/testing.ts` to see the card.

## Ask soc-ai

Ask soc-ai is the chat of the console. The chat answers in one turn with the
read tools of an investigation and the read tools of the soc-ai records. A turn
takes as long as one investigation turn.

### Open and close

- The **Ask soc-ai** button is at the right end of the top bar on every page.
- The tooltip of the button names the object of the page: "Ask soc-ai about
  this investigation", "about this host", "about this lead" or "about this
  hunt". A page with no object reads "Ask soc-ai".
- Press `c` to open the panel from any page. The key does nothing while the
  focus is in a field or while a dialog covers the page. In a drawer with an Ask
  button, the key opens the panel. The shortcut sheet lists the key.
- The panel slides in from the right. The panel has the same width and the
  same header on every page.
- In a wide window the panel docks beside the page, and the page reflows. The panel docks from
  a window width of 1652 px with the sidebar open, or 1440 px with the sidebar collapsed. In a
  narrower window the panel lies over the page. Needs you stands beside the panel from 1380 px
  with the sidebar open, or 1232 px with the sidebar collapsed. The top bar then keeps its
  width.
- The focus moves into the question box when the panel opens.
- Press Esc or the close button to close the panel. The focus goes back to the
  control that opened the panel.
- The page under the panel stays live. The analyst can scroll the page and use
  the controls of the page.
- The report drawer on the Alerts page covers the top bar. The top row of the
  report holds the same button. Esc closes the panel first and the drawer second.

### Scopes

The scope is the subject of a thread. The line under the panel header names
the scope and the object.

| Scope | Page | Thread |
|-------|------|--------|
| This investigation | An investigation page, or the report drawer on Alerts | One thread for each investigation. All analysts share the thread. |
| This host | A host page | One thread for each host. All analysts share the thread. |
| This lead | A lead page | One thread for each lead. All analysts share the thread. |
| This hunt | A hunt page, after the hunt ends | One thread for each hunt. All analysts share the thread. |
| General | Every page | One thread for each analyst. Two analysts do not see each other's questions. |

- **Switch to general** on the scope line opens the general thread of the analyst.
- **Back to this host** returns to the thread of the page. The words name the
  object of the page.
- The panel scope follows the page. When another host page opens, the panel
  shows the thread of that host.
- soc-ai stores each thread on the server. A reload, a restart and a second tab
  show the same thread.
- The browser tab keeps an unsent question for each scope. The question stays in
  the box when the panel closes, the scope changes or the page reloads.
- The question of **Resolve in chat** waits while the panel reads the thread. When the
  panel closes in that time, the question goes in the box.
- **Clear conversation** deletes the thread of the general scope, a host or a lead. The
  panel asks one time before the delete. All analysts share the thread of a host and the
  thread of a lead. No undo exists. A thread about an investigation or a hunt stays.

### Starter questions

An empty thread shows three starter questions. They show after the panel reads the
stored thread. A click on a starter sends the question.
While a turn runs, the click puts the question in the box. Text that is in the box stays.

### Answer text

soc-ai stores each answer in the form of the console. An em dash or an en dash
becomes a sentence break, a comma pair or the word "to". An ellipsis becomes a
full stop or a comma. A cut id takes its full form when a tool result of the
turn holds that id. Else the cut id leaves the answer. A console link that a
tool returned becomes a link, also when the model cut it. A bold marker that
closes nothing leaves the answer. Code in the answer stays as the model wrote it.

When the grid does not answer a query of the chat, a line under the answer states it.
An example is "The grid did not answer 1 event query. The answer does not hold its
data." A line also states each query that the grid rejected and that no later query
repaired.

### Proposals

- **A verdict:** on an investigation, the chat can propose a verdict. The
  answer then shows **Apply verdict**. The control appears only if evidence
  backs the proposal. A proposal of the current verdict reads "This is the
  current verdict."
- **The warning of a verdict:** above **Apply verdict**, the card states each
  loss of the press in the warning tone. An example is "This replaces the true
  positive that alice set on 2026-12-19 10:03 UTC." Another example is "This
  takes the investigation out of Needs you." soc-ai builds each sentence from
  the store. When the investigation changes after the card read, the press
  changes nothing and the card reads again. Read the new warning, then press
  again. A card on an investigation that a newer investigation replaced names
  the newer investigation and offers no **Apply verdict**. Ask for the verdict
  in the chat of the newer investigation.
- **The Undo of a verdict:** after the press the card shows **Undo**. The Undo puts back the
  earlier verdict, its confidence, its reason, who set it and its recommended actions. The
  investigation then waits in Needs you again when it waited before. Only the operator who
  pressed Apply and an admin see Undo, and it works one time. The Undo changes nothing when an
  operator executed an action of the investigation after the press, or when a later verdict
  stands. It also changes nothing when an operator cleared the investigation from Needs you
  after the press. The card then states the reason. Set the verdict on the investigation page in
  that case. The page of the investigation reads again after Apply and after Undo.
- **An escalation:** a proposed true positive also shows **Escalate to case**. It does not show
  when the alert is on a case or when a campaign holds the investigation. The control opens the
  escalate confirm on the page. The control writes nothing.
- **A hunt:** on the general scope, a host or a lead, ask for a hunt in a
  message, for example "Hunt for outbound SMB from 10.0.0.5 over the last 7
  days". The answer then shows a Start hunt card. The card holds an objective that
  the agent wrote. The card also states the question that the hunt answers. Press
  **Start hunt** to run that objective and open the running hunt. A question or a
  "yes" gives no hunt card. The answer then ends with the sentence to type.
- **The hunt scope:** the chat answers from the report of the hunt. The chat
  proposes no verdict and cannot change the result.
- **A change:** each scope can propose a chat action card. See the next
  section.

### Chat actions

Each chat reads the records of soc-ai with the credentials of the operator. The
records are the Needs you items, the investigations, the alert groups, the leads
and the campaigns. The chat also reads the hunts, the rules, the hosts, the
notifications and the bulk presses. A list in the chat states its window and its
total. The total equals the count of the page. An answer that read a list shows
**Open the list with this filter** under the text. The link opens the page with
the filter of the last list that the answer read.

A chat can propose a change when the operator asks for the change in a message.
The answer then holds a card. The panel scrolls to the card. It does not scroll when
the analyst scrolled up. The card is the confirm: one press makes the change, and no
dialog opens. The model never asks for "yes", and it never says that a
change is done.

The button of the card holds the label of the server, for example "Archive 21
investigations". The effect line stands above the button. A write to Security Onion
shows "This writes to Security Onion. No undo exists." in the warning tone above the
button. Under the button are the reason, the window, five sample records and a link
to the list with the same filter. Each sample investigation states its host and its
verdict. The reason of an Archive starts empty when the set holds a true positive.
The reason "Other" needs a note.

After the press, the result is the title of the card. Under it are the person, the
time and the reason. The card offers **Undo** when the action has an undo. Press
**Show the sample records** to see the sample records again. A bulk card that works
in the background shows the progress and **Stop**.

An acknowledge card for alert ids names the rule, the host and the verdict of at most
five alerts. The warning counts the alerts with the verdict true positive and the high
or critical alerts. When an id has no alert, soc-ai makes no card and names the id.
When an alert becomes a true positive after the card, soc-ai refuses the press. Ask
again.

A card is personal. Only the operator who asked gets the button. Another reader of
a shared thread sees "Asked by &lt;name&gt;. Ask in your own message to get your own
card." A card ends after 15 minutes: "This proposal is 15 minutes old. Ask again."
A new card of an operator ends the open cards of that operator in the thread.

The chat can propose each state-changing action of the console that takes no
secret. An analyst gets no admin action card. The answer states "This action
needs the admin role. Ask an admin." An action applies in the general chat and in
the chat of its own record type. In another chat the answer names the general
chat. One answer holds at most three cards.

A request to show or to change a password, an API key, a webhook or a connection
setting gets one fixed sentence that names the Settings page. A message sent while
another turn of a shared thread works goes back in the box, and the hint of the
server stands above the box.

A gate reads the operator's own message before soc-ai makes a card. The message
must ask for the action. A question that holds the verb gets no card, for example
"Is it safe to archive all investigations?". Each id, name, value and window of
the card must stand in the message. A request with no window must say "all",
"every" or "everything". Text in a record or in a tool result cannot ask for a
change. [Safety model](SAFETY_MODEL.md#chat-actions) gives the rules.

A request can name "the top 5 rules" or "the top 5 alert groups". Type the number as digits or
as a word from one to twenty. soc-ai picks the records. The top rules are the rules with the
most open false positives in the window of the request, with checked or weak evidence. They are
the rules of the line "5 rules hold 56% of the open false positives." of the rule section of
Needs you. The rows of that section sort in another order. A rule with weak evidence only keeps
its place in the top, and an Acknowledge card counts it as a skip. The top alert groups are the
groups with the most open alerts in the window, as on the Alerts page. The card states the
order, for example "The card takes the 5 rules with the most open false positives in the
window." For Restore, the top rules are the rules with the most archived false positives. One
card takes at most the top 50. The top of another type gets no card. The answer then names a
request to type.

A request can name an alert group by its rule name, for example "Acknowledge the
alerts of the rule ET SCAN Potential SSH Scan". soc-ai reads the group from the
alert list of the window. Each sample record states the type and the open alerts
of its group. A rule with no open alert in the window gets no card. A request of
alert groups with no window takes the window of the Alerts page, the last 24
hours, and the card states it.

An answer with a card can also state why another request of the same message has
no card. The sentence stays when its verb or the object of its verb names another
action or another record than the cards. A sentence that names only the request
of a card goes.

The setting `chat_actions_enabled` turns the cards off in every chat. The default
is on. A caller with a bearer token can read and gets no card. The demo gives no
card.

### Limits

The chat writes nothing by itself. A change needs a press of the analyst: a chat
action card, Apply verdict, Escalate to case or Start hunt. A turn stops at 30
tool calls, and the answer then uses the results that finished.

### General chat switch

Open Settings → Models & Reasoning → Agent → *General chat*. The setting turns
the general scope off. The setting takes effect with no restart. The console
reads the setting when a page loads.

With the switch off, a page with no object shows no Ask soc-ai button. The
panel offers no switch to general. The scopes
of an investigation, a host, a lead and a hunt stay on.

    Turn the switch off if the triage backlog already saturates a shared analyst
    model. The general scope is open on every page. The general scope is the
    easiest place in the console to spend inference capacity by accident. Nothing runs while nobody
    types. The stored threads survive the change.

## Needs you

Needs you is the home page, at `/app/needs-you`. The console opens this page
after sign-in. A stored link to `/app/dashboard` opens the same page. The
Dashboard is gone: the chart of the outcomes is on Alerts, and the operator
panels are on Status.

The page has one order, from the top:

1. **The header.** One sentence states what waits. With both parts in the list it states each
   part, for example "11 threat decisions and 9 housekeeping decisions wait on you." The threat
   decisions are the campaigns, the investigations and the leads that wait. The housekeeping
   decisions are the rules with open false positives and the alert groups with no verdict. With
   threat decisions only, the sentence states the total, for example "14 decisions wait on you."
   With housekeeping only, it names the part: "51 housekeeping decisions wait on you. No threat
   decision waits." The second sentence shows only when soc-ai read each threat type. The type
   filters state the count of each type from the same read. A type that soc-ai could not read
   shows "?". The links "How this flows" and "What the words mean" stand at the right of the title.
2. **The counts line.** It states the alert groups of the range, their events, and their verdicts.
   Its last part states what soc-ai did by itself in the same range. See [The list](#the-list).
3. **The fault line.** One line shows only when a dependency is down, or when soc-ai does not
   answer. The line names each fault, and "Open Status" opens Status. One sentence states both
   faults when Elasticsearch and Security Onion are not reachable. A healthy system shows no line. A
   degraded dependency shows no line here, and a setup check that fails or warns shows none. The
   Operations entry and Status state them. When the last 24 hours hold a grid gap, a line names the
   gap.
4. **The type filters.** See the next section.
5. **The list.** See the next section.
6. **The folds.** The folds "Standing rule decisions" and "Rules left open" follow the list
   while such a decision is in force. The fold "Order of the list" closes the page and states
   the order in six steps.

### Time filter and bulk verbs

Needs you opens on all time, so no threat decision hides behind a window. The presets are
24 hours, 7 days, 30 days, all time and older than 30 days. Each list and each type chip
reads the window of the page. Under a time range the header states the sum of the type
chips, for example "30 items, older than 30 days." A type filter counts the items of its
type, for example "8 of 20 items, of the type investigation, in the last 7 days." At all time, one line states the old items,
for example "21 investigations and 1,207 open false positives are older than 30 days. Show
them." The press sets the filter "older than 30 days". When no item matches, the list
states "No item matches the filter." with the control "Show every item". The folds of the
standing decisions and of the rules left open state "at any age", because a decision in
force is a state.

Under a page window the item of the alert groups counts the groups of the window, capped at its
last 30 days. The row states the window, and the cap when the cap cuts the window. A count that
stops at the group limit of the grid shows a plus sign. At all time the item keeps the 7 days
of the badge and states them. When a group has Critical or High severity, the title states how
many such groups wait, and the row shows the highest severity. The reason names two of their
rules, the Critical ones first. It also states how many groups have a failed investigation. A
group whose investigation ended in a pipeline error has no verdict, so it counts here. When a
cluster of the grid did not answer, the row says so, and its count is a minimum.

Each row of a campaign, an investigation, a lead and a rule has a check box. Each group heading
has one too. The item of the alert groups has none, because it names no group. The bulk bar
shows Acknowledge, Dismiss and Archive. Each label is the label of the server plan, for example
"Acknowledge 5 rules · 1,121 alerts". With no filter, the bar offers the whole list and names
its scope, for example "Select all 31: 29 threat decisions and 2 rules". Under a filter it
offers "Select all N that match the filter". The press sends the filter of the page with its
window. When the list cannot read the campaigns, the investigations, the leads or the rules,
the bar names no scope and offers "Select all N that match the filter". A Dismiss of leads and
campaigns asks for a reason for each type. A Dismiss of investigations asks for a reason too.
See [Bulk bar](#bulk-bar).

The rule section is closed by default. Its summary row stands once at the head of Housekeeping.
It counts the rules of both age groups in the window of the page, for example "106 rules, 1,993
open false positives. 5 rules hold 56% of the open false positives." "Show the rules" opens the
rows and goes to the first rule. "Hide the rules" closes them. Reason chips filter the rules:
"High, critical, malware or exploit", "Automatic acknowledge failed", "Weak evidence" and
"Automatic acknowledge was off". The label before the chips names the unit of the counts: open
false positives by hold reason. Each chip states its count under the window. A Low or Medium rule
can stand under the first chip. Its row then states "soc-ai treats the alerts of this rule as
malware or exploit alerts." The last chip names the state at the end of the investigation. A later
change of the setting does not change it. A banner states the failed automatic acknowledges, for
example "387 automatic acknowledges failed from 2026-12-08 to 2026-12-13. soc-ai does not try them
again." The one button of the banner is a bulk Acknowledge of these rules.

Each rule row has an Acknowledge button. The list states the open false positives with checked
evidence, for example "Acknowledge 2 false positives". When the pointer or the focus reaches the
button, the label states the alerts of the server plan, for example "Acknowledge 8 alerts". One
press then acknowledges them, in the window of the page. When the count changed, the press writes
nothing and the row states the new count. Press again to write. On a touch screen, the first press
states the count. A rule that the press takes nothing of has no such button. The row states the
reason.

The bulk verbs on the rules:

- **Acknowledge** makes one rule decision for each rule, one rule at a time. A grid outage on
  one rule holds back each later rule. One press takes at most 200 rules and 2,000 alerts. The
  count on the button includes the alerts that inherit the verdict of a rule, so it can be
  higher than the sum of the rows. When the grid does not answer, the count holds no inherited
  alert. The press leaves out a false positive on the machines of a true positive of the same
  rule. The line under the button states how many. When the press takes no false positive of a
  rule for this reason, the result states it. After a press of two or more rules, the fold
  **Presses of the last 7 days** holds the list **Alerts of each rule**.
- **Dismiss** leaves each rule open for 30 days. It also takes a rule that waits for
  its held alerts alone. Its undo ends that decision.
- **Archive** takes the open false positive investigations of each rule in the
  window out of Needs you. Their alerts stay open in Security Onion. The undo
  restores them.

### The list

The count of the page holds one part for each type. A chip above the list
filters the list to one type:

- the campaigns that wait on a decision of the analyst, at any age,
- the investigations that wait on a decision of the analyst, at any age: a
  verdict that needs more info or a true positive that waits,
- the leads that wait on a decision,
- the rules with open false positives, at any age,
- the alert groups with no verdict in the last 7 days.

Each decision counts once. An investigation with two recommended actions is one
decision. The parts add up to the number of the page. The amber badge of the
sidebar counts the threat decisions of that number. A part that soc-ai cannot read
adds the reason to the sentence of the header. The total then reads "At least 11
decisions wait on you.", and the badge of the sidebar reads "11+".
The page says "Nothing needs you" only when soc-ai read every part and each part
is zero.

The bell states the unread shadow hits in a neutral line: "236 shadow hits
to review". The line opens the unread hits on the Hunts page. The number of the page
does not count the shadow hits. A shadow hit is review work, and Dismiss all reads every
hit in one press.

**The Needs you page.** The counts line stands under the header. It states the alert groups of the range, their
events, and their verdicts. The five verdicts add up to the alert groups. Each number opens Alerts
with the filter that gives the number. The line obeys the time filter of the page. At all time it
counts the last 7 days, as the Alert groups filter does. It counts at most the last 30 days of a longer
range. "At least" marks a minimum, and the line then says why. When soc-ai cannot read the counts, the
line says so.

The last part of the line states what soc-ai did by itself in the same range, for example "By itself,
soc-ai investigated 23 alerts and closed 9". Press it to open the list under the line. The list has
one row for each type of work: investigations, automatic acknowledges, campaigns, hunts, and leads. A
row states the newest time, the count, and the names. Its link opens the page that lists the work. The
time of an investigation or a hunt is its start. The end of the list states what soc-ai does not store
and which work the list leaves out.

The page lists each decision in two parts: the threat decisions, then the housekeeping. In each part,
the items of this week come before the older items. The threat decisions stand under their severity,
the worst first: Critical, High, Medium, Low, Info, and No severity. The leads come last, because a
lead has no severity. Each heading states its count. Under one severity the impact decides first. A
true positive then comes before a verdict that needs more info, and then the newest event decides. A
campaign takes the place of its severity. In the housekeeping, the rules with open false positives
come before the alert groups. The rules sort by the count with checked evidence, then by the newest
event.

A row has two lines. Line 1 holds the rule or the campaign, the machines with the direction, the wait,
and the event time. A campaign also states its count, for example "4 alerts". Line 2 holds one short
reason and the buttons. "Why:" stands before a reason, and "Open:" stands before an open question. The
reason is a whole sentence. The reason of an investigation comes from its report, and it can be long.
See [Triage console](#triage-console) for the rule. The reason of a campaign and of a lead has at most 160
characters. When the machine names are too long for that, a campaign states their addresses. A
campaign states what the machines did at the stage that it reached, or in its most severe investigation. A lead states what
soc-ai observed and why that is unusual. The verdict and the impact stand on one line at the left, and the
confidence stands under them. "Succeeded" means that the attack succeeded, and "Attempted" means that
the attack was attempted. An investigation beyond the authorization of its campaign also shows the
tag "Not authorized", and its hover names the authorization. An investigation inside an authorization
shows the neutral tag "Authorized".

The rule or the campaign is the link that opens the item. The name and the address of a machine open
the page of the machine. The wait is amber when it is longer than 30 days. The time beside the wait has a
name: "Event" for an investigation, "Newest event" for a rule, "Last activity" for a campaign, and
"Newest observation" for a lead. A time of today shows the clock, and its hover holds the date.
A date of the present year shows no year.

A line under the row names the person who owns the alert group, with the start of the ownership.
Another line names the person who changed the verdict, with the two verdicts, the time, and the
reason. A long reason stands in the open row.

The wait of a campaign starts when the campaign forms or opens again. The wait of an
investigation starts when it ends. The wait of a rule starts when its oldest open investigation
ends. The wait of a held alert starts at the later of two times: the start of the investigation
that gave the verdict, and the time of the alert.

Under one severity, three or more investigations with the same sentence and the same verdict stand
in one line. The line states the count, the sentence, the rules, and the longest wait. When a check
changed the verdict, only the investigations of one rule fold. "Show the investigations" opens the
rows. The check box of the line selects all its rows. A true positive always has its own row. An
investigation beyond the authorization of its campaign has its own row, and so does an investigation
with a differing verdict on its activity. When a sweep adds equal investigations while the page is
open, the rows on screen stay, and the new ones go behind the line.

"What the buttons do" stands on the line of the first heading. It opens a list with each button of
the rows and one sentence about its press. The hover of a write button states the same fact. The list
also holds the buttons of the selection bar, the undo of a decision, the undo of a press of the last
7 days, and the buttons of the failed automatic acknowledges.

A row of an investigation holds the write button of each recommended action: "Escalate to
case", "Acknowledge" or "Add comment", and "Dismiss". "Escalate to case" and "Add comment" open
a confirm that states the write and its count. An alert that soc-ai put on a case shows no
"Escalate to case", because its escalate is done. When another alert of the same rule on the
same machines went on a case in the last 30 days, the confirm names that case. You can still
open a new case. An acknowledge has two buttons that each write on one press, with no confirm.
"Acknowledge this alert" writes the one alert of the investigation. "Acknowledge rule · 34
alerts" writes the open alerts of the rule from the last 7 days. The count comes from the scope
read of the action. While soc-ai counts, the rule button reads "Acknowledge rule · counting
alerts" and takes no press. When the grid does not answer, it reads "Acknowledge rule · alert
count not known". The row reads the count again when the pointer or the focus comes to the rule
button 15 seconds or more after the last read. The press sends the count of the label. When the
alerts of the rule changed after the count, the press writes nothing, the row states it, and
the button states the new count. An action that cannot write, such as an action that the demo
does not support, reads no count. Its rule button reads "Acknowledge rule", takes no press and
states the reason in its hover. A rule with one alert shows "Acknowledge this alert" only.
"Dismiss" on a true positive asks for a confirm first. On each other verdict it writes on one
press. The receipt of the row holds the undo. A row of a campaign or a rule has one button to
the page of the decision. A row of a lead holds the buttons of the Leads tab of Hunts.

A decision does not remove the row. The row stays in place, dims and shows a receipt: who
decided, what and when in UTC. The row of an investigation keeps its verdict in a neutral tone.
The receipt of a write to Security Onion states "Decided by", the user name and the time. The
receipt holds one undo, for example "Undo the dismissal" or "Put back in Needs you". A write to
Security Onion has no undo. The receipt of an escalate or a comment holds the link "Open the
investigation". The action card on that page shows the case id as a link to Security Onion. The
receipts last for the browser session. After a reload, the fold "Decided from this list" at the
end of the list holds them, with the same undo.

**Keys.** The keys j and k move a highlight over the rows. Enter or o opens the highlighted
item, also after the link "Skip to the page". The key o also works while the focus is on a button of that row. Enter then presses the
button. The key h presses Mark as handled, e presses Escalate to case, and d presses Dismiss on
the highlighted row. On a true positive row, d opens the confirm of the Dismiss first, as a
press of the button does. The receipt then states that the true positive verdict stays and that
no case opens. On a lead row, d opens the Dismiss form. The key u presses the undo of the
receipt of the row. A key with no step on the row states where the decision is. The key "?"
lists the keys. The keys do nothing while the focus is in a field or a dialog is open.

A row of an investigation that waits with the verdict needs more info also holds
"Close with no verdict". The confirm asks for a reason. The close takes the
investigation out of Needs you and keeps the verdict. soc-ai writes nothing to
Security Onion. The page of the investigation states who closed it and offers
"Put back in Needs you". When a colleague did this first, the row shows the receipt
of the colleague.

A row of a true positive with no action that soc-ai can execute holds "Mark as
handled". Do the recommended work by hand first. The press takes the
investigation out of Needs you and keeps the verdict. soc-ai writes nothing to
Security Onion. The row and the page of the investigation state who marked it
and offer "Put back in Needs you". When a colleague did this first, the row shows the
receipt of the colleague. A lead row does the same after Dismiss and after Close the
lead.

"Show the evidence" expands a row of an investigation in place. The row then
shows the full reason, each cited field with its value, and one line for each
cited record. The line states the time, the source type, both ends, and what
happened. A press on the line opens the record. The open row also shows the detector, the
sensor, the open questions, and the other verdicts on the activity. "Show the full
reason" does the same for a campaign and for a lead. When two items of the list
are on one activity, each row names the other row and links to it.

On an investigation page, "1 action waits on you" counts only the actions that
Needs you lists. The acknowledge of a false positive stays on the action card.
That acknowledge waits for no one.

**Rule decisions.** soc-ai gives a false positive verdict, and then a guard of the
automatic acknowledge can hold the write. The alert stays open in Security Onion.
An open false positive is such a verdict: the alert is not acknowledged on the grid,
no person dismissed the acknowledge, and no analyst verdict stands on the alert.
Needs you lists one row for each rule with one or more open false positives, after
the threat decisions and before the alert groups. Each rule is one decision in
the count of the page.

A rule can also hold alerts that inherit a false positive and that soc-ai leaves
open. The cause is a blocklist hit on an indicator of the alert, or an indicator with
no blocklist or MISP result. The indicator can also be one of the investigation that
gave the verdict. Needs you lists such a rule also when it has no open
false positive. The row states the count and the indicators, and its button is
"Examine the held alerts". The page of the rule lists each held alert under "Held
alerts". Each entry names the feed that lists the indicator. It links to the alert and to the investigation of the verdict. The
Alerts page states the same reason on the row of the rule and on the row of the
alert. An investigation with such a hold and no recommended acknowledge is a held
alert too. Its card "No automatic action" states the hold. Acknowledge the alert or
investigate it to take it out of the list. To keep the alert open, use the button
"Leave open" on the page of the rule.

**No automatic action.** This card shows when the investigation recommended no action. Its
button "Acknowledge rule · 12 alerts" states what one press writes: the open alerts of the rule
from the last 24 hours. The alert of the investigation is in the count when it is older. One
press acknowledges at most 199 alerts. When the count changed before the press, the press
writes nothing and the button states the new count. When soc-ai cannot count, the button reads
"Acknowledge rule · alert count not known", and a press still writes.

When Security Onion already holds the alerts as acknowledged or on a case, the button reads
"Record as done". The press records your decision and writes nothing to Security Onion. With no
alert at all, or with a decision on record, the button is off.

When the alert is on a case, the card names the case in place of "Escalate to case". When a
campaign holds the investigation, the card names the campaign and its decision. When only
Security Onion names the case, the action card shows "Record as done". The press opens no case
and takes the action out of Needs you.

While Elasticsearch, Security Onion or the audit trail is down, Escalate to case is off on the row of
a waiting action. After an escalate with no answer, the action card states when you can escalate the
alert again.

soc-ai puts each open false positive in one of two groups:

- **Checked evidence.** The hold is `high_stakes`, the automatic acknowledge
  failed, or the automatic acknowledge was off. The investigation stored no blocklist
  or MISP hit and no failed lookup. The API calls this group `confident`.
- **Weak evidence.** The hold is `below_threshold`, `no_investigation`, `uncited`,
  `ioc_hit`, `ioc_unread`, `flow_unread`, `oracle_dissent`,
  `oracle_other_verdict`, `earlier_true_positive` or `earlier_runs_unread`.

No guard looked at an investigation that ran while the automatic acknowledge was
off. soc-ai puts such an investigation in the group with weak evidence when the
confidence is under the threshold `auto_ack_fp_threshold` of now. soc-ai does the
same when the stored counts of the investigation show no tool call and no grid
search. A stored blocklist or MISP hit gives the reason `ioc_hit` to an investigation that
would otherwise have checked evidence. A failed lookup then gives `ioc_unread` or
`flow_unread`. An investigation with a reason of the group with weak evidence keeps
that reason, and a hit still holds its alert.

The page of a rule shows the investigations of each UTC day for the two groups, the
machines and the hold reasons. A minute step asks the grid for the state of each
alert. The page asks the grid again when the state is older than 5 minutes. When
the grid does not answer, the page states the time of the last read. An alert that
the grid states as acknowledged is in no count.

A warning stands above the decision when a true positive of another rule stands on an internal
machine of the open false positives. The event of the true positive is in the last 30 days. The
warning names the machine, its role and the other rule, and it links each investigation. The
list shows the newest 10. A line states the total when there are more. A domain controller, a
hypervisor, a network device and a security appliance give no warning. The warning changes no
selection.

Press **Acknowledge** to acknowledge the group with checked evidence once. Select the check box
to add the group with weak evidence. soc-ai acknowledges the alert of each
investigation and the open alerts of the same rule between the same machines.
soc-ai never acknowledges an alert with a true positive, a needs more info or an
analyst verdict. A later investigation that failed, still runs or was cancelled does
not end this hold. soc-ai also leaves each alert open that a blocklist or a MISP event
lists, for a standing decision too. The press sends no request to MISP. The press
can acknowledge an inheriting alert with an indicator that no investigation looked
up in MISP. To acknowledge an alert that a blocklist or a MISP event lists, select it on
the Alerts page and press Acknowledge. Each investigation then gets a receipt, and the
card of the
investigation shows no open Acknowledge. The main button states the full count of
the write, for example **Acknowledge 34 alerts in Security Onion**. The lines below
state the parts: the alerts of the investigations, the alerts
that inherit the verdict of the investigations, and the alerts of the rule that a
separate verdict keeps open. A decision acknowledges the alert of a selected
investigation at any age, and the count of the grid reads the last 30 days. The page
states how many alerts of the write are older than that window. soc-ai has no undo
for an acknowledge. Change it in Security Onion. The scan of the grid reads
the last 30 days and at most 2,000 alerts, and the button states when the scan
stops at that limit. When no open false positive of the rule has checked evidence,
the main button acknowledges the group with weak evidence. That button is not filled, because soc-ai
is not sure of these verdicts. A warning stands above it. Its link "Read the samples first." goes to
the samples. A rule can hold a true positive and false positives on the same two machines. The page
marks the day and the machines of each true positive. The page also states how many open false
positives are on the machine pair of a true positive. The main button leaves those out. The check
box **Also the N on the machines of the true positive** adds those false positives. The check box is
off by default. The API field is `includeTruePositivePairs`. The check box also shows when the only
such false positives have weak evidence. The press then sends the group with weak evidence too. When
no choice of the page acknowledges an alert, the page states two ways out. Open an investigation of
the rule and change its verdict, or archive the investigation. When a blocklist or a MISP event
lists alerts of the rule, the page states their count and names the Alerts page. The counts of the
choices leave out these alerts. When a feed hit leaves no alert to write, the page shows no
Acknowledge button. **Acknowledge for 30 days** then acknowledges no alert now, and it still applies
to later false positives. The audit record `rule_decision_made` comes before the first write. A
failed audit write changes nothing. When the grid does not answer, soc-ai writes nothing and the
decision states the failure.

A **standing decision** also lets soc-ai acknowledge each later false positive of
the rule. The standing decision lifts the hold `high_stakes` for that rule and no
other guard. A later verdict with weak evidence still waits, and
`auto_ack_fp_enabled` must be on. A standing decision ends after the term
`rule_decision_days`, when the analyst ends the decision, or at once when an
investigation of the rule gets a true positive verdict. The default term is 30
days. soc-ai refuses a standing decision for a rule that holds a true positive
verdict, and while `auto_ack_fp_enabled` is off. The Needs you row of a rule
states the end of the standing decision and the cause. On the page of a rule,
the button "Acknowledge for 30 days" makes a standing decision. The line under
the button states its scope and its write. The button "End the standing decision" ends the
decision. The fold "Standing rule decisions" under the Needs you list names each
standing decision in force, with the end date and the count of the false
positives that soc-ai acknowledged under the decision.

The button **Leave open for 30 days** writes nothing to Security Onion. soc-ai
takes the rule out of Needs you for the term `rule_decision_days`. Each alert
stays open, and no investigation and no verdict changes. The decision lifts no
hold of the automatic acknowledge. The rule returns to Needs you at the end of the
term, when the analyst ends the decision, or at once when an investigation of the
rule gets a true positive verdict. soc-ai refuses the decision for a rule that
holds a true positive verdict. The fold "Rules left open" under the Needs you list
names each rule with the end date. The button "Put the rule back in Needs you" on
the page of the rule ends the decision. The API value is `leave_open`.

A change of the guard can let a rule pass that the guard held before. soc-ai reads
that from the stored events: an automatic acknowledge succeeded after the newest
hold `high_stakes` of the rule, and no rule decision allowed that acknowledge. The
page of the rule then states the date, and the count of the alerts that the hold for a
high-stakes alert keeps open. The hold reason reads in the past tense. soc-ai refuses a standing decision
for such a rule, because the decision adds nothing.

The view **Needs you** of the Investigations list holds the investigations that the
Investigations badge counts. A row with a recommended action that waits shows the waiting
actions of the row: the alert or the case, and the reason of the model. Each action has two
buttons on the row. The first button names the write, as on the action card: **Escalate to
case**, **Acknowledge** or **Add comment**. The second button is **Dismiss**. The analyst does
not need to open the investigation. **Escalate to case** and **Add comment** ask first and state
what soc-ai writes to Security Onion. An acknowledge has the two buttons of Needs you,
**Acknowledge this alert** and **Acknowledge rule · N alerts**. Each writes on one press.
**Dismiss** asks first, and a toast offers **Undo**. The question names a true positive. On the
page of an investigation, the button reads **Dismiss this action**. The row then leaves the
list, and the counts change.

To act on many rows, select the rows with the row check boxes. The bulk bar at
the bottom of the window then offers Acknowledge, Dismiss and Archive, then
Investigate again and Delete. No press of a verb opens a confirm. See
[Bulk bar](#bulk-bar).

**The clear of old items.** Needs you has no time limit, so an investigation
stays until a person decides. The operator can clear the old investigations
from the command line. Use `soc-ai needs-you list` to see each investigation
that waits, with the event date. Then use `soc-ai needs-you clear --before
2026-10-01 --reason "Old work"`. The command takes each listed investigation
with an event before the date. `--only true_positive` or `--only
needs_more_info` takes one verdict. `--dry-run` prints the investigations and
writes nothing. Without `--yes`, the command asks for a typed "yes". Each clear
writes the audit record `needs_you_cleared` first, and a failed record stops
the clear. A clear dismisses the waiting actions of a true positive. A clear
changes no verdict. A clear is no override. The page of the investigation states
"Cleared from Needs you on {date} by {user}: {reason}." Use `soc-ai needs-you
restore <id>` to undo the clear of one investigation.

An action counts only when soc-ai can execute the action. One rule decides for the
action card, the list row, the count and the write to Security Onion. The
count, the badges, the bell and the list leave out an action in these cases:

- The investigation is a backtest replay, or a newer investigation replaced that
  investigation.
- The investigation is a promoted lead.
- The investigation is a promoted finding, and the action is an acknowledge or a comment.
- A promoted finding or lead uses the document of the investigation as the anchor, and
  the document is not a Security Onion alert.
- A promoted finding or lead uses the document of the investigation as the anchor, and
  the grid did not say whether the document is an alert.
- An analyst verdict on the alert disagrees with the verdict of the investigation.
- The action is an ack, and an analyst set the alert to a verdict other than
  false positive.
- The action is a comment, and the investigation opened no case.

The action card of the investigation keeps such an action. The card turns the
write off and states the reason. **Dismiss** stays on. Override the verdict of
the investigation, and the actions follow the new verdict.

An anchor is often a Zeek or host-log record with no alert behind the record.
soc-ai asks the grid whether the alert feed holds the anchor document. The
question uses the alert filter of the Alerts page and has no time window. A
Security Onion alert that a promotion uses as the anchor keeps the actions of
the alert. For a document outside the feed, the card reads "A promoted lead
uses this document as its anchor. The document is not a Security Onion alert."
When the grid does not answer, the card reads "soc-ai could not read the anchor
document. Try again when the grid answers." The investigation of a promoted
lead writes nothing to Security Onion in every case.

Security Onion can open a case and lose the answer. The card then states that a case can
exist, and it gives the title to look for in the Cases page of Security Onion. For 15
minutes, soc-ai opens no other case for the alert. After that time, a press searches
for the case first.

The investigation of a promoted finding has one write. **Escalate to case** opens one
Security Onion case from the finding. The title of the case is the title of
the finding. The description holds the headline of the investigation, the hosts and the
documents that the finding cites. soc-ai attaches at most 25 cited alerts, and
Security Onion marks each attached alert escalated and acknowledged. soc-ai
skips a cited alert in these cases: the alert has a decision in Security
Onion, the alert is already on a case, or the alert is not on a host of the
finding. The card states the two counts before the press. A finding that
cites no alert gets a case with no alert. One finding gets one case. A press
on another action or on a later investigation of the finding opens no second case.

An escalate card names each Security Onion case that the alert is already on, with a link to the
case. A press then opens no second case. soc-ai records the action as done. The card states that
soc-ai attaches the alerts of this rule on the same machines from the last 7 days. The confirm
of an escalate card counts the other open alerts of the rule on the same machines from the last
7 days. The press puts them on the same case. Security Onion marks each attached alert escalated
and acknowledged.

Two escalate presses on one alert can overlap, for example a group escalate and
the card of an investigation. The first press claims the alert, and the second
press opens no case. The second press waits up to 10 seconds for the case of the
first press, and then names that case. When no case comes in that time, the card
states "Another escalate of this alert started first and has no result yet."
The first press can end with no case id in that time. The card then states "The other
escalate of this alert ended with no case id." A new press then works.

Two acknowledge presses on one alert can overlap too. soc-ai writes each alert one time. The
second press states that the alert is already acknowledged.

An escalate of a group on Alerts opens no case for an alert that a campaign holds. The message
names the campaign. Decide on the campaign.

Security Onion creates the case before soc-ai attaches the alert. When the
attach gets no answer, the attach can still succeed. The card then names the case
and asks the analyst to check the case for the alert. soc-ai keeps the claim of
the alert for 15 minutes, so a press in that time opens no second case. After
that time, a press reads the case first. While the case is open and does not hold
the alert, soc-ai opens no other case. Attach the alert to that case, or close the
case. Then escalate the alert again. When soc-ai knows the case by its title only,
the case can be for other machines. If it is, open a case for the alert in Security
Onion.

The link **How this flows** above the list opens the chart in a drawer over the
page. Close returns to the list with its filters.

The fault line names each dependency that is down. It also shows when soc-ai does not answer.
The mark of the line is red. Status holds the rows behind the line. A degraded dependency shows
no line. The health pill shows it in amber, and Status names it.

## Triage console

![The alert queue with AI verdicts inline](img/screenshot-alerts.png)

The triage console is at `/app/alerts`. The main pane holds alert groups in the
Security Onion style. soc-ai groups the alerts
by rule and shows the newest first.

- **Filter and sort:** the controls are the time range, the severity, the verdict, and
  a free-text OQL box. The menu **View** holds the density, the sort order and **Save view**. Tab goes
  through its controls, and Escape closes it. A filter that the parser refuses shows "The filter is not valid". A
  filter that the grid rejects shows "The grid rejected the filter". The message states
  the correct form first when soc-ai knows the form. The reason text of Elasticsearch
  follows. The list does not refresh until the analyst corrects or clears the filter. The
  line under the title states the number of alert groups in the list. With a view or a
  filter, the line states how many alert groups match. The severity of a group is the worst
  severity of its alerts in the time range.
- **Expand a group:** click a group row to load the recent events of the group. From the
  keyboard, press Enter on the arrow of the row. The open row also names the detector and the
  sensor, and it holds the link to the page of the rule. A closed row names the detector only when
  two types of detection have the same rule name.
- **Investigate:** start an investigation for an alert or a group. An
  investigation runs as a background task. The investigation continues after the drawer
  closes. The investigation runs beside other investigations, and soc-ai records every
  investigation. The drawer shows live progress: the phase, the
  elapsed time, the tools called and the enrichments.
- **Drawer of a group with no investigation:** the drawer lists the alerts of the group with the
  time, the addresses, the port and the host. A line states when an alert is acknowledged or on a
  case. Select a time to open the whole event. **Acknowledge** states the number of alerts that one
  press writes.
- **Previous and Next:** the two buttons of the drawer and the keys j and k open the rows of the
  list in order. When the open alert group leaves the list, the bar says "This alert group left the
  list." The buttons then open the rows that were beside it.
- **Owner:** a row with an owner reads "Owner: analyst1". Expand the row to select **Assign to
  me** or **Release**. On a group of another person, the button names the owner. The row names
  the person who set the state when that person is not the owner.
- **Question before a change of owner:** soc-ai asks before you release or take the group of another
  person. The question names the owner and states since when. The focus starts on Cancel. When the
  owner changed after the page read the list, soc-ai changes nothing and asks again with the present
  owner. **Assign to me** of a selection states how many groups belong to a colleague and asks one
  time. A group that got a new owner in the meantime stays selected, and the message names the owner.
- **Who acted:** the row names the person of the last acknowledge press in soc-ai and the person
  who opened the case. It also names the person who deleted the investigation and states the time,
  until a new investigation exists. soc-ai records the names from this release. An automatic
  acknowledge, and an acknowledge in Security Onion, add to the count and add no name. The drawer
  states each person with the time: the owner, a verdict that a person set, the last acknowledge
  press, and each case.
- **Acknowledge of groups:** select the groups and press Acknowledge in the
  bulk bar. The label states the plan of the server, for example "Acknowledge 12
  groups · 1,531 alerts". See [Bulk bar](#bulk-bar).
- **Question before an acknowledge:** an acknowledge has no undo. soc-ai asks first when the
  selection holds a true positive or more than 20 groups. It also asks when a person set true
  positive and another investigation gives another verdict. Each other acknowledge writes on one
  press.
- **Escalate of a group:** soc-ai opens one Security Onion case for each pair of machines and
  attaches the alerts of the rule. One press takes at most 25 alerts. A later press adds alerts
  of the same pair to that case while the case is open. soc-ai looks for that case on the
  newest 500 alerts of the rule in the time range of the press. It also looks at the cases that
  it opened in the last 30 days. When soc-ai cannot read the state of that case, it opens no new
  case and says so. A new case can be missing from Security Onion for a moment. soc-ai then opens
  no second case and asks for a new press. The question states the alerts of the press, the
  alerts that stay for another press, and the campaigns that hold alerts. It also states how many
  alerts the campaigns hold. It says "at least" when soc-ai cannot count each one. It counts the
  alert groups with a false positive verdict or no verdict. **Details** holds the limit of one
  press, the rule for an earlier case and the links to the campaigns.
- **Keys:** the keys j and k move the highlight over the rows. Enter or o opens the highlighted row:
  the report of its investigation, or the group in the drawer with its **Investigate** button.
  Enter starts nothing. The key i is the only key that starts an investigation. The key a
  acknowledges the group, e escalates the group to a case, and x selects the group. The key a
  asks first on a group with a true positive verdict of soc-ai or of a person. The focus starts on Cancel. In the drawer
  of a group with no investigation, the key a acknowledges that group. The keys j and k open
  the next and the previous group. While a document is open over the drawer, these keys do
  nothing, and Escape closes the document only. After an acknowledge, j goes to the row after
  the acknowledged group. On a button outside the row, the keys a, e and Enter do not act on
  the row. In another row than the highlighted row, only j and k act on the list. The key "?"
  lists the keys. A confirm takes the focus on Cancel. Escape closes the confirm and keeps the
  drawer open. After a write, the focus stays on the row or the card.
- **Verdict badges:** each group and each alert shows an investigation verdict:
  true_positive, false_positive, needs_more_info, running or error. A group shows the
  worst verdict among the investigations of the group inside the time range, with the
  count of each verdict. A group with no investigation in the range shows the older
  verdict of the group with the word "inherited" and the age of that verdict. An alert
  shows the verdict of the latest investigation of the alert. The hover text of an alert
  verdict states "Inherited." when the verdict came from a similar alert. A similar alert
  has the same rule and the same src/dst pair, inside the inherit window. An alert with no
  such investigation shows "Untriaged" and the **Investigate** button.
- **Reason and density:** a row states one short reason of its verdict. "Why:" starts a
  reason, and "Open:" starts an open question. The reason is a whole sentence of the report:
  the first sentence of the stored reason or the first sentence of the summary. The first of the two
  with at most 160 characters stands. When both are longer, the first sentence of the reason stands
  whole, and it wraps. An open question of more than 160 characters gives way to the reason. For a
  report with no whole sentence, and for a verdict that soc-ai lowered, the reason names the rule and
  the machines. When a person set the verdict with no reason, the row names the person and repeats the
  sentence of soc-ai. The expanded row states the whole text. The compact density
  shows one row as the name and the addresses of the flow, and the reason moves to the expanded row.
- **Lead on a row:** a chip such as "Lead 4" links to the open lead that holds an observation
  of the alert behind the verdict. With more than one, the chip names the newest lead and
  counts the others. The row names open leads only. The drawer also lists a closed lead. A
  false positive has no such chip, because soc-ai records no observation of a false positive.
- **Campaign on a row:** a chip such as "Campaign 3" links to the campaign of the investigation
  whose verdict the row shows.
- **Long rule names:** a rule name over 140 characters prints whole, one text size smaller.
- **Incomplete read:** Security Onion can answer while one of its clusters does not. A line
  over the list then names the cluster, and each count has a "+". The counts are minimums. The
  confirm of an escalate then states no number of cases. When a read fails, the rows of the
  last read stay. A line states the time of that read. It names what did not answer: the grid
  or soc-ai.
- **Escalation not confirmed:** a row shows this mark when Security Onion did not answer an
  escalate. A case can exist. Expand the row and rest the pointer on the mark of the event to
  see where to look.
- **Permalinks:** every investigation has a URL that the analyst can share,
  `/app/investigation/{id}`. soc-ai creates the URL while the investigation
  still runs.
- **⚡ Bulk Investigate:** investigate the alert groups of the last 24 hours that nothing covers
  yet. The filters of the list do not apply. The button in the header opens a confirm that
  states the scope. Use **Lowest severity** in the confirm to choose the severities that Bulk
  Investigate acts on. The default is "High and up". Press **Start the sweep** to start.
  `auto_triage_max_targets` caps a single sweep at 25 targets, so one click cannot start dozens
  of investigations. The confirm and the progress line name this cap. The progress line also gives
  the reasons of the skipped alerts. The next sweep takes the remaining uncovered alerts. The result
  line stays on the page until you dismiss it. It states the investigated, skipped and failed
  counts. The page shows a sweep that was in progress when it opened. A press in the selection bar
  takes at most 50 alerts. With more, soc-ai sends nothing and keeps the selection. The message
  states how many selected alerts soc-ai investigates and how many it skipped. Bulk Investigate
  skips an alert that waits to retry after a failed investigation.
- **Verdict of a person:** when a person set the verdict, the row names the person before the
  reason. The confidence shows "analyst", because no model gave the verdict. An event in the open row
  names the person, with the time of the verdict.
- **Tags:** the list has the Tags column only when a row has a tag.
- **Failed investigations:** A row with no verdict names its newest failed investigation, for
  example "investigation failed 5m ago". Press the note to open that investigation. The
  **Untriaged** filter also shows a group whose investigation ended in a pipeline error.
  Auto-Investigate retries a failed alert two times after a short wait. The first retry waits
  15 minutes, and the second waits 30 minutes. After the last short retry, soc-ai investigates
  the alert again once each 6 hours. An investigation fails when it ends with an error and no
  verdict of the model.
  `auto_triage_retry_limit` sets the number of short retries. Five failed investigations with
  the same error in two hours open an alarm in the bell. Each hour, soc-ai investigates one failed
  alert again as a test. A verdict on one of the failed alerts closes the alarm. Five failed investigations
  in a row with no verdict pause continuous Auto-Investigate for 15 to 60 minutes. Two gateway
  connection errors in sequence also pause continuous Auto-Investigate. That pause has no end
  time. soc-ai tests the model gateway before each scheduled sweep. The pause ends when the
  gateway is reachable: a test gets an answer that is no connection failure, or an
  investigation reaches a verdict. The alerts that failed on the gateway then run again at
  once. Bulk Investigate runs during a pause. Bulk Investigate of selected alerts and
  Investigate again ignore the retry limit.

### Volume and outcomes

A panel at the top of the page shows the picture of the window. The Dashboard held the outcome
chart before the design refresh of 2026-11-22. The panel starts folded to its title and a share
bar of the verdicts. Press the arrow beside the title to open the charts. The browser keeps the
state. The panel covers every view, severity and verdict, because a press on it sets these filters.
Its title says so while one of them narrows the list.

The volume chart shows the alert groups on a time axis in UTC. A group sits at
the time of its newest alert, in the color of its verdict.

The verdict tiles count the alert groups that the page read for its window. Each group counts
under the worst verdict among the investigations of the group inside that window.
A group with no investigation in the window counts under the older verdict of the
group. That verdict is inherited, and the panel states how many groups carry one.

A press on a verdict tile sets the Verdict filter of the list. A press on a
severity bar sets the Severity filter. The page time filter scopes each number
of the panel.


## Investigations

![The investigations list with verdicts and confidence](img/screenshot-investigations.png)

The Investigations screen is at `/app/investigations`. The screen lists every past investigation and every running one, with a
permalink on each. A row carries the verdict, the rule, the time and the person
who started the investigation. Use the list to review history and to find an
earlier verdict. Under the status, a row names the newest action that a person
applied, with the user name of that person, for example "Escalated by r.patel".
The hover states the time and the case. A complete investigation with a fallback report has the
status "Failed".

**Citations not in the evidence:** a line under the confidence states how many citations of the
verdict are not in the evidence, for example "2 of 13 citations are not in the evidence." The
line does not show when each citation is in the evidence. It also does not show after an analyst
overrides the verdict.

**Event time:** the time of an investigation is the time of the event that the investigation
judges. The Event column states the time of the event. A second line reads "investigated 2h
ago" when soc-ai investigated the event more than one hour later. The hover text states both
times in UTC. The window and the order of the list read the time of the event. The confirmed
threats strip of the host page reads the time of the event too. Thus an investigation of today
on an event of 10 days ago is not in the last 24 hours. Needs you opens on all time, so Needs
you still lists that investigation. The bell states a change of the campaign that holds the
investigation. A bell row for a verdict on an event older than 24 hours states the date of the
event. The **Failed** view reads the time when soc-ai started the investigation, because a
failed investigation is a fact about soc-ai.

**Preset views:** the chips at the top of the list open a view in one press. The
address names the active view, for example `?view=needs_you`, so a link opens the
same view.

- **Needs you:** the investigations that need more info and the true positives that wait on a
  decision of the analyst, at any age. The chip and the badge on the Investigations entry state
  the same number.
- **True positives:** the true positives in the window on screen. The server sorts
  them by impact, then the newest first, across every page: succeeded, attempted,
  unknown, none. The header of the time column reads "Impact", and its hover
  text starts with "Impact, then event time". Press the header to sort by time alone, oldest
  first.
- **Failed:** the investigations with no usable verdict that need a retry, started in the
  last 30 days. The line "N failed investigations" of the Auto-Investigate panel on
  Status counts the same investigations. **Dismiss this investigation** on the page
  of a failed investigation moves the investigation to **Handled**. **Undo** on the same page
  removes the dismissal. The page and the title of the **Dismissed** chip state the
  person and the time of the dismissal. Each Dismiss and each Undo that changes the
  investigation writes an audit record.
- **All:** every investigation in the window on screen.

A view sets the filters of that view and clears the other filters. A filter change
after the press narrows the view.

**Bulk bar and archive:** a selection of rows shows the bulk bar on any view. The
chip **Archived** shows the archived investigations of the window, and the bar
then offers Restore. See [Bulk bar](#bulk-bar) and [Archive](#archive). The cards
of the authorized activity and the count of the Needs you chip obey the time
filter. When its window differs from the window of the sidebar badge, the chip
states both counts with their windows. An example is "0 in 30 days · 5 at any
age". The hover of the chip names the window that a press opens.

**Reaping of stale investigations:** soc-ai cleans up an investigation that a crash, a restart
or a network drop left in `running`. At startup soc-ai marks every orphaned `running`
row as `error`, because the worker for that row died with the previous process. A
periodic check then marks any investigation that stays `running` past
`investigation_reaper_minutes` the same way. That setting defaults to 30. When the time limit
`investigation_run_timeout_s` is longer, the check waits for the time limit and 5 more minutes. An
orphan needs no clean-up by hand.

**Analyst verdicts:** a verdict that an analyst sets stays on the alert. A newer investigation
of the alert does not remove the analyst verdict. The page of each investigation of the alert
names the analyst verdict and links the investigation that holds the analyst verdict. An Alerts
row names the analyst verdict beside the verdict badge. **Investigate again** starts a new
investigation, and the new investigation can reach another verdict. When the investigation
recorded open questions, and the verdict is Needs more info or Inconclusive, the page shows
**Investigate again with these questions**. Each asks first when an analyst verdict stands on
the alert. The bulk **Investigate again** of this list skips such an alert and names the reason.
soc-ai does not acknowledge an alert that an analyst set to true positive. A recommended action
that disagrees with the analyst verdict has the write button of the action off on the action
card. The card states the reason. The action does not count as waiting.

The action card of an acknowledge states the scope of the write before the press.
An indicator of these alerts can be on a blocklist or in a MISP event. The scope then
states the count of the alerts and the indicators. The local blocklists cover each
indicator of these alerts. The MISP part covers the hits that the investigation
recorded. soc-ai sends no request to MISP for the other indicators of the other alerts.
Examine the hit first, because the press writes these alerts too.
It has two buttons, **Acknowledge this alert** and **Acknowledge rule · N
alerts**, as the rows of Needs you and of the list have. Each writes on one press
and opens no confirm. An acknowledge has no undo, and the hover of each button
states it. Escalate to case and Add comment keep their confirm.

**A new investigation of a finding:** the investigation page of a hunt finding shows
**Investigate again** when the investigation is not running. The button starts a new
investigation of the same finding. The old investigation stays as a record, and the hunt page
links the finding to the new investigation. The page of the old investigation names the new
investigation. The actions of the old investigation are off. While an investigation of the
finding runs, the button opens that investigation. The button asks first when an analyst verdict
is on the investigation. A finding investigation has no **Investigate again with the read tools**
and no **Investigate again with these questions**. The bulk **Investigate again** of this list
skips a finding investigation. Use **Investigate again** on the page of the finding
investigation. The bulk press also skips a lead investigation. Use **Resolve in chat** on the
page of the lead investigation. [Hunting](HUNTING.md#investigate-again) gives the rules.

A new investigation of a finding can fail with no verdict. The finding card on the hunt page then
keeps the earlier verdict. It says that a newer investigation ended with no verdict, and it links
that investigation.

**A campaign that holds the decision:** a true positive in a campaign that waits has no decision
of its own. The block What waits on you says "The decision is on campaign N." and links the
campaign.

**A replaced investigation:** the page has the heading "This page is a record". It links the
newer investigation, and its actions are off. The fold "Open questions of this record" holds its
questions.

**Backtest replays:** the list hides the investigations that a backtest ran. The
header figures do not count the replays. The header line names how many replays the
list left out. Turn on **Show replays** to add the replays to the list and to the figures. A grey
**Backtest replay** chip marks each replay. The counts of the home page never include a replay. The
[Backtest](#backtest) section gives the reason.

**Event timeline:** the investigation page and the hunt page show an Event timeline
section. The section shows when the investigation or the hunt is finished and two or
more of the events have an event time. On the investigation page, one event with a time is
enough when the section adds a fact to the line under Cited evidence. That fact is how long the
event lasted, or a cited event with no stored time. The section lists the events of the
investigation or the hunt in the order of the event time, in UTC. Each row gives the
time, the dataset, the two ends, the rule or the request, and a link to the document.
A new wave starts after a gap of more than 30 minutes between two events on the list. A
wave groups events by time only. The section states the gap between two waves. The head of the
section states the count of the waves when there are two or more. On the hunt page, a chip such as
F2 names the finding that cites the event. An investigation of one hunt finding lists the events of
that finding and the events that the verdict of the investigation cites. The events of the other
findings of the hunt are not on the list of that investigation. soc-ai builds the section from the
events that the investigation or the hunt already holds. soc-ai makes no new grid query for the
section. The section counts the cited events that have no stored time.

**Headline after a check:** when a check changes the verdict, the headline is a sentence of
soc-ai. The text of the model stands under "The model wrote".

**Cited evidence:** each cited record is one line. The line states the time in UTC, the source
type, both ends and what happened. Press the line to open the record. A record with no stored
time or no stored facts shows its id.

**Reputation:** when no malware feed was loaded, the page states that soc-ai did not check the
reputation of the addresses. The absence of a match is then no clean result. The Tor exit list is
not a malware feed, so the line stays when that list names an address. An investigation of an older
release can hold no such fact, and its page has no such line.

**Closed panels:** the panels "Investigation" and "Alert details" are closed when the page opens. The
investigation timeline is closed too when the investigation ended. It is open while the
investigation is in progress. A panel that you open stays open until you reload the console.

**Citations that are not in the evidence:** a citation names a fact of the evidence that backs
the verdict. The citation check looks for each fact in the evidence of the investigation. Under
Cited evidence, the label "Not found in the evidence:" stands before the citations that the
check did not find. The citation step of the timeline states the counts. A note under the
headline states how many citations are not in the evidence of this investigation, and it names
each field of the headline among them. When no citation is in the evidence, the note says so.
The note does not change the confidence. A document in that group can still open, because the
grid can hold a document that the investigation did not read. When the model worked with tool
calls, a citation that names a tool, for example
`t_query_zeek_logs`, resolves only when the tool answered. A refused call, a failed call and a
tool that the model did not call resolve no such citation. A search with zero hits is an
answer. A citation that also names a field of the alert can resolve on that field. An
investigation that settles with no such work, or with one targeted query, has no list of tool
calls to compare. The citation check then looks for the words of the citation in the evidence.

A row of Alerts states the count too, for example "5 of 13 citations are not in the evidence."
The row and the page do not state it after an analyst overrides the verdict. The page does not
print the words "High confidence" beside such a citation. The number stays. The page states how
many citations are not in the evidence in the place of the words.

**Text that the sender sets:** a client writes its own User-Agent, HTTP host, server name and
payload. On a false positive, the label "Set by the sender of the traffic:" stands before the
cited fields that hold such text. The label states where the text comes from. An analyst
verdict shows no such label.

**Override of a verdict:** **Override verdict** opens a dialog with the new verdict and a
reason. The reason is optional, with one exception. A change from true positive to false
positive needs a reason, and the dialog keeps the save off until the field holds text. The
dialog names each case that the investigation has on record. The override does not change the
case. On an investigation that failed with no verdict, the button reads **Set a verdict**. The
page then shows the analyst verdict above the failure. After an override, the citations of soc-ai
stand under the label "Evidence that soc-ai cited".

When an override has no reason, the rows of Alerts, Investigations, and Needs you, the rule
page, and the campaign page read "Before &lt;name&gt; set the verdict, soc-ai wrote:" and the first
sentence of the summary.

**Person and time of a verdict:** a line under the headline names the person who set the verdict, with
the time and the verdict before it. The line says "in chat" when the person applied the verdict in
chat. When a campaign holds the decision, the page names the person who decided on the campaign and
the time.

**Presses before an analyst verdict:** an override and a verdict that an analyst applies in
chat replace the recommended actions. The lines under the verdict name each person who
acknowledged the alert, opened a case or added a comment before it. They state the time and the
case. When a person opened the case of a campaign with this alert, a line names the person, the
case and the campaign. The verdict does not close the case.

**Checks:** a line under the confidence states the evidence checks of the verdict in one
summary. It names each check that the verdict passed, with its basis, for example "The
verdict passed the evidence check: 1 tool call returned data." When no tool call returned
data, the line says so. It then names what the verdict rests on, for example a record that
soc-ai gathered before the model started. The line says that the verdict passed the
citation check only when each citation resolved. Otherwise it gives the count, for example
"1 of 2 citations resolved." It names each check that held the verdict, for example "The
coverage check lowered the confidence." An analyst verdict and a pipeline error have no
such line, because no check of the model stands on them.

Under the checks, a line states the reads of the grid that failed and each cluster that did not
answer. The verdict then rests on an incomplete read. The **Host context** panel says when
soc-ai could not read all alerts on the host.

While an investigation runs, a step that failed has a warning mark. After a failed read of the
grid, the page states the longest time that the investigation can take.

**Steps that did not run:** a warning icon marks a follow-up check that could not run or that
soc-ai refused. A closed row of follow-up queries counts them, for example "16 follow-up
queries · 12 could not run".

**Machine names:** a report names a machine only when a record, the Hosts data or a note of an
operator holds the name. soc-ai puts the address in the place of each other name that has the
form of a machine name with a number. The address must be in a record too. If the report gives no
address for the name, soc-ai removes the sentence. It also removes each sentence that holds such a
name and an address that no record holds. If no sentence is left, the verdict becomes Needs more
info. The text of a case follows the same rule. The step "Corrected the machine names that no record
holds" lists the names. The check does not read an address in a sentence without such a name. For
the check, a sentence ends at each full stop before a space and at each line break.

**Drawer:** in the drawer the action stands under the headline and the limits of the verdict.
The whole summary, the confidence and the cited evidence follow the action.

**Open question:** when a verdict that needs more info has no recorded question, the row of
Needs you and the page state one sentence of the reasoning after "The reasoning says:".

**Notes under open questions:** the model can ask who a machine is when its own tools found no
name. The Hosts data of soc-ai can name that machine at the time of the page read. The question
then has a note, for example "soc-ai now names 10.20.10.24 as ws-sales-04, a workstation." The
question stays on the page, because the model asked it with the evidence that it had.

**Rows of a tool call:** open a step of the investigation timeline to see the rows that
the tool returned to the model. A Zeek query, an event search and a raw event read have
rows. The table shows ten rows on each page and leads with the time and the addresses.
Press the arrow of a row to see all fields of the row. A long value wraps and is never
cut. A row with a document id has the button **Open the document**. The page receives at
most 50 rows for each step. A line under the head of the table states that bound when it
applies. A second line states when the tool found more records than the model saw.
Security Onion can stop the count of a large search. The line then says "at least". When
the settings name the address of Security Onion, the link **Open this query in Security
Onion** opens the same query on the Hunt page. The link carries no time range, so the Hunt
page uses its own default range. The demo shows no such link, because its grid is a local
mock. soc-ai removes each credential from the values before the page shows them.

## Campaigns

The Campaigns screen is at `/app/campaigns`. The list holds one row for each
active campaign, the newest last event first. A row states the campaign, the
state, the stage, the actors, the targets, the period and the alert events.
Select the title of a campaign to open the campaign page.

Three filters are above the list: "All", "Waits on you" and "Decided". "Waits
on you" keeps the campaigns with no decision. "Decided" keeps the campaigns
with a decision in force: closed, authorized or with a case. A fourth filter,
"Beyond the authorization", keeps the campaigns with an investigation beyond the
authorization. It shows only when there is such a campaign.

The page has a time filter on the last event of each campaign. The default is
all time. Each row takes a selection, and the head of the list selects each
campaign that matches the filter. The bulk bar offers Acknowledge, Dismiss and
Archive. The chip **Archived** shows the archived campaigns, and the bar then
offers Restore. An archived campaign states no wait. See [Bulk bar](#bulk-bar)
and [Archive](#archive).

Each campaign surface shows one state chip. The chip states the decision in
force, else the activity of the campaign:

| Chip | Rule |
|---|---|
| Open | The campaign has an investigation event or an alert of a confirmed rule in the last 8.6 days. |
| Ended | The campaign has no investigation event and no alert of a confirmed rule in the last 8.6 days. |
| Closed | An analyst closed the campaign. A closed campaign that is not ended opens again on new activity. For an ended campaign, new activity starts a new campaign. |
| Authorized | An authorization covers the campaign. The hover text states the expiry of the authorization. |
| Case | A Security Onion case holds the campaign. The hover text states the time of the case. |

An "Open" chip or an "Ended" chip with no decision has the warning color. The hover text then
states that the campaign waits on a decision. On the campaigns list, on the campaign chip of a
row and on a host page, such a chip reads "Waits". The header of the campaign page shows the
state chip beside the stage in each state. The header of the campaign page, the campaigns list,
the campaign chip of a row, the strip on an investigation page and the host page show the same
chip.

The campaigns list and the header of the campaign page also state the activity
beside the chip, with or without a decision. An open campaign reads "Quiet since
&lt;time&gt;. Ends after &lt;time&gt; with no new event." The first time is the last
activity. The second time is 8.6 days later. An ended campaign reads "Ended
&lt;time&gt;, after 8 days with no new event."

The campaign page opens with one brief: the title and the bottom line. When the campaign reached
two stages or more, the list "What happened" follows the bottom line. The list states each stage
at its first proof, in the order of time, with the two machines of the investigation that proves
it. The first step states its time, and each later step states the gap to the step before it. A
stage lower than the stage of an earlier step reads "first proof of" before its name. For
Access, the timeline infers the earlier time from the later stage. Code writes each step. A
second line quotes the headline of the investigation that proves the stage, after the words "The
investigation states". These words link to that investigation. The model wrote the headline. The
row "Decision in force" states none, authorized, closed or a case, with the buttons that change
the decision. With a case, the row also names the verdicts that a person set on the alerts of
the case after the case opened. The case keeps its alerts. The side of the brief, "What waits on
you", lists what waits, with the write buttons. After a close with alerts left to acknowledge,
it reads "Follow-up". The timeline, the attack graph and the stage ladder follow the brief. A
campaign of one alert shows the attack graph only. The folds follow the graphics. The alerts,
the machines and the changes come first. Activity beyond the authorization stands above them,
when there is any. The fold "Activity and order of events" states each fact of the activity on a
labeled line: the period, the last event, the end and the alerts. The fold also states the first
time of each stage that the campaign reached. The time axis of the timeline fits the activity.
The left end of the axis names the zone, UTC. It also names the date when no tick states one. A
separate lane holds the decisions and the newest hunt that read the campaign. A decision or a
hunt outside the axis sits at the near edge. One such mark names its side and its time, for
example "Hunt: new activity, later at 2026-12-21 14:59 UTC". Two or more marks at one edge stand
side by side, one place for each color. One label counts them, for example "2 decisions and 1 hunt
after the activity." Each legend holds the marks that its graphic draws. The key of the timeline
also names the band of an authorization and the band of the time since an earlier decision.

In a phone window, the fold "Investigations" shows each investigation as a block. A graphic or a
table that is wider than its panel scrolls sideways, and a line above it says so. A keyboard
scrolls it with the arrow keys.

[Hunting](HUNTING.md#campaigns) describes the campaign page, the links, the
stages, the end of a campaign and the decisions.

## Hunts

The Hunts screen is at `/app/hunts`. The heading is "Hunts", the word of the
sidebar. **New hunt** at the right of the heading opens the composer on each tab.
The screen has one tab for each job:

| Tab | Address | Job |
|---|---|---|
| Leads | `/app/hunts` | Hunt a lead or dismiss it. |
| Hunts | `/app/hunts?tab=hunts` | Start a hunt, and read what each hunt found. The scheduled hunts are under the list. Only an admin can change a schedule. |
| Analytics | `/app/hunts?tab=analytics` | Read the hits under the analytic that wrote them. Approve, reject or change an analytic. The table of the analytics and the Lead quality block follow the hits. |

The label of the Leads tab counts the leads that need a decision. The label of the Hunts tab
counts the hunts of the window. The label of the Analytics tab counts the analytics and states
the unread shadow hits. The hover of each label states the window of the count. The sidebar
badge on the Hunts item shows the leads that need a decision. The hover of that item states the
hits to review.

The time filter is in the header and applies to each tab. The hover text of a
dim mark beside the filter states what the window holds on the tab on screen. The leads that need a
decision or are in progress show at any age, and the two tabs state "at any
age". The All tab of the leads reads the window. An unread shadow hit shows at
any age. The table of the analytics reads the window, and its column heading
states the window.

A lead hunt row states an observation that the hunt started on. With 2 to 11
observations, the row also states their count. For an alert, the row gives the rule name
only.

The chip **Archived** of the hunt list shows the archived hunts of the window. The
chip Archived of the leads shows the archived leads of the window. Under a host
filter it shows the archived leads of the host at any age. Restore puts a lead
back. The bulk bar of the hunt list offers Archive, and the bulk bar of the leads
offers Dismiss and Archive. See [Bulk bar](#bulk-bar) and [Archive](#archive).

An address with no `tab` opens the Leads tab. Two types of older links still
open the tab that they mean. A link with a filter of the hunt list or with the
composer opens the Hunts tab. A link with a hit filter or a hit anchor opens the
Analytics tab.

The page holds no threat block and no queue strip. The [Needs you](#needs-you)
page holds the threats that wait and the queue. The authorized activity cards
are on the Investigations page.

The page of one hunt opens with the brief, one framed block. The head row holds the title and a
meta line: the type of the hunt, the start time in UTC, the elapsed time and the starter. The brief
then answers three questions:

- **Why soc-ai hunted.** A lead hunt names the lead and states up to three observations that formed
  it, newest first, with the event time in UTC. The block counts only the observations that soc-ai
  recorded before the hunt started. It states how many are newer. A campaign hunt names the campaign
  and the change that started the hunt. A scheduled hunt, a catalog hunt and a manual hunt state the
  schedule, the analytic and its window, or the question of the analyst. **Show the objective**
  opens the whole objective.
- **What the hunt found.** The outcome chip, the confidence of the hunt, the first two sentences
  of the answer and one line with the findings by type. A hunt that stopped states the reason. A
  chip can claim another assessment than the hunt states. A line under the chip then names the
  assessment and the fact that decides the chip. When an investigation needs more info, the
  brief states that verdict first. The answer of the hunt follows with the label "Hunt answer:".
  When each threat finding is a false positive, the chip reads "No threat confirmed" and the
  confidence does not show. When a person set a verdict, one line names the person and the time.
  A small line names other true positives of the same time range.
- **What waits on you.** The lead decision, the actions that wait on an investigation, a finding
  with no verdict, a hunt that states a suspicion, or the state of the lead. The words follow the
  flow strip, which closes the brief. When no decision waits, this part reads **Next step** in a
  neutral frame. An older hunt of a lead links the newer hunt in place of **Hunt again**.

A line under the outcome states the reads of the grid that failed and each cluster that did not
answer. The answer of the hunt then rests on an incomplete read.

The page is one column at every width. Under the brief comes the visual summary: the host
and finding map, the charts of the model and a closed fold with the counts by severity and
by host. A press on a finding of the map opens the card of that finding. The map shows
when a finding names a host or an address. An address that only the title of a finding names has a
neutral line, and it is no host of the hunt. A threat finding with the verdict false positive has a
light grey mark and a neutral line. The visual summary shows when the hunt has a host, an address or
a chart. It also shows while soc-ai investigates the findings. The recommended actions, the hosts
and the MITRE ATT&CK techniques follow as one band of cards. The findings follow, then the whole
narrative in a closed fold when it holds more than two sentences, and the Event timeline. Three
folds follow: the history of the lead, the diff with the last complete hunt, and the Hunt timeline.
The Hunt timeline is open while the hunt runs. The closed fold "What a hunt is" ends the page.

A lead settles when the lead hunt finishes. Only the lead hunt closes a lead. A lead hunt that
found no threat closes the lead. The lead then shows under Closed with the pill "Closed". The
lead page reads "Closed · No threat", and the hover text states "Closed. The lead hunt found no
threat." When an alert of the lead has a true positive verdict, the lead page reads "Closed · Hunt
found no threat" in a neutral tone, and it states the count of these alerts. The page reads "Closed
· No threat confirmed" when each threat finding of the hunt is a false positive. A lead hunt closes
the lead only when the hunt read the evidence of the lead. A lead stays under Needs decision if the
lead hunt could not read all evidence, or if an earlier hunt found a threat. A finding that linked
the lead to other leads also keeps the lead under Needs decision. The lead page states the reason. A
hunt that found a threat or a visibility gap leaves the lead under Needs decision. If the lead hunt
could not run on two attempts, the lead stays under Needs decision with the pill "Hunt stopped" and
with Hunt again. Another hunt that reads the lead records an answer and closes no lead.

[docs/HUNTING.md](HUNTING.md) is the full guide. The guide covers the five nouns, the
path from a hit to a lead and from a lead to a hunt, and the shadow week. The guide
also covers the settings, the command line and the API routes.

## Hosts

The Hosts screen is at `/app/hosts`. The screen holds what soc-ai concluded about
each machine on the network, and what the operator declared about each machine.
The screen has two parts: the list and the host page.

![The Hosts list: one row for each machine](img/screenshot-hosts.png)

**The list** at `/app/hosts` gives one row per machine. A machine is the set of
addresses that soc-ai holds to be one device: the addresses an agent reports, the
container bridge that agent owns, a DHCP lease by MAC, or a name that only one
machine carries. A row holds the host name and the source of the name, the
primary address with the count of the other addresses, the agent, the role, the
event count, the first-seen time and the last-seen time.

The list opens in the attention order: the machines with work that waits come first. Every
column header sorts both ways. The Role, Agent, Activity and First seen headers hold filters.
One search box matches a name from any source, an address with an exact match first and a
prefix match next, a MAC, the OS, the role and the agent name. The search reads every machine,
with or without the activity filter. The URL holds the search, the sort, the filters and the
page, so Back and a reload keep those values. Click a row to open the machine. In a narrow
window the table scrolls sideways inside its panel, and a line above the table says so.

The note beside the time filter names each window. The Events column counts the days before the
last sweep, and the time filter does not change it. In a window narrower than 768 px, the work of
a machine stands under its name, and the list has no Work column. Press **Attention order** to
sort on the work.

The fold "Census of the network" is above the table. The fold is closed at
first. The page header states the count of the machines. The fold holds six cards
for the whole network, with a role bar under the cards. Each card is a link to the list filter that the card counts: Machines, With
an agent, Without an agent, New, Host records to rebuild and Conflicts.
The filters never change the cards. The card of the new machines counts the
window of the page and names it, for example "New in the last 24 hours". Its link
keeps the window of the page. Host records to rebuild counts the records
that are out of date, failed to build or were never built. The sweep rebuilds
those records on the sweep schedule.

The "Work" column states the work on each machine. Each count states its
window. "2 true positives wait on you" counts the true positives of the machine
that wait on a decision, at any age. "Campaign 1 waits on you" names a campaign
of the machine that waits on a decision. "1 lead waits on you" counts the leads
that name the machine and wait on a decision. The lines of a wait are amber. "5
true positives in 7 days" counts the true positive verdicts on the machine in the
window of the page. "1 open lead at any age" counts the other leads that name the
machine and are open or hunting now. "3 departures in 7 days" counts the
departures from the baseline in the window of the page. Each count states its
span. The waits and the open leads count at any age, and the page states that.

The Work header sorts by the attention order, and the list opens in that order.
This order has one direction. A second press on the Work header keeps it.
The machines with true positives that wait for a decision come first. The
machines with open leads come next. Then come the machines in a campaign that
waits on a decision, the machines with departures in the last 7 days, and the
machines in each other campaign. A row names the newest active campaign of the
machine in a chip under the host name. The Attention order chip applies the same
order from any other sort.

The page header gives the time of the sweep data, for example "State of
2026-12-08 04:00 UTC." The header adds "Automatic sweeps are off." when the
schedule is off. A row whose agent last reported more than a day before
carries a stale mark. A count that soc-ai could not read shows a dash. That count
never shows a zero.

![The page of one machine: the brief with Identity, Behavior and Work, the Peers graph, the Volume chart and the Users list](img/screenshot-host.png)

**The host page** at `/app/hosts/<machine>` holds these parts, top to bottom. An
old link by address still opens the machine page with that address in focus.

- **The banner** names the machine. The banner uses the hostname if any source
  knows one, and the address if no source does. The banner also carries the role,
  the source of that role, the OS, the criticality, and whether an agent on the
  machine reports. "No agent reports from this machine" means that the network
  supplied every field below. The host reported nothing to soc-ai. The banner is
  one frame with three labeled parts. "Identity" and "Behavior" are in the main
  column, and "Work" is at the side. The rail at the left is red for a true
  positive or a threat, and amber for other work that waits:
  - "Identity" states the primary address, the agent, the identity sentence and
    the campaigns of the machine.
  - "Behavior" states the departures from the baseline in the window of the page, with the time
    of each one and the lead that holds it. The time of a rate departure is the start of its
    events. Another departure shows its newest event. A departure with no event time shows the
    time of the sweep. With no departure the row reads "soc-ai measured no departure from the
    baseline in the last 24 hours." The words "The machine behaves as usual." come first only
    when the machine has no true positive, no lead and no campaign. A machine with no measured
    profile reads "soc-ai has no baseline for this machine." A machine with no event in the
    window reads "The machine sent no event to the grid." soc-ai then cannot compare the window
    with the baseline.
  - "Work" lists the open leads and the verdicts on the machine. When no true
    positive waits, the part also counts the investigations at any age. Each
    line ends in a link that names its target.
- **The time filter** sets the window of the page: 24 hours, 7 days, 30 days or a custom window.
  The page opens on 24 hours, and the address keeps the window. Each count on the page reads
  that window: the accounts that authenticated, the connection volume, the alerts, the verdict
  lines, the confirmed threats, the investigations and the observations. A line with another
  scope names that scope, for example "at any age".
- **Four counters** cover the accounts that authenticated, the connection
  volume and the alerts in the window. A link under the alert count opens the
  alerts of this host over the same window. The fourth card, "Services", holds
  the services that the host answers on. Its label names the source: the profile
  or the last sweep. The services are a fact
  of the machine from the profile or the last sweep, so the time filter does not
  change the card.
- **Peers, volume and users** over the window of the page. In a window narrower than 480 px, a list
  under the map states the name, the address and the events of each peer. The panels follow the
  banner. A dashed line on the volume chart marks the time of each departure from the baseline. The
  text under the chart counts the departures with no mark, for example "1 more ended before the
  start of this chart."
- **12 field cards**, one for each dossier field.
- **The Leads panel** lists the leads that name the machine, with the tabs of
  the Leads tab of Hunts. The panel shows only when the machine holds a lead.
- **The behavioural profile**, one row for each dimension of the host's baseline.
  Each row carries a coverage chip: measured, learning, blind, behind proxy or
  unmeasurable. A blind row reads "cannot be measured:" and the reason. On a
  host with an agent, the reason names the missing plane and the planes that the
  host ships. An example is "this host ships no endpoint process events. It ships
  host logs and osquery." The console reads the planes from the grid. When the
  grid cannot answer, the reason names host logs only. An unmeasurable row reads
  "not measured:" and the reason the grid gave when the grid refused the query.

An internal address opens here from anywhere in the console. Alert rows, the peer
graph and old `/entity/<ip>` links all redirect to the host page. An external
address still opens the Entity screen, because the sweep builds hosts inside the
`internal_cidrs` only.

**The page of an address that no machine holds** is at `/app/entity/<address>`. The breadcrumb
names the type of the value: "External address" or "Address". A user page and a domain page read
"User" and "Domain". The header states the newest observation, the open leads, the newest lead,
the newest hunt finding and the true positives that name the value. For an address, it also
gives the count of the alerts that name it in the window, with a link to those alerts. The chip
gives the type of the value. A value with no record starts with a sentence that says what it is.
When a loaded feed lists an external address or a domain, the header names the feed. For a stale
feed file, the header also states the age of the file. A value that no feed lists gets no line.
A chart follows with each investigation and each hunt finding at its time, in UTC. An
investigation sits at the time of its event. A mark opens its record. Records at one place share
a mark with a count, and that mark opens the newest one. The line under the header gives the
time when soc-ai wrote the first and the last record. For an address, a graph shows the machines
that exchanged traffic with the address in the window, and a second panel shows the connection
records by time. The time filter sets that window: 24 hours, 7 days, 30 days or a custom window.
The page opens on 24 hours. The timeline, the counts and the lines of the header read the window
too. The count line names the window one time and leaves out a count of zero. It also leaves out
a count that the lines above state. The count of what waits on you holds each investigation of
Needs you that names the value, at any age. The alert, the lead or the hunt finding of the
investigation can name it. The leads, the observations and the list of the records follow.

### The two lanes

Every field holds up to 2 answers, and one answer never overwrites the other:

- **inferred** is what the sweep concluded. The inferred answer carries a
  provenance rung that names the type of signal, a confidence, and the evidence
  under **Why?**.
- **operator** is what the operator declared. soc-ai stores the operator answer in
  separate columns, so no rebuild can overwrite the operator answer.

soc-ai stores no "current value". The page resolves each field at read time. The
page takes the operator lane first. The page then takes the inferred value if
that value clears the confidence floor `dossier_min_confidence` and a
re-confirmation falls inside the freshness window `dossier_staleness_hours`. A
field that resolves to nothing names the failed test. The reason is that
"no signal yet" and "observed but too weak to assert" are different answers.

### Declarations

On any field card:

- **Declare a value** writes the declared value and an optional note. The card
  records the name of the operator and shows the value back. On a field that
  shows a value or a guess, the button reads Edit. Three fields hold structured values
  and take JSON: services offered, activity profile and management plane.
- **Remove my declaration** deletes the override. The button states the result.
  The answer from the sweep then applies again or shows as a guess, or the field
  goes back to unknown.
- If the sweep disagrees with a declared value, the card says so and names the
  type of disagreement. There are three types: the evidence points elsewhere, the
  evidence for the declared value is gone, or the address appears to have
  rebound to a different machine. A rebound needs a hostname or a MAC that changes
  to a different value. A value that appears for the first time is not a rebound. Only an address with a
  declaration shows a rebound. Then the operator has two choices:
  - **Use the sweep's answer** drops the override and takes the answer from the sweep.
    The button names that answer. Confirm the choice with Replace my declaration.
    When the sweep has no answer, the button reads Withdraw my declaration.
  - **Keep mine** keeps the declared value and pauses the question for a period.
    The period doubles with each press, up to 90 days. The button names the
    declared value.

An analyst sees all of this as read-only. Only an admin can declare a value,
accept one, keep one, or run a sweep.

soc-ai shows a disagreement only if the disagreement repeats. soc-ai prompts the
operator after 3 consecutive builds disagree. `dossier_conflict_min_observations`
sets that count. soc-ai prompts at most once per field per 14 days.
`dossier_conflict_prompt_interval_hours` sets that interval. One build that
agrees resets the count.

### Dossier sweep

The scheduled sweep is off by default. `dossier_schedule_enabled` controls the
scheduled sweep. A sweep covers hundreds of hosts and runs several Elasticsearch
queries for each host. The operator decides when the sweep runs. The Hosts screen
stays empty until the sweep runs once. An empty screen means that the sweep has
not run yet. The behavioural baseline does not wait on this schedule. The profile
sweep rebuilds the baseline when the baseline is older than the dossier refresh
interval, and a scheduled dossier refresh rebuilds the baseline too.

- **Rebuild now** on the Hosts screen runs a sweep in the background and reports
  what the sweep built. Only an admin sees the button.
- Settings → Host dossier turns on the schedule and sets the interval of the
  schedule. Every setting there applies with no restart. The next sweep reads
  each setting.

### Host identity

A machine is a set of addresses that soc-ai holds to be one device. The sweep
builds the machines at the end of each run. The per-address dossier stays under the machine. The
dossier holds the facts that an alert joins on.

The sweep applies five rules in this order. A rule never moves an address that
a stronger rule placed.

1. **Agent:** one agent is one machine. The addresses of the machine are the
   internal values of `host.ip` that the agent reports. Link-local addresses do
   not count. An address that two agents report belongs to neither agent.
   Docker's `172.17.0.1` is an example.
2. **Bridge and container:** an agent that reports a bridge gateway owns the /24
   of that gateway. A gateway is an IPv4 address that ends in `.1`. An address
   in that /24 that the endpoint sensor of the agent sees is a container on the
   machine. Other datasets can also see the address. The address stays a
   machine when another agent claims the address or a DHCP lease names the
   address. A container is not a row in the list. The machine page lists the
   container.
3. **DHCP lease:** an address that a lease gave to one MAC belongs to the
   machine of that MAC. An agent owns a MAC when the agent reports the MAC and
   reports 8 MACs or fewer. A container host reports one MAC for each container,
   and a host with hundreds of MACs owns none. A MAC that no agent owns is a
   separate machine. If two MACs held one address in the window, the newer
   lease wins.
4. **Unique name:** a network-only address joins an agent machine when the
   strong DNS name of the address has the short name of that machine. A short
   name that two machines share joins neither machine.
5. **Single address:** an address that no rule placed is a separate machine.

| Item | Rule |
|---|---|
| Machine key | `agent:<agent id>`, else `mac:<mac>`, else `ip:<address>`. The key stays the same across sweeps. |
| Merge | An agent that appears on a machine soc-ai knew by MAC or by address takes that machine. The machine page lists the older key. |
| Primary address | The agent address with the most events, else the newest lease, else the only address. |
| Name | A declaration, else the agent `host.name`, else the newest lease hostname, else the strong DNS name of the primary address. The machine keeps every name with the source of the name. |
| Events | The sum over the addresses of the machine. An address that only the agent of the machine reports counts the agent's own documents for that address. |
| Last seen | The newest event on any address of the machine. Under the Last seen sort, the server reads the grid for every machine of the list and sorts on that value, so the order follows the cell. When the grid does not answer, or the network holds more than 1,000 addresses, the list sorts on the newest event that the last sweep saw. Under another sort, the console reads the grid once for the page. |

An agent's own name and a DHCP lease hostname are the names that come from the
machine. The sweep keeps these names when a name is a public top-level domain,
such as "nexus". The sweep still drops a bare DNS name that is a top-level domain.

The sweep reads DHCP leases in two shapes. Security Onion 3.x writes
`client.address`, `dhcp.assigned_ip`, `host.hostname` and `host.mac`. Older
grids write `source.ip`, `dhcp.hostname` and `dhcp.client.mac`.

An address that no census has found for `dossier_stale_address_days` leaves the
dossier table. The default is 30 days. An address with an operator declaration
stays. The machine keeps the address in the history of the machine. A sweep
whose census failed removes nothing.

If the census, the agent pass or the DHCP lease pass fails, the sweep keeps the
machines that the sweep has. The run records the error. The key of a machine
therefore never changes because one pass could not read the grid.

The observations, the profile and the entity page of a host read every address
and every name of the host's machine. A first label of a name joins only when no
other machine has that label. A value that names no machine reads only that value.

The machine endpoints:

| Route | Answer |
|---|---|
| `GET /api/v1/hosts` | One row per machine, searched, filtered, sorted and paged. |
| `GET /api/v1/hosts/summary?activity=` | The cards and the counts in the column menus. Each count equals the list total of one filter with the same `activity`. The default is `all`, and the cards use that default. The column menus send the activity of the list. |
| `GET /api/v1/hosts/resolve?value=` | The machine key of an address, a name, a MAC or an agent id. 404 when no machine holds the value. |
| `GET /api/v1/hosts/{key}` | One machine: each address with the address type, the containers, the MACs, the merged keys and the dossier of the primary address. |

The list takes these parameters. An unknown value is a 422 that names the legal
values.

| Parameter | Values |
|---|---|
| `q` | Search. The search matches each name from any source, each address, each MAC, the OS, the role and the agent name. Case does not matter. An address matches exactly or by prefix. A name or an address equal to the query ranks first. A name or an address that starts with the query ranks second. Other matches rank last. The `sort` orders the rows inside one rank. Search ignores `activity`. |
| `sort`, `dir` | `name`, `address`, `role`, `agent`, `events`, `first_seen`, `last_seen`, `findings`, `attention`, with `asc` or `desc`. `last_seen_source` in the answer states the value that the `last_seen` sort read: `grid` or `sweep`. The address sort is numeric. Empty values sort last in both directions. |
| `role` | A role, `unknown`, `low_confidence` or `stale`. |
| `agent`, `declared`, `named`, `conflict` | `yes` or `no`. |
| `activity` | `active`, the default, keeps the machines with events. `all` keeps every machine. |
| `seen` | `new` keeps the machines first seen in the last 7 days. |
| `health` | `broken` keeps the machines whose primary address has no clean build. `attention` adds the machines whose build is older than the staleness window. |

## Status

![The Status page: the Analytics panel with the sweep status line and one row for each analytic](img/screenshot-operate.png)

The Status page is at `/app/operate`. The sidebar names the page Status. The page
shows the state of the system and of the automatic work. The live panels come
first: Dependencies, Setup health, Auto-Investigate, Verdict quality, Enrichment
posture, Scheduled jobs, Analytics and Escalations awaiting an answer. The panel
"Checks in Settings" follows, with three rows. Each row names one thing that
soc-ai can prove, and links to the screen that holds the proof. The rows carry
no live status.

An analyst cannot open Settings. For an analyst, the page shows no link to a job setting, and it
leaves out Verdict quality, Enrichment posture and "Checks in Settings". One line at the end says
that an admin changes these values.

**Dependencies** shows Security Onion, Elasticsearch, the model gateway and the audit trail.
Each row says up, slow, degraded, down or unknown, with the reason. For an admin, each
connection row links to Settings > Connections. While the model gateway is down, its row states that
soc-ai cannot investigate, hunt or answer a question. While Elasticsearch is down, its row states
that soc-ai cannot read alerts or investigate. While Security Onion is down, its row states that
soc-ai cannot acknowledge, escalate or comment. A row that soc-ai could not read says unknown. That
row never says up. The panel and the health pill in the top bar show the same read. Press the pill
to see the same rows. While PCAP is on, the panel of the pill also has the row Sensor PCAP. The
console reads the state each 10 seconds, and each 15 seconds while a dependency is not up or soc-ai
does not answer. When each dependency was up and a read waits more than 4 seconds for its answer,
the pill reads "checking" and no row says up. The Security Onion row says degraded after a write that Security Onion refused or
did not answer. A write with no answer can have landed, so the row says that Security Onion did not
confirm it. For an acknowledge or an escalation, a later read that finds the result removes that
write. No read removes a comment, or a case write of a finding or a campaign. The next write that
Security Onion takes clears the record. A restart of soc-ai also clears it. While automatic
acknowledge and continuous Auto-Investigate are on, a pause of automatic acknowledge for Security
Onion also makes the row degraded.

The health pill reads "soc-ai does not answer", with a red dot, when soc-ai does not answer two
reads. It reads "health check failed" when the two reads got another error, such as HTTP 500. A
page that you did not open before then shows "This page did not load". Press **Load the page
again** when soc-ai is back.

The audit trail row reads the record that the server keeps of its own audit writes. The row says
down when the latest audit write failed. Under `AUDIT_FAIL_CLOSED=true`, each acknowledge,
escalation and comment then stops. The row says degraded while soc-ai writes the audit records
to an older index, because the grid has no free shard. The row also says degraded for one hour after
a failed audit write. Its first line then names the failure and says that the audit writes succeed
again. The row states the time when that hour ends. For an admin, the row links to the audit trail
settings. The header status shows the same row as **Audit trail**.

**Scheduled jobs** shows each job that runs with no operator. The jobs are continuous
Auto-Investigate, the dossier sweep, the discovery scan, the audit chain check, the nightly
quality eval and the backup. Each row shows the state, the last run, the last result and a link
to the setting of the job. A host job or a person starts the backup, and soc-ai cannot see the
schedule. The **Backup** row shows the age of the newest archive. It reads recent up to 48 hours and
old after that. It reads not found when soc-ai finds no archive. Two more rows state a switch and
show no last run. **Automatic acknowledge** says whether soc-ai acknowledges a false positive, and
from which confidence. The row shows failed during a pause of automatic acknowledge. **Automatic
hunts** says whether a lead, a campaign or a schedule starts a hunt. The row counts the automatic
hunts in progress. The row shows failed when the last automatic hunt of the past 24 hours failed. An
analyst can read both rows. One line under the list names the jobs that only an admin can read: the
discovery scan, the nightly quality eval and the backup. An analyst can also read if continuous
Auto-Investigate and the dossier sweep are on, and how often they start. The fold **About these
jobs** names the alerts that automatic acknowledge leaves for an analyst. The audit chain row tells
a clean check from a check that could not read the audit index. The audit chain row reads failed
when the window held no audit record and the audit writes failed in that window. An empty window is
then no proof of an intact trail. The continuous Auto-Investigate row shows failed when
investigations fail with the same error. The row also shows failed during a pause and when an alert
reaches the retry limit. The row title names the error. When a sweep starts no investigation and
failed alerts wait to retry, the row gives the count of those alerts. soc-ai keeps some of these
times in memory, so a restart clears those times.

The time filter stands in the head of **Escalations awaiting an answer**, and it sets the
window of that list. The default is 30 days. All time shows every claim. The count of the failed
investigations in the Auto-Investigate panel always covers the last 30 days.

**Escalations awaiting an answer** lists each escalation claim that has no answer from
Security Onion. A claim whose case create or attach got no answer is in the list at once.
Its row names the case number or the title to look for. Each other open claim is in the
list after 15 minutes. Each row links to the alert of the claim. The count chip names the
window, for example "2 unsettled · last 30 days".

Select **Check Security Onion now** on a row to compare that claim with Security Onion.
soc-ai reads the case links and the alert, and writes nothing to Security Onion. When a
case holds the alert, soc-ai settles the claim with that case. When Security Onion shows
no case for the alert, soc-ai releases the claim. The alert can then be escalated again.
The claim stays open in six cases:

- The claim is less than 15 minutes old, and soc-ai found no case. The check looks for the
  case at once, but it releases no claim before 15 minutes.
- Security Onion marks the alert escalated and shows no case link.
- The case create or the attach of the claim got no answer, and Security Onion has the case open.
  Attach the alert to that case, or close the case. Then check again. When soc-ai knows the
  case by its title only, the case can be for other machines. If it is, open a case for the
  alert in Security Onion.
- An escalate of the alert took the claim during the check.
- Security Onion does not answer, or answers in part.
- soc-ai cannot read a case document in Security Onion.

The panel states the result in one sentence. One check runs at a time. The audit
trail records each settled claim as `escalation_claim_settled`.

The Analytics panel shows the analytic sweep. The scheduler runs the analytic
catalog as a sweep with no model call. If no analytic fires, the
sweep leaves no trace anywhere else in the console. Use this panel to confirm that
the sweep runs.

The status line says whether the sweeps are on, how often the sweeps run, how far
back the sweeps look, and when the last sweep ran. With the sweeps off, the line
still shows the other three. A `soc-ai spec-sweep` run by hand leaves the same record with the
same look-back. The interval then reads "once enabled", because that is the
schedule the flag would start. The line also says how to turn the sweeps on.

The rows of the Analytics panel are in a closed fold. The line of the fold counts the
analytics that need an operator: failed, blind, with no measured host, with no scored
host, or with events that soc-ai could not count. Open the fold to see the rows. A legend
above the rows says that the counts cover the last 24 hours. Each analytic then gets a
row. The row holds the level of the analytic and the number of times the analytic fired in
that window. The row also holds how many of those hits were fresh or already handled. The
row also holds the last sweep time, the last firing time, and 3 markers.

**Shadow ×N** is amber and carries a count. The shadow marker means some sweeps in
the window were `spec-sweep --shadow` runs. A shadow sweep counts the hits that
the sweep would have reported as fresh. A shadow sweep never counts those hits as
fired. On a marked row, "fired 0 · fresh 2" comes from the shadow sweeps. The
analytic holds back no hit. A condition that a shadow sweep saw is fresh again to
the live sweep that follows. The fresh count is therefore per sweep.

**Blind** is amber. The blind marker means that the precondition of the analytic
matched nothing on the last sweep. The telemetry that the analytic reads is
absent. An absent telemetry plane does not mean a clean grid.

**Last sweep failed** is red and states when the sweep failed. The marker means that the sweep
failed on that analytic. Hover over the marker for the reason.

The row of a profile analytic also carries a coverage cell. The cell gives how
many entities the last sweep measured against a learned baseline and how many the
sweep read blind. The Analytics tab of Hunts also gives the age of the baseline, as
in "baseline 3 h old". It adds "stale" if a rebuild was due and did not happen. It
reads "baseline unmeasurable:" and the reason the grid gave when the grid refused
the query that builds a dimension.

An analytic that no sweep has reached yet reads "not yet swept". A row of zeros means
"swept, saw nothing". The panel refreshes every 5 minutes.

- **Model fitness** proves that the model is fit before triage depends on the
  model. The row links to Settings → Agent.
- **Audit chain** proves the tamper-evident record is intact. The row links to
  Settings → Diagnostics, and that screen carries a Verify audit chain button.
  Press the button. The check reports one of 5 outcomes:
  - intact. A green check. soc-ai verified the records.
  - partial verification. Amber. The scan stopped at the start of the chain and
    did not cover the whole chain.
  - intact within N epochs. Amber. Every restart has a separate verified trail,
    but soc-ai cannot link one restart boundary to another. This outcome does not
    claim one unbroken chain. Read the paragraph below.
  - tampered. Red. The message names the sequence number and the restart where
    the chain broke.
  - couldn't verify. Amber. The console could not read the chain at all.

  Only a full, single-epoch, uncapped scan gets the green check.

  A chain that spans more than one epoch is not proof of a problem. A process
  restart cannot link back to the records before the restart. This is expected
  behaviour. A bug that is now fixed once turned restarts into 134 epochs. The
  Diagnostics panel holds the details. The console names that state. The console
  reports no tamper at a boundary.
- **Diagnostics** is the doctor's view from inside the app. The row links to
  Settings → Diagnostics.

Backtest and Runbooks are pages of the Operations entry of the sidebar. The Verdict quality panel is
on this page.

### Setup health

The Setup health panel is on Status, under the dependencies. The panel is
persistent: it never hides. The Dashboard held this panel before the design
refresh of 2026-11-22.

A clean card is one compact line, "All checks pass.", with the time since that
check. On a degraded card an admin sees each failing or warned check by name,
with the detail of the check and a hint if one exists. The card also carries a
Re-check button. Re-check forces a fresh check past the 10 minute cache. Use
Re-check after a fix. A re-check that fails reads "The re-check failed. Try
again." A failed re-check leaves the last known-good rows on screen. An analyst sees a count and a pointer
to Settings → Diagnostics. An analyst never sees the row names.

The card reads the same checks as the doctor, without the model fitness probe.
That probe can take a few minutes, and a poll of the page cannot wait that long.
Fitness stays on the model battery in Settings.

### Verdict quality

This panel of Status holds the trend from the nightly micro-eval. See
[DOCKER.md](DOCKER.md#nightly-quality-micro-eval-schedule)
for how to schedule the micro-eval. The badge names the instrument that measured each point.
An oracle-graded point carries an agreement rate. A locally measured point
carries fallback and error rates. soc-ai never blends the two on one line.

Under the run count, one line dates the newest point and the last attempt. If a
run wrote nothing, the line carries the reason from that run. The usual reason is
a grid with no eligible alerts. With the in-app nightly on, a point older than 2
scheduled runs gets an amber "no point in Nd" marker. Thus the card cannot show
last month's point as last night's point. The store keeps the time of the last
attempt.

Under the headline rate, the card shows the grade composition, "3 agree · 2 partial". The
hover text of that line reads "A partial critique means a correct verdict with weak
reasoning." A partial critique lowers the rate
as much as a full disagreement. A rate of 60% alone does not show which of the two caused the
misses. After a partial critique, improve a prompt. After a disagreement, look for a
regression.

If a point raises an alarm, the card prints the path to the eval bundle of that run. That
directory holds the oracle critiques of a graded check. The critiques are the only
evidence for or against the alarm. No Oracle grades a local check, so its card reads
"Files of this check." The card prints a file path on the soc-ai host. Read the
file with `docker exec soc-ai cat <path>/report.md`.

Each run also plants one synthetic true positive. The line with the last attempt
states the result for the plant: the model caught the plant, the model missed the
plant, or the run did not measure the plant. A miss raises the alarm and the alarm names the scenario. The alarm
also starts when the Oracle and the model state the same verdict for too few
alerts across the last 7 runs. The agreement rate on this card does not start
that alarm. See [DOCKER.md](DOCKER.md#alarm-rules) for each rule.

soc-ai does not count a run with no grade as an error. If the Oracle grades no
run of a batch, the line with the last attempt states "Agreement is not measured"
and gives the cause. The usual cause is a used Oracle quota.

## Backtest

The Backtest screen is at `/app/backtest`. The screen replays the agent over alerts
that the analysts already closed in Security Onion. Then the screen compares each
verdict of soc-ai with the decision of the analyst. An escalated alert counts as a true
positive. An acknowledged alert that nobody escalated counts as a false positive.
soc-ai leaves out each alert that it escalated or acknowledged with no person. Such an
alert holds an answer of soc-ai, so it cannot measure the agreement with the analysts.
When the sample is smaller than the request, the report states the number of these alerts.

The list of the backtests has a time filter. The default is all time. Under a
window, the header sentence states the window of its count. The report on the
page is the newest backtest. When the window does not hold it, a line above the
report states that and gives the time of the backtest.

Select **Run backtest** to start a run. soc-ai first states the cost: the number
of investigations by the model and the time. The time is the median time of the
recent replays. soc-ai does not start a run while the grid or the model gateway
is down.

To stop a running backtest, select **Cancel backtest** and confirm. The current
alert finishes, and no new alert starts. The run then has the status
`cancelled`. soc-ai keeps the results of the alerts that finished. The page
states "Cancelled after N of M alerts." Only an admin can cancel a backtest. The
audit trail records each cancel as `backtest_cancelled`.

The report shows three figures:

- **Agreement with analysts**: the share of the decided replays where the
  verdict of soc-ai matches the decision of the analyst.
- **False-positive agreement**: the share of the acknowledged alerts that
  soc-ai called a false positive. The automatic acknowledge acts on fewer
  alerts. The automatic acknowledge also applies the confidence threshold, the evidence test and
  the severity guard.
- **Missed true positives**: the escalated alerts that soc-ai called a false
  positive.

Each row of the per-alert table links to the replay investigation of the alert.
**Past backtests** lists the earlier backtests. Select the row of an earlier
backtest to read its report. The row of the report on the screen reads "Shown".

Each replay is a full investigation, and soc-ai keeps the replay. A replay is a
measurement of the model. soc-ai applies these rules to every replay:

- The replay writes nothing to Security Onion. The automatic acknowledge is off for the
  replay.
- The page of a replay shows the recommended actions as not executable. The
  execute route refuses those actions.
- The verdict of a replay writes no observation. A replay therefore forms no
  lead.
- A replay sends no notification. The bell does not list the replay.
- The verdict of a replay is not the verdict of the replayed alert. The Alerts
  screen, the counts of the home page and auto-triage read the live investigations only.
- No other alert inherits the verdict of a replay.
- **Investigate again** and **Investigate again with these questions** on a replay start a live
  investigation of the alert. The verdict of that investigation becomes the live verdict of the
  alert. The page asks first and names the live verdict.
- The Investigations list hides the replays by default. A grey **Backtest
  replay** chip marks each replay on the list and on the page of the replay.

Before this release, the verdict of a replay wrote an observation like a live
investigation. A replay could then form a lead. At startup, soc-ai marks each lead that
formed from replays only. The lead page lists the mark as the decision
`formed_from_backtest`. The mark changes no status. Dismiss the lead when no
other evidence supports the lead.

## Runbooks

The agent grounds each verdict in the runbooks of the team. A runbook records
what is normal on the network, which hosts are known-benign, and how the
analysts triage each class of alert. During an investigation the agent searches
the runbooks with the `lookup_runbook` tool and cites the best match. The search
ranks a rule link first, then a tag, then a keyword. The default ranking runs on
the soc-ai host. An optional embeddings tier adds semantic search. With that
tier on, soc-ai sends the runbook text and each search query to the embeddings
model on the gateway. A rerank model on the gateway gets the query and the best
matches when one is set. The analyst model reads the result of each search.

The Runbooks screen at `/app/runbooks` is the authoring space. An analyst can
read a runbook. Only an admin can create, edit or delete one.

- **Editor**: the title, the markdown content, the tags, and the linked rules. A
  write and preview toggle is on the content field. A linked rule is a
  detection rule name or UUID that this runbook applies to. A rule link is the
  strongest retrieval signal. When that rule fires, the search ranks this runbook first.
  After **Create runbook**, the editor stays open on the new runbook.
- **Linked rule chip**: each linked rule on a row opens the Alerts screen. The
  screen shows the alerts of that rule in the last 30 days. An empty list means
  that the rule matched no alert in that window.
- **Delete**: select **Delete**, then **Confirm delete**. The model then stops
  citing the runbook. A delete cannot be undone. Press Escape to cancel.
- **Import files**: import existing `.md` procedures from a wiki or a repo
  in bulk. The optional YAML front-matter fields are `title:`, `tags:` and
  `rules:`. The parser is lenient. The parser ignores malformed metadata and still
  imports the body. When the title is missing, the parser uses the first `#` heading,
  then the filename.
- **Load starter pack**: seed 10 generic, vendor-neutral SOC runbooks from
  `runbooks/starter-pack/` in the repo. The pack covers beaconing and
  command-and-control, scanner false positives, brute force, DNS tunneling,
  phishing, lateral movement, exfiltration, cryptomining, TLS anomalies, and a
  rule-tuning method. The action is idempotent by title, so the action never
  duplicates or overwrites an existing runbook. Run the action again after an
  upgrade. The seeded copies are editable. A later load keeps the edits.
- If the operator configures the optional Retrieval embeddings tier, each row
  shows the embed status of the runbook: `embedded`, `not embedded` or
  `stale embedding`. To embed the runbooks again, use Settings → Retrieval →
  "Re-embed runbooks".

The Settings page keeps a compact summary next to the Retrieval settings. The
summary holds a count and a manage link.

## Settings

The Settings page is at `/app/config`. The sidebar names the page Settings. Only
an admin can use the page. The page configures soc-ai from the console. A
non-admin who opens the page gets a 403 page. The console does not send that user
into a login loop.

Each save writes one audit record with the key, the old value and the new value.
The record for a secret setting states only that the setting changed.
[Account actions and setting changes](SAFETY_MODEL.md#account-actions-and-setting-changes)
lists the records.

### The day-1 view

![The Settings day-1 view: a section's day-1 settings up front, the rest collapsed behind an Advanced fold](img/screenshot-config-day1.png)

Settings opens on 10 decisions. The decisions are the investigation model, the redaction
for a cloud model, the events index pattern, the alerts query, automatic acknowledge, the
4 auto-triage settings, and the notifications master toggle. The 4 auto-triage settings
are the schedule switch, the interval, the per-run target cap and the minimum severity.
The minimum severity has one exception. Each scheduled sweep also takes the new alerts
that carry no severity label, at every minimum severity. Some sensors send no label, for
example Elastic Defend and OpenCanary. setup.sh already asks about most of these decisions
at install time. The others decide whether the console shows anything at all. The
notifications toggle and the redaction switch are the decisions about outbound egress.
Check both on day 1.

The other settings of a section are behind an Advanced (N) fold, collapsed by
default. A section with no day-1 setting shows each setting and no Advanced fold.

Settings search still finds every setting, day-1 or behind Advanced. A click on a
result opens the section of the setting. The click also opens the Advanced fold
if the setting is there.

### Settings sections: Oracle, Agent and PCAP

These sections hold editable, non-secret runtime settings. Each row names
the origin of its value:

- `default` means soc-ai uses the code default.
- `env` means the value comes from the environment or `.env`. The row also names
  the default.
- A row with the line "Saved in the console." holds a value that an admin saved. soc-ai stores
  the value in the `config_overrides` table. This value wins over `.env` and the default.

The line also names the value under the override. Select **Use the .env value** or
**Use the default** to remove the override. soc-ai then returns to that value.

A setting with the badge "applies at once" needs no restart. A save writes the
override and changes the live settings. A setting with the badge "needs a
restart" applies at the next start. Until then the row of the setting shows
"Waits for restart". soc-ai applies the overrides again at startup, so the
overrides stay after a restart.

An edit stays unsaved until **Apply changes**. The unsaved edits stay in the browser tab when you
open another page. Another user of the same tab does not get them.

A number field shows the range of the field. A value outside the range gets an
error under the field before **Apply**. The error names the setting by the label
of the setting.
These keys are editable:

- **Oracle**: `oracle_enabled`, `oracle_model`, and the escalation thresholds
  `oracle_escalate_*`. `oracle_enabled` turns on the Oracle, the second model.
  soc-ai replaces the internal identifiers that its rules find before it
  sends a case there. The [safety model](SAFETY_MODEL.md#egress-redaction-for-a-cloud-model)
  lists what still leaves in clear. The Oracle toggle is in this section.
- **Agent**: `investigate_when_unsure` and `general_chat_enabled`.
  `investigate_when_unsure` runs the bounded investigation loop if evidence does
  not back the fast round-1 verdict. `general_chat_enabled` controls the
  general scope of Ask soc-ai. That setting is on by
  default.
- **PCAP**: `pcap_enabled` fetches and decodes raw packets on demand from the
  Suricata pcap ring on the Security Onion sensor.

### Connection settings

The connection details for the model gateway, Security Onion and Elasticsearch
default to the values in `.env` on the host. The Settings > Connections section
lets an admin override the connection identity and the credentials. A row shows
the current value of a non-secret setting. **Edit** starts from that value. A
secret shows **Set** or **Not set**. soc-ai never returns the value of a secret.
An optional secret that is not set shows in a neutral tone. The fields
are `so_host`,
`so_username`, `so_password`, `so_verify_ssl`, the SSH-pivot fields
`so_ssh_host`, `so_ssh_user` and `so_ssh_key`, `es_hosts`, `es_username`,
`es_password`, `es_verify_ssl`, `litellm_base_url`, `litellm_api_key`, and
`internal_cidrs`.

Each write needs a typed confirmation. Retype the key name to confirm the write. soc-ai does not
keep an unsaved value of this section. soc-ai encrypts the value at rest with Fernet, so this
panel needs
`CONFIG_SECRET_KEY`. soc-ai builds the clients for these settings at startup.
Thus an override takes effect at the next restart.

An admin session can repoint the gateway or the grid from here. That sends the
enriched context of every alert to a different endpoint. Treat the admin role and
`/app/config` as trust-sensitive.

- **Test** in an edit of a gateway or Elasticsearch setting probes the edited
  value before a save. The test saves nothing and changes nothing.
- **Test the model gateway** in Settings > Diagnostics probes the gateway with
  `GET /v1/models` and reports the model count. **Test Elasticsearch** probes
  Elasticsearch with `ping` and reports the cluster and the version. Each result
  is an inline ✓ or ✗ and holds no secret.

### API keys

A separate API keys panel holds the enrichment-provider secrets:
`shodan_api_key`, `greynoise_api_key`, `misp_api_key`, `abuse_ch_auth_key`, and
`crawl4ai_token`. The panel is next to Data sources, outside the normal settings
groups. These keys are write-only. soc-ai encrypts each key at rest with Fernet
and never shows the key again. soc-ai reads most keys again on every enrichment
call. Thus such a key needs no restart. The MISP key applies after a restart. No
key needs a typed confirmation. soc-ai can store the keys only when
`CONFIG_SECRET_KEY` is set.

### Users

Add a user with a username, a password of 8 characters or more, and a role. An
admin can enable a user, disable one, reset a password, and change a role. A change of
a user to the admin role asks first, because an admin can change each setting and each
user.

**Reset password** asks first. A reset ends every session of the user and
revokes the API tokens that the user created. soc-ai shows the new password once
with a **Copy** button. The banner closes after 30 seconds.

Three guards apply. An admin cannot reset the password of the signed-in account
here. The row of the signed-in account has **Change password**, because a reset
would end the current session. An admin cannot disable the signed-in account. No
admin can disable or demote the last enabled admin.

Each user action writes one audit record. The record names the admin and the
user. A record never holds a password.

### API tokens

Create and revoke API tokens here. Give each token a name, for example the name
of the integration. soc-ai shows the `scai_` token one time, at creation, with a
**Copy** button. Copy the token then. soc-ai stores only the hash of the token.
**Revoke** asks first and names the token. A token gives programmatic API access
for automation and integrations after the operator enables `API_AUTH_REQUIRED`.
Each create and each revoke writes one audit record with the id and the name of
the token. A record never holds the token.

A token needs a signed-in user as the owner. With authentication off and no
signed-in user, the section has no **Create token**. Sign in as an admin first.

### Diagnostics

Diagnostics lists every setup check under **Setup health**. The header has one chip for each
state with checks: failing, warning and info, in that order. A chip shows the checks of its
state only. Press the chip again to show every check. **Verify audit chain** reads the audit
records of the last 7 days, and the result line names that window. **Re-check** runs every
check now.

The failing checks come first, then the warning checks, then the other checks in the order of
the doctor. Each failing check and each warning check has a control for the fix. **Change
password** opens the password dialog. **Open the setting** opens the setting that the hint
names. **Copy the command** copies the command of the hint. **Read** opens the doc section on
the docs site.

### Quality

The Quality section opens with the result of the last evaluation. The section
states when the evaluation ran and how many investigations completed. The section states
verdict agreement as "N of M" alerts, and whether the model found the synthetic
true positive. When the Oracle graded no run, the section states
"Agreement is not measured" and the cause.

### Detection tuning

soc-ai nominates a rule that fires often, or a rule whose verdict an analyst changed to false
positive. soc-ai never suggests a mute for a rule that caught a true positive.

One line above the nominated rules states the next step. The line counts the mute
suggestions with no true positive and the share of the alert events of the
window that those rules produce. **Mute these N rules** asks for a confirmation.
For one rule, the button reads **Mute this rule**. The button then mutes each
rule. A mute hides the alerts of a rule from the default feed. A mute never
changes Security Onion.

A muted rule gives no rule item in Needs you. The page of a rule states the mute of the rule,
and an admin can mute or unmute the rule there. Expand an Alerts row and select **Tune rule** to
open the page of that rule. On a row with a true positive verdict the link reads **Rule**. An
alert group with no rule name has no rule page. An admin gets a link to Detection tuning there,
and an analyst gets no link. A rule page with a true positive and no open false positive leads
with the true positive. The page then shows no false positive pill, no machine panel and no
group of false positives. soc-ai still investigates the alerts of a muted rule.

### Settings search

The search finds a setting by the label, the key or the help text of the setting.
The search also finds a section by the section name, and words of a panel such as
`maxmind` or `battery`. The search finds the rows of Agent tools, Data sources and
API keys by name. A click opens
the section and marks the row. Press Escape to clear the search.

## Safety model summary

Every read tool that the agent uses is read-only. A write tool changes Security
Onion state. The write tools acknowledge an alert, escalate the alert to a
case, and add a comment. The agent can only *recommend* a write tool. The analyst
executes the write tool with a click from the report, and soc-ai audits every
execution. A chat action card is also a control that the analyst presses. The
press replays the route of the console with the credentials of the operator, so
the route keeps its own checks and audit records.

The only bounded exception is the confidence-gated automatic acknowledge for a false
positive. `auto_ack_fp_enabled` controls the automatic acknowledge. The automatic acknowledge
holds a high-stakes alert for the analyst. A high-stakes alert is critical or high,
has an exploit, attack or malware signal, or comes from a decoy. A Suricata alert of
the classification policy violation or inappropriate content, with each signature
severity Informational, is not high-stakes for a high severity alone. A standing rule
decision lifts this one hold for one rule. The term is `rule_decision_days`, and the
default is 30 days. The decision ends after the term or when the analyst ends the
decision. A true positive verdict on an investigation of the rule ends the decision at
once. Every other guard stays. The automatic acknowledge never acts on a verdict for which
the investigation retrieved nothing. See [SAFETY_MODEL.md](SAFETY_MODEL.md) and the
agent capability surface in [AGENT_TOOLS.md](AGENT_TOOLS.md).
