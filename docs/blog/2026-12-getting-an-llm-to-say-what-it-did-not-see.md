# Getting an LLM to say what it did not see

*2026-12-27*

I use [soc-ai](https://github.com/nuk3s/soc-ai) on my own Security Onion grid
and on a test range, so I see its mistakes. In July I wrote that I publish the negative results too.
Here are three. soc-ai did not read what a machine did after an attack on it.
It took a dead sensor for a quiet network. A button said "1 alert" for a press of
25 acknowledges. Each mistake changed the product between 1.5.3
and 1.6.3.

The rule from July is that a verdict cannot look better than the evidence
behind it. That rule does not cover the first two mistakes. It says nothing
about a record that nobody read or that the sensor never sent. So the design
problem of these releases was this: **"make it impossible for missing evidence
to look like a quiet network."**

## How it reads an attack

One of my test scenarios starts with a remote WMI call from one internal host
to another. Two seconds later, the target fetches a script from a new external
address. soc-ai did not read that fetch. My automatic reads covered the network
flow of the alert and the time before it. None of them covered what the target
did *next*.

Now one does. For an alert between two internal hosts, soc-ai reads what the
target sent to external addresses in the 300 seconds after the alert. The model
gets records to the addresses that the target had not contacted in the 30 days
before. The report can cite the fetch.

My instructions to the model were also wrong. The same weekly software push
gave opposite verdicts in repeated tests, because two of my sentences
conflicted. One let history clear a detection. The other asked for a record of
authorization. History now clears only machine routine, such as a backup or an
updater. For a push with no authorization on record, the instructions ask for a
true positive. That can give you more true positives on legitimate work. I
accept that cost. An attacker can also work on a weekly schedule.

On my production grid, 13 of 17 true positives started no hunt. A true positive
alert now joins or forms a lead on its machine, and that lead can start a hunt.
[Lead formation](../HUNTING.md#lead-formation) has the main exception. When proven links connect the investigations of one attack, code joins them
into a **[campaign](../HUNTING.md#campaigns)**. No model decides what belongs
to it. You decide one time, until new activity opens the campaign again. An attack straight from the internet does not form
a campaign yet.

![A campaign page of sample data shows jump01 against fs01, the decision that waits with its three choices, and the timeline](../img/blog-2026-12-campaign.png)

## When the data is missing

![The Alerts page of sample data has a strip that says most hosts sent no network flow documents for 6 hours and the counts are incomplete](../img/blog-2026-12-grid-gap.png)

In October the sensor of my range was down for four days. A baseline learned
the outage as a normal count of zero. The Alerts page said "The grid is quiet".
The sensor was dead.

Ten of twelve scheduled hunts made a similar mistake. They filtered on an SSH
field name that the grid does not store. Such a filter returns zero hits, and
the zero looked like a network with no successful SSH login.

These three changes are the most important part of the releases:

- If a query on a named field finds nothing, soc-ai checks whether any document
  holds that field. If none does, it tells the model that the zero is not
  evidence of absence.
- A hunt that cannot reach an answer now says **"No answer"**, and its lead
  stays open. Before, it could say "No threat found".
- soc-ai records a **grid gap** when the grid gives no answer for 3 minutes, or
  when the connection rate collapses on most of the hosts that it can measure.
  A hunt then reads that a zero in those hours means unknown.

The check for a collapse needs the machine baselines, which are off by default.
Turn them on if you want soc-ai to notice an outage like mine.

## The daily work

I also made you wait for no good reason. Security Onion searches a time range
before it writes an acknowledge, and soc-ai asked for 365 days each time. On a
loaded grid that search took 67 seconds or timed out. Over two days it took 2
seconds or less. soc-ai now asks for the two days around the alert first, if it
knows the time. A lookup by id had the same problem. One took 37.8 seconds on
my range, and 0.2 seconds with a window of two days.

The old home page said "queue clear" while 11 leads waited. The console now
opens on [Needs you](../WEBUI_GUIDE.md#needs-you), one ordered list of the
decisions that wait. Tick the rows, and one bar holds the actions. You can also
ask the chat to acknowledge the top 5 rules. It prepares a
[card](../WEBUI_GUIDE.md#chat-actions), and nothing happens until you press it.

![Needs you has two rules ticked, and the bulk bar offers an Acknowledge button for 2 rules and 29 alerts](../img/blog-2026-12-needs-you-bulk.png)

The third mistake was on that bar. The button said "1 alert" for a press of
25 acknowledges. soc-ai cannot undo an acknowledge. The button now states
the open alerts that the press writes. When the grid gives no count, the bar
tells you so. I want to know what a button does *before* I press it.

## Measured

This post has no accuracy number. I have results from 25 synthetic scenarios,
but I made two of these changes for scenarios in that set. That is no
independent test. I also did not compare the time of a whole investigation.
[Backtest](../WEBUI_GUIDE.md#backtest) gives you a number from your own grid.
It replays alerts that your analysts closed and compares the verdicts with
their decisions.

The release notes for [1.5.3](../releases/1.5.3.md),
[1.6.0](../releases/1.6.0.md), [1.6.1](../releases/1.6.1.md),
[1.6.2](../releases/1.6.2.md), and [1.6.3](../releases/1.6.3.md) have the rest.
The code is at [github.com/nuk3s/soc-ai](https://github.com/nuk3s/soc-ai).
