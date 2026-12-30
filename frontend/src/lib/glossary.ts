// The glossary of the console: each product term in plain words
// (review 1 F3, review 2 E5 and finding 12). The Help menu opens it. The
// sentences come from docs/WEBUI_GUIDE.md and docs/HUNTING.md where those
// define the term, and from the tooltips of lib/tooltips.ts. A term keeps
// the word that the console shows. The glossary renames nothing.
//
// Each definition is written in ASD-STE100: at most 25 words in a sentence,
// one topic in a sentence, no dash and no parenthetical aside.
// glossary.test.ts checks the length, the banned words and the order.

export interface GlossaryEntry {
  /** The word as the console shows it, in sentence case. */
  term: string;
  /** One sentence, or two short ones where a term needs its reason. */
  definition: string;
}

export const GLOSSARY: readonly GlossaryEntry[] = [
  {
    term: 'Acknowledge',
    definition: 'Acknowledge marks the alert as handled in Security Onion. It has no undo in soc-ai.',
  },
  {
    term: 'Action on the target',
    definition:
      'Action on the target is the fourth stage of a campaign: the actor acts on a target machine after it gets access.',
  },
  {
    term: 'Alert',
    definition: 'An alert is an event of a detection rule on the grid. Security Onion raises it.',
  },
  {
    term: 'Alert group',
    definition:
      'An alert group holds the alerts of one rule. A sweep of Alerts investigates one alert for each pair of machines in the group.',
  },
  {
    term: 'Analytic',
    definition:
      'An analytic is one written detection. The sweep reads the grid with each live analytic and each shadow analytic.',
  },
  {
    term: 'Archive',
    definition:
      'Archive takes a record out of the default lists, and a record that waits also leaves Needs you. Restore puts it back.',
  },
  {
    term: 'Attack class',
    definition:
      'An attack class is a class of attack alert: reconnaissance, an exploit attempt or activity after a compromise. A true positive of an attack class can start a campaign.',
  },
  {
    term: 'Baseline',
    definition:
      'The baseline is the usual behavior of a machine, measured over time. soc-ai compares each window with it.',
  },
  {
    term: 'Beyond the authorization',
    definition:
      'An investigation is beyond the authorization when an authorized campaign holds it and the authorization does not cover it. It waits on a decision, and its row on Needs you shows "Not authorized".',
  },
  {
    term: 'Blind',
    definition:
      'Blind means that soc-ai had no data to measure with. An analytic had no event, a host had no baseline, role or telemetry, or a profile row had no log source.',
  },
  {
    term: 'Campaign',
    definition:
      'A campaign holds the investigations of one attack activity, joined by proven links. The analyst decides once on the campaign.',
  },
  {
    term: 'Case',
    definition: 'A case is a record in Security Onion that holds alerts for more work.',
  },
  {
    term: 'Checked evidence',
    definition:
      'An open false positive has checked evidence when its evidence guards passed. A hold or a failed write stopped its automatic acknowledge.',
  },
  {
    term: 'Confidence',
    definition:
      'Confidence is the score from 0 to 1 that soc-ai gives its verdict. A higher score means stronger support.',
  },
  {
    term: 'Departure',
    definition: 'A departure is the gap between what soc-ai measured on a machine and the baseline of that machine.',
  },
  {
    term: 'Dismiss',
    definition:
      'Dismiss takes a record out of Needs you and declines its waiting actions. On a notification, it hides the row for you only.',
  },
  {
    term: 'Dossier',
    definition:
      'The dossier is the page of facts on one machine: its identity, its behavior, its work and its profile.',
  },
  {
    term: 'Escalate',
    definition:
      'Escalate opens a case in Security Onion. Security Onion marks each alert on the case escalated and acknowledged.',
  },
  {
    term: 'Finding',
    definition:
      'A finding is one result of a hunt. soc-ai investigates each threat finding that names a machine, an address, a user or a domain.',
  },
  {
    term: 'Fleet condition',
    definition:
      'A fleet condition is one departure that more than 8 hosts hold at one time. It waits on no decision.',
  },
  {
    term: 'Follow-up queries',
    definition:
      'The follow-up queries are the searches and the lookups that the model made during an investigation, in the order of the timeline.',
  },
  {
    term: 'Grid',
    definition: 'The grid is the Security Onion installation that holds the events and the alerts of the network.',
  },
  {
    term: 'Hold',
    definition:
      'A hold is a reason that stops the automatic acknowledge of a false positive. The alert then stays open in Security Onion until the analyst decides.',
  },
  {
    term: 'Housekeeping',
    definition:
      'Housekeeping is the part of Needs you that holds the rules with open false positives and the alert groups with no verdict.',
  },
  {
    term: 'Hunt',
    definition:
      'A hunt is one search of the grid for one objective. It returns findings and a narrative, and it writes no verdict.',
  },
  {
    term: 'Impact',
    definition: 'Impact states if the evidence shows that the attack worked on the target.',
  },
  {
    term: 'Impact unknown',
    definition: 'Impact unknown means that the evidence does not show if the attack worked.',
  },
  {
    term: 'Investigation',
    definition:
      'An investigation is the work of soc-ai on one alert or one finding. It ends in a verdict, recommended actions and an audit record.',
  },
  {
    term: 'Lead',
    definition:
      'A lead holds the observations on a machine, an address, a user or a domain. soc-ai hunts each new lead, or the analyst hunts it by hand.',
  },
  {
    term: 'Left to you',
    definition:
      'A lead is left to you when auto-hunt starts no hunt for it: a shadow lead, a reopened lead or a lead with no events.',
  },
  {
    term: 'Link',
    definition:
      'A link is the proven reason that an investigation belongs to a campaign, such as the same connection or the same attacking machine.',
  },
  {
    term: 'Live',
    definition: 'A live analytic adds weight to a lead with each hit.',
  },
  {
    term: 'Locked action',
    definition:
      'A locked action is a recommended action that a rule blocks, so it cannot write to Security Onion. The page folds it shut.',
  },
  {
    term: 'Observation',
    definition:
      'An observation is the record that an analytic hit writes on a machine, an address, a user or a domain. The observations on the same machine, address, user or domain form a lead.',
  },
  {
    term: 'Open false positive',
    definition:
      'An open false positive is a false positive verdict whose alert is still open in Security Onion. No analyst decided on it.',
  },
  {
    term: 'Oracle',
    definition:
      'The Oracle is a second model that reviews an uncertain verdict. It can agree with the verdict or dissent from it.',
  },
  {
    term: 'Party',
    definition: 'A party is a machine of a campaign. The role of a party is actor or target.',
  },
  {
    term: 'Pivots',
    definition:
      'Pivots counts the grid searches of an investigation: the event queries, the Zeek reads and the PCAP reads.',
  },
  {
    term: 'Profile',
    definition:
      'The profile is the measured behavior of one machine, with one row for each dimension of its baseline.',
  },
  {
    term: 'Same two machines',
    definition:
      'Same two machines counts the other alert groups between the two machines of an alert. They share a connection within 1 hour, or they are within 5 minutes.',
  },
  {
    term: 'Served by',
    definition:
      'Served by names the model that the model gateway used for the investigation. A fallback route can use a model other than the requested model.',
  },
  {
    term: 'Shadow',
    definition: 'soc-ai records and shows the hits of a shadow analytic, and these hits raise nothing.',
  },
  {
    term: 'Shadow hit',
    definition:
      'A shadow hit is a hit of a shadow analytic. It is review work and no decision, so the decision counts leave it out.',
  },
  {
    term: 'Stage',
    definition:
      'The stage states how far a campaign went: reconnaissance, attempt, access, action on the target or movement. The highest stage reached is the stage of the campaign.',
  },
  {
    term: 'Standing decision',
    definition:
      'A standing decision lets soc-ai acknowledge each later false positive of one rule for a term of days.',
  },
  {
    term: 'Started by',
    definition: 'Started by names the analyst or the part of soc-ai that started the investigation.',
  },
  {
    term: 'Store',
    definition:
      'The store is the database of soc-ai. It holds the investigations, the hunts, the leads, the campaigns and the audit records.',
  },
  {
    term: 'Sweep',
    definition:
      'The analytic sweep reads the grid with each analytic every hour when the operator turns it on. ' +
      'A sweep of Alerts investigates alert groups, and the schedule or a person starts it.',
  },
  {
    term: 'The model',
    definition: 'The model is the language model that investigates an alert or a finding and writes the verdict.',
  },
  {
    term: 'Untriaged',
    definition: 'An untriaged alert has no verdict.',
  },
  {
    term: 'Verdict',
    definition:
      'A verdict is the result of an investigation: true positive, false positive, needs more info or inconclusive.',
  },
  {
    term: 'Waits',
    definition: 'Waits means that the item needs a decision of the analyst.',
  },
  {
    term: 'Wave',
    definition: 'A wave is a group of events with no gap longer than 30 minutes.',
  },
  {
    term: 'Weak evidence',
    definition:
      'An open false positive has weak evidence when its base is weak, such as a low confidence, no citation or a dissent of the Oracle.',
  },
  {
    term: 'Weak guess',
    definition: 'A weak guess is a role of a machine with too little evidence to assert it.',
  },
];
