// The scope of an escalate of one rule, in the words of each confirm. The
// drawer of Alerts and the card "No automatic action" send the same write, and
// the card left out the window, the cap and the open case (final review, words 6).

/** The cap of one escalate press (_ESCALATE_CAP in routes_alert_actions.py). */
export const ESCALATE_CAP = 25;

/** What an escalate does for a pair that has an open case of the rule. */
export const JOIN_SENTENCE =
  'soc-ai looks for an earlier case of each pair on the newest 500 alerts of the rule. It also looks at its cases of the last 30 days. When the case is open, the alerts go on it.';

/** What an escalate opens: the head of each of its texts. */
export const PAIR_CASES = 'Open one Security Onion case for each pair of machines and attach';

/** What an escalate that names no window does, with the window and the cap. */
export const DRAWER_ESCALATE_TITLE =
  `${PAIR_CASES} the alerts of this rule from the last 24 hours. ` +
  `One press takes at most ${ESCALATE_CAP} alerts.`;

/** The escalate of one alert, on its card and before the press. The server puts
 *  the other alerts of the rule on the same machines on the case
 *  (_escalate_scope_sentence in routes_actions.py). */
export const ESCALATE_SCOPE =
  'Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days.';

/** The sentence after the scope on a card that offers the write. */
export const ESCALATE_NEXT = 'The next step states the count.';

/** What the case does to its one alert. Security Onion sets both flags with one write. */
export const ONE_ALERT_MARK = 'Security Onion marks the alert escalated and acknowledged.';

/** The write of a press that attaches no other alert. The server sends the
 *  same words when it found none (_ESCALATE_SENTENCE). */
export const ESCALATE_ONE_ALERT = `Open one Security Onion case for this alert. ${ONE_ALERT_MARK}`;
