// The lead records of the row tests of the visual dogfood of 1.6.2.
import type { Lead } from '../lib/api';
import { LINK } from './campaign';

const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();
/** An observation that soc-ai recorded one hour ago, before the hunt of HUNTED. */
export const obs = (summary: string, times: Partial<Lead['observations'][number]> = {}) =>
  ({
    kind: 'alert',
    source: 'alert',
    summary,
    born_at: iso(3_600_000),
    first_seen_at: iso(3_600_000),
    ...times,
  }) as Lead['observations'][number];
/** The start of the hunt of HUNTED and of STOPPED. */
export const HUNT_START = iso(60_000);

export const LEAD: Lead = {
  id: 12,
  status: 'open',
  formed_at: iso(3_600_000),
  updated_at: iso(3_600_000),
  entities: [['host', '192.0.2.20']],
  kinds: ['alert'],
  weight_at_formation: 0.91,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [
    obs('ET SCAN Nikto Web App Scan in Progress: true positive at 0.92'),
    obs('ET WEB_SERVER Script tag in URI'),
  ],
};
export const HUNTED: Lead = {
  ...LEAD,
  status: 'hunting',
  hunt_id: 'H-1',
  hunt_status: 'complete',
  hunt_outcome: 'no_answer',
  hunt_answer: 'The hunt cannot determine whether this activity is malicious.',
  newest_hunt: {
    id: 'H-1',
    status: 'complete',
    outcome: 'no_answer',
    outcome_label: 'No answer',
    threat_findings: 0,
    steps: 5,
    elapsed_sec: 3,
    started_at: HUNT_START,
    started_by: 'system:hunt',
    answer: 'The hunt cannot determine whether this activity is malicious.',
    not_checked: [],
  },
};
export const STOPPED: Lead = {
  ...HUNTED,
  hunt_status: 'error',
  hunt_outcome: 'failed',
  hunt_outcome_label: 'Could not run',
  hunt_answer: '',
  newest_hunt: {
    id: 'H-1',
    status: 'error',
    outcome: 'failed',
    outcome_label: 'Could not run',
    threat_findings: 0,
    steps: 5,
    elapsed_sec: 3,
    started_at: HUNT_START,
    started_by: 'system:hunt',
    answer: '',
    not_checked: [],
    cause: 'The hunt could not read the grid.',
  },
};
export const WAITS = { ...LINK, id: 3, decision: null };
