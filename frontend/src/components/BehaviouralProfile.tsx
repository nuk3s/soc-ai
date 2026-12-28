import { useState } from 'react';

import { BLIND_NO_DATA } from '../lib/analyticRuns';
import type { ProfileDimension } from '../lib/types';
import { FixedWindowNote } from './FixedWindowNote';
import { Panel, PanelHeader } from './Panel';
import { StateChip, type StateTone } from './ui/Chip';

// ---------------------------------------------------------------------------
// What is normal for this host — the baseline the hunting layer scores
// departures against, one row per dimension.
//
// The coverage chip on the right is the load-bearing part. `measured` over an
// empty set means the host genuinely does none of this and a new member is a
// real departure; `blind` means no plane on the grid can answer for it;
// `learning` means under seven days of history. Rendered identically, those
// are the most dangerous three words in the app, and the panel exists so they
// are never rendered identically.
//
// The support days sit next to the chip because "measured" over a 4-sample
// median will be believed. The number is what lets a reader decide not to.
// ---------------------------------------------------------------------------

const LABEL: Record<string, string> = {
  served_ports: 'served ports',
  consumed_ports: 'consumed ports',
  peers_out: 'peers out',
  dns_names: 'DNS names',
  process_names: 'processes',
  process_parents: 'process pairs',
  logon_users: 'logon users',
  active_hours: 'active hours',
  connection_rate: 'connection rate',
};

// The coverage chip is a StateChip (design system, 2026-12-05). The three
// states that must never read the same keep three tones and three words:
// measured is ok, learning is info, and blind, behind proxy and
// unmeasurable are neutral. The chip was a bordered mono chip with hex
// colors, and it put amber on states that wait on nobody (review
// 2026-12-06, shell-f10).
const COVERAGE: Record<string, { label: string; tone: StateTone; title: string }> = {
  measured: {
    label: 'measured',
    tone: 'ok',
    title: 'The row has a baseline. A value that is absent from it is a departure. An empty baseline means that this host never shows this activity.',
  },
  learning: {
    label: 'learning',
    tone: 'info',
    title: 'This row has under 7 days of history. soc-ai scores nothing against it yet.',
  },
  blind: {
    label: 'blind',
    tone: 'neutral',
    title: `Blind: ${BLIND_NO_DATA} No log source on this grid can measure this dimension for this host. soc-ai can score no departure here.`,
  },
  behind_proxy: {
    label: 'behind proxy',
    tone: 'neutral',
    title: 'The external destinations of this host all resolve to a proxy. The proxy carries this dimension.',
  },
  unmeasurable: {
    label: 'unmeasurable',
    tone: 'neutral',
    title: 'The grid refused the query that measures this dimension. soc-ai can score no departure here. The row shows the reason the grid gave.',
  },
};

function CoverageChip({ coverage, days }: { coverage: string; days: number }) {
  const c = COVERAGE[coverage] ?? { label: coverage, tone: 'neutral' as const, title: '' };
  return (
    <span className="inline-flex flex-none flex-wrap items-center gap-x-1.5">
      <StateChip tone={c.tone} title={c.title} testId={`profile-coverage-${coverage}`} className="whitespace-nowrap">
        {c.label}
      </StateChip>
      {days > 0 && (
        <span className="whitespace-nowrap text-meta text-dim" title={`This row has ${days} days of history.`}>
          {days}d of history
        </span>
      )}
    </span>
  );
}

/** One line under the header that says what each status word means. Four
 *  words sat on the rows with no definition, and "blind" read as an alarm
 *  (dogfood 2026-10-06). */
export const PROFILE_LEGEND =
  'measured: the row has a baseline, and a departure from it counts. ' +
  'learning: under 7 days of history, so nothing scores yet. ' +
  `blind: ${BLIND_NO_DATA} No log source on the grid can measure this row for this host. It marks a gap in coverage and raises no alarm. ` +
  'stale: the evidence is older than the staleness window.';

/**
 * A connection rate whose three numbers are nearly the same, as one number.
 * "work 124 · off 124 · weekend 122" told the analyst nothing to act on
 * (dogfood 2026-10-06). Within 10 percent of each other, the row reads
 * "about 124 per hour at all times" and the tooltip keeps the three.
 * Null when the numbers differ, or the summary has another shape.
 */
export function collapsedRate(summary: string): string | null {
  const pick = (word: string) => {
    const m = summary.match(new RegExp(`\\b${word} (\\d+(?:\\.\\d+)?)\\b`));
    return m ? Number(m[1]) : null;
  };
  const values = [pick('work'), pick('off'), pick('weekend')];
  if (values.some((v) => v == null)) return null;
  const nums = values as number[];
  const hi = Math.max(...nums);
  const lo = Math.min(...nums);
  if (hi <= 0 || (hi - lo) / hi > 0.1) return null;
  const typical = Math.round(nums.reduce((a, b) => a + b, 0) / nums.length);
  return `about ${typical.toLocaleString()} per hour at all times`;
}

const PREVIEW = 8;
const MORE = /\s\+\d+ more$/;

// What a row with no members says. Three different absences, three sentences.
function fallbackFor(d: ProfileDimension): string {
  // The reason travels with the row. A bare "cannot be measured" beside an
  // "agent on box" chip could not say whether the agent or the join was missing.
  if (d.coverage === 'blind') {
    return d.coverage_reason
      ? `cannot be measured: ${d.coverage_reason}`
      : 'cannot be measured for this host';
  }
  if (d.coverage === 'unmeasurable') {
    return `not measured: ${d.coverage_reason ?? 'the grid refused the query'}`;
  }
  return 'nothing observed';
}

// The value of a row. On a phone it takes a full line under the label and the
// state. Beside them it was 2 px wide at 390 px, and it broke one character
// for each line (final review R54).
const SUMMARY_CLASS = 'min-w-0 flex-1 break-words text-text-2 max-sm:order-last max-sm:basis-full';

// A set row says "197 peers · a, b, c, +189 more". The 189 exist and the
// backend sends them, so "+189 more" opens rather than naming what the page
// cannot show. Shaped rows (hours, rates) have no members and print as-is.
function ProfileSummary({ d }: { d: ProfileDimension }) {
  const [open, setOpen] = useState(false);
  const members = d.shape === 'categorical' ? d.top : [];
  const fallback = fallbackFor(d);
  const rate = d.dimension === 'connection_rate' ? collapsedRate(d.summary) : null;
  if (rate) {
    return (
      <span
        data-testid="profile-rate-collapsed"
        className={SUMMARY_CLASS}
        title={d.summary}
      >
        {rate}
      </span>
    );
  }
  if (members.length <= PREVIEW) {
    return (
      <span className={SUMMARY_CLASS} title={d.summary}>
        {d.summary || fallback}
      </span>
    );
  }
  const head = d.summary.replace(MORE, '');
  const rest = members.length - PREVIEW;
  return (
    <span className={SUMMARY_CLASS}>
      {open ? (
        <>
          {head.split(' · ')[0]} ·{' '}
          {members.map(([name, count], i) => (
            <span key={name} title={`seen ${count.toLocaleString()} time${count === 1 ? '' : 's'}`}>
              {i > 0 && ', '}
              {name}
            </span>
          ))}{' '}
          <button type="button" onClick={() => setOpen(false)} className="text-accent hover:underline">
            show fewer
          </button>
        </>
      ) : (
        <>
          {head}{' '}
          <button
            type="button"
            onClick={() => setOpen(true)}
            className="text-accent hover:underline"
            title={`Show all ${members.length.toLocaleString()}`}
          >
            +{rest} more
          </button>
        </>
      )}
    </span>
  );
}

/** Why a host has no profile, from the setting the dossier read carries.
 *
 *  `events` is the event count of the machine. A host with events and no
 *  profile read "too few events" under a brief of 1,009,505 events (walk 3,
 *  objects-x11). The sweep has not built its profile, so the line says so. */
export function noProfileText(profilesEnabled: boolean | null | undefined, events?: number | null): string {
  if (profilesEnabled === true && typeof events === 'number' && events > 0) {
    return 'The profile sweep has not built a profile for this host. It builds one from up to 30 days of history. soc-ai scores nothing here until then.';
  }
  if (profilesEnabled === true) {
    // The panel said "Turn profiles on in Config" while profiles were on
    // (dogfood 2026-10-06). The cause on a deployment that runs them is the
    // host's own history.
    return 'This host has too few events for a profile. The profile sweep builds one from up to 30 days of history. soc-ai scores nothing here until then.';
  }
  if (profilesEnabled === false) {
    return 'No profile exists for this host. Profiles are off. Turn them on in Settings → Behavioural profiles. soc-ai scores nothing here until then.';
  }
  return 'No profile exists for this host yet. The host has too few events, or profiles are off in Settings → Behavioural profiles. soc-ai scores nothing here until then.';
}

export function BehaviouralProfile({
  profile,
  profilesEnabled,
  events,
}: {
  profile: ProfileDimension[];
  /** The event count of the machine, for the line of a host with no profile. */
  events?: number | null;
  /** Whether the profile sweep runs on this deployment. Null or absent when
   *  the server does not say. */
  profilesEnabled?: boolean | null;
}) {
  if (profile.length === 0) {
    // Absence is a fact the page must state. A missing panel is
    // indistinguishable from "this host has no unusual behaviour".
    return (
      <Panel className="mt-4">
        <PanelHeader title="Behavior profile" />
        <div data-testid="profile-empty" className="px-4 py-3 text-body text-dim">
          {noProfileText(profilesEnabled, events)}
        </div>
      </Panel>
    );
  }
  const window = profile[0]?.window_days ?? 30;
  return (
    <Panel className="mt-4">
      <PanelHeader
        title="Behavior profile"
        right={
          <span className="text-micro text-dim" title={`The sweep builds the profile from up to ${window} days of history. The chip on each row shows the days available for that dimension.`}>
            what is normal here ·{' '}
            <FixedWindowNote testId="profile-window" window={`up to ${window} days of history`} />
          </span>
        }
      />
      <div data-testid="profile-legend" className="border-b border-border px-4 py-2 text-micro leading-[1.5] text-faint">
        {PROFILE_LEGEND}
      </div>
      <ul className="divide-y divide-border" data-testid="behavioural-profile">
        {profile.map((d) => (
          <li key={d.dimension} className="flex items-start gap-x-3 gap-y-1 px-4 py-2.5 text-body max-sm:flex-wrap">
            <span className="w-[120px] flex-none pt-px text-meta text-dim first-letter:uppercase max-sm:w-auto max-sm:min-w-0 max-sm:flex-1">
              {LABEL[d.dimension] ?? d.dimension}
            </span>
            <ProfileSummary d={d} />
            <CoverageChip coverage={d.coverage} days={d.support_days} />
          </li>
        ))}
      </ul>
    </Panel>
  );
}
