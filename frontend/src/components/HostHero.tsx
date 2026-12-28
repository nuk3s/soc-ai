// The host page's opening statement: what this machine IS, in one sentence.
//
// Every visitor arrives with the same question — "what is this box, and what
// does that mean for the alert I came from?" — and the old page made them
// derive the answer from twelve cards in schema order. The hero now composes
// it: the name a human uses, the identity sentence assembled from every
// resolved fact (lib/hostDossier owns the rules), a coverage chip, and one
// line of relative freshness. Everything here is SWEEP-sourced, so the banner
// keeps answering while Security Onion is unreachable; the live half of the
// page is fetched separately and degrades on its own.

import { Info, Network, Pencil } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { cn } from '../lib/cn';
import { useDemo } from '../lib/demo';
import { plural } from '../lib/plural';
import {
  fieldLabel,
  identitySentence,
  isResolved,
  machineRoleView,
  nameSourceTitle,
  newerStamp,
  relativeAge,
  roleLabel,
  selfReportedFields,
  sweepWindowWords,
} from '../lib/hostDossier';
import type { BehaviorLine, NoWorkLine, SituationLine } from '../lib/hostSituation';
import { timeTitle, utcStamp } from '../lib/timeRange';
import { FIXED_WINDOW_SENTENCE } from './FixedWindowNote';
import { UtcTime } from './UtcTime';
import { Brief, BriefSection, type BriefTone } from './ui/Brief';
import { Button } from './ui/Button';
import { NavArrow } from './ui/NavArrow';
import { StateChip } from './ui/Chip';
import { lateAgentText } from './HostBriefing';
import type { Dossier, MachineDetail, MachineNameSource } from '../lib/types';
import type { HostCampaignRole } from '../lib/api';
import { hostRoleLabel } from '../lib/campaignWords';

export interface HostHeroProps {
  dossier: Dossier;
  /** The machine the page is about. Absent on the record page of one
   *  address, which keeps the address hero. */
  machine?: MachineDetail | null;
  /** True when /me answered with a role that cannot write. Said once, here,
   *  because the declare controls are simply absent below and a reader has to
   *  be told why by something. */
  adminBlocked: boolean;
  /** The newest activity the live read saw, when it answered. "last seen 8d
   *  ago" beside 55,665 connections in 24 h read the sweep's stamp as the
   *  host's. The newer of the two wins. */
  lastActivity?: string | null;
  /** The open leads and the alert verdicts of the last seven days, as
   *  sentences. They lead the hero, above the identity sentence. Each line
   *  carries its scope in visible words. */
  situation?: SituationLine[];
  /** Whether the machine behaves as usual in the window of the page. Absent
   *  on a surface that reads no observation: the row then does not show. */
  behavior?: BehaviorLine | null;
  /** The text of the Work row when no line waits. It states each read in its
   *  scope: in work, failed, or the count it answered. Absent: the row holds
   *  no text when no line waits. */
  noWork?: NoWorkLine | null;
  /** The campaigns that hold the machine: one chip for each in the identity row. */
  campaigns?: readonly { id: number; title: string; role?: HostCampaignRole }[] | null;
  /** Opens the declare form of the role. Absent when the session cannot
   *  declare: the role chip then stays a chip. */
  onDeclareRole?: () => void;
  /** A line under the meta line, such as a failed sweep. The page opens with
   *  one framed block, so a fault of the machine stands inside it (walk
   *  2026-12-06, shell-w10). */
  notice?: ReactNode;
  /** The actions of the head beside the chips, such as Sweep again. */
  toolbar?: ReactNode;
}

/** The words of the link of a Work line, from its target. A link to a list
 *  with a count of one names one item. The line "1 true positive
 *  investigation of this host waits on you." read "Open the investigations"
 *  (seams Y7). */
export function situationTarget(to: string, count?: number): string {
  if (to.startsWith('/leads/')) return 'Open the lead';
  if (/^\/campaigns\/\d+/.test(to)) return 'Open the campaign';
  if (to.startsWith('/campaigns')) return count === 1 ? 'Open the campaign' : 'Open the campaigns';
  if (to.startsWith('/investigation/')) return 'Open the investigation';
  if (to.startsWith('/investigations')) return count === 1 ? 'Open the investigation' : 'Open the investigations';
  if (to.startsWith('/hunts')) return 'Open the hunt';
  return 'Open';
}

/**
 * What waits on this host and what the verdicts found, before what the host
 * is. A host with a hunted lead opened on "Nothing else is known about it
 * yet." (dogfood 2026-10-06, S3).
 */
function Situation({ lines }: { lines: SituationLine[] }) {
  if (lines.length === 0) return null;
  // A chip column and a text column: a line that wraps puts its second line
  // under its own text, not under the chip (review 2026-12-06, round 3, O5).
  // The rows share one grid, so the text of each line starts at one edge.
  // With no threat line the list has one column and no indent. Under 480 px
  // the chip column took a third of the line, so the chip stands above its
  // text. The gap between two lines is then wider than the gap under a chip,
  // so a line with no chip does not read as a part of the line above (WK-24).
  const chips = lines.some((line) => line.tone === 'alarm');
  return (
    <ul
      data-testid="host-situation"
      data-columns={chips ? 2 : 1}
      className={cn(
        'grid max-w-[80ch] grid-cols-1 gap-y-2 text-body min-[480px]:gap-y-1',
        chips && 'min-[480px]:grid-cols-[max-content_minmax(0,1fr)] min-[480px]:gap-x-2',
      )}
    >
      {lines.map((line) => (
        <li
          key={line.text}
          data-tone={line.tone}
          className={cn(
            'grid grid-cols-1 items-baseline gap-y-0.5 font-medium text-text',
            chips && 'min-[480px]:col-span-2 min-[480px]:grid-cols-subgrid',
          )}
        >
          {/* A threat line keeps its sentence in the text color, with a red
              chip in front. Every line was red inside the amber wait frame,
              so one block carried both state colors (review 2026-12-06,
              objects-f5). */}
          {line.tone === 'alarm' && (
            <StateChip tone="threat" testId="situation-threat" className="justify-self-start">
              {line.to?.startsWith('/leads/') ? 'Threat found' : 'True positive'}
            </StateChip>
          )}
          <span data-testid="situation-text" className={cn('min-w-0 break-words', chips && 'min-[480px]:col-start-2')}>
            {line.text}
            {/* The scope, as words on screen. The time filter does not
                change these lines, and a hover title is not a label. */}
            {line.scope && (
              <>
                {' '}
                <span
                  data-testid="situation-scope"
                  className="ml-1 whitespace-nowrap text-meta font-normal text-faint"
                >
                  {line.scope}
                </span>
              </>
            )}
            {/* The line opens the item that waits. The sentence was the
                link, in the text color with no accent and no arrow, so
                nothing showed that it opens anything (walk 2026-12-06,
                objects-w12). The sentence stays calm, and the arrow names
                the target. */}
            {line.to && (
              <>
                {' '}
                <NavArrow to={line.to} data-testid="situation-open" className="ml-1 whitespace-nowrap font-normal">
                  {situationTarget(line.to, line.count)}
                </NavArrow>
              </>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}

/**
 * The parts of the host header (design refresh 2026-11-22, Brief since the
 * design system of 2026-12-05):
 *
 *   Identity   Which machine is this? Name, address, role, agent, campaign.
 *   Behavior   Does the machine behave as usual? The departures of the window.
 *   Work       What waits? True positives, investigations and leads. It is
 *              the aside of the Brief, with the one amber wash of the page
 *              when a line waits.
 *
 * The header had no line on usual behavior, and the lines that it had
 * carried no label (usability study 2026-11-22, C13).
 */
function HeroSections({
  identity,
  behavior,
  campaigns,
}: {
  identity: ReactNode;
  behavior?: BehaviorLine | null;
  campaigns?: readonly { id: number; title: string; role?: HostCampaignRole }[] | null;
}) {
  return (
    <div data-testid="host-rows" className="flex flex-col gap-5">
      <BriefSection label="Identity" testId="host-row-identity">
        {identity}
        {(campaigns?.length ?? 0) > 0 && (
          <div data-testid="hero-campaigns" className="mt-1.5 flex flex-wrap items-center gap-1.5 text-meta text-dim">
            <span>In</span>
            {campaigns!.map((c) => (
              <Link
                key={c.id}
                to={`/campaigns/${c.id}`}
                data-testid="hero-campaign"
                title={c.title}
                className="inline-flex max-w-full items-center gap-1.5 rounded-chip bg-surface-3 px-1.5 text-meta font-medium text-accent transition-colors duration-120 ease-out hover:underline"
              >
                <Network size={11} aria-hidden className="flex-none" />
                {/* The number and the role of the machine. The block of the
                    campaigns under the header holds the title (review
                    2026-12-05: no fact three times in one screen). */}
                <span className="min-w-0 break-words">
                  Campaign {c.id}
                  {c.role ? ` · ${hostRoleLabel(c.role).toLowerCase()}` : ''}
                </span>
              </Link>
            ))}
          </div>
        )}
      </BriefSection>
      {behavior && (
        <BriefSection label="Behavior" testId="host-row-behavior">
          <div
            data-testid="host-behavior"
            data-state={behavior.state}
            className={cn(
              'text-body',
              behavior.state === 'departed' ? 'font-medium text-warn' : 'text-text-2',
              behavior.state === 'usual' && 'text-text',
            )}
          >
            {behavior.text}
          </div>
          {behavior.departures.length > 0 && (
            <ul data-testid="host-departures" className="mt-1 space-y-0.5 text-body text-text-2">
              {behavior.departures.slice(0, MAX_DEPARTURES).map((d) => (
                <li key={d.id} data-testid="host-departure" className="break-words">
                  <span className="font-mono text-meta text-dim">{d.at ? <UtcTime iso={d.at} seconds={false} /> : 'time unknown'}</span>{' '}
                  {d.summary}{' '}
                  {d.leadId != null && (
                    <Link to={`/leads/${d.leadId}`} className="whitespace-nowrap text-accent hover:underline">
                      Lead {d.leadId}
                    </Link>
                  )}
                </li>
              ))}
              {behavior.departures.length > MAX_DEPARTURES && (
                <li className="text-dim">
                  {/* The page scrolls inside the shell, so the control scrolls
                      the panel into view and moves the focus to it. */}
                  <Button
                    variant="quiet"
                    data-testid="host-departures-all"
                    onClick={() => {
                      const panel = document.getElementById('host-observations');
                      if (!panel) return;
                      panel.scrollIntoView({ block: 'start', behavior: 'smooth' });
                      panel.focus({ preventScroll: true });
                    }}
                  >
                    Show each of the {behavior.departures.length} departures
                  </Button>
                </li>
              )}
            </ul>
          )}
        </BriefSection>
      )}
    </div>
  );
}

/** The campaigns of the identity chips: each one that no Work line opens.
 *  Campaign 1 stood in the chip, in a Work line and in the Campaigns block
 *  of one screen (walk 2026-12-06, objects-w5). A decided campaign has no
 *  Work line, so its chip stays: it is the one campaign link of the header. */
export function chipCampaigns<C extends { id: number }>(
  campaigns: readonly C[] | null | undefined,
  situation: readonly SituationLine[] | undefined,
): readonly C[] | null | undefined {
  if (!campaigns || !situation || situation.length === 0) return campaigns;
  return campaigns.filter((c) => !situation.some((line) => line.to === `/campaigns/${c.id}`));
}

/** The Work part: the lines that wait, or the words of each read in its
 *  scope when no line waits. */
function WorkPart({ situation, noWork }: { situation: SituationLine[]; noWork?: NoWorkLine | null }) {
  return situation.length > 0 ? (
    <Situation lines={situation} />
  ) : noWork ? (
    <span data-testid="host-no-work" data-state={noWork.state} className="text-body text-text-2">
      {noWork.text}
    </span>
  ) : null;
}

/** The tone of the rail: red for a true positive or a threat line, amber
 *  for any other line that waits, else neutral. */
function heroTone(situation: SituationLine[]): BriefTone {
  if (situation.some((l) => l.tone === 'alarm')) return 'threat';
  return situation.length > 0 ? 'waits' : 'neutral';
}

/** The facts of the sweep, in the footer of the Brief: sentences in sans,
 *  the counts in mono. The window of the count shows once, and the sentence
 *  of the fixed window follows it (review 2026-12-05, objects-13, system-19). */
function HeroFacts({
  events,
  eventsTitle,
  dossier,
  firstSeen,
  lastSeen,
  neverTitle,
}: {
  events: number;
  eventsTitle: string;
  dossier: Dossier;
  firstSeen: string | null | undefined;
  lastSeen: string | null | undefined;
  neverTitle: string;
}) {
  return (
    <div data-testid="hero-facts" className="flex flex-wrap gap-x-5 gap-y-1 text-meta text-dim">
      <span>
        <span data-testid="hero-events" title={eventsTitle}>
          <span className="font-mono tabular-nums text-text-2">{events.toLocaleString()}</span> events in the{' '}
          {heroWindowWords(dossier.lookback_days, dossier.last_built_at)}
        </span>
        .{' '}
        {/* The hover said the page filter does not change the count. The
            note says it in visible text (WI6). */}
        <span data-testid="hero-events-window" className="text-faint">
          {FIXED_WINDOW_SENTENCE}
        </span>
      </span>
      {/* Every time of the console is in UTC (owner decision). The facts
          read "First seen 3mo ago" with the time only in the hover, and a
          strip under the header stated the same last event in UTC (walk
          2026-12-06, objects-w9). The age stays in the hover. */}
      <span data-testid="hero-first-seen">
        First seen <HeroStamp iso={firstSeen} />
      </span>
      {/* The label names its source. The host page and the entity page
          each said "last seen" for two sources (dogfood round 2, V2-7). */}
      <span data-testid="hero-last-seen">
        Last grid event <HeroStamp iso={lastSeen} />
      </span>
      {dossier.last_built_at ? (
        <span data-testid="hero-swept">
          Swept <HeroStamp iso={dossier.last_built_at} />
        </span>
      ) : (
        <span title={neverTitle}>{dossier.build_error ? 'Never successfully swept' : 'Not swept yet'}</span>
      )}
    </div>
  );
}

/** The window of the event count. An old sweep reads "14 days before the
 *  sweep": the fact "Swept" beside it states the time of the sweep in UTC,
 *  so the window names no second, relative copy of it (objects-w9). */
function heroWindowWords(days: number | null | undefined, builtAt: string | null | undefined): string {
  const words = sweepWindowWords(days, builtAt);
  if (words === sweepWindowWords(days, null)) return words;
  return typeof days === 'number' && days > 0 ? `${days} ${days === 1 ? 'day' : 'days'} before the sweep` : 'window of the sweep';
}

/** A time of the header facts: UTC in mono, with the age in the hover. */
function HeroStamp({ iso }: { iso: string | null | undefined }) {
  if (!iso) return <span className="text-faint">never</span>;
  return <UtcTime iso={iso} seconds={false} age className="font-mono text-text-2" />;
}

const READ_ONLY = 'This page is read-only. Sign in as an admin to declare values or resolve disagreements.';

/** The same line in the demo, which has no accounts. */
const DEMO_READ_ONLY = 'The demo does not show the controls that declare values and resolve disagreements.';

/** Why the page has no control that declares a value. */
function ReadOnlyLine() {
  return <p className="mt-1 text-meta text-faint">{useDemo() ? DEMO_READ_ONLY : READ_ONLY}</p>;
}

/** The most departures that the header lists. The block of the observations
 *  holds each one. */
const MAX_DEPARTURES = 3;

/** The newer of two ISO stamps. One rule with the address table. */
const newer = newerStamp;

const NAME_SOURCE_PHRASES: Record<MachineNameSource, string> = {
  declared: 'name declared by an operator',
  agent: 'name from the agent',
  dhcp: 'name from a DHCP lease',
  dns: 'name from DNS',
  ntlm: 'name from an NTLM logon',
  other: 'name from other evidence',
};

/**
 * The machine header: the name and where it came from, the agent, the primary
 * address and the role. The identity sentence and the freshness line follow
 * the address hero, so the two pages read alike.
 */
function MachineHero({
  machine,
  dossier,
  adminBlocked,
  lastActivity,
  situation = [],
  behavior,
  noWork,
  campaigns,
  onDeclareRole,
  notice,
  toolbar,
}: {
  machine: MachineDetail;
  dossier: Dossier;
  adminBlocked: boolean;
  lastActivity?: string | null;
  situation?: SituationLine[];
  behavior?: BehaviorLine | null;
  noWork?: NoWorkLine | null;
  campaigns?: readonly { id: number; title: string; role?: HostCampaignRole }[] | null;
  onDeclareRole?: () => void;
  notice?: ReactNode;
  toolbar?: ReactNode;
}) {
  const lastSeen = newer(machine.last_seen, lastActivity);
  const role = machineRoleView(machine.role);
  const sentence = titleSubject(
    identitySentence(dossier, machine.name, {
      othersKnown: situation.length > 0,
      os: machine.agent?.os,
    }),
    machine.name ? null : machine.primary_ip,
    'This machine',
  );
  const source = machine.name_source ? NAME_SOURCE_PHRASES[machine.name_source] : null;
  const others = Math.max(0, machine.addresses.length - 1);
  const second = machine.addresses.find((a) => a.ip !== machine.primary_ip)?.ip ?? null;
  const firstSeen = machine.first_seen;
  // A late agent states it in the hover of the agent fact. A banner under
  // the header said "The agent last reported 65 days ago" in a second amber
  // frame beside "last report 2mo ago" (review 2026-12-06, objects-r3).
  const late = !dossier.reporting && (machine.agent != null || selfReportedFields(dossier.fields).length > 0);
  const agentTitle = late
    ? lateAgentText(machine.agent?.last_report)
    : 'An agent on this machine ships its own logs. This page can say more than network traffic alone shows.';
  return (
    <Brief
      testId="host-hero"
      tour="host-hero"
      tone={heroTone(situation)}
      className="mb-6"
      title={
        <span data-testid="hero-name" className={cn('break-all', !machine.name && 'font-mono')}>
          {machine.name ?? machine.primary_ip}
        </span>
      }
      meta={
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
          {machine.name ? (
            source && (
              <span data-testid="hero-name-source" title={nameSourceTitle(machine.name_source)}>
                {source}
              </span>
            )
          ) : (
            <span data-testid="hero-name-source">no name</span>
          )}
          {/* A machine with no name has the primary address as its title.
              The meta line then states only the other addresses: the title,
              the meta line and the identity sentence stated one address
              three times (review 2026-12-06, objects-f15). */}
          {(machine.name || others > 0) && (
            <span
              data-testid="hero-primary"
              title="The primary address. This page reads its activity, its observations and its facts."
            >
              {machine.name && (
                <>
                  primary address <span className="font-mono text-text-2">{machine.primary_ip}</span>
                </>
              )}
              {others > 0 && (
                <a href="#addresses" className={cn('text-accent hover:underline', machine.name && 'ml-1.5')}>
                  {/* One other address is written in full. "and 1 more" hid it
                      (walk 4, objects-y8). */}
                  {others === 1 && second
                    ? machine.name
                      ? `and ${second}`
                      : `other address ${second}`
                    : machine.name
                      ? `and ${others} more`
                      : `${plural(others, 'other address', 'other addresses')}`}
                </a>
              )}
            </span>
          )}
          {machine.agent && (
            <span data-testid="hero-agent" data-tour="host-briefing" data-late={late} title={agentTitle}>
              agent <span className="font-mono text-text-2">{machine.agent.name}</span>
              {machine.agent.os && <span> · {machine.agent.os}</span>}
              <span title={`${late ? `${agentTitle} ` : ''}${relativeAge(machine.agent.last_report)}. ${timeTitle(machine.agent.last_report)}`}>
                {' '}
                · last report{' '}
                <span data-testid="hero-last-report" className="whitespace-nowrap font-mono text-text-2">
                  {machine.agent.last_report ? utcStamp(machine.agent.last_report) : 'never'}
                </span>
              </span>
            </span>
          )}
        </span>
      }
      chips={
        <>
          <RoleChip role={role} onDeclare={onDeclareRole} />
          {!machine.agent && (
            <StateChip
              tone="neutral"
              testId="hero-agent"
              data-tour="host-briefing"
              data-late={late}
              title={
                late
                  ? lateAgentText(null)
                  : 'No agent reports from this machine. This page cannot show its processes, its users or its local logs. Everything on this page comes from network traffic.'
              }
            >
              No agent
            </StateChip>
          )}
        </>
      }
      asideLabel="Work"
      asideTestId="host-row-work"
      asideWaits={situation.length > 0}
      aside={<WorkPart situation={situation} noWork={noWork} />}
      footer={
        <>
          <HeroFacts
            events={machine.events}
            eventsTitle="The events that name the machine. The sweep counts them. The address rows count the events of each address, so their sum can be lower."
            dossier={dossier}
            firstSeen={firstSeen}
            lastSeen={lastSeen}
            neverTitle="No completed sweep has written the primary address yet"
          />
          {adminBlocked && <ReadOnlyLine />}
        </>
      }
      toolbar={toolbar}
    >
      {notice}
      <HeroSections
        behavior={behavior}
        campaigns={chipCampaigns(campaigns, situation)}
        identity={<Sentence testId="host-sentence" sentence={sentence} />}
      />
    </Brief>
  );
}

/** The identity sentence with the words `word` as its subject when the
 *  subject is the address in the title. The address of 10.99.0.40 showed
 *  four times in the first screen: the title, the crumb, this sentence and
 *  the Addresses panel (review 2026-12-06, round 3, O11). `title` is null
 *  when the title is a name: the sentence then keeps its subject. */
function titleSubject(
  sentence: { text: string; strong?: boolean }[],
  title: string | null,
  word: string,
): { text: string; strong?: boolean }[] {
  if (!title || sentence[0]?.text !== title) return sentence;
  return [{ text: word }, ...sentence.slice(1)];
}

/** The identity sentence: bold nouns, plain words between them. */
function Sentence({ sentence, testId }: { sentence: { text: string; strong?: boolean }[]; testId: string }) {
  return (
    <p data-testid={testId} className="max-w-[80ch] text-body text-text-2">
      {sentence.map((part, i) =>
        part.strong ? (
          <strong key={i} className="font-semibold text-text">
            {part.text}
          </strong>
        ) : (
          <span key={i}>{part.text}</span>
        ),
      )}
    </p>
  );
}

/** The role of the machine as a neutral state chip. A role is no condition,
 *  so it wears no colour (design system, 2026-12-05). The hover states where
 *  the role came from. */
/** The words of the role control: the role is a question for the analyst. */
export const DECLARE_ROLE = 'Declare the role';

function RoleChip({ role, onDeclare }: { role: ReturnType<typeof machineRoleView>; onDeclare?: () => void }) {
  // A role that soc-ai does not know, or holds only as a weak or old guess,
  // is a control: it opens the declare form of the role (review 2026-12-05,
  // objects-15). The form lived at the foot of the page, behind a fold.
  if (onDeclare && (role.state === 'unknown' || role.state === 'stale' || role.state === 'low_confidence')) {
    // A weak or old guess stays in sight beside the control: "server, stale
    // 2mo". The guess showed only in the hover of the button (review
    // 2026-12-06, sr-dc01).
    const guess = role.state !== 'unknown' && role.guess ? role.guess : null;
    return (
      <>
        {guess && (
          <StateChip tone="neutral" testId="hero-role-guess" title={role.title}>
            {guess}
            {role.qualifier && <span className="ml-1.5 font-normal text-dim">{role.qualifier}</span>}
          </StateChip>
        )}
        <Button
          data-testid="hero-role-declare"
          title={role.title}
          icon={<Pencil size={12} aria-hidden />}
          onClick={onDeclare}
        >
          {DECLARE_ROLE}
        </Button>
      </>
    );
  }
  if (role.state === 'unknown') {
    return (
      <StateChip tone="neutral" testId="hero-role" title={role.title}>
        role unknown
      </StateChip>
    );
  }
  return (
    <StateChip tone="neutral" testId="hero-role" title={role.title} className="cursor-help">
      {role.text}
      {role.note && <span className="ml-1.5 font-normal text-dim">{role.note}</span>}
      {/* The mark says the chip has more to say on hover (dogfood 2026-10-06). */}
      <Info size={10} aria-hidden="true" data-testid="hero-role-more" className="ml-1 inline opacity-70" />
    </StateChip>
  );
}

export function HostHero({
  dossier,
  machine,
  adminBlocked,
  lastActivity,
  situation,
  behavior,
  noWork,
  campaigns,
  onDeclareRole,
  notice,
  toolbar,
}: HostHeroProps) {
  if (machine) {
    return (
      <MachineHero
        onDeclareRole={onDeclareRole}
        machine={machine}
        dossier={dossier}
        adminBlocked={adminBlocked}
        lastActivity={lastActivity}
        situation={situation}
        behavior={behavior}
        noWork={noWork}
        campaigns={campaigns}
        notice={notice}
        toolbar={toolbar}
      />
    );
  }
  return (
    <AddressHero
      dossier={dossier}
      adminBlocked={adminBlocked}
      lastActivity={lastActivity}
      situation={situation}
      behavior={behavior}
      noWork={noWork}
      campaigns={campaigns}
      notice={notice}
      toolbar={toolbar}
    />
  );
}

function AddressHero({
  dossier,
  adminBlocked,
  lastActivity,
  situation = [],
  behavior,
  noWork,
  campaigns,
  notice,
  toolbar,
}: HostHeroProps) {
  const lastSeen = newer(dossier.last_seen, lastActivity);
  const hostnameField = dossier.fields.find((f) => f.field === 'hostname');
  const roleField = dossier.fields.find((f) => f.field === 'role');
  const hostname =
    hostnameField && isResolved(hostnameField) ? (hostnameField.value ?? '').trim() || null : null;
  const role = roleField && isResolved(roleField) ? (roleField.value ?? '').trim() || null : null;
  const selfReported = selfReportedFields(dossier.fields);
  const sentence = titleSubject(
    identitySentence(dossier, null, { othersKnown: situation.length > 0 }),
    hostname ? null : dossier.ip,
    'This address',
  );

  return (
    <Brief
      testId="host-hero"
      tour="host-hero"
      tone={heroTone(situation)}
      className="mb-6"
      title={
        // The name a human uses leads; the address it is keyed on never
        // leaves, because that is what every other surface links on.
        <span data-testid="hero-name" className={cn('break-all', !hostname && 'font-mono')}>
          {hostname ?? dossier.ip}
        </span>
      }
      meta={
        hostname ? (
          <span className="font-mono text-text-2" title="The address this profile is keyed on">
            {dossier.ip}
          </span>
        ) : undefined
      }
      chips={
        <>
          {role && (
            <StateChip tone="neutral" testId="hero-role" title="What type of machine this is">
              {roleLabel(role)}
            </StateChip>
          )}
          {/* The negative stays the weaker claim on purpose: the agent lane
              also goes quiet when the grid ships no host-log datasets at
              all, so absence of agent DATA is provable and absence of an
              agent is not. `reporting` comes off the wire. */}
          {dossier.reporting ? (
            <StateChip
              tone="neutral"
              testId="hero-agent"
              data-tour="host-briefing"
              title={
                selfReported.length > 0
                  ? `This machine reports on itself. ${selfReported
                      .map((name) => fieldLabel(name))
                      .join(', ')} came from logs it ships. This page can say more than network traffic alone shows.`
                  : 'An agent on this machine ships its own logs. This page can say more than network traffic alone shows.'
              }
            >
              agent on machine
            </StateChip>
          ) : (
            <StateChip
              tone="neutral"
              testId="hero-agent"
              data-tour="host-briefing"
              data-late={selfReported.length > 0}
              title={
                selfReported.length > 0
                  ? lateAgentText(null)
                  : 'No agent reports from this address. This page cannot show its processes, its users or its local logs. Everything on this page comes from network traffic.'
              }
            >
              network-only view
            </StateChip>
          )}
        </>
      }
      asideLabel="Work"
      asideTestId="host-row-work"
      asideWaits={situation.length > 0}
      aside={<WorkPart situation={situation} noWork={noWork} />}
      footer={
        <>
          <HeroFacts
            events={dossier.event_count}
            eventsTitle="Events the sweep has aggregated for this host."
            dossier={dossier}
            firstSeen={dossier.first_seen}
            lastSeen={lastSeen}
            neverTitle="No completed sweep has written this host yet"
          />
          {adminBlocked && <ReadOnlyLine />}
        </>
      }
      toolbar={toolbar}
    >
      {notice}
      <HeroSections
        behavior={behavior}
        campaigns={chipCampaigns(campaigns, situation)}
        identity={<Sentence testId="host-sentence" sentence={sentence} />}
      />
    </Brief>
  );
}
