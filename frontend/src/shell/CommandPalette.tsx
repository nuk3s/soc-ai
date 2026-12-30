import { AtSign, Bell, BookOpen, ChevronsLeft, Crosshair, Globe, History, Inbox, Info, Keyboard, Lightbulb, Network, Search, Server, Settings, SlidersHorizontal, Triangle, User, Wrench, Zap } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { getAbout, getAlerts, getCampaigns, getConfig, getHealth, getInvestigations, getLeads, listMachines, searchEntityIndex, signOut } from '../lib/api';
import type { CampaignRow, Lead } from '../lib/api';
import { adminRead, seesAdminControls } from '../lib/adminRead';
import { groupOutcome } from '../lib/alertFilters';
import { releaseNotesUrl } from '../lib/docsSite';
import { buildConfigLayout, keyToSectionId } from '../lib/configLayout';
import type { ConfigParent } from '../lib/configLayout';
import { machineHref } from '../lib/hostsList';
import {
  SERVER_HIT_GROUP,
  machineHitDetail,
  machineHitLabel,
  queryWords,
  rowsFor,
  searchCampaigns,
  searchEntities,
  searchLeads,
  type QueryResult,
} from '../lib/paletteSearch';
import type { AlertGroup, EntitySearchHit, InvestigationRow, MachineRow } from '../lib/types';
import { isSignedOut, useSession } from './Session';
import { useShell } from './ShellContext';
import { GUIDE_URL } from './pages';
import { matchRules, paletteRules, type RuleTarget } from '../lib/ruleDecision';
import { RULE_ICON } from '../components/rule/RuleRowFacts';
import { returnFocusTarget } from './platform';
import { upstreamState } from './upstream';

interface Command {
  group:
    | 'Go to'
    | 'Help'
    | 'Action'
    | 'View'
    | 'Account'
    | 'Investigations'
    | 'Alerts'
    | 'Settings'
    | 'Hosts'
    | 'Users'
    | 'Domains'
    | 'Addresses'
    | 'Hunts'
    | 'Campaigns'
    | 'Leads'
    | 'Rules';
  label: string;
  /** The second line. Two results with the same label read apart on it. */
  detail?: string;
  icon: ReactNode;
  run: () => void;
}

const NO_RESULT: QueryResult<never> = { q: '', rows: [] };

/** The first line of an empty list. */
export const PALETTE_NO_RESULT = 'No result matches the search.';

/** The second line of an empty list: what the search finds. */
export const PALETTE_FINDS =
  'The search finds pages, commands, settings, hosts, investigations, alerts, leads, campaigns, and hunts.';

/** A detail part up to this length keeps to one line. A longer part wraps. */
const DETAIL_PART_NOWRAP = 48;

/**
 * The second line of a result, one part at a time. A short part such as
 * "Investigation 01M83KVFP28TV3EKQFS7CKZKBH" keeps to one line, and the line
 * wraps between the parts. With break-all an id broke in the middle across
 * two lines (review 2026-12-06, shell-w5).
 */
function detailParts(detail: string): ReactNode {
  const parts = detail.split(' · ');
  return parts.map((part, i) => (
    <span key={i}>
      {i > 0 && ' · '}
      <span className={part.length <= DETAIL_PART_NOWRAP ? 'whitespace-nowrap' : undefined}>{dataInMono(part)}</span>
    </span>
  ));
}

/** An address, an id of 26 characters or a MAC: the data of a detail line. */
const DETAIL_DATUM = /(\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9A-Z]{26}\b|\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b)/g;

/**
 * The words of a detail line in sans and its data in mono. The whole line
 * was mono, so words such as "No answer" read as data (walk 3, 2026-12-06,
 * shell-x15). Mono is for data only.
 */
function dataInMono(part: string): ReactNode {
  const pieces = part.split(DETAIL_DATUM);
  if (pieces.length === 1) return part;
  return pieces.map((piece, i) =>
    i % 2 === 1 ? (
      <span key={i} data-testid="palette-detail-datum" className="font-mono">
        {piece}
      </span>
    ) : (
      piece
    ),
  );
}

const SERVER_HIT_ICON: Record<EntitySearchHit['type'], ReactNode> = {
  user: <User size={15} />,
  domain: <AtSign size={15} />,
  address: <Server size={15} />,
  external_address: <Globe size={15} />,
  hunt: <Crosshair size={15} />,
};

/** One Config-page hit: a single setting (carries `key`, so the Config page can
 * flash the exact row) or a whole section (no key — just the anchor). */
interface SettingHit {
  label: string;
  to: string;
  key?: string;
}

const SETTINGS_CAP = 10;
// Below this the settings corpus (~275 rows) would swamp the command list, and
// an empty query must still show the plain command menu.
const SETTINGS_MIN_QUERY = 2;

/**
 * Case-insensitive search over every setting the Config page renders, plus the
 * sections themselves. The palette indexed only screens and entities, so any
 * settings concept ("inherit", "egress") returned "No matches" while the Config
 * page held the answer behind 31 collapsed sections (dogfood 2026-08-01).
 *
 * Ranked: setting labels, then sections, then key matches, then help-text-only
 * matches — the analyst's words are usually the label, and a help-text match is
 * the weakest signal. Section ids come from buildConfigLayout/keyToSectionId, so
 * `/config#<id>` always agrees with the id the page actually renders.
 */
function searchSettings(q: string, layout: ConfigParent[] | null): SettingHit[] {
  if (!layout || q.trim().length < SETTINGS_MIN_QUERY) return [];
  // Each word matches on its own. A leading "settings" names the page, so it
  // goes: "settings agent" found nothing, because no row holds the two words
  // side by side (review 2026-12-06, shell-w5).
  const all = queryWords(q);
  const words = all.length > 1 && /^settings?$/.test(all[0]) ? all.slice(1) : all;
  if (words.length === 0) return [];
  const has = (text: string) => {
    const t = text.toLowerCase();
    return words.every((w) => t.includes(w));
  };
  const sectionOf = keyToSectionId(layout);
  // 0 = setting label, 1 = section, 2 = label, key and section together,
  // 3 = help text as well.
  const tiers: SettingHit[][] = [[], [], [], []];
  for (const parent of layout) {
    for (const child of parent.children) {
      if (has(child.label)) {
        tiers[1].push({ label: `${child.label} · section`, to: `/config#${child.id}` });
      }
      if (child.kind !== 'group') continue;
      for (const item of child.group.items) {
        const label = item.label || item.key;
        const near = `${label} ${item.key} ${child.label}`;
        const tier = has(label) ? 0 : has(near) ? 2 : has(`${near} ${item.help || ''}`) ? 3 : -1;
        if (tier < 0) continue;
        tiers[tier].push({
          label: `${label} · ${child.label}`,
          to: `/config#${sectionOf[item.key] ?? child.id}`,
          key: item.key,
        });
      }
    }
  }
  return tiers.flat().slice(0, SETTINGS_CAP);
}

/** The sweep the palette starts. Alerts runs it with the header sweep window
 *  and its default floor, "High and up", which also takes the alerts that
 *  carry no severity (lib/api.ts severitiesAtOrAbove). */
const SWEEP_RANGE = '24h';
const SWEEP_SEVERITIES = new Set(['critical', 'high', 'unknown']);

/** What the confirm step knows before the analyst starts the sweep. */
interface BulkCheck {
  /** Untriaged alert groups in the sweep band, or null while unknown. */
  groups: number | null;
  /** The grid did not answer in full, so `groups` is a floor. */
  atLeast: boolean;
  /** The count read failed. */
  countFailed: boolean;
  /** Why the sweep cannot run now, one sentence each. */
  blocked: string[];
  checking: boolean;
}

/** Why the confirm offers no Investigate when the count is zero. */
const BULK_NOTHING = 'No alert group of these severities waits for a verdict.';

/** The count line when the part of the grid that answered holds no group. */
const BULK_NOT_COUNTED = 'A part of the grid did not answer. soc-ai cannot count the alert groups.';

/** The count line of the confirm step. */
function bulkCountLine(check: BulkCheck): string {
  if (check.groups === 0 && check.atLeast) return BULK_NOT_COUNTED;
  if (check.groups !== null) {
    const n = check.groups;
    return `${check.atLeast ? 'At least ' : ''}${n.toLocaleString()} alert group${n === 1 ? '' : 's'} of these severities ${n === 1 ? 'has' : 'have'} no verdict.`;
  }
  return check.countFailed ? 'soc-ai could not count the alert groups.' : 'Counting the alert groups.';
}

/** One key for each row of the palette: the group, the label and the
 *  detail, and a count for a repeat. The selection and the held order read
 *  it. */
export function commandKeys(rows: readonly Pick<Command, 'group' | 'label' | 'detail'>[]): string[] {
  const seen = new Map<string, number>();
  return rows.map((c) => {
    const base = `${c.group}:${c.label}:${c.detail ?? ''}`;
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return n ? `${base}#${n}` : base;
  });
}

// Focusable descendants for the Tab focus-trap while the palette is open.
const FOCUSABLE =
  'a[href],button:not([disabled]),textarea:not([disabled]),input:not([disabled]),select:not([disabled]),[tabindex]:not([tabindex="-1"])';

export function CommandPalette() {
  const {
    paletteOpen,
    openPalette,
    closePalette,
    togglePalette,
    collapsed,
    toggleNav,
    drawer,
    pushModal,
    popModal,
    openShortcuts,
  } = useShell();
  // With sign-in off there is no session to end. Sign out stranded the analyst
  // on a login page with no credentials to use (RD2).
  const { me } = useSession();
  const signedOut = isSignedOut(me);
  // A known role that cannot open Settings gets no entry for it. About stays.
  const noAdmin = me != null && !seesAdminControls(me.role);
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  // The selected row, by its key. An index did not follow its row: a late
  // host answer pushed the campaign under a fixed index 0, so a quick Enter
  // opened the host (review 2, finding 14, A4). Null is the first row.
  const [selKey, setSelKey] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  // The confirm step of the bulk sweep. The entry started a sweep at once,
  // with no word on the window, the severities or the model cost (dogfood
  // 2026-10-19, R1-D14).
  const [bulk, setBulk] = useState<BulkCheck | null>(null);
  // The running version, for the Release notes entry. Read once per mount.
  const [version, setVersion] = useState<string | null>(null);
  const versionRequested = useRef(false);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);

  const commands = useMemo<Command[]>(() => {
    const go = (to: string) => () => {
      closePalette();
      navigate(to);
    };
    return [
      // The order of the sidebar. A new entry of the sidebar needs an entry
      // here: the list is kept by hand.
      { group: 'Go to', label: 'Needs you', icon: <Inbox size={15} />, run: go('/needs-you') },
      { group: 'Go to', label: 'Campaigns', icon: <Network size={15} />, run: go('/campaigns') },
      { group: 'Go to', label: 'Alerts', icon: <Triangle size={15} />, run: go('/alerts') },
      { group: 'Go to', label: 'Investigations', icon: <Search size={15} />, run: go('/investigations') },
      { group: 'Go to', label: 'Hosts', icon: <Server size={15} />, run: go('/hosts') },
      { group: 'Go to', label: 'Hunts', icon: <Crosshair size={15} />, run: go('/hunts') },
      // The pages of the Operations entry.
      { group: 'Go to', label: 'Status', icon: <Wrench size={15} />, run: go('/operate') },
      { group: 'Go to', label: 'Notifications', icon: <Bell size={15} />, run: go('/notifications') },
      { group: 'Go to', label: 'Runbooks', icon: <BookOpen size={15} />, run: go('/runbooks') },
      { group: 'Go to', label: 'Backtest', icon: <History size={15} />, run: go('/backtest') },
      ...(noAdmin
        ? []
        : ([
            { group: 'Go to', label: 'Settings', icon: <Settings size={15} />, run: go('/config') },
          ] satisfies Command[])),
      { group: 'Go to', label: 'About soc-ai', icon: <Info size={15} />, run: go('/config#about') },
      {
        group: 'Action',
        label: 'Investigate untriaged alerts of the last 24 hours',
        detail: 'The Bulk Investigate sweep of the Alerts page',
        icon: <Zap size={15} />,
        // The entry opens a confirm step. The sweep starts from its button.
        run: () => setBulk({ groups: null, atLeast: false, countFailed: false, blocked: [], checking: true }),
      },
      {
        group: 'Help',
        label: 'Keyboard shortcuts',
        icon: <Keyboard size={15} />,
        run: () => {
          closePalette();
          openShortcuts();
        },
      },
      {
        group: 'Help',
        label: 'Open the guide on the docs site',
        icon: <BookOpen size={15} />,
        run: () => {
          closePalette();
          window.open(GUIDE_URL, '_blank', 'noopener');
        },
      },
      {
        group: 'Help',
        label: 'Release notes',
        icon: <BookOpen size={15} />,
        run: () => {
          closePalette();
          // The notes of the running version. With no version read yet,
          // the changelog.
          window.open(releaseNotesUrl(version), '_blank', 'noopener');
        },
      },
      {
        group: 'Action',
        // In drawer mode the entry opens the drawer of the sidebar.
        label: drawer ? 'Open the menu' : (collapsed ? 'Expand' : 'Collapse') + ' sidebar',
        icon: <ChevronsLeft size={15} />,
        run: () => {
          closePalette();
          toggleNav();
        },
      },
      // The entry names the page and the view chip that it opens. "My queue"
      // was on no page. With authentication off no session owns a group, so
      // Alerts hides its Mine chip and the entry goes too (walk 3,
      // 2026-12-06, shell-x9).
      ...(signedOut
        ? []
        : ([
            { group: 'View', label: 'Alerts: Mine', icon: <Triangle size={15} />, run: go('/alerts?view=mine') },
          ] satisfies Command[])),
      { group: 'View', label: 'Critical alerts', icon: <Triangle size={15} />, run: go('/alerts?view=critical') },
      // The palette has one term for the decisions that wait: "Needs you"
      // (round "decide once" part 2, OW5). It held "Needs decision" too.
      ...(signedOut
        ? []
        : ([
            {
              group: 'Account',
              label: 'Sign out',
              icon: <Triangle size={15} />,
              // Destroy the server session — not just a client-side route change
              // (which would leave the session cookie alive). Shared with the sidebar.
              run: () => {
                closePalette();
                void signOut(navigate);
              },
            },
          ] satisfies Command[])),
    ];
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [collapsed, drawer, navigate, closePalette, toggleNav, signedOut, noAdmin, openShortcuts, version]);

  // Entity corpus for the search half of "Search or jump to": fetched once per
  // palette open (fail-soft — a fetch error just means command-only results).
  const [invs, setInvs] = useState<InvestigationRow[]>([]);
  const [groups, setGroups] = useState<AlertGroup[]>([]);
  // The rules with open false positives and the standing rule decisions:
  // each opens the page of its rule decision.
  const [rules, setRules] = useState<RuleTarget[]>([]);
  // The campaigns and the leads: the palette finds one by number, by title
  // or by address (review 2026-12-06, shell-w5). Read on each open, as the
  // investigations are. A failed read means no hit of that type.
  const [campaigns, setCampaigns] = useState<CampaignRow[]>([]);
  const [leads, setLeads] = useState<Lead[]>([]);

  // Config corpus for the Settings group. Unlike the entity corpus this is
  // fetched ONCE per mount, not per open: it's large, near-static, and
  // admin-only — an analyst's 403 (or any failure) is cached as "no settings
  // results" so the palette behaves exactly as it did before, with no error UI
  // and no retry on every ⌘K.
  const [layout, setLayout] = useState<ConfigParent[] | null>(null);
  const configRequested = useRef(false);

  // Hosts are searched SERVER-side per keystroke, through the same machine
  // search the Hosts list uses, so the palette and the list give one answer
  // (dogfood 2026-10-02, U7). The search reads every machine, quiet ones too.
  // 150ms debounce, fail-soft like the other corpora.
  //
  // Each result set carries the query it answers, and the list shows a set
  // only while the box still holds that query. A set from the previous query
  // stayed on screen above "No matches" until the next answer landed
  // (dogfood 2026-10-06, 7.5).
  const [hostResult, setHostResult] = useState<QueryResult<MachineRow>>(NO_RESULT);
  // Users, domains, addresses no machine holds and hunts: the server's index
  // (dogfood 2026-10-06, 7.2 and 7.4). Same debounce, same rule.
  const [indexResult, setIndexResult] = useState<QueryResult<EntitySearchHit>>(NO_RESULT);
  useEffect(() => {
    const term = q.trim();
    if (!paletteOpen || term.length < 2) {
      setHostResult(NO_RESULT);
      setIndexResult(NO_RESULT);
      return;
    }
    let alive = true;
    const t = setTimeout(() => {
      listMachines({ q: term, limit: 8 })
        .then((res) => {
          if (alive) setHostResult({ q: term, rows: res.rows });
        })
        // Unlike the client-filtered corpora, a kept-on-error page here would
        // show hits for a query the user is no longer typing — clear instead.
        .catch(() => {
          if (alive) setHostResult({ q: term, rows: [] });
        });
      searchEntityIndex(term)
        .then((res) => {
          if (alive) setIndexResult({ q: term, rows: res.hits });
        })
        .catch(() => {
          if (alive) setIndexResult({ q: term, rows: [] });
        });
    }, 150);
    return () => {
      alive = false;
      clearTimeout(t);
    };
  }, [paletteOpen, q]);
  const hostRows = rowsFor(hostResult, q);
  const indexHits = rowsFor(indexResult, q);

  const ranked = useMemo(() => {
    const query = q.toLowerCase();
    const base = query
      ? commands.filter(
          (c) =>
            c.label.toLowerCase().includes(query) ||
            c.group.toLowerCase().includes(query) ||
            (c.detail ?? '').toLowerCase().includes(query),
        )
      : commands;
    // IP → host page is the analyst's primary pivot, so host hits sit ahead of
    // investigation/alert entity hits.
    const hostCmds = hostRows.map<Command>((h) => ({
      group: 'Hosts',
      label: machineHitLabel(h),
      detail: machineHitDetail(h),
      icon: <Server size={15} />,
      run: () => {
        closePalette();
        navigate(machineHref(h.key));
      },
    }));
    const indexCmds = indexHits.map<Command>((h) => ({
      group: SERVER_HIT_GROUP[h.type],
      label: h.label,
      detail: h.detail,
      icon: SERVER_HIT_ICON[h.type],
      run: () => {
        closePalette();
        navigate(h.href);
      },
    }));
    const entities = searchEntities(q, invs, groups).map<Command>((h) => ({
      group: h.group,
      label: h.label,
      detail: h.detail,
      icon: h.group === 'Investigations' ? <Search size={15} /> : <Triangle size={15} />,
      run: () => {
        closePalette();
        navigate(h.to);
      },
    }));
    // Pre-filtered against the query (like the entity hits), so the generic
    // label/group filter above must not run over them a second time.
    const settings = searchSettings(q, layout).map<Command>((h) => ({
      group: 'Settings',
      label: h.label,
      icon: <SlidersHorizontal size={15} />,
      run: () => {
        closePalette();
        // `state.highlightKey` is the contract the Config page reads to flash
        // the exact row; section hits carry no key, so they navigate bare.
        if (h.key) navigate(h.to, { state: { highlightKey: h.key } });
        else navigate(h.to);
      },
    }));
    // L4: investigations and hosts rank before hunts. A hunt hit was first,
    // and its label was a 13-line prompt (review 2026-11-12).
    const investigations = entities.filter((c) => c.group === 'Investigations');
    const alerts = entities.filter((c) => c.group !== 'Investigations');
    const hunts = indexCmds.filter((c) => c.group === 'Hunts');
    const others = indexCmds.filter((c) => c.group !== 'Hunts');
    const ruleCmds = matchRules(rules, q).map<Command>((r) => ({
      group: 'Rules',
      label: r.name,
      detail: r.detail,
      icon: <RULE_ICON size={15} />,
      run: () => {
        closePalette();
        navigate(r.href);
      },
    }));
    // Campaigns and leads sit after the hosts: an address finds its machine,
    // then the campaign and the leads that name it.
    const records = [...searchCampaigns(q, campaigns), ...searchLeads(q, leads)].map<Command>((h) => ({
      group: h.group,
      label: h.label,
      detail: h.detail,
      icon: h.group === 'Campaigns' ? <Network size={15} /> : <Lightbulb size={15} />,
      run: () => {
        closePalette();
        navigate(h.to);
      },
    }));
    return [...base, ...hostCmds, ...records, ...investigations, ...ruleCmds, ...others, ...alerts, ...hunts, ...settings];
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q, commands, hostResult, indexResult, invs, groups, layout, rules, campaigns, leads]);

  // Hold the order once shown. The host and index answers land after the
  // debounce, up to a second after the rows of the campaigns and the leads.
  // They went above those rows, so the selected row moved and a quick Enter
  // opened the host (review 2, finding 14, A4). While the query stays the
  // same, each row on screen keeps its place. A new query ranks the whole
  // list again, and a host then ranks above the other records.
  //
  // A late row went under the selected row, so each row below the selection
  // moved down. The analyst aimed the pointer at the second row, the host
  // answer landed first, and the click opened the host (final review F14,
  // walker D4). So each row on screen keeps its place, and a late row goes
  // under the last row on screen, in the order of its rank.
  const heldOrder = useRef<{ q: string; keys: string[] }>({ q: '', keys: [] });
  const { filtered, keys } = useMemo(() => {
    const rankedKeys = commandKeys(ranked);
    const held = heldOrder.current;
    let order = ranked.map((_, i) => i);
    if (held.q === q && held.keys.length > 0) {
      const at = new Map(rankedKeys.map((k, i) => [k, i]));
      const shown = held.keys.map((k) => at.get(k)).filter((i): i is number => i !== undefined);
      const heldSet = new Set(held.keys);
      order = [...shown, ...order.filter((i) => !heldSet.has(rankedKeys[i]))];
    }
    return { filtered: order.map((i) => ranked[i]), keys: order.map((i) => rankedKeys[i]) };
  }, [ranked, q]);
  // The index of the selected row. A row that left the list gives the first.
  const found = selKey === null ? -1 : keys.indexOf(selKey);
  const idx = found < 0 ? 0 : found;
  // The order on screen. The next memo of this query keeps it.
  heldOrder.current = { q, keys };
  const setIdx = (i: number) => setSelKey(keys[i] ?? null);

  // reset query + selection on open; focus the input; refresh the entity corpus;
  // count into the shared modal stack and restore focus to the opener on close.
  useEffect(() => {
    if (!paletteOpen) return;
    setQ('');
    setSelKey(null);
    setBulk(null);
    getInvestigations().then(setInvs).catch(() => {});
    getAlerts({ range: '7d' }).then((q) => setGroups(q.groups)).catch(() => {});
    paletteRules().then(setRules).catch(() => {});
    getCampaigns()
      .then((c) => setCampaigns(c.rows))
      .catch(() => {});
    getLeads('all', { limit: 200 })
      .then(setLeads)
      .catch(() => {});
    if (!versionRequested.current) {
      versionRequested.current = true;
      getAbout()
        .then((a) => setVersion(a.version || null))
        .catch(() => {});
    }
    if (!configRequested.current) {
      configRequested.current = true;
      // An admin read: the demo and an analyst got 403 on each first open
      // (final review F14, walker D3).
      adminRead(getConfig)
        .then((c) => setLayout(buildConfigLayout(c.groups)))
        .catch(() => {});
    }
    pushModal();
    const opener = document.activeElement as HTMLElement | null;
    // focus after paint
    const t = setTimeout(() => inputRef.current?.focus(), 0);
    return () => {
      clearTimeout(t);
      popModal();
      // A palette opened from the keyboard with nothing focused gave the
      // focus back to BODY (dogfood 2026-10-19, H1-D19). The trigger takes it.
      returnFocusTarget(opener)?.focus?.();
    };
  }, [paletteOpen, pushModal, popModal]);

  // The confirm step reads what it states: the untriaged groups in the sweep
  // band, and whether Elasticsearch and the model gateway answer.
  const bulkOpen = bulk !== null;
  useEffect(() => {
    if (!bulkOpen) return;
    let alive = true;
    Promise.allSettled([getAlerts({ range: SWEEP_RANGE }), getHealth()]).then(([alerts, health]) => {
      if (!alive) return;
      const rows = alerts.status === 'fulfilled' ? alerts.value?.groups : undefined;
      const groups = Array.isArray(rows)
        ? // A pipeline error reached no verdict, and the sweep takes it. This
          // is the rule of the Untriaged filter of Alerts (M24).
          rows.filter(
            (g) => SWEEP_SEVERITIES.has(g.sev) && (groupOutcome(g) ?? 'untriaged') === 'untriaged' && !g.triaging,
          ).length
        : null;
      // An unread health answer blocks nothing. The sweep reports its own
      // failure on Alerts.
      const h = health.status === 'fulfilled' ? health.value : null;
      const blocked: string[] = [];
      if (h?.es && upstreamState(h.es) === 'down') {
        blocked.push('Elasticsearch does not answer. The sweep cannot read the alerts.');
      }
      if (h?.llm && upstreamState(h.llm) === 'down') {
        blocked.push('The model gateway does not answer. The investigations cannot run.');
      }
      const atLeast = alerts.status === 'fulfilled' && !!alerts.value?.incomplete;
      setBulk({ groups, atLeast, countFailed: groups === null, blocked, checking: false });
    });
    return () => {
      alive = false;
    };
  }, [bulkOpen]);
  // The focus goes to the button that acts, or to Cancel when the sweep
  // cannot run. A sweep with no group to investigate starts nothing, so its
  // button is off too. At 0 groups the button stayed on and took the focus
  // (dogfood 2026-10-19, V1-S3).
  const bulkBlocked = (bulk?.blocked.length ?? 0) > 0;
  const bulkChecking = bulk?.checking ?? false;
  const bulkEmpty = bulk?.groups === 0 && !bulk.atLeast;
  useEffect(() => {
    if (!bulkOpen) return;
    (bulkBlocked || bulkChecking || bulkEmpty ? cancelRef : confirmRef).current?.focus();
  }, [bulkOpen, bulkBlocked, bulkChecking, bulkEmpty]);
  const startBulk = () => {
    setBulk(null);
    closePalette();
    // Carry the intent in the navigation STATE, not a shell nonce: Alerts is
    // code-split, so from another screen it mounts AFTER this click commits —
    // a nonce bumped pre-mount is seeded away and never seen, and the batch
    // silently never starts. Alerts consumes-and-clears location.state on the
    // arriving navigation (and on a repeat while already there).
    navigate('/alerts', { state: { autoTriage: true } });
  };
  const cancelBulk = () => {
    setBulk(null);
    window.setTimeout(() => inputRef.current?.focus(), 0);
  };

  // global keyboard: ⌘K/Ctrl-K toggle, `/` open, arrows + enter when open
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      if (mod && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        togglePalette();
        return;
      }
      if (paletteOpen) {
        if (e.key === 'Escape') closePalette();
        else if (e.key === 'Tab') {
          const node = panelRef.current;
          if (!node) return;
          const items = Array.from(node.querySelectorAll<HTMLElement>(FOCUSABLE));
          if (items.length === 0) return;
          const first = items[0];
          const last = items[items.length - 1];
          const active = document.activeElement;
          if (e.shiftKey && (active === first || !node.contains(active))) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && (active === last || !node.contains(active))) {
            e.preventDefault();
            first.focus();
          }
        } else if (bulkOpen) {
          // The confirm step has its own buttons. The list keys do nothing.
          return;
        } else if (e.key === 'ArrowDown') {
          e.preventDefault();
          const n = filtered.length;
          setIdx(n ? (idx + 1) % n : 0);
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          const n = filtered.length;
          setIdx(n ? (idx - 1 + n) % n : 0);
        } else if (e.key === 'Enter') {
          e.preventDefault();
          filtered[idx]?.run();
        }
        return;
      }
      const tag = (e.target as HTMLElement)?.tagName ?? '';
      const onLogin = window.location.hash.includes('login') || window.location.pathname.includes('login');
      if (e.key === '/' && !/INPUT|TEXTAREA/.test(tag) && !onLogin) {
        e.preventDefault();
        openPalette();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paletteOpen, filtered, idx, keys, togglePalette, openPalette, closePalette, bulkOpen]);

  if (!paletteOpen) return null;

  return (
    <>
      <div onClick={closePalette} className="fixed inset-0 z-[60] bg-bg/[0.55] backdrop-blur-[2px]" />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        className="fixed left-1/2 top-[84px] z-[61] flex max-h-[calc(100vh-100px)] -translate-x-1/2 animate-fadeUp flex-col overflow-hidden rounded-panel border border-border-input bg-surface-card shadow-palette"
        style={{ width: 'min(560px,92vw)' }}
      >
        {bulk ? (
          <div data-testid="palette-bulk-confirm" className="flex min-h-0 flex-col overflow-y-auto">
            <div className="flex items-center gap-2.5 border-b border-border-2 px-4 py-3">
              <span className="flex text-faint">
                <Zap size={15} />
              </span>
              <span className="text-body font-semibold text-text">Investigate untriaged alerts</span>
            </div>
            <div className="flex flex-col gap-2 px-4 py-3.5 text-body leading-[1.5] text-dim">
              <p>
                soc-ai sweeps the alerts of the last 24 hours. The sweep covers the critical and high
                alerts and the alerts with no severity.
              </p>
              <p data-testid="palette-bulk-count" className="text-text-2">
                {bulkCountLine(bulk)}
              </p>
              <p>soc-ai investigates each untriaged alert. Each investigation uses the model.</p>
              {bulk.blocked.map((line) => (
                <p key={line} className="font-semibold text-danger">
                  {line}
                </p>
              ))}
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-border-2 px-3.5 py-2.5">
              <Button ref={cancelRef} variant="quiet" size="md" onClick={cancelBulk}>
                Cancel
              </Button>
              <Button
                variant="primary"
                size="md"
                ref={confirmRef}
                type="button"
                onClick={startBulk}
                disabled={bulk.checking || bulk.blocked.length > 0 || bulkEmpty}
                title={bulkEmpty ? BULK_NOTHING : undefined}
              >
                Investigate
              </Button>
            </div>
          </div>
        ) : (
        <>
        <div className="flex items-center gap-2.5 border-b border-border-2 px-4 py-3">
          <span className="flex text-faint">
            <Search size={15} />
          </span>
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setSelKey(null);
            }}
            placeholder="Search commands, screens, hosts"
            className="flex-1 border-none bg-transparent text-lead text-text"
            role="combobox"
            aria-autocomplete="list"
            aria-controls="palette-listbox"
            aria-expanded={filtered.length > 0}
            aria-activedescendant={filtered[idx] ? `palette-opt-${idx}` : undefined}
          />
          <kbd className="rounded-chip border border-border-input px-1.5 py-px font-mono text-micro text-faint">esc</kbd>
        </div>
        {/* The list grows to 60 percent of the window height. Two hunt
            results filled a list of 344 px (walk 3, 2026-12-06, shell-x15). */}
        <div
          className="max-h-[60vh] min-h-0 flex-1 overflow-y-auto p-1.5"
          role="listbox"
          id="palette-listbox"
          aria-label="Results"
        >
          {filtered.map((c, i) => (
            <button
              key={keys[i]}
              id={`palette-opt-${i}`}
              role="option"
              aria-selected={i === idx}
              data-key={keys[i]}
              onClick={c.run}
              // The key of the row under the pointer, read from the row. An
              // index of an older render can name another row.
              onMouseMove={(e) => setSelKey(e.currentTarget.dataset.key ?? null)}
              className="relative flex w-full items-center gap-3 rounded-control px-3 py-2 text-left"
              style={{ background: i === idx ? 'rgb(var(--surface-3))' : 'transparent' }}
            >
              {/* The focus stays in the box, so the fill alone marked the
                  option that Enter runs, at 1.04 to 1 on the panel. The rail
                  of the active row marks it (review 2026-12-06, shell-r6). */}
              {i === idx && (
                <span
                  aria-hidden
                  data-testid="palette-active-rail"
                  className="absolute inset-y-1.5 left-0 w-0.5 bg-accent"
                />
              )}
              <span className="flex w-4 justify-center text-dim">{c.icon}</span>
              <span className="min-w-0 flex-1">
                <span className="block break-words text-body text-text">{c.label}</span>
                {c.detail && (
                  <span
                    data-testid="palette-detail"
                    className="block break-words text-meta text-faint"
                  >
                    {detailParts(c.detail)}
                  </span>
                )}
              </span>
              <span className="flex-none text-meta text-faint">{c.group}</span>
            </button>
          ))}
          {/* The empty list names what the search finds (walk 3,
              2026-12-06, shell-x15). */}
          {filtered.length === 0 && (
            <div data-testid="palette-empty" className="p-6 text-center text-body text-faint">
              <p>{PALETTE_NO_RESULT}</p>
              <p className="mt-1 text-meta">{PALETTE_FINDS}</p>
            </div>
          )}
        </div>
        {/* The keys are key caps in mono. The words are sans (B4). */}
        <div className="flex items-center gap-4 border-t border-border-2 px-3.5 py-2 text-meta text-faint">
          <span>
            <kbd className="font-mono">↑↓</kbd> navigate
          </span>
          <span>
            <kbd className="font-mono">↵</kbd> select
          </span>
          <span>
            <kbd className="font-mono">esc</kbd> close
          </span>
        </div>
        </>
        )}
      </div>
    </>
  );
}
