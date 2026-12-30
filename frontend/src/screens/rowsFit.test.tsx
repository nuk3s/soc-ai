// M1 (prod review 2026-11-12, ui-core 11 and 12). At a 1100 px window the
// Alerts and Investigations rows were 998 px wide inside an 866 px card. The
// row actions sat off the right edge and a rule name wrapped to six lines.
// Under 1280 px a row now folds its low-value columns (the tags) into the
// detection cell, keeps the actions in its last column, and shows the whole
// name, wrapped. A cut text shows whole and wraps (owner, 2026-10-07).
// happy-dom draws no layout, so these tests read the grid the rows declare:
// the column floors, the gaps and the padding must fit the card, and the
// actions must sit in a declared column.
//
// Three Alerts defects are fixed with them: "· inherited 5d ago" printed over
// the confidence, "1 true positive, 1 fa/lse positive" broke inside a word, and
// the event rows swapped the colours of the source and the destination (the
// last one is pinned in components/FlowBadge.test.tsx).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertGroup, InvestigationList, InvestigationRow } from '../lib/types';

const listInvestigations = vi.hoisted(() => vi.fn());
const listSavedViews = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  listInvestigations,
  listSavedViews,
}));

import { getAlerts } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';
import { Investigations } from './Investigations';

/** The card that holds a list at a 1100 px window, measured on the console. */
const CARD_AT_1100 = 866;

/** A window narrower than 1280 px, or a wide one. */
function windowIs(wide: boolean) {
  return vi.spyOn(window, 'matchMedia').mockImplementation(
    (query: string) =>
      ({
        matches: query.includes('min-width: 1280px') ? wide : true,
        media: query,
        onchange: null,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        addListener: () => undefined,
        removeListener: () => undefined,
        dispatchEvent: () => false,
      }) as MediaQueryList,
  );
}

/** The floor of each column of a grid template, in px. */
function floors(template: string): number[] {
  return Array.from(template.matchAll(/minmax\((\d+)px,[^)]*\)|(\d+)px/g), (m) => Number(m[1] ?? m[2]));
}

/** The grid cells of a row: its children, less the decorative bars. */
const cells = (row: HTMLElement) =>
  Array.from(row.children).filter((c) => c.getAttribute('aria-hidden') !== 'true') as HTMLElement[];

/** The narrowest the row can be: the floors, the gaps and the padding. */
const needs = (row: HTMLElement, gap: number, padding: number) => {
  const f = floors(row.style.gridTemplateColumns);
  return f.reduce((a, b) => a + b, 0) + gap * (f.length - 1) + padding;
};

const LONG = 'ET EXPLOIT PHP php2shell Chunked Multipart Request without Content-Length (CVE-2026-109618)';

const group = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'g1',
  name: LONG,
  kind: 'suricata',
  sev: 'medium',
  count: 306,
  verdict: 'true_positive',
  conf: 0.75,
  latest: '1d',
  inherited: false,
  events: [],
  owner: 'me',
  state: 'owned',
  invId: 'INV-1',
  src: '10.20.30.5',
  dst: '10.40.50.7',
  ...o,
});

const mountAlerts = (groups: AlertGroup[]) => {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  return render(
    <MemoryRouter initialEntries={['/alerts?range=24h&hide_acked=false']}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
};

let media: ReturnType<typeof windowIs> | null = null;
afterEach(() => {
  media?.mockRestore();
  media = null;
});

describe('the Alerts row at 1100 px', () => {
  it('fits the card, folds the Tags, and keeps the actions in the row', async () => {
    media = windowIs(false);
    mountAlerts([group()]);
    const row = await screen.findByTestId('alert-row-g1');

    // The row declares a width the card holds, and the declared width covers
    // the floors, so no column spills out of it.
    const minWidth = Number.parseInt(row.style.minWidth, 10);
    expect(minWidth).toBeLessThanOrEqual(CARD_AT_1100);
    expect(minWidth).toBeGreaterThanOrEqual(needs(row, 8, 28));

    // One declared column for each cell, and the actions in the last one.
    const columns = floors(row.style.gridTemplateColumns);
    const rowCells = cells(row);
    expect(rowCells).toHaveLength(columns.length);
    const actions = rowCells[rowCells.length - 1];
    expect(within(actions).getByRole('button', { name: /^Open investigation: / })).toBeTruthy();
    expect(within(actions).getByRole('button', { name: /^Done: / })).toBeTruthy();

    // The tags fold into the detection cell. The owner is there at each width.
    const title = within(row).getByTestId('alert-title-cell');
    const folded = within(title).getByTestId('alert-folded');
    expect(within(title).getByTestId('alert-owner')).toHaveTextContent('Owner: me');
    expect(within(row).queryByRole('button', { name: `Release ${LONG}` })).toBeNull();
    expect(within(folded).getByTestId('alert-tags-g1')).toBeTruthy();
    // The count stays beside the name, out of the folded span (triage-x8).
    expect(folded.textContent).not.toContain('×306');
    expect(within(title).getByTestId('alert-name').parentElement?.textContent).toBe(`${LONG} ×306`);
    expect(screen.queryByTestId('tags-header')).toBeNull();
    expect(screen.queryByText('Owner')).toBeNull();

    // The whole name shows and wraps: no clip and no ellipsis.
    const name = within(row).getByTestId('alert-name-box');
    expect(within(name).getByTestId('alert-name').textContent).toBe(LONG);
    expect(name.className).toContain('break-words');
    expect(name.className).not.toMatch(/max-h-|overflow-hidden|\btruncate\b|line-clamp/);
  });

  // Panel 1.6.2, L6: a name of 600 characters made its row four times as tall.
  // It prints whole, one text size smaller, as the drawer title does.
  it('prints a name over 140 characters whole, one text size smaller', async () => {
    media = windowIs(false);
    const name = 'ET POLICY long name '.repeat(30).trim();
    expect(name.length).toBeGreaterThan(590);
    mountAlerts([group({ name })]);
    const box = within(await screen.findByTestId('alert-row-g1')).getByTestId('alert-name-box');
    expect(within(box).getByTestId('alert-name').textContent).toBe(name);
    expect(box.className).toContain('text-meta');
    expect(box.className).not.toContain('text-body');
    expect(box.className).not.toMatch(/max-h-|overflow-hidden|\btruncate\b|line-clamp/);
  });

  it('NEGATIVE CONTROL: a name of 140 characters keeps the text size of the row', async () => {
    media = windowIs(false);
    const name = 'n'.repeat(140);
    mountAlerts([group({ name })]);
    const box = within(await screen.findByTestId('alert-row-g1')).getByTestId('alert-name-box');
    expect(box.className).toContain('text-body');
    expect(box.className).not.toContain('text-meta');
  });

  // Review 2026-12-05, triage-f9: the narrow row stacks the severity over the
  // verdict, so the detection cell takes the free width.
  it('stacks the severity over the verdict in one column', async () => {
    media = windowIs(false);
    mountAlerts([group()]);
    const row = await screen.findByTestId('alert-row-g1');
    const columns = floors(row.style.gridTemplateColumns);
    expect(columns).toHaveLength(5);
    const sev = within(row).getByTestId('alert-sev-g1');
    // The severity sits in the cell of the verdict, on its own line.
    expect(sev.parentElement).toBe(cells(row)[2]);
    expect(sev.className).toContain('w-full');
    expect(screen.getByTestId('alerts-head-sev-verdict').textContent).toContain('Severity');
    expect(screen.getByTestId('alerts-head-sev-verdict').textContent).toContain('Verdict');
  });

  // Review round 3, T7: at 1100 by 800 px one full row showed under the
  // chart. The detection cell was about 315 px. The narrow row now folds the
  // confidence beside the verdict chip, and the count, the owner and the tags
  // at the end of the flow line.
  it('folds the confidence beside the verdict and the tags into the flow line', async () => {
    media = windowIs(false);
    mountAlerts([group()]);
    const row = await screen.findByTestId('alert-row-g1');
    expect(screen.queryByText('Confidence', { ignore: 'option' })).toBeNull();
    const verdictCell = cells(row)[2];
    expect(within(verdictCell).getByTestId('alert-conf-g1')).toHaveTextContent('0.75');
    const who = within(row).getByTestId('group-who');
    expect(within(who).getByTestId('alert-folded')).toBeTruthy();
    expect(within(within(who).getByTestId('alert-folded')).getByTestId('alert-tags-g1')).toBeTruthy();
    // The actions column is 144 px, the width of "Open investigation".
    const columns = floors(row.style.gridTemplateColumns);
    expect(columns[columns.length - 1]).toBe(144);
  });

  it('NEGATIVE CONTROL: a row with no flow and no host keeps the folded chips on their own line', async () => {
    media = windowIs(false);
    mountAlerts([group({ src: undefined, dst: undefined, host: undefined, siblingCount: 0 })]);
    const row = await screen.findByTestId('alert-row-g1');
    expect(within(row).queryByTestId('group-who')).toBeNull();
    expect(within(row).getByTestId('alert-folded')).toBeTruthy();
  });

  // Review round 3, T7: with a custom window the facet row wrapped at
  // 1100 px and "Hide acknowledged" sat on a line of its own. It sits on the
  // row of the views now, beside the density and the sort.
  it('puts Hide acknowledged on the row of the views', async () => {
    media = windowIs(false);
    mountAlerts([group()]);
    await screen.findByTestId('alert-row-g1');
    const controls = screen.getByTestId('alerts-view-controls');
    const toggle = within(controls).getByRole('button', { name: /Hide acknowledged/ });
    expect(toggle.getAttribute('data-variant')).toBe('secondary');
    // 32 px, the height of the filter controls (review 2026-12-06, shell-y4).
    expect(toggle.className).toContain('h-8');
    expect(screen.getAllByRole('button', { name: /Hide acknowledged/ })).toHaveLength(1);
  });

  // Review round 3, T8: 45 bordered "Open investigation" buttons ran down
  // the right edge. The button is quiet, so the verdict chip is the strongest
  // mark of a row.
  it('draws Open investigation as a quiet button, and NEGATIVE CONTROL: Investigate stays secondary', async () => {
    media = windowIs(true);
    mountAlerts([group(), group({ id: 'g2', name: 'ET SCAN Other', invId: undefined, owner: undefined, state: undefined })]);
    const row = await screen.findByTestId('alert-row-g1');
    expect(within(row).getByRole('button', { name: /^Open investigation: / }).getAttribute('data-variant')).toBe('quiet');
    const other = await screen.findByTestId('alert-row-g2');
    expect(within(other).getByRole('button', { name: /^Investigate: / }).getAttribute('data-variant')).toBe('secondary');
  });

  it('keeps every column at a wide window', async () => {
    // NEGATIVE CONTROL. The fold is for a narrow window only.
    media = windowIs(true);
    mountAlerts([group({ ackedCount: 3 })]);
    const row = await screen.findByTestId('alert-row-g1');
    expect(cells(row)).toHaveLength(floors(row.style.gridTemplateColumns).length);
    expect(Number.parseInt(row.style.minWidth, 10)).toBeGreaterThanOrEqual(needs(row, 8, 28));
    expect(screen.getByTestId('tags-header')).toBeTruthy();
    expect(within(row).queryByTestId('alert-folded')).toBeNull();
    // The list has no Owner column. The name stands on the flow line, so two
    // analysts read apart (panel 1.6.2, U1).
    expect(screen.queryByText('Owner')).toBeNull();
    expect(within(within(row).getByTestId('alert-title-cell')).getByTestId('alert-owner')).toHaveTextContent('Owner: me');
    // The confidence keeps its own column at a wide window.
    expect(screen.getByText('Confidence', { ignore: 'option' })).toBeTruthy();
    expect(within(row).queryByTestId('alert-conf-g1')).toBeNull();
    // The severity keeps its own column at a wide window.
    expect(within(row).queryByTestId('alert-sev-g1')).toBeNull();
    expect(screen.queryByTestId('alerts-head-sev-verdict')).toBeNull();
    const name = within(row).getByTestId('alert-name-box');
    expect(name.className).not.toContain('max-h-');
  });
});

// The polish review (2026-11-13): at a 1440 px window the detection column
// was 344 px beside a blank band in Tags and the actions. The card at 1440 px
// is 1182 px wide with the sidebar open. Chromium sets a rule name of 60
// characters in 409 px at 13.5 px, and the chevron takes 22 px more.
const CARD_AT_1440 = 1182;
const NAME_60 = 431;

/** The width the one `fr` track gets in a card: the card less the fixed
 *  columns, the gaps and the padding. */
const frWidth = (template: string, card: number, gap: number) => {
  const tracks = template.split(/\s+(?![^(]*\))/);
  const fixed = tracks.filter((t) => !t.includes('fr')).reduce((a, t) => a + Number.parseInt(t, 10), 0);
  expect(tracks.filter((t) => t.includes('fr'))).toHaveLength(1);
  return card - 2 - 28 - fixed - gap * (tracks.length - 1);
};

describe('the wide rows at 1440 px', () => {
  it('give the Alerts detection column the free width', async () => {
    media = windowIs(true);
    mountAlerts([group({ ackedCount: 3 })]);
    const row = await screen.findByTestId('alert-row-g1');
    const template = row.style.gridTemplateColumns;
    // The detection column is the one track that grows.
    expect(template.split(/\s+(?![^(]*\))/)[1]).toMatch(/^minmax\(\d+px, ?1fr\)$/);
    expect(frWidth(template, CARD_AT_1440, 8)).toBeGreaterThanOrEqual(NAME_60);
    // The header declares the same columns.
    const header = screen.getByTestId('tags-header').parentElement as HTMLElement;
    expect(header.style.gridTemplateColumns).toBe(template);
    // The line may break between the name and its count, so a name that
    // fits its line never wraps a word to keep the count beside it.
    const name = within(row).getByTestId('alert-name');
    expect(name.nextSibling?.textContent).toBe(' ');
    expect(name.parentElement?.textContent).toBe(`${LONG} ×306`);
  });

  // Review round 3, T5: "Campaign 1 · Waits" broke onto two lines in the
  // tags column of 100 px. A list with a campaign gives the column 144 px.
  it('give the tags column the width of a campaign chip when a group holds one', async () => {
    media = windowIs(true);
    const campaign = { id: 1, title: '10.99.0.40 against 10.99.0.30', status: 'open', stage: null, differs: false, decision: null };
    mountAlerts([group(), group({ id: 'g2', name: 'ET SCAN Other', campaign } as Partial<AlertGroup>)]);
    const row = await screen.findByTestId('alert-row-g1');
    const tracks = row.style.gridTemplateColumns.split(/\s+(?![^(]*\))/);
    // 144 px of content and 12 px of left padding (review 2026-12-06, triage-w10).
    expect(tracks[tracks.length - 2]).toBe('156px');
    const header = screen.getByTestId('tags-header').parentElement as HTMLElement;
    expect(header.style.gridTemplateColumns).toBe(row.style.gridTemplateColumns);
    expect(Number.parseInt(row.style.minWidth, 10)).toBeGreaterThanOrEqual(needs(row, 8, 28));
  });

  it('NEGATIVE CONTROL: a list with no campaign keeps the tags column of 100 px', async () => {
    media = windowIs(true);
    mountAlerts([group({ ackedCount: 3 })]);
    const row = await screen.findByTestId('alert-row-g1');
    const tracks = row.style.gridTemplateColumns.split(/\s+(?![^(]*\))/);
    expect(tracks[tracks.length - 2]).toBe('112px');
  });

  // The detector left the closed row (P-14), so the Tags column was often empty.
  it('give the width of the Tags column to the name when no row has a tag', async () => {
    media = windowIs(true);
    mountAlerts([group({ ackedCount: 0, escalatedCount: 0 }), group({ id: 'g2', name: 'ET SCAN Other' })]);
    const row = await screen.findByTestId('alert-row-g1');
    const template = row.style.gridTemplateColumns;
    expect(screen.queryByTestId('tags-header')).toBeNull();
    expect(screen.queryByTestId('alert-tags-g1')).toBeNull();
    expect(cells(row)).toHaveLength(floors(template).length);
    expect(Number.parseInt(row.style.minWidth, 10)).toBeGreaterThanOrEqual(needs(row, 8, 28));
    // The column of 112 px and its gap of 8 px.
    expect(frWidth(template, CARD_AT_1440, 8)).toBe(frWidth('28px minmax(160px,1fr) 76px 128px 92px 72px 112px 150px', CARD_AT_1440, 8) + 120);
  });

  it('NEGATIVE CONTROL: one row with a count that soc-ai does not know keeps the Tags column', async () => {
    media = windowIs(true);
    mountAlerts([group(), group({ id: 'g2', name: 'ET SCAN Other', ackedCount: null })]);
    expect(within(await screen.findByTestId('alert-tags-g2')).getByTestId('counts-unknown')).toBeTruthy();
    expect(screen.getByTestId('tags-header')).toBeTruthy();
  });

  // triage-w10 (review 2026-12-06). The right-aligned Last seen head and the
  // Tags head nearly touched. The head and the cell of Tags hold 12 px of
  // left padding, so the label and the chips start at one x.
  it('parts the Tags head from the Last seen head', async () => {
    media = windowIs(true);
    mountAlerts([group({ ackedCount: 3 })]);
    await screen.findByTestId('alert-row-g1');
    expect(screen.getByTestId('tags-header').className).toContain('pl-3');
    expect(screen.getByTestId('alert-tags-g1').parentElement?.className).toContain('pl-3');
  });

  it('give the Investigations detection column the free width and the flow', async () => {
    listInvestigations.mockReset().mockResolvedValue(list([inv()]));
    listSavedViews.mockReset().mockResolvedValue([]);
    media = windowIs(true);
    mountInvestigations();
    const flow = await screen.findByTestId('inv-flow-INV-X');
    // The flow sits under the name in the detection cell.
    expect(screen.getByTestId('inv-title-cell-INV-X').contains(flow)).toBe(true);
    let row: HTMLElement | null = flow;
    while (row && !row.style.gridTemplateColumns) row = row.parentElement;
    const template = (row as HTMLElement).style.gridTemplateColumns;
    expect(template.split(/\s+(?![^(]*\))/)[1]).toMatch(/^minmax\(\d+px, ?1fr\)$/);
    // 13 px Investigations names are narrower than 13.5 px Alerts names. The
    // column "Confidence" took 48 px (CI2-17), so a flow of more than 440 px
    // goes on to a second line.
    expect(frWidth(template, CARD_AT_1440, 8)).toBeGreaterThanOrEqual(NAME_60);
    expect(screen.getByRole('button', { name: 'Sort by Source → Dest' })).toBeTruthy();
  });

  // triage-x10 (review 2026-12-06): the flow column of the narrow row left
  // the detection text 218 px at 1100 px. The narrow row holds the flow in
  // the detection cell too, and the sort sits beside the Detection sort.
  it('a narrow row holds the flow in the detection cell too', async () => {
    listInvestigations.mockReset().mockResolvedValue(list([inv()]));
    listSavedViews.mockReset().mockResolvedValue([]);
    media = windowIs(false);
    mountInvestigations();
    await screen.findByTestId('inv-name-INV-X');
    expect(screen.getByTestId('inv-flow-INV-X')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Sort by Source → Dest' })).toBeTruthy();
  });
});

describe('the Alerts verdict cell', () => {
  it('stacks "inherited" under the chip, so it does not print over the confidence', async () => {
    mountAlerts([
      group({
        verdict: 'false_positive',
        inherited: true,
        inheritedReason: 'Inherited from the same detection, investigated 5d ago.',
        windowVerdict: null,
        verdictAt: new Date(Date.now() - 5 * 86_400_000).toISOString(),
      }),
    ]);
    const pill = await screen.findByTestId('inherited-pill');
    expect(pill.textContent).toContain('· inherited 5d ago');
    expect(pill.className).toContain('flex-col');
  });

  it('breaks the verdict counts between words only', async () => {
    mountAlerts([
      group({
        verdict: 'false_positive',
        windowVerdict: 'true_positive',
        windowInvId: 'INV-2',
        windowConf: 0.7,
        verdictCounts: { true_positive: 1, false_positive: 1 },
      }),
    ]);
    const line = await screen.findByTestId('verdict-mix-line');
    expect(line.textContent).toBe('Investigations: 1 true positive, 1 false positive');
    expect(line.className).toContain('break-words');
    expect(line.className).not.toContain('break-all');
  });
});

const inv = (over: Partial<InvestigationRow> = {}): InvestigationRow => ({
  id: 'INV-X',
  name: LONG,
  kind: 'suricata',
  verdict: 'true_positive',
  conf: 0.75,
  host: '10.20.30.5',
  dst: '10.40.50.7',
  status: 'complete',
  when: '1d ago',
  ts: '2026-11-12T01:00:00+00:00',
  alertId: 'ev-1',
  isPrimary: true,
  fallback: false,
  ...over,
});

const list = (rows: InvestigationRow[]): InvestigationList => ({
  rows,
  total: rows.length,
  running: 0,
  truePositives: rows.length,
  totalAll: rows.length,
  active: false,
  limit: 50,
  offset: 0,
});

const mountInvestigations = () =>
  render(
    <MemoryRouter initialEntries={['/investigations']}>
      <Investigations />
    </MemoryRouter>,
  );

describe('the Investigations row at 1100 px', () => {
  beforeEach(() => {
    listInvestigations.mockReset().mockResolvedValue(list([inv()]));
    listSavedViews.mockReset().mockResolvedValue([]);
  });

  /** The grid row that holds the name link. */
  const rowOf = async (id: string) => {
    const name = await screen.findByTestId(`inv-name-${id}`);
    let el: HTMLElement | null = name;
    while (el && !el.style.gridTemplateColumns) el = el.parentElement;
    return el as HTMLElement;
  };

  it('fits the card, folds the Tags and keeps the delete control in the row', async () => {
    media = windowIs(false);
    mountInvestigations();
    const row = await rowOf('INV-X');
    const minWidth = Number.parseInt(row.style.minWidth, 10);
    expect(minWidth).toBeLessThanOrEqual(CARD_AT_1100);
    expect(minWidth).toBeGreaterThanOrEqual(needs(row, 8, 32));
    const rowCells = cells(row);
    expect(rowCells).toHaveLength(floors(row.style.gridTemplateColumns).length);
    expect(within(rowCells[rowCells.length - 1]).getByTitle('Delete investigation')).toBeTruthy();
    // The tags sit under the name.
    expect(within(screen.getByTestId('inv-folded-INV-X')).getByTestId('inv-tags-INV-X')).toBeTruthy();
    // Review round 3, T12: the rhythm of Needs you, a padding of 12 by 16 px
    // and a gap of 8 px, and the detection cell takes two parts of the free
    // width beside one part for the Source and Dest column.
    expect(row.className).toContain('px-4');
    expect(row.className).toContain('py-3');
    expect(row.className).toContain('gap-2 ');
    const tracks = row.style.gridTemplateColumns.split(/\s+(?![^(]*\))/);
    // No flow column: the detection cell takes the free width (triage-x10).
    expect(tracks[1]).toBe('minmax(200px,1fr)');
    expect(tracks.filter((t) => t.startsWith('minmax'))).toHaveLength(1);
    expect(screen.queryByTestId('tags-header')).toBeNull();
    const name = screen.getByTestId('inv-name-INV-X');
    expect(name.textContent).toBe(LONG);
    expect(name.className).not.toMatch(/max-h-|overflow-hidden/);
  });

  it('states why the impact reads attempted under a title that claims success (AA3)', async () => {
    const note = 'Impact: attempted. The report cites no record that proves success.';
    listInvestigations.mockResolvedValue(
      list([
        inv({ name: 'Successful LFI read-back on 10.40.50.7', impact: 'attempted', impactNote: note }),
        inv({ id: 'INV-Y', alertId: 'ev-2', impact: 'attempted', impactNote: null }),
      ]),
    );
    media = windowIs(false);
    mountInvestigations();
    const row = await rowOf('INV-X');
    expect(within(row).getByTestId('inv-impact-note-INV-X').textContent).toBe(note);
    expect(within(row).getByTestId('impact-chip')).toHaveTextContent('Attack attempted');
    // NEGATIVE CONTROL: a row with no stored change states no reason.
    expect(screen.queryByTestId('inv-impact-note-INV-Y')).toBeNull();
  });

  it('prints the headline of the run as one quiet line under the name', async () => {
    // The first line repeated the verdict chip and the Source → Dest cells
    // (polish review 2026-11-13). The row states the headline of the run.
    const headline = 'The upload request carries a web shell and the server answered 200.';
    listInvestigations.mockResolvedValue(
      list([
        inv({
          headline,
          firstLine: 'True positive. Impact: not stated. devbox 10.40.50.7 to mainsrv (server) 10.20.30.5.',
        }),
      ]),
    );
    media = windowIs(false);
    mountInvestigations();
    const row = await rowOf('INV-X');
    const line = within(row).getByTestId('inv-headline-INV-X');
    expect(line.textContent).toBe(headline);
    // The whole sentence shows and wraps: no clip.
    expect(line.className).not.toMatch(/max-h-|overflow-hidden/);
    expect(line.className).toContain('text-faint');
    // NEGATIVE CONTROL: the first line does not print.
    expect(row.textContent).not.toContain('Impact: not stated');
    // The row still fits the card.
    expect(Number.parseInt(row.style.minWidth, 10)).toBeLessThanOrEqual(CARD_AT_1100);
    expect(cells(row)).toHaveLength(floors(row.style.gridTemplateColumns).length);
  });

  // Review 2, finding 3: a headline that held the whole summary printed a
  // paragraph on the row. The row states the first whole sentence, and the
  // hover holds the whole text.
  it('states the first whole sentence of a long headline, with the whole text in the hover', async () => {
    const first = 'Host 192.0.2.50 executed a PsExec lateral movement to 192.0.2.20.';
    const rest = 'The ADMIN$ share was mapped and PSEXESVC.exe was written. The service ran as jdoe.';
    listInvestigations.mockResolvedValue(list([inv({ headline: `${first} ${rest}` })]));
    media = windowIs(false);
    mountInvestigations();
    const row = await rowOf('INV-X');
    const line = within(row).getByTestId('inv-headline-INV-X');
    expect(line.textContent).toBe(first);
    expect(line).toHaveAttribute('title', `${first} ${rest}`);
  });

  it('control: a row with no headline prints no line under the name', async () => {
    listInvestigations.mockResolvedValue(list([inv({ headline: null }), inv({ id: 'INV-Y', alertId: 'ev-2', headline: '  ' })]));
    media = windowIs(false);
    mountInvestigations();
    await rowOf('INV-X');
    await rowOf('INV-Y');
    expect(screen.queryByTestId('inv-headline-INV-X')).toBeNull();
    expect(screen.queryByTestId('inv-headline-INV-Y')).toBeNull();
  });

  it('shows the impact chip beside the verdict only when the row states one', async () => {
    listInvestigations.mockResolvedValue(
      list([
        inv({ id: 'INV-S', alertId: 'ev-s', impact: 'succeeded' }),
        inv({ id: 'INV-A', alertId: 'ev-a', impact: 'attempted' }),
        inv({ id: 'INV-N', alertId: 'ev-n', impact: 'none' }),
        inv({ id: 'INV-U', alertId: 'ev-u', impact: 'unknown' }),
        inv({ id: 'INV-M', alertId: 'ev-m', impact: null }),
      ]),
    );
    media = windowIs(true);
    mountInvestigations();
    const chipOf = async (id: string) =>
      within(await rowOf(id)).queryByTestId('impact-chip')?.getAttribute('data-impact') ?? null;
    expect(await chipOf('INV-S')).toBe('succeeded');
    expect(await chipOf('INV-A')).toBe('attempted');
    expect(await chipOf('INV-N')).toBe('none');
    // NEGATIVE CONTROL: an unknown or a missing impact shows no chip.
    expect(await chipOf('INV-U')).toBeNull();
    expect(await chipOf('INV-M')).toBeNull();
  });

  it('keeps the waiting actions inside the card', async () => {
    listInvestigations.mockResolvedValue(
      list([
        inv({
          pendingActions: 1,
          waitingActions: [
            {
              index: 0,
              tool: 'escalate_to_case',
              label: 'Escalate to case',
              target: 'alert',
              rationale: 'The payload matches the exploit.',
              executable: true,
              reason: null,
            },
          ] as unknown as InvestigationRow['waitingActions'],
        }),
      ]),
    );
    media = windowIs(false);
    mountInvestigations();
    const actions = await screen.findByTestId('waiting-actions-INV-X');
    const band = actions.parentElement as HTMLElement;
    // The line takes the width of the list in view, so it sets no min
    // width, and it stays at the left edge when the list scrolls sideways.
    // With the min width of the grid, the rule button and Dismiss lay past
    // the right edge of a narrow window (dogfood round 2, R2-BAR-03).
    expect(band.style.minWidth).toBe('');
    expect(band.className).toContain('sticky');
    expect(band.className).toContain('left-0');
  });

  it('keeps the Tags column at a wide window', async () => {
    // NEGATIVE CONTROL.
    media = windowIs(true);
    mountInvestigations();
    const row = await rowOf('INV-X');
    expect(screen.getByTestId('tags-header')).toBeTruthy();
    expect(screen.queryByTestId('inv-folded-INV-X')).toBeNull();
    expect(cells(row)).toHaveLength(floors(row.style.gridTemplateColumns).length);
    expect(Number.parseInt(row.style.minWidth, 10)).toBeGreaterThanOrEqual(needs(row, 8, 32));
    expect(screen.getByTestId('inv-name-INV-X').className).not.toContain('max-h-');
  });
});
