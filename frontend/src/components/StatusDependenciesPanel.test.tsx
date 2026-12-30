// The Status page's dependency block: Security Onion, Elasticsearch, the
// model gateway and the audit trail, each with its state, the reason in plain
// words and a link to its settings (H1-D14, R5-I4).
//
// The page showed no dependency state at all, so an operator who opened Status
// during an outage read green analytics rows and no word about the grid. The
// assertions below pin the rule that matters most here: a read that failed, or
// a leg the server did not report, reads "unknown". It never reads "up". The
// last test plants that failure on the poll path, the path a plain useAsync
// would MISS: a background failure keeps the last-good data on screen.
import { act, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHealth: vi.fn(),
  getPreflight: vi.fn().mockRejectedValue(new Error('not read here')),
}));

// The role of the reader. Null: /me gave no answer.
const session = vi.hoisted(() => ({ me: null as unknown }));
vi.mock('../shell/Session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shell/Session')>()),
  useSession: () => ({ status: 'ready', me: session.me, refresh: () => {} }),
}));

import { getHealth, type Health } from '../lib/api';
import { HEALTH_LATE_MS, HEALTH_POLL_MS, HEALTH_RETRY_MS } from '../lib/systemState';
import { StatusDependenciesPanel } from './StatusDependenciesPanel';
import { AUDIT_NOT_KNOWN } from '../lib/writeWords';

const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

// The wire shape: `state` and `elapsed_ms` ride on each leg, and the probe
// time rides on the envelope. The TS type names neither, so the fixture is
// cast the way the live JSON arrives.
const ALL_UP = {
  es: { ok: true, detail: 'so, ES 9.3.7. logs-* is readable.', state: 'ok', elapsed_ms: 39 },
  llm: { ok: true, detail: '200 OK. 22 models.', state: 'ok', elapsed_ms: 26 },
  so: { ok: true, detail: 'https://so.example: /api/info 200 OK', state: 'ok', elapsed_ms: 107 },
  pcap: null,
  audit: { ok: true, detail: 'The last audit write succeeded at 2026-12-12 09:30 UTC.', state: 'ok' },
  checked_at: iso(20_000),
  age_s: 20,
} as unknown as Health;

const mount = () =>
  render(
    <MemoryRouter>
      <StatusDependenciesPanel />
    </MemoryRouter>,
  );

function row(name: string): HTMLElement {
  const el = screen
    .getAllByTestId('status-dependency')
    .find((r) => within(r).queryByText(name, { selector: '[data-part="name"]' }));
  if (!el) throw new Error(`no dependency row named ${name}`);
  return el;
}

beforeEach(() => {
  vi.mocked(getHealth).mockReset().mockResolvedValue(ALL_UP);
  session.me = null;
});

describe('StatusDependenciesPanel', () => {
  it('lists the four dependencies in a fixed order, each up with its answer time', async () => {
    mount();
    await screen.findAllByTestId('status-dependency');
    const names = screen
      .getAllByTestId('status-dependency')
      .map((r) => within(r).getByText(/./, { selector: '[data-part="name"]' }).textContent);
    expect(names).toEqual(['Security Onion', 'Elasticsearch', 'Model gateway', 'Audit trail']);
    expect(within(row('Elasticsearch')).getByText('up')).toBeInTheDocument();
    expect(within(row('Elasticsearch')).getByText('It answered in 39 ms.')).toBeInTheDocument();
    expect(within(row('Model gateway')).getByText('It answered in 26 ms.')).toBeInTheDocument();
    expect(within(row('Audit trail')).getByText('up')).toBeInTheDocument();
    expect(row('Audit trail')).toHaveTextContent('The last audit write succeeded at 2026-12-12 09:30 UTC.');
    expect(within(row('Audit trail')).getByTitle(/^Local time: \d{4}-/)).toHaveTextContent('2026-12-12 09:30 UTC');
  });

  it('reads failing audit writes as down, and links the row to Diagnostics', async () => {
    // Production 2026-12-12: the grid refused every audit write for five days,
    // and this panel showed three rows up.
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      audit: {
        ok: false,
        kind: 'failing',
        state: 'failing',
        detail: 'The last 412 audit writes failed. The grid has no free shard to create the audit index.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const audit = row('Audit trail');
    expect(within(audit).getByText('down')).toBeInTheDocument();
    // One fact, one sentence on each surface (walk 2026-12-12).
    expect(within(audit).getByText('soc-ai cannot write the audit trail.')).toBeInTheDocument();
    expect(within(audit).getByText(/no free shard/)).toBeInTheDocument();
    // The audit trail settings hold the chain check only, and no setting
    // there acts on a failing write. Diagnostics holds the check of the audit
    // writes (range walk 2026-12-12).
    const link = within(audit).getByRole('link');
    expect(link).toHaveAttribute('href', '/config#diagnostics');
    expect(link).toHaveTextContent('Open Diagnostics');
    expect(link).toHaveAccessibleName('Open Diagnostics in Settings. It checks the audit writes.');
  });

  it('reads the shard-limit fallback as degraded, not up', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      audit: {
        ok: false,
        kind: 'fallback',
        state: 'degraded',
        detail: 'soc-ai writes the audit records to the older index soc-ai-audit-2026.12.07.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const audit = row('Audit trail');
    expect(within(audit).getByText('degraded')).toBeInTheDocument();
    expect(within(audit).queryByText('up')).toBeNull();
    // The words of the health leg: soc-ai writes the records (merge 2026-12-12).
    expect(within(audit).getByText('soc-ai writes the audit records to an older index.')).toBeInTheDocument();
  });

  // Review 2026-12-12, round 3, state G: the next step of a refused
  // acknowledge led to a Security Onion row that read green "Up".
  it('reads a Security Onion that does not accept an acknowledge as degraded', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      so: {
        ok: false,
        kind: 'writes_refused',
        state: 'degraded',
        elapsed_ms: 3,
        detail: 'Security Onion did not accept an acknowledge at 2026-12-13 01:01 UTC. soc-ai paused automatic acknowledge.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const so = row('Security Onion');
    expect(within(so).getByText('degraded')).toBeInTheDocument();
    expect(within(so).queryByText('up')).toBeNull();
    expect(within(so).getByText('It answers. A write to it failed.')).toBeInTheDocument();
    expect(within(so).getByText(/paused automatic acknowledge/)).toBeInTheDocument();
  });

  // Review 2026-12-12, round 3, F13: a case that Security Onion refused on a
  // manual press led to the same green row. The server now states each type
  // of write in the detail, so the reason names no single type.
  it('reads a Security Onion that did not accept a case write as degraded, with the words of the server', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      so: {
        ok: false,
        kind: 'writes_refused',
        state: 'degraded',
        elapsed_ms: 3,
        detail: 'Security Onion did not accept a case write at 2026-12-13 01:01 UTC. The API answers the health check.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const so = row('Security Onion');
    expect(within(so).getByText('degraded')).toBeInTheDocument();
    expect(within(so).queryByText(/acknowledge/)).toBeNull();
    expect(within(so).getByText('It answers. A write to it failed.')).toBeInTheDocument();
    expect(so).toHaveTextContent(/did not accept a case write at 2026-12-13 01:01 UTC/);
  });

  // Review 2026-12-13: a case write with a 5xx or no answer can have opened
  // the case. The card says "did not confirm", and the server states the
  // record with the same verb. The reason of the row said "It did not accept a
  // write." above that detail, and then "A write to it failed." The server now
  // sends a kind of its own for writes that can have landed (panel of 1.6.2, F10).
  it('claims no failure for a write that Security Onion did not confirm', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      so: {
        ok: false,
        kind: 'writes_unconfirmed',
        state: 'degraded',
        elapsed_ms: 3,
        detail: 'Security Onion did not confirm a case write at 2026-12-13 01:01 UTC. The API answers the health check.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const so = row('Security Onion');
    expect(within(so).getByText('It answers. It did not confirm a write.')).toBeInTheDocument();
    expect(within(so).getByText('degraded')).toBeInTheDocument();
    expect(within(so).getByText(/did not confirm a case write/)).toBeInTheDocument();
    // NEGATIVE CONTROL: no sentence of the row claims a refusal.
    expect(within(so).queryByText(/did not accept|failed/)).toBeNull();
  });

  it('claims no refusal and no lost answer for a pause alone', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      so: {
        ok: false,
        kind: 'writes_paused',
        state: 'degraded',
        elapsed_ms: 3,
        detail: 'soc-ai paused automatic acknowledge. The API answers the health check.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const so = row('Security Onion');
    expect(within(so).getByText('It answers. Automatic acknowledge is paused.')).toBeInTheDocument();
    expect(within(so).getByText('degraded')).toBeInTheDocument();
    expect(within(so).queryByText(/failed|did not confirm/)).toBeNull();
  });

  // Review 2026-12-12, round 3, state F: before the first write, with no
  // monitor privilege and no audit index, soc-ai does not know whether the
  // grid takes an audit record. The row read green "Up" over that detail.
  it('reads an audit trail that soc-ai does not know yet as unknown, never up', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      audit: {
        ok: false,
        kind: 'unknown',
        state: 'unknown',
        detail: 'soc-ai has written no audit record since it started. soc-ai cannot read the shard count of the grid.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const audit = row('Audit trail');
    expect(within(audit).getByText('unknown')).toBeInTheDocument();
    expect(within(audit).queryByText('up')).toBeNull();
    expect(within(audit).queryByText('down')).toBeNull();
    expect(within(audit).getByText(AUDIT_NOT_KNOWN)).toBeInTheDocument();
    expect(within(audit).getByText(/cannot read the shard count/)).toBeInTheDocument();
  });

  it('states the reason of an unknown audit trail once when the server has no facts', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      audit: {
        ok: false,
        kind: 'unknown',
        state: 'unknown',
        detail: `soc-ai has written no audit record since it started. ${AUDIT_NOT_KNOWN}`,
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const audit = row('Audit trail');
    expect(audit.textContent?.split(AUDIT_NOT_KNOWN).length).toBe(2);
    expect(within(audit).getByText('soc-ai has written no audit record since it started.')).toBeInTheDocument();
  });

  // Decision E-20 (dogfood 2, SS-17): the first line explains the chip
  // "Degraded", so it names the failure and then the state of now. The detail
  // gives the time and the cause.
  it('reads a recovered audit trail as degraded, and says why first', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      audit: {
        ok: false,
        kind: 'recovered',
        state: 'degraded',
        detail: 'An audit write failed at 2026-12-12 22:10 UTC. The grid did not answer the audit write in time.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const audit = row('Audit trail');
    expect(within(audit).getByText('degraded')).toBeInTheDocument();
    expect(
      within(audit).getByText('An audit write failed in the last hour. The audit writes succeed again.'),
    ).toBeInTheDocument();
    expect(audit).toHaveTextContent('An audit write failed at 2026-12-12 22:10 UTC.');
  });

  it('links each connection row to the connection settings by the section id', async () => {
    mount();
    await screen.findAllByTestId('status-dependency');
    for (const name of ['Security Onion', 'Elasticsearch', 'Model gateway']) {
      const link = within(row(name)).getByRole('link');
      expect(link).toHaveAttribute('href', '/config#danger-zone');
      expect(link).toHaveAccessibleName(`Open the ${name} connection settings`);
    }
  });

  it('names each failure in plain words, and keeps the probe sentence beside it', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      es: {
        ok: false,
        kind: 'refused',
        state: 'down',
        detail: 'the grid could not be reached: connection refused',
      },
      llm: {
        ok: false,
        kind: 'slow',
        state: 'slow',
        detail: 'Model gateway answered the probe in 4.1 s. The budget is 5 s.',
      },
      so: {
        ok: false,
        state: 'down',
        detail: 'https://so.example: /api/info answered HTTP 401.',
      },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const es = row('Elasticsearch');
    expect(within(es).getByText('down')).toBeInTheDocument();
    expect(within(es).getByText('soc-ai cannot connect to it.')).toBeInTheDocument();
    expect(within(es).getByText(/connection refused/)).toBeInTheDocument();
    const llm = row('Model gateway');
    expect(within(llm).getByText('slow')).toBeInTheDocument();
    expect(within(llm).getByText('It answers slowly. A result can arrive late.')).toBeInTheDocument();
    // An unclassified failure still reads down, with the probe's own sentence.
    const so = row('Security Onion');
    expect(within(so).getByText('down')).toBeInTheDocument();
    expect(within(so).getByText('The health check failed.')).toBeInTheDocument();
    expect(within(so).getByText(/answered HTTP 401/)).toBeInTheDocument();
  });

  // Dogfood 2026-12-25, SS-42: the row gave the error and no consequence.
  it('states first what stops while the model gateway is down', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      llm: { ok: false, state: 'down', detail: 'ConnectError: All connection attempts failed' },
      es: { ok: false, kind: 'refused', state: 'down', detail: 'refused' },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const llm = row('Model gateway').textContent ?? '';
    const at = [
      'soc-ai cannot investigate, hunt or answer a question until the model gateway answers.',
      'The health check failed.',
      'ConnectError: All connection attempts failed',
    ].map((t) => llm.indexOf(t));
    expect(at[0]).toBeGreaterThanOrEqual(0);
    expect(at).toEqual([...at].sort((a, b) => a - b));
    // NEGATIVE CONTROL: the other rows keep their lines.
    expect(row('Elasticsearch')).not.toHaveTextContent('cannot investigate');
  });

  it('states no stop for a model gateway that is slow', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      llm: { ok: false, kind: 'slow', state: 'slow', detail: 'It answered in 4.1 s.' },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    expect(row('Model gateway')).not.toHaveTextContent('cannot investigate');
  });

  // The pill counts these two as degraded, and the row said "Down".
  it.each(['overloaded', 'partial'])('reads a grid that is %s as degraded, as the health pill does', async (kind) => {
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      es: { ok: false, kind, state: 'down', detail: 'HTTP 429' },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    expect(within(row('Elasticsearch')).getByText('degraded')).toBeInTheDocument();
  });

  // SS-01: only an admin can open Settings, so an analyst got a dead end.
  it.each([
    ['analyst', 0],
    ['admin', 4],
    ['demo', 4],
    [null, 4],
  ])('with the role %s it shows %i links to Settings', async (role, links) => {
    session.me = role && { username: 'u', role };
    mount();
    await screen.findAllByTestId('status-dependency');
    expect(screen.queryAllByRole('link')).toHaveLength(links as number);
  });

  it('a leg that ran out of its budget reads down, though the wire state is slow', async () => {
    // _bounded_probe marks a timeout state "slow" with kind "timeout", and its
    // own detail says soc-ai treats it as down.
    vi.mocked(getHealth).mockResolvedValue({
      ...ALL_UP,
      es: { ok: false, kind: 'timeout', state: 'slow', detail: 'Elasticsearch did not answer the probe in 5 s.' },
    } as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    expect(within(row('Elasticsearch')).getByText('down')).toBeInTheDocument();
    expect(within(row('Elasticsearch')).getByText('It did not answer in time.')).toBeInTheDocument();
  });

  it('a leg an older server does not report reads unknown, not up', async () => {
    const { so: _so, ...noSo } = ALL_UP as unknown as Record<string, unknown>;
    vi.mocked(getHealth).mockResolvedValue(noSo as unknown as Health);
    mount();
    await screen.findAllByTestId('status-dependency');
    const so = row('Security Onion');
    expect(within(so).getByText('unknown')).toBeInTheDocument();
    expect(within(so).getByText('This server does not report it.')).toBeInTheDocument();
    expect(within(row('Elasticsearch')).getByText('up')).toBeInTheDocument();
  });

  it('says when the last health check ran, from the probe time', async () => {
    mount();
    expect(await screen.findByText(/the last health check ran/i)).toHaveTextContent(
      'The last health check ran less than a minute ago.',
    );
  });
});

describe('StatusDependenciesPanel poll', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  const tick = (ms: number) =>
    act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });

  it('a failed read shows every dependency as unknown, never up', async () => {
    vi.mocked(getHealth).mockRejectedValue(new Error('502'));
    mount();
    await tick(0);
    expect(screen.queryByText('up')).toBeNull();
    await tick(HEALTH_RETRY_MS);
    const rows = screen.getAllByTestId('status-dependency');
    expect(rows).toHaveLength(4);
    for (const r of rows) {
      expect(within(r).getByText('unknown')).toBeInTheDocument();
      expect(within(r).queryByText('up')).toBeNull();
      expect(within(r).getByText('The console could not read the health check.')).toBeInTheDocument();
    }
    // Panel of 1.6.2, M12: the time of a failed read is no update. The panel
    // said "updated now" over four unknown rows.
    expect(screen.queryByText(/^updated/)).toBeNull();
  });

  it('a held read ends "up", as it ends "connected" on the pill, and an answer brings it back', async () => {
    mount();
    await tick(0);
    let answer: (h: Health) => void = () => {};
    vi.mocked(getHealth).mockReturnValue(new Promise((resolve) => (answer = resolve)));
    await tick(HEALTH_POLL_MS + HEALTH_LATE_MS);
    expect(screen.queryByText('up')).toBeNull();
    expect(screen.getByText('Reading the health check')).toBeInTheDocument();
    answer(ALL_UP);
    await tick(0);
    expect(within(row('Elasticsearch')).getByText('up')).toBeInTheDocument();
  });

  it('a held read keeps the fault that soc-ai named before', async () => {
    const down = { ...ALL_UP, es: { ok: false, detail: 'no route', state: 'down', kind: 'refused' } } as unknown as Health;
    vi.mocked(getHealth).mockResolvedValue(down);
    mount();
    await tick(0);
    vi.mocked(getHealth).mockReturnValue(new Promise(() => {}));
    await tick(15_000 + HEALTH_LATE_MS);
    expect(within(row('Elasticsearch')).getByText('down')).toBeInTheDocument();
  });

  it('a failed poll turns an up row to unknown, and a recovery shows in 15 s', async () => {
    mount();
    await tick(0);
    expect(getHealth).toHaveBeenCalledTimes(1);
    expect(within(row('Elasticsearch')).getByText('up')).toBeInTheDocument();
    expect(screen.getByText(/^updated/)).toBeInTheDocument();

    vi.mocked(getHealth).mockRejectedValue(new Error('timeout'));
    await tick(HEALTH_POLL_MS + HEALTH_RETRY_MS);
    // The last-good "up" must not stand over a read that failed.
    expect(within(row('Elasticsearch')).getByText('unknown')).toBeInTheDocument();
    expect(screen.queryByText('up')).toBeNull();
    expect(screen.queryByText(/^updated/)).toBeNull();

    vi.mocked(getHealth).mockResolvedValue(ALL_UP);
    await tick(15_000);
    expect(within(row('Elasticsearch')).getByText('up')).toBeInTheDocument();
    expect(screen.getByText(/^updated/)).toBeInTheDocument();
  });
});
