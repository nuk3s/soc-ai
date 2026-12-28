// A citation opens the document (K1, review 2026-11-12, console finding 6).
// Run 01M75Z171G67H80T26KTR9HPTQ cited "alert.payload_printable" and
// "community_id_events.0.zeek_http_status". Each chip was a span with a
// tooltip, a click did nothing, and the payload was not on the page.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEvent: vi.fn(),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { getEvent } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { Investigation } from './Investigation';

const ZEEK_ID = 'ZeekDoc00000000000001';
const ALERT_ID = 'AlertDoc0000000000001';

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET EXPLOIT PHP php2shell',
    kind: 'suricata',
    host: '10.20.30.5',
    ip: '10.40.50.7',
    verdict: 'true_positive',
    conf: 0.75,
    rationale: 'The captured payload confirms the exploit that the rule names.',
    summary: [{ t: 'text', v: 'Host 10.20.30.5 sent a POST to 10.40.50.7.' }],
    status: 'complete',
    elapsedLabel: '3m',
    actions: [],
    timeline: [
      { id: 'e4', group: 'Tool calls', title: 'Prevalence check: rare', time: '', detail: '', tool: 't_prevalence' },
    ],
    nodes: [],
    edges: [],
    seedChat: [],
    citations: [
      { text: ALERT_ID, kind: 'id', target: ALERT_ID, resolved: true },
      {
        text: 'community_id_events.0.zeek_http_status',
        kind: 'path',
        target: 'community_id_events.0.zeek_http_status',
        resolved: true,
        documentId: ZEEK_ID,
        value: '200',
      },
      {
        text: 'alert.payload_printable',
        kind: 'path',
        target: 'alert.payload_printable',
        resolved: true,
        documentId: ALERT_ID,
        value: 'POST /index.php HTTP/1.1\nContent-Disposition: form-data',
      },
      { text: 'alert.alert.alert_action', kind: 'path', target: 'alert.alert.alert_action', resolved: null },
      { text: 'tool t_prevalence', kind: 'tool', target: 't_prevalence', resolved: true },
      { text: 'tool t_origin_chain', kind: 'tool', target: 't_origin_chain', resolved: true },
    ],
    ...over,
  }) as Inv;

const mount = (i: Inv) =>
  render(
    <ShellProvider>
      <MemoryRouter>
        <Investigation inv={i} layout="page" />
      </MemoryRouter>
    </ShellProvider>,
  );

const chip = (name: string) =>
  within(screen.getByTestId('cited-evidence')).getByText(name, { exact: true });

beforeEach(() => {
  vi.mocked(getEvent)
    .mockReset()
    .mockImplementation(async (id: string) => ({
      id,
      dataset: id === ZEEK_ID ? 'zeek.http' : 'suricata.alert',
      timestamp: '2026-11-11T18:45:34Z',
      source:
        id === ZEEK_ID
          ? { http: { status_code: 200, method: 'POST' }, network: { transport: 'tcp' } }
          : { payload_printable: 'POST /index.php HTTP/1.1', rule: { name: 'ET EXPLOIT' } },
    }));
});

describe('a cited field', () => {
  it('reads in words with its value and keeps the raw path in the tooltip', () => {
    mount(inv());
    const status = chip('HTTP status 200');
    expect(status.tagName).toBe('BUTTON');
    expect(status.getAttribute('title')).toContain('community_id_events.0.zeek_http_status');
    expect(chip('Payload').tagName).toBe('BUTTON');
    expect(screen.getByTestId('cited-evidence').textContent).not.toContain('zeek_http_status');
  });

  it('opens the session event at the field with its value', async () => {
    mount(inv());
    fireEvent.click(chip('HTTP status 200'));
    await waitFor(() => expect(getEvent).toHaveBeenCalledWith(ZEEK_ID));
    expect(screen.getByTestId('document-cited').textContent).toContain('HTTP status');
    expect(screen.getByTestId('document-cited-value').textContent).toBe('200');
    await waitFor(() => expect(document.querySelector('[data-cited="true"]')?.textContent).toContain('http.status_code'));
  });

  it('opens the alert at the payload and shows the whole payload', async () => {
    mount(inv());
    fireEvent.click(chip('Payload'));
    await waitFor(() => expect(getEvent).toHaveBeenCalledWith(ALERT_ID));
    expect(screen.getByTestId('document-cited-value').textContent).toContain('Content-Disposition: form-data');
    // Control: a whole value carries no cut line.
    expect(screen.queryByTestId('document-cited-cut')).toBeNull();
  });

  it('states under a value the server cut that it is cut at 2,000 characters', async () => {
    const big = 'A'.repeat(2000);
    mount(
      inv({
        citations: [
          {
            text: 'alert.payload_printable',
            kind: 'path',
            target: 'alert.payload_printable',
            resolved: true,
            documentId: ALERT_ID,
            value: big,
            valueTruncated: true,
          },
        ],
      }),
    );
    fireEvent.click(chip('Payload'));
    await waitFor(() => expect(getEvent).toHaveBeenCalledWith(ALERT_ID));
    expect(screen.getByTestId('document-cited-value').textContent).toBe(big);
    expect(screen.getByTestId('document-cited-cut').textContent).toBe('The value is cut at 2,000 characters.');
  });

  it('control: a field no stored document holds stays a plain chip that says so', () => {
    mount(inv());
    const plain = chip('Alert action');
    expect(plain.tagName).toBe('SPAN');
    expect(plain.getAttribute('title')).toContain('opens nothing');
    fireEvent.click(plain);
    expect(getEvent).not.toHaveBeenCalled();
  });
});

describe('a cited document and a cited tool', () => {
  it('a document id opens the document', async () => {
    mount(inv());
    fireEvent.click(within(screen.getByTestId('cited-evidence')).getByRole('button', { name: ALERT_ID }));
    await waitFor(() => expect(getEvent).toHaveBeenCalledWith(ALERT_ID));
    expect(screen.queryByTestId('document-cited')).toBeNull();
  });

  it('a tool with a step in the timeline is a control', () => {
    mount(inv());
    // The chip reads the noun of the one label map (seam X6).
    const tool = chip('Prevalence check');
    expect(tool.tagName).toBe('BUTTON');
    expect(tool.getAttribute('title')).toContain('t_prevalence');
  });

  it('control: a tool with no step stays a plain chip', () => {
    mount(inv());
    const tool = chip('Origin chain');
    expect(tool.tagName).toBe('SPAN');
    expect(tool.getAttribute('title')).toContain('no step');
  });
});

// Final review F9, walker D2: an unresolved tool citation had no chip. The
// count said "9 valid, 1 not resolved." beside 9 chips, while an unresolved
// field showed as a struck chip on the Emotet page.
describe('an unresolved tool citation', () => {
  it('shows under the words that name the state, with no strike', () => {
    mount(
      inv({
        citations: [
          { text: ALERT_ID, kind: 'id', target: ALERT_ID, resolved: true },
          { text: 'tool t_prevalence', kind: 'tool', target: 't_prevalence', resolved: true },
          { text: 'tool t_enrich_ip:internal=true', kind: 'tool', target: 't_enrich_ip', resolved: false },
        ],
      }),
    );
    const box = screen.getByTestId('cited-evidence');
    const struck = within(box)
      .getAllByTestId('cited-tool')
      .filter((el) => el.getAttribute('data-resolved') === 'false');
    expect(struck).toHaveLength(1);
    // Panel 1.6.2, U2: a strike says nothing. A label over the group does.
    const group = within(box).getByTestId('unresolved-citations');
    expect(group.textContent).toContain('Not found in the evidence:');
    expect(group.contains(struck[0])).toBe(true);
    expect(within(group).queryAllByTestId('cited-tool')).toHaveLength(1);
    expect(box.innerHTML).not.toContain('line-through');
    // The note under the headline holds the count.
    expect(screen.queryByTestId('citation-counts')).toBeNull();
  });

  it('shows beside the plain chip of a resolved citation of the same tool', () => {
    mount(
      inv({
        citations: [
          { text: 'tool t_prevalence', kind: 'tool', target: 't_prevalence', resolved: true },
          { text: 'tool t_prevalence:x=1', kind: 'tool', target: 't_prevalence', resolved: false },
          { text: 'tool t_prevalence:y=2', kind: 'tool', target: 't_prevalence', resolved: false },
        ],
      }),
    );
    const box = screen.getByTestId('cited-evidence');
    const tools = within(box).getAllByTestId('cited-tool');
    expect(tools.map((t) => t.getAttribute('data-resolved'))).toEqual([null, 'false', 'false']);
    // The resolved citation keeps its plain chip.
    const group = within(box).getByTestId('unresolved-citations');
    expect(tools.map((t) => group.contains(t))).toEqual([false, true, true]);
    // The part after the tool tells the two unresolved chips apart.
    expect(tools[1].textContent).toMatch(/: x=1$/);
    expect(tools[2].textContent).toMatch(/: y=2$/);
  });

  it('gives a chip in the group to a citation that names no field, tool or document', () => {
    mount(
      inv({
        citations: [
          { text: ALERT_ID, kind: 'id', target: ALERT_ID, resolved: true },
          { text: 'the earlier note of the shift', kind: 'unknown', target: null, resolved: false },
        ],
      }),
    );
    const other = within(screen.getByTestId('cited-evidence')).getByTestId('cited-other');
    expect(other.textContent).toBe('the earlier note of the shift');
    expect(screen.getByTestId('unresolved-citations').contains(other)).toBe(true);
  });

  it('puts a document, a field and a tool result in the one group, after the resolved chips', () => {
    mount(
      inv({
        citations: [
          { text: 'made-up-id-000000xyz', kind: 'id', target: 'made-up-id-000000xyz', resolved: false },
          { text: 'alert.src_ip', kind: 'path', target: 'alert.src_ip', resolved: false },
          { text: 'tool t_prevalence', kind: 'tool', target: 't_prevalence', resolved: true },
        ],
      }),
    );
    const group = screen.getByTestId('unresolved-citations');
    expect(group.querySelectorAll('[data-resolved="false"]')).toHaveLength(2);
    const resolved = screen.getByTestId('cited-tool');
    expect(resolved.compareDocumentPosition(group) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('NEGATIVE CONTROL: shows no group when each citation resolved', () => {
    mount(inv({ citations: [{ text: 'tool t_prevalence', kind: 'tool', target: 't_prevalence', resolved: true }] }));
    expect(screen.getByTestId('cited-evidence')).toBeInTheDocument();
    expect(screen.queryByTestId('unresolved-citations')).toBeNull();
  });
});

// A line-through on the box around a chip drew no strike, because the chip is
// a button. The chip of an unresolved document was only dimmer.
describe('an unresolved document citation', () => {
  it('stands in the group and still opens, and a resolved one stands before the group', () => {
    mount(
      inv({
        citations: [
          { text: ALERT_ID, kind: 'id', target: ALERT_ID, resolved: true },
          { text: ZEEK_ID, kind: 'id', target: ZEEK_ID, resolved: false },
        ],
      }),
    );
    const box = screen.getByTestId('cited-evidence');
    const group = within(box).getByTestId('unresolved-citations');
    // Pilot item 7: the chip opened a real record, and the page said that the
    // citation "did not resolve". The hover states what the check knows.
    const chip = within(group).getByRole('button', { name: ZEEK_ID });
    expect(chip).toBeEnabled();
    expect(chip).toHaveAttribute(
      'title',
      'This investigation has no record that it read this document. The citation check gives it no credit. The grid can still hold the document.',
    );
    expect(within(group).queryByRole('button', { name: ALERT_ID })).toBeNull();
    expect(within(box).getByRole('button', { name: ALERT_ID })).toBeInTheDocument();
  });
});

// Panel 1.6.2, L11: a verdict cleared an SQL injection alert as a scan because
// of the Nessus/OpenVAS User-Agent. Each client can send that text.
describe('text that the sender of the traffic sets', () => {
  const LABEL = 'Set by the sender of the traffic:';
  const agent = (resolved: boolean | null) => ({
    text: 'community_id_events.0.zeek_http_user_agent',
    kind: 'path',
    target: 'community_id_events.0.zeek_http_user_agent',
    resolved,
    documentId: ZEEK_ID,
    value: 'OpenVAS',
  });
  const status = {
    text: 'community_id_events.0.zeek_http_status',
    kind: 'path',
    target: 'community_id_events.0.zeek_http_status',
    resolved: true,
    documentId: ZEEK_ID,
    value: '200',
  };
  const tool = { text: 'tool t_prevalence', kind: 'tool', target: 't_prevalence', resolved: true };
  const lost = { text: 'alert.src_ip', kind: 'path', target: 'alert.src_ip', resolved: false };
  const before = (a: Element, b: Element) =>
    (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;

  it('stands under a label of its own on a false positive, after the other resolved chips', async () => {
    mount(inv({ verdict: 'false_positive', citations: [agent(true), lost, status, tool] } as Partial<Inv>));
    const group = screen.getByTestId('sender-citations');
    expect(group.textContent).toBe(`${LABEL}User agent OpenVAS`);
    expect(within(group).queryByText('HTTP status 200')).toBeNull();
    expect(before(chip('HTTP status 200'), group)).toBe(true);
    expect(before(chip('Prevalence check'), group)).toBe(true);
    expect(before(group, screen.getByTestId('unresolved-citations'))).toBe(true);
    // The chip shows once, and it still opens its document.
    expect(screen.getAllByText('User agent OpenVAS')).toHaveLength(1);
    fireEvent.click(chip('User agent OpenVAS'));
    await waitFor(() => expect(getEvent).toHaveBeenCalledWith(ZEEK_ID));
  });

  it.each<[string, Partial<Inv>]>([
    ['the false positive cites no such field', { verdict: 'false_positive', citations: [status] } as Partial<Inv>],
    ['the verdict is a true positive', { verdict: 'true_positive', citations: [agent(true), status] } as Partial<Inv>],
    [
      'an analyst set the verdict',
      {
        verdict: 'false_positive',
        citations: [agent(true), status],
        resolution: { resolved_via: 'manual', resolved_by: 'tester' },
      } as Partial<Inv>,
    ],
    ['the citation is not in the evidence', { verdict: 'false_positive', citations: [agent(false), status] } as Partial<Inv>],
  ])('NEGATIVE CONTROL: no label when %s', (_why, over) => {
    mount(inv(over));
    expect(screen.getByTestId('cited-evidence').textContent).not.toContain(LABEL);
    expect(chip('HTTP status 200')).toBeInTheDocument();
  });
});
