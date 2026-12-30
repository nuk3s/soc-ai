// Each closed row states one reason in one short sentence, and the open row
// keeps the whole reason (P-08).
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  getAlertGroupEvents: vi.fn().mockResolvedValue([]),
}));

import { getAlerts } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { ShellProvider } from '../shell/ShellContext';
import { Alerts, rowReasonLine } from './Alerts';

const LONG =
  'The host sent one request with a chunked body to the management address of the appliance. The answer holds the output of a command.';
const SHORT = 'The attack succeeded, and the verdict cites 2 HTTP records.';
const group = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'es-1',
  name: 'Rule 1',
  kind: 'suricata',
  sev: 'high',
  count: 1,
  verdict: 'true_positive',
  conf: 0.9,
  latest: '1m ago',
  inherited: false,
  events: [],
  invId: 'INV-1',
  windowVerdict: 'true_positive',
  windowInvId: 'INV-1',
  headline: LONG,
  windowHeadline: LONG,
  reasonShort: SHORT,
  reasonShortLabel: 'why',
  ...o,
});

beforeEach(() => vi.mocked(getAlerts).mockReset());

describe('the reason of a row', () => {
  it('states the short reason, and the open row states the whole one', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([group()]));
    render(
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>,
    );
    const row = (await screen.findByText('Rule 1')).closest('[data-group-key]') as HTMLElement;
    expect(within(row).getByTestId('alert-reason').textContent).toBe(`Why: ${SHORT}`);
    expect(row.textContent).not.toContain('chunked body');
    fireEvent.click(within(row).getByRole('button', { name: 'Show the events of Rule 1' }));
    expect((await within(row).findByTestId('alert-reason-full')).textContent).toBe(LONG);
  });

  it('names an open question', () => {
    const g = group({ windowVerdict: 'needs_more_info', reasonShort: 'Which job started it?', reasonShortLabel: 'open' });
    expect(rowReasonLine(g)).toEqual({ lead: 'Open: ', text: 'Which job started it?', more: true });
  });

  it('says that the whole reason has no more, when only the stop differs', () => {
    const g = group({ windowHeadline: 'web01 ran a web shell', reasonShort: 'web01 ran a web shell.' });
    expect(rowReasonLine(g)).toEqual({ lead: 'Why: ', text: 'web01 ran a web shell.', more: false });
  });

  it('keeps the note of a person, and names the person alone when the note is long', () => {
    const by = { windowBy: 'analyst2' };
    const note = 'Verdict set by analyst2: The host runs no such job.';
    expect(rowReasonLine(group({ ...by, windowHeadline: note, reasonShort: note }))).toEqual({
      lead: 'analyst2 set the verdict: ',
      text: 'The host runs no such job.',
      more: false,
    });
    expect(rowReasonLine(group(by))).toEqual({ lead: '', text: 'analyst2 set the verdict.', more: true });
  });

  it('NEGATIVE CONTROL: a failed investigation gives no reason', () => {
    expect(rowReasonLine(group({ reasonShort: null, reasonShortLabel: null }))).toBeNull();
  });

  it('states the first sentence of the reason from an older server', () => {
    const g = group({ reasonShort: undefined, reasonShortLabel: undefined });
    expect(rowReasonLine(g)).toEqual({ lead: '', text: LONG.split('. ')[0] + '.', more: true });
  });

  it.each([{ triaging: true }, { verdict: 'untriaged' as const, windowVerdict: null, invId: undefined }])(
    'NEGATIVE CONTROL: a row with no verdict states none: %o',
    (over) => {
      expect(rowReasonLine(group(over))).toBeNull();
    },
  );
});
