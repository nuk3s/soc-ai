// An analyst override (dogfood 2026-10-06, first hour S3 and C5). The dialog
// listed code values and preselected the current verdict. After a true
// positive override the page kept the benign paragraph and no toast said
// the save landed. The negative controls: nothing is preselected, so the
// confirm is off until a verdict is chosen, and a run with no override shows
// its paragraph open.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'alice' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  overrideVerdict: vi.fn().mockResolvedValue({ ok: true, verdict: 'true_positive', confidence: 1, resolvedBy: 'alice' }),
}));

import { overrideVerdict } from '../lib/api';
import { rationaleWithoutOverride } from '../components/ActionCard';
import { Investigation, overrideToast, zonedServerTime } from './Investigation';

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET INFO Outbound MSSQL',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '—',
    verdict: 'false_positive',
    conf: 0.8,
    rationale: 'Benign.',
    summary: [{ t: 'text', v: 'This is benign MSSQL traffic.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const mount = (i: Inv, onVerdictApplied = vi.fn()) =>
  render(
    <ToastProvider>
      <MemoryRouter>
        <Investigation inv={i} layout="page" onVerdictApplied={onVerdictApplied} />
      </MemoryRouter>
    </ToastProvider>,
  );

describe('the override dialog', () => {
  // The save shows as a receipt in the brief (triage-3). The receipt
  // replaced the toast. The receipt has no Undo (review 2026-12-06,
  // triage-r1): the Undo wrote a second analyst override and restored
  // nothing of the record of soc-ai.
  it('lists labels, preselects nothing and confirms the save with a receipt', async () => {
    const applied = vi.fn();
    mount(inv(), applied);
    fireEvent.click(screen.getByRole('button', { name: /Override verdict/ }));
    const select = screen.getByRole('combobox') as HTMLSelectElement;
    expect(select.value).toBe('');
    const labels = within(select).getAllByRole('option').map((o) => o.textContent);
    expect(labels).toEqual([
      'Choose a verdict',
      'True positive',
      'False positive (the current verdict)',
      'Needs more info',
    ]);
    expect(screen.getByRole('button', { name: /Confirm override/ })).toBeDisabled();
    fireEvent.change(select, { target: { value: 'true_positive' } });
    fireEvent.click(screen.getByRole('button', { name: /Confirm override/ }));
    await waitFor(() => expect(applied).toHaveBeenCalled());
    expect(overrideVerdict).toHaveBeenCalledWith('INV-1', 'true_positive', undefined);
    const receipt = await screen.findByTestId('override-receipt');
    expect(receipt.textContent).toContain('alice set the verdict to true positive.');
    expect(screen.queryByText('Verdict changed to true positive. Recorded under alice.')).toBeNull();
  });

  // The receipt states the write and how to change it. It holds no button,
  // and no press on the page writes a second override by itself.
  it('offers no undo on the override receipt', async () => {
    vi.mocked(overrideVerdict).mockClear();
    mount(inv());
    fireEvent.click(screen.getByRole('button', { name: /Override verdict/ }));
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'true_positive' } });
    fireEvent.click(screen.getByRole('button', { name: /Confirm override/ }));
    const receipt = await screen.findByTestId('override-receipt');
    expect(within(receipt).queryByRole('button')).toBeNull();
    expect(screen.queryByRole('button', { name: /Set the verdict back/ })).toBeNull();
    expect(screen.getByTestId('override-change-hint').textContent).toBe(
      'To change this verdict, use Override verdict again.',
    );
    expect(overrideVerdict).toHaveBeenCalledTimes(1);
  });

  // NEGATIVE CONTROL. A page with no override of this tab shows no receipt
  // and no hint.
  it('shows no receipt and no hint before an override', () => {
    mount(inv());
    expect(screen.queryByTestId('override-receipt')).toBeNull();
    expect(screen.queryByTestId('override-change-hint')).toBeNull();
  });

  it('folds the model paragraph under a label after an override', () => {
    mount(
      inv({
        verdict: 'true_positive',
        rationale: 'Verdict set by alice: PCAP shows exfiltration.',
        resolution: {
          original_verdict: 'false_positive',
          resolved_via: 'manual',
          resolved_by: 'alice',
          resolved_at: '2026-10-06T11:09:00+00:00',
        },
      }),
    );
    const fold = screen.getByTestId('pre-override-summary');
    expect(fold.textContent).toContain('soc-ai said before the override');
    expect(screen.queryByText('This is benign MSSQL traffic.')).toBeNull();
    // The section fold form: a closed fold points right, an open one down.
    // A down chevron meant closed in the brief and open below it (review
    // 2026-12-06, triage-y10).
    const chevron = () => within(fold).getByRole('button').querySelector('svg') as SVGElement;
    expect(chevron().style.transform).toBe('rotate(-90deg)');
    fireEvent.click(within(fold).getByRole('button'));
    expect(screen.getByText('This is benign MSSQL traffic.')).toBeTruthy();
    expect(chevron().style.transform).toBe('none');
    // One statement of who set the verdict, under the headline, after a
    // reload too, and no confidence ring over the note of an analyst
    // (triage-3, triage-4, triage-x2). The right column holds no "Set by".
    expect(screen.getByTestId('override-receipt').textContent).toBe(
      'alice set the verdict to true positive. The verdict before was false positive.2026-10-06 11:09 UTC',
    );
    expect(screen.getByTestId('override-change-hint').textContent).toBe(
      'To change this verdict, use Override verdict again.',
    );
    expect(screen.queryByTestId('verdict-set-by')).toBeNull();
    expect(screen.queryByText('Set by')).toBeNull();
    expect(screen.queryByTestId('confidence-word')).toBeNull();
    expect(screen.getByTestId('verdict-headline').textContent).toBe('PCAP shows exfiltration.');
    expect(screen.queryByText(/Verdict set by/)).toBeNull();
  });

  // Review N6. The receipt showed for a second over the old chip and the
  // old headline. The dialog now holds its spinner until the read of the
  // page lands, and the receipt replaces the Set by line.
  it('shows the receipt when the read after the write lands', async () => {
    let land!: () => void;
    const applied = vi.fn(() => new Promise<void>((r) => (land = r)));
    mount(inv(), applied);
    fireEvent.click(screen.getByRole('button', { name: /Override verdict/ }));
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'true_positive' } });
    fireEvent.click(screen.getByRole('button', { name: /Confirm override/ }));
    await waitFor(() => expect(applied).toHaveBeenCalledTimes(1));
    expect(screen.queryByTestId('override-receipt')).toBeNull();
    expect(screen.getByRole('dialog')).toBeTruthy();
    land();
    expect(await screen.findByTestId('override-receipt')).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  // Review N8. The dialog had no role, and Escape left its scrim over the
  // page. The control: the dialog stays open on any other key.
  it('is a modal dialog that Escape closes, and focus comes back', async () => {
    mount(inv());
    const opener = screen.getByRole('button', { name: /Override verdict/ });
    opener.focus();
    fireEvent.click(opener);
    const dialog = screen.getByRole('dialog', { name: 'Override verdict' });
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText('New verdict')));
    fireEvent.keyDown(document.activeElement!, { key: 'a' });
    expect(screen.getByRole('dialog')).toBeTruthy();
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(opener);
  });

  // Review N1. The store writes resolved_at as a naive ISO string in UTC.
  // The browser read it as local time, so a New York browser printed 11:49
  // for 06:49 UTC.
  it('reads a naive resolution time as UTC', () => {
    expect(zonedServerTime('2026-12-06T06:49:39.238983')).toBe('2026-12-06T06:49:39.238983Z');
    expect(zonedServerTime('2026-12-06T06:49:39+00:00')).toBe('2026-12-06T06:49:39+00:00');
    expect(zonedServerTime('2026-12-06T06:49:39Z')).toBe('2026-12-06T06:49:39Z');
    mount(
      inv({
        verdict: 'true_positive',
        rationale: 'Verdict set by alice: PCAP shows exfiltration.',
        resolution: {
          original_verdict: 'false_positive',
          resolved_via: 'manual',
          resolved_by: 'alice',
          resolved_at: '2026-12-06T06:49:39.238983',
        },
      }),
    );
    expect(screen.getByTestId('override-receipt').textContent).toContain('2026-12-06 06:49 UTC');
  });

  it('control: a run with no override shows its paragraph', () => {
    mount(inv());
    expect(screen.queryByTestId('pre-override-summary')).toBeNull();
    expect(screen.getByText('This is benign MSSQL traffic.')).toBeTruthy();
    expect(overrideToast('needs_more_info', 'bob')).toBe(
      'Verdict changed to needs more info. Recorded under bob.',
    );
  });
});

// triage-w7 (review 2026-12-06). After an override the server writes the
// card rationale "<user> set the verdict to false positive. Acknowledge the
// alert." The chip, the receipt and the strip state that verdict already.
describe('the action card after an override', () => {
  const overridden = (rationale: string) =>
    inv({
      verdict: 'false_positive',
      rationale: 'Verdict set by alice: Benign scanner.',
      resolution: {
        original_verdict: 'needs_more_info',
        resolved_via: 'manual',
        resolved_by: 'alice',
        resolved_at: '2026-12-06T10:00:00+00:00',
      },
      actions: [{ id: 'a0', title: 'Acknowledge alert', tag: 'ack', rationale }],
    });

  it('drops the sentence of the override from the card', () => {
    mount(overridden('alice set the verdict to false positive. Acknowledge the alert.'));
    expect(screen.getByTestId('action-card-0')).toBeTruthy();
    expect(screen.queryByText(/alice set the verdict to false positive/)).toBeNull();
  });

  it('keeps the other sentences of the rationale', () => {
    expect(rationaleWithoutOverride('alice set the verdict to false positive. Check the scanner owner.', 'alice')).toBe(
      'Check the scanner owner.',
    );
    // The fixed step of the server after the override goes with it.
    expect(
      rationaleWithoutOverride('alice set the verdict to true positive. Open a Security Onion case for this alert.', 'alice'),
    ).toBe('');
    // NEGATIVE CONTROL: the sentence of another person stays, and so does a
    // step with no override sentence before it.
    expect(rationaleWithoutOverride('bob set the verdict to false positive.', 'alice')).toBe(
      'bob set the verdict to false positive.',
    );
    expect(rationaleWithoutOverride('Acknowledge the alert.', 'alice')).toBe('Acknowledge the alert.');
  });

  it('NEGATIVE CONTROL: a page with no override keeps the rationale of the card', () => {
    mount(inv({ actions: [{ id: 'a0', title: 'Acknowledge alert', tag: 'ack', rationale: 'alice set the verdict to false positive. Close it.' }] }));
    expect(screen.getByTestId('action-rationale').textContent).toContain('alice set the verdict to false positive.');
  });
});

// triage-w8 (review 2026-12-06). After an override the validator note of the
// model stood open under the analyst verdict and pushed the wait block down.
describe('the validator note after an override', () => {
  const NOTE = 'Verdict auto-corrected true positive to needs more info by the validator.';

  it('folds with the summary of the model, closed', () => {
    mount(
      inv({
        verdict: 'true_positive',
        rationale: 'Verdict set by alice: Same exchange.',
        validatorNote: NOTE,
        resolution: {
          original_verdict: 'needs_more_info',
          resolved_via: 'manual',
          resolved_by: 'alice',
          resolved_at: '2026-12-06T10:00:00+00:00',
        },
      }),
    );
    expect(screen.queryByTestId('validator-note')).toBeNull();
    const fold = screen.getByTestId('pre-override-summary');
    fireEvent.click(within(fold).getByRole('button'));
    expect(within(fold).getByTestId('validator-note').textContent).toContain(NOTE);
  });

  it('NEGATIVE CONTROL: shows open with no override', () => {
    mount(inv({ validatorNote: NOTE }));
    expect(screen.getByTestId('validator-note').textContent).toContain(NOTE);
  });
});

// triage-r6 (review 2026-12-06). A record of soc-ai with an empty rationale
// read "The override states no reason." although no analyst overrode it.
describe('the headline of a record with no rationale', () => {
  it('states nothing for a record that no analyst overrode', () => {
    mount(inv({ rationale: '', summary: [] }));
    expect(screen.queryByText('The override states no reason.')).toBeNull();
    expect(screen.queryByTestId('verdict-headline')).toBeNull();
  });

  it('NEGATIVE CONTROL: an override with no note states that it has no reason', () => {
    mount(
      inv({
        rationale: '',
        summary: [],
        resolution: {
          original_verdict: 'true_positive',
          resolved_via: 'manual',
          resolved_by: 'alice',
          resolved_at: '2026-12-06T10:00:00+00:00',
        },
      }),
    );
    expect(screen.getByTestId('verdict-headline').textContent).toBe('The override states no reason.');
  });
});
