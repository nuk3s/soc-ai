// Review 2, B5 leftover: a true positive that turns into a false positive
// needs a reason. The server answers 422 rationale_required without one, and
// the dialog marked the field optional, so the press failed after the fact.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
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
  overrideVerdict: vi.fn().mockResolvedValue({ ok: true, verdict: 'false_positive', confidence: 1, resolvedBy: 'alice' }),
}));

import { overrideVerdict } from '../lib/api';
import { Investigation, RATIONALE_REQUIRED_HINT, rationaleRequiredFor } from './Investigation';

const inv = (verdict: string): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET WEB_SERVER JSP Webshell',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '—',
    verdict,
    conf: 0.9,
    rationale: 'A command ran.',
    summary: [{ t: 'text', v: 'A command ran.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as unknown as Inv;

const open = (verdict: string) => {
  render(
    <ToastProvider>
      <MemoryRouter>
        <Investigation inv={inv(verdict)} layout="page" onVerdictApplied={vi.fn()} />
      </MemoryRouter>
    </ToastProvider>,
  );
  fireEvent.click(screen.getByRole('button', { name: /Override verdict/ }));
};

describe('the reason of a true positive that turns into a false positive', () => {
  it('is required, with a hint, and the save waits on it', async () => {
    open('true_positive');
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'false_positive' } });
    expect(screen.getByTestId('override-rationale-mark')).toHaveTextContent('required · recorded');
    expect(screen.getByTestId('override-rationale-hint')).toHaveTextContent(RATIONALE_REQUIRED_HINT);
    const box = screen.getByRole('textbox');
    expect(box).toBeRequired();
    const confirm = screen.getByRole('button', { name: /Confirm override/ });
    expect(confirm).toBeDisabled();
    fireEvent.change(box, { target: { value: '   ' } });
    expect(confirm).toBeDisabled();
    fireEvent.change(box, { target: { value: 'The scanner of the red team ran it.' } });
    expect(confirm).not.toBeDisabled();
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(overrideVerdict).toHaveBeenCalledWith('INV-1', 'false_positive', 'The scanner of the red team ran it.'),
    );
  });

  it('NEGATIVE CONTROL: a true positive that turns into needs more info keeps the field optional', () => {
    open('true_positive');
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'needs_more_info' } });
    expect(screen.getByTestId('override-rationale-mark')).toHaveTextContent('optional · recorded');
    expect(screen.queryByTestId('override-rationale-hint')).toBeNull();
    expect(screen.getByRole('button', { name: /Confirm override/ })).not.toBeDisabled();
  });

  it('NEGATIVE CONTROL: a false positive that turns into a true positive keeps the field optional', () => {
    open('false_positive');
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'true_positive' } });
    expect(screen.getByTestId('override-rationale-mark')).toHaveTextContent('optional · recorded');
    expect(screen.getByRole('button', { name: /Confirm override/ })).not.toBeDisabled();
  });
});

describe('rationaleRequiredFor', () => {
  it('holds for a true positive to a false positive only', () => {
    expect(rationaleRequiredFor('true_positive', 'false_positive')).toBe(true);
    expect(rationaleRequiredFor('true_positive', 'needs_more_info')).toBe(false);
    expect(rationaleRequiredFor('needs_more_info', 'false_positive')).toBe(false);
    expect(rationaleRequiredFor(null, 'false_positive')).toBe(false);
  });
});
