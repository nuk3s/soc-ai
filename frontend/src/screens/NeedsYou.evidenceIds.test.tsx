// The sentence of the open evidence ended "(citations: <five ids>)", and the
// chips under it held the same ids (visual dogfood 2026-12-25, NY-10).
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn(), getInvestigation: vi.fn() };
});
import { getInvestigation, getNeedsYouCount, getNeedsYouItems, type NeedsYouItem } from '../lib/api';
import type { Investigation } from '../lib/types';

const A = 'sQlrbKABrLbNECWiIyA5';
const B = 'yQRpbKABrLbNECWivgi1';
const TP: NeedsYouItem = {
  type: 'investigation',
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: 'The verdict waits.',
  since: '2026-11-14T08:00:00Z',
  href: '/investigation/run-tp',
  verdict: 'true_positive',
  part: 'threat',
  ageGroup: 'week',
};

async function openEvidence(headline: string, summary: string) {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [{ ...TP, headline }], total: 1 });
  vi.mocked(getInvestigation).mockResolvedValue({
    id: 'run-tp',
    citations: [A, B].map((id) => ({ kind: 'id', target: id, text: id, documentId: id, resolved: true })),
    openQuestions: [],
    related: null,
    summary: [{ t: 'text', v: summary }],
  } as unknown as Investigation);
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <NeedsYou />
    </MemoryRouter>,
  );
  const row = (await screen.findAllByTestId('needs-you-item'))[0];
  fireEvent.click(within(row).getByTestId('needs-you-item-expand'));
  return { row, events: await within(row).findByTestId('needs-you-item-events') };
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(cleanup);

describe('the document ids in the open evidence', () => {
  it('leave the rest of the verdict text, and the chips keep them', async () => {
    const { row, events } = await openEvidence(`The upload succeeded. The server stored the file (citations: ${A}, ${B}).`, '');
    expect(within(row).getByTestId('needs-you-item-rest').textContent).toBe('The server stored the file.');
    expect(events.querySelectorAll('button, a')).toHaveLength(2);
  });

  it('leave the summary, and the sentence of the row does not repeat', async () => {
    const { row } = await openEvidence(
      `The server stored the file (id ${A}).`,
      `The server stored the file (id ${A}). The client came over Tor (ids ${A}, ${B}).`,
    );
    expect(within(row).getByTestId('needs-you-item-reason')).toHaveTextContent('Why: The server stored the file.');
    expect(within(row).getByTestId('needs-you-item-rest').textContent).toBe('The client came over Tor.');
  });

  // The rule of the headline removed the accounts too (review 1 of the lane).
  it.each([
    'Two accounts signed in to the server (svc_backup, svc_web).',
    'One account signed in to the server (svc_sql_prod).',
    'The profile of the host is new (host_alert_profile).',
    `The host ran a command (svc_backup, ${A}).`,
    `See ids 4d6cTp8BwxVkvmc70vqw and ${A}.`,
    `Event ${A} holds the command.`,
  ])('NEGATIVE CONTROL: the rest and the summary keep each other fact: %s', async (fact) => {
    const first = await openEvidence(`The upload succeeded. ${fact}`, '');
    expect(within(first.row).getByTestId('needs-you-item-rest').textContent).toBe(fact);
    cleanup();
    const second = await openEvidence('The upload succeeded.', `The upload succeeded. ${fact}`);
    expect(within(second.row).getByTestId('needs-you-item-rest').textContent).toBe(fact);
  });

  it('shows the first sentence of the summary when the row left a key out of it', async () => {
    const { row } = await openEvidence('A login succeeded (host_alert_profile).', 'A login succeeded (host_alert_profile).');
    expect(within(row).getByTestId('needs-you-item-reason').textContent).toBe('Why: A login succeeded.');
    expect(within(row).getByTestId('needs-you-item-rest').textContent).toBe('A login succeeded (host_alert_profile).');
  });

  it('keeps an account of three words on the line of the row (CI2-01)', async () => {
    const text = 'A login succeeded (svc_sql_prod).';
    const { row } = await openEvidence(text, `${text} The client came over Tor.`);
    expect(within(row).getByTestId('needs-you-item-reason').textContent).toBe(`Why: ${text}`);
    expect(within(row).getByTestId('needs-you-item-rest').textContent).toBe('The client came over Tor.');
  });

  it('does not repeat the line of the row for a bare id that left it', async () => {
    const text = `Payload ${A} confirms the command.`;
    const { row } = await openEvidence(text, `${text} The client came over Tor.`);
    expect(within(row).getByTestId('needs-you-item-reason').textContent).toBe('Why: Payload confirms the command.');
    expect(within(row).getByTestId('needs-you-item-rest').textContent).toBe('The client came over Tor.');
  });
});
