// The list "What soc-ai did by itself" (plan 1.7.0-rc2, P-03 and P-04). Every
// time is an offset from now.
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { ByItselfList, type ByItselfListProps } from './ByItselfList';

const AT = new Date(Date.now() - 3 * 3_600_000).toISOString();
const ROWS = [
  {
    id: 'ack',
    newestAt: AT,
    work: 'Automatic acknowledge',
    result: 'It closed 9 false positives on 6 rules.',
    link: { label: 'Review the 9', to: '/alerts?acked=1' },
  },
  { id: 'inherited', newestAt: null, work: 'Earlier verdicts', result: 'It acknowledged 4 more alerts.' },
];

const show = (over: Partial<ByItselfListProps> = {}) =>
  render(
    <MemoryRouter>
      <ByItselfList id="list" summary="Last 7 days. soc-ai closed 9 alerts." rows={ROWS} {...over} />
    </MemoryRouter>,
  );

describe('ByItselfList', () => {
  it('has a heading, a summary and the four columns', () => {
    show({ more: { label: 'Open Notifications', to: '/notifications' } });
    const region = screen.getByRole('region', { name: 'What soc-ai did by itself' });
    expect(region).toHaveAttribute('id', 'list');
    expect(within(region).getByRole('heading', { name: 'What soc-ai did by itself' })).toBeInTheDocument();
    expect(region).toHaveTextContent('Last 7 days. soc-ai closed 9 alerts.');
    expect(within(region).getByRole('link', { name: 'Open Notifications' })).toHaveAttribute('href', '/notifications');
    const table = within(region).getByRole('table', { name: 'What soc-ai did by itself' });
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Newest',
      'Work',
      'Result',
      'Open',
    ]);
  });

  it('shows the time, the work, the result and the link of a row', () => {
    show();
    const cells = within(screen.getAllByTestId('by-itself-row')[0]).getAllByRole('cell');
    expect(cells[0]).toHaveTextContent(`${AT.slice(0, 16).replace('T', ' ')} UTC`);
    expect(cells[1]).toHaveTextContent('Automatic acknowledge');
    expect(cells[2]).toHaveTextContent('It closed 9 false positives on 6 rules.');
    expect(within(cells[3]).getByRole('link', { name: 'Review the 9' })).toHaveAttribute('href', '/alerts?acked=1');
  });

  it('says that a row has no exact time, and shows no link that it does not have', () => {
    show();
    const row = screen.getAllByTestId('by-itself-row')[1];
    expect(within(row).getAllByRole('cell')[0]).toHaveTextContent('No exact time');
    expect(within(row).queryByRole('link')).toBeNull();
  });

  it('has a zero state, and still says what the list cannot say', () => {
    show({ rows: [], limit: 'The list does not count the alerts that a sweep left out.' });
    expect(screen.getByText('soc-ai did no work by itself in this range.')).toBeInTheDocument();
    expect(screen.queryByRole('table')).toBeNull();
    expect(screen.getByTestId('by-itself-limit')).toHaveTextContent('a sweep left out');
  });

  it('does not show a zero while it loads', () => {
    show({ rows: null, summary: null, limit: 'A limit.' });
    expect(screen.getByText('Reading what soc-ai did by itself')).toBeInTheDocument();
    expect(screen.queryByTestId('by-itself-empty')).toBeNull();
    expect(screen.queryByTestId('by-itself-limit')).toBeNull();
  });

  it('does not show a zero when the read failed', () => {
    show({ rows: null, error: 'soc-ai could not read this list.' });
    expect(screen.getByRole('status')).toHaveTextContent('soc-ai could not read this list.');
    expect(screen.queryByTestId('by-itself-empty')).toBeNull();
    expect(screen.queryByTestId('skeleton-rows')).toBeNull();
  });

  it('gives the keyboard each link in the order of the page', async () => {
    const user = userEvent.setup();
    show({ more: { label: 'Open Notifications', to: '/notifications' } });
    await user.tab();
    expect(screen.getByRole('link', { name: 'Open Notifications' })).toHaveFocus();
    await user.tab();
    expect(screen.getByRole('link', { name: 'Review the 9' })).toHaveFocus();
  });
});
