// The counts line of Needs you (plan 1.7.0-rc2, P-01 to P-03): the range, the
// alert groups and events, the verdicts, and what soc-ai did by itself.
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { CountsLine, type CountsLineData, type CountsLineProps } from './CountsLine';

const DATA: CountsLineData = {
  groups: { n: 20 },
  events: { n: 1059 },
  alertsTo: '/alerts?range=7d',
  // Not in the order of the line.
  verdicts: [
    { verdict: 'untriaged', n: 2, to: '/alerts?verdict=untriaged' },
    { verdict: 'false_positive', n: 9, to: '/alerts?verdict=false_positive' },
    { verdict: 'true_positive', n: 6, to: '/alerts?verdict=true_positive' },
    { verdict: 'needs_more_info', n: 3, to: '/alerts?verdict=needs_more_info' },
  ],
};

const show = (over: Partial<CountsLineProps> = {}) =>
  render(
    <MemoryRouter>
      <CountsLine rangeLabel="Last 7 days" data={DATA} {...over} />
    </MemoryRouter>,
  );

function Fold() {
  const [open, setOpen] = useState(false);
  return (
    <MemoryRouter>
      <CountsLine
        rangeLabel="Last 7 days"
        data={DATA}
        byItself={{ words: 'soc-ai closed 9 by itself', open, onToggle: () => setOpen((v) => !v), controls: 'list' }}
      />
      {open && <div id="list">The list</div>}
    </MemoryRouter>
  );
}

describe('CountsLine', () => {
  it('states the range and links each count to its list', () => {
    show();
    const line = screen.getByRole('region', { name: 'Alert counts: Last 7 days' });
    expect(within(line).getByText('Last 7 days')).toBeInTheDocument();
    expect(within(line).getByRole('link', { name: '20 alert groups, 1,059 events' })).toHaveAttribute(
      'href',
      '/alerts?range=7d',
    );
    const verdicts = within(within(line).getByRole('list', { name: 'Alert groups by verdict' })).getAllByRole('link');
    expect(verdicts.map((a) => a.textContent)).toEqual([
      '6 true positive',
      '3 needs more info',
      '9 false positive',
      '2 no verdict',
    ]);
    expect(verdicts[0]).toHaveAttribute('href', '/alerts?verdict=true_positive');
  });

  it('draws the bar from the counts and keeps it from the screen reader', () => {
    show();
    const bar = screen.getByTestId('counts-line-bar');
    expect(bar).toHaveAttribute('aria-hidden', 'true');
    expect([...bar.children].map((c) => (c as HTMLElement).style.width)).toEqual(['30%', '15%', '45%', '10%']);
  });

  it('says "at least" for a minimum, and only there', () => {
    show({
      data: {
        ...DATA,
        groups: { n: 1, atLeast: true },
        events: { n: 1, atLeast: true },
        verdicts: [
          { verdict: 'true_positive', n: 1, atLeast: true, to: '/a' },
          { verdict: 'untriaged', n: 0, to: '/b' },
        ],
      },
    });
    expect(screen.getByRole('link', { name: 'At least 1 alert group, at least 1 event' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'at least 1 true positive' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: '0 no verdict' })).toBeInTheDocument();
  });

  it('shows inconclusive only when a group has it', () => {
    const one = (n: number) => ({ ...DATA, verdicts: [{ verdict: 'inconclusive' as const, n, to: '/i' }] });
    const { unmount } = show({ data: one(0) });
    expect(screen.queryByText(/inconclusive/)).toBeNull();
    unmount();
    show({ data: one(2) });
    expect(screen.getByRole('link', { name: '2 inconclusive' })).toBeInTheDocument();
  });

  it('holds the words of the line while the counts load, with no number and no link', () => {
    show({ data: null, byItself: { words: null, open: false, onToggle: () => {}, controls: 'list' } });
    const line = screen.getByTestId('counts-line');
    expect(line).toHaveAttribute('aria-busy', 'true');
    expect(line).toHaveTextContent('Counting the alerts');
    expect(line).toHaveTextContent('needs more info');
    expect(line.textContent?.replace('Last 7 days', '')).not.toMatch(/\d/);
    expect(within(line).queryAllByRole('link')).toEqual([]);
    expect(within(line).queryAllByRole('button')).toEqual([]);
  });

  it('gives a failed read a sentence and no zero', () => {
    show({ data: null, error: 'soc-ai could not read the alerts.' });
    expect(screen.getByRole('status')).toHaveTextContent('soc-ai could not read the alerts.');
    expect(screen.queryByText(/alert groups/)).toBeNull();
    expect(screen.getByTestId('counts-line')).not.toHaveAttribute('aria-busy');
  });

  it('keeps old counts beside the sentence of a failed read', () => {
    show({ error: 'The counts are old.' });
    expect(screen.getByRole('link', { name: /20 alert groups/ })).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('The counts are old.');
  });

  it('opens and closes the list from the keyboard, and states the fold one time', async () => {
    const user = userEvent.setup();
    render(<Fold />);
    const button = screen.getByRole('button', { name: 'soc-ai closed 9 by itself' });
    expect(button).toHaveAttribute('aria-expanded', 'false');
    expect(button).not.toHaveAttribute('aria-controls');
    // The links of the line come first, then the button.
    for (let i = 0; i < 6; i += 1) await user.tab();
    expect(button).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(button).toHaveAttribute('aria-expanded', 'true');
    expect(button).toHaveAttribute('aria-controls', 'list');
    expect(button).toHaveAccessibleName('soc-ai closed 9 by itself');
    expect(screen.getByText('The list')).toBeInTheDocument();
    await user.keyboard(' ');
    expect(screen.queryByText('The list')).toBeNull();
    expect(button).toHaveFocus();
  });

  it('shows no button when the page has no list', () => {
    show({ byItself: null });
    expect(screen.queryByRole('button')).toBeNull();
  });
});
