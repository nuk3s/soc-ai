// The one row of a list: the state column, the headline that is the link, the
// data line, the decision line, the right column, the keyboard rail and the
// decided state with its receipt.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { Button } from './Button';
import { DataToken, StateChip } from './Chip';
import { Receipt } from './Receipt';
import { Row } from './Row';

function list(row: React.ReactNode) {
  return render(
    <MemoryRouter>
      <ul>{row}</ul>
    </MemoryRouter>,
  );
}

const base = {
  state: <StateChip tone="threat">True positive</StateChip>,
  headline: 'The host beaconed to a rare external address.',
  to: '/investigation/INV-1',
  data: <DataToken>192.0.2.10</DataToken>,
  sentence: 'Suricata rule ET MALWARE beacon.',
  waitAge: 'Waits 3 days',
  eventTime: '2026-12-01 04:00 UTC',
};

describe('Row', () => {
  it('lays out the state, the body and the right column, and the headline is the link', () => {
    list(<Row {...base} data-testid="row" headlineTestId="head" />);
    const row = screen.getByTestId('row');
    expect(row.tagName).toBe('LI');
    expect(row.querySelector('.md\\:grid-cols-\\[96px_minmax\\(0\\,1fr\\)_140px\\]')).not.toBeNull();
    const link = within(screen.getByTestId('head')).getByRole('link');
    expect(link.textContent).toBe(base.headline);
    expect(link.getAttribute('href')).toBe('/investigation/INV-1');
    expect(screen.getByTestId('head').className).toContain('font-medium');
    expect(screen.getByText('True positive')).toBeInTheDocument();
    expect(screen.getByText('2026-12-01 04:00 UTC').className).toContain('font-mono');
    // One link: no separate open button.
    expect(within(row).getAllByRole('link')).toHaveLength(1);
  });

  // Review 2026-12-06, decide-f15: "Waits for less than a minute" is wider
  // than the column of 140 px, and the no-wrap age ran past the column.
  it('lets a long wait age wrap inside the right column, and keeps the time on one line', () => {
    list(<Row {...base} waitAge="Waits for less than a minute" />);
    expect(screen.getByText('Waits for less than a minute').className).not.toContain('whitespace-nowrap');
    // NEGATIVE CONTROL: the event time is one datum and does not wrap.
    expect(screen.getByText('2026-12-01 04:00 UTC').className).toContain('whitespace-nowrap');
  });

  // P-07 of 1.7.0-rc2: each wait was amber, so the color marked nothing.
  it('shows the wait in amber only when it is old', () => {
    const { unmount } = list(<Row {...base} />);
    expect(screen.getByText('Waits 3 days').className).not.toContain('text-warn');
    unmount();
    list(<Row {...base} waitOld />);
    expect(screen.getByText('Waits 3 days').className).toContain('text-warn');
  });

  it('puts the wait on line 1 and the decision on line 2 in the layout of two lines', () => {
    list(
      <Row
        {...base}
        lines="two"
        decisionLabel="Actions"
        decision={<Button>Escalate to case</Button>}
        toggle={<Button>Show the evidence</Button>}
        notes={<p>A note.</p>}
      />,
    );
    const one = screen.getByTestId('row-line-1');
    expect(one).toHaveTextContent(`${base.headline}192.0.2.10Waits 3 days2026-12-01 04:00 UTC`);
    const lineTwo = screen.getByTestId('row-line-2');
    expect(lineTwo).toHaveTextContent(`${base.sentence}Escalate to caseShow the evidence`);
    // The control that opens the detail is no action of the item.
    expect(screen.getByRole('group', { name: 'Actions' })).not.toHaveTextContent('Show the evidence');
    expect(lineTwo.nextElementSibling).toHaveTextContent('A note.');
  });

  it('shows line 3 only when a decision is possible, as a group with no box', () => {
    list(
      <Row
        {...base}
        data-testid="row"
        decisionLabel="Actions for INV-1"
        decision={<Button variant="primary">Escalate to case</Button>}
        consequence="soc-ai opens a case in Security Onion."
      />,
    );
    const group = screen.getByRole('group', { name: 'Actions for INV-1' });
    expect(within(group).getByRole('button', { name: 'Escalate to case' })).toBeInTheDocument();
    expect(group.textContent).toContain('soc-ai opens a case in Security Onion.');
    expect(group.className).not.toMatch(/(^|\s)border(\s|$)/);
  });

  it('NEGATIVE CONTROL: a row with no decision has no line 3', () => {
    list(<Row {...base} />);
    expect(screen.queryByRole('group')).toBeNull();
  });

  it('marks the keyboard position with an accent rail', () => {
    list(<Row {...base} data-testid="row" active />);
    expect(screen.getByTestId('row').getAttribute('data-active')).toBe('true');
    expect(screen.getByTestId('row-rail').className).toContain('bg-accent');
  });

  // Dogfood 2026-12-25, WK-15: Alerts drew a frame and a rail for the same state.
  it('draws the frame of Alerts on the keyboard position, also on a selected row', () => {
    list(<Row {...base} data-testid="row" active selected />);
    expect(screen.getByTestId('row')).toHaveClass('ring-1', 'ring-inset', 'ring-accent');
  });

  it('NEGATIVE CONTROL: no rail and no frame when the row is not the keyboard position', () => {
    list(<Row {...base} data-testid="row" />);
    expect(screen.queryByTestId('row-rail')).toBeNull();
    expect(screen.getByTestId('row').className).not.toContain('ring-');
  });

  it('keeps a decided row in place with its receipt, and drops the state, the wait and the decision', () => {
    list(
      <Row
        {...base}
        data-testid="row"
        decided
        decision={<Button variant="primary">Mark as handled</Button>}
        receipt={<Receipt testId="receipt">You marked this investigation as handled.</Receipt>}
      />,
    );
    const row = screen.getByTestId('row');
    expect(row.getAttribute('data-decided')).toBe('true');
    expect(screen.getByTestId('receipt').textContent).toContain('You marked this investigation as handled.');
    expect(screen.queryByText('True positive')).toBeNull();
    expect(screen.queryByText('Waits 3 days')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Mark as handled' })).toBeNull();
    // The headline stays, dim, and still opens the object.
    expect(within(row).getByRole('link').getAttribute('href')).toBe('/investigation/INV-1');
    // Line 2 keeps its full contrast: dim at 70 percent was 3.6 to 1 on the
    // page (review 2026-12-06, shell-r4). Nothing in the row fades.
    expect(within(row).getByTestId('row-line-2').className).not.toMatch(/opacity-/);
    expect(row.innerHTML).not.toMatch(/opacity-\d/);
  });

  // Dogfood 2026-12-25, WK-16: the focus ring follows the radius of the link.
  it('rounds the headline link, so its focus ring is round', () => {
    list(<Row {...base} headlineTestId="head" />);
    expect(within(screen.getByTestId('head')).getByRole('link')).toHaveClass('rounded-chip');
  });

  // Dogfood 2026-12-25, WK-29: a headline was 1,270 px wide at 1920 px.
  it('limits the headline to 80 characters, as the other texts of the row', () => {
    list(<Row {...base} headlineTestId="head" />);
    expect(screen.getByTestId('head')).toHaveClass('max-w-[80ch]');
  });

  // Dogfood 2026-12-25, NY-26: one digit of the wait changed the layout.
  it('stacks the wait and the time at each width', () => {
    list(<Row {...base} />);
    const column = screen.getByText('Waits 3 days').parentElement!;
    expect(column).toHaveClass('flex-col', 'items-start', 'md:items-end');
    expect(column.className).not.toMatch(/flex-row|flex-wrap/);
  });

  // Dogfood 2026-12-25, NY-18 (D-26): the receipt said that the verdict stays,
  // and the row showed no verdict.
  it('shows the state that the caller gives for a decided row, and no wait', () => {
    list(<Row {...base} decided decidedState={<StateChip tone="neutral">Verdict that stays</StateChip>} />);
    expect(screen.getByText('Verdict that stays')).toBeInTheDocument();
    expect(screen.queryByText('True positive')).toBeNull();
    expect(screen.queryByText('Waits 3 days')).toBeNull();
  });

  it('NEGATIVE CONTROL: an open row shows its state and not the state of a decided row', () => {
    list(<Row {...base} decidedState={<StateChip tone="neutral">Verdict that stays</StateChip>} />);
    expect(screen.getByText('True positive')).toBeInTheDocument();
    expect(screen.queryByText('Verdict that stays')).toBeNull();
  });

  it('renders as a div outside a list', () => {
    render(
      <MemoryRouter>
        <Row as="div" headline="A lead" data-testid="row" />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('row').tagName).toBe('DIV');
  });
});

describe('Row of a list with bulk actions and a drawer', () => {
  it('puts the checkbox in a column before the state, and marks a selected row', () => {
    list(
      <Row
        {...base}
        data-testid="row"
        select={<input type="checkbox" aria-label="Select the row" defaultChecked />}
        selected
      />,
    );
    const row = screen.getByTestId('row');
    expect(row.querySelector('.md\\:grid-cols-\\[24px_96px_minmax\\(0\\,1fr\\)_140px\\]')).not.toBeNull();
    expect(screen.getByRole('checkbox', { name: 'Select the row' })).toBeChecked();
    expect(row).toHaveAttribute('data-selected', 'true');
    expect(row.className).toContain('bg-accent/[0.06]');
  });

  it('NEGATIVE CONTROL: a row with no checkbox keeps the three columns', () => {
    list(<Row {...base} data-testid="row" />);
    const row = screen.getByTestId('row');
    expect(row.querySelector('.md\\:grid-cols-\\[96px_minmax\\(0\\,1fr\\)_140px\\]')).not.toBeNull();
    expect(row).not.toHaveAttribute('data-selected');
  });

  it('makes the headline a button when the object opens in place', () => {
    let opened = 0;
    list(
      <Row
        {...base}
        to={undefined}
        onOpen={() => {
          opened += 1;
        }}
        headlineTitle="Open the events of this alert."
        headlineTestId="head"
      />,
    );
    const button = within(screen.getByTestId('head')).getByRole('button', { name: base.headline });
    expect(button).toHaveAttribute('title', 'Open the events of this alert.');
    button.click();
    expect(opened).toBe(1);
    expect(within(screen.getByTestId('head')).queryByRole('link')).toBeNull();
  });

  // Needs you holds the widest chips ("Needs more info", "Attack attempted"):
  // a 96 px column let them run under the headline.
  it('widens the state column to 128 px with stateWidth wide, and keeps 96 px by default', () => {
    const { container } = list(<Row {...base} stateWidth="wide" />);
    expect(container.innerHTML).toContain('md:grid-cols-[128px_minmax(0,1fr)_140px]');
    expect(container.innerHTML).not.toContain('md:grid-cols-[96px_minmax(0,1fr)_140px]');
  });

  it('gives the state column of two lines the width of two marks', () => {
    const { container } = list(<Row {...base} stateWidth="wide" lines="two" />);
    expect(container.innerHTML).toContain('md:grid-cols-[192px_minmax(0,1fr)]');
  });

  it('NEGATIVE CONTROL: a row with no stateWidth keeps the 96 px column', () => {
    const { container } = list(<Row {...base} />);
    expect(container.innerHTML).toContain('md:grid-cols-[96px_minmax(0,1fr)_140px]');
  });
});
