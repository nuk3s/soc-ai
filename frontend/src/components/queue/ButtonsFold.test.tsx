// The fold "What the buttons do" (plan 1.7.0-rc2, P-06).
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ButtonsFold } from './ButtonsFold';

const BUTTONS = [
  { label: 'Escalate to case', does: 'It opens one case in Security Onion.' },
  { label: 'Dismiss', does: 'It keeps the verdict and opens no case.' },
];

describe('ButtonsFold', () => {
  it('starts closed and shows no sentence', () => {
    render(<ButtonsFold buttons={BUTTONS} />);
    expect(screen.getByRole('button', { name: 'What the buttons do' })).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText(/opens one case/)).toBeNull();
  });

  it('opens from the keyboard with one sentence for each button, and closes', async () => {
    const user = userEvent.setup();
    render(<ButtonsFold buttons={BUTTONS} />);
    await user.tab();
    const button = screen.getByRole('button', { name: 'What the buttons do' });
    expect(button).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(button).toHaveAttribute('aria-expanded', 'true');
    // The state is in `aria-expanded` alone.
    expect(button).toHaveAccessibleName('What the buttons do');
    expect(screen.getAllByRole('term').map((t) => t.textContent)).toEqual(BUTTONS.map((b) => b.label));
    expect(screen.getAllByRole('definition').map((d) => d.textContent)).toEqual(BUTTONS.map((b) => b.does));
    expect(document.getElementById(button.getAttribute('aria-controls') ?? '')).toContainElement(
      screen.getByText('Dismiss'),
    );
    await user.keyboard(' ');
    expect(button).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryAllByRole('term')).toEqual([]);
  });

  it('keeps the heading before the button, also when a page has no button', () => {
    const { rerender } = render(<ButtonsFold buttons={BUTTONS} lead={<h2>Threat decisions</h2>} />);
    const heading = screen.getByRole('heading', { name: 'Threat decisions' });
    const button = screen.getByRole('button', { name: 'What the buttons do' });
    expect(heading.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    rerender(<ButtonsFold buttons={[]} lead={<h2>Threat decisions</h2>} />);
    expect(screen.getByRole('heading', { name: 'Threat decisions' })).toBeInTheDocument();
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('names the place of a button that is on no row, one time for each place', async () => {
    const bar = 'In the bar of a selection';
    render(
      <ButtonsFold
        buttons={[
          ...BUTTONS,
          { where: bar, label: 'Dismiss', does: 'It takes the selected items out.' },
          { where: bar, label: 'Clear', does: 'It clears the selection.' },
        ]}
      />,
    );
    await userEvent.setup().click(screen.getByRole('button', { name: 'What the buttons do' }));
    expect(screen.getAllByText(bar)).toHaveLength(1);
    // The same label in two places keeps two entries.
    expect(screen.getAllByRole('term').map((t) => t.textContent)).toEqual(['Escalate to case', 'Dismiss', 'Dismiss', 'Clear']);
  });

  it('draws nothing for a page with no button', () => {
    const { container } = render(<ButtonsFold buttons={[]} />);
    expect(container).toBeEmptyDOMElement();
  });
});
