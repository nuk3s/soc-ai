// The header of a list page: the title, the actions at the right, and one
// sentence with the count and its window.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Button } from './Button';
import { PageHeader } from './PageHeader';

describe('PageHeader', () => {
  it('holds the one h1, the actions and the count sentence with the freshness note', () => {
    render(
      <PageHeader
        testId="hosts-header"
        title="Hosts"
        sentence="37 machines in the last 7 days."
        note="Updated 28 s ago"
        actions={<Button variant="primary">Add a host</Button>}
      />,
    );
    const h1 = screen.getByRole('heading', { level: 1, name: 'Hosts' });
    expect(h1.className).toContain('text-title');
    expect(h1.className).toContain('font-semibold');
    expect(screen.getByRole('button', { name: 'Add a host' })).toBeInTheDocument();
    const sentence = screen.getByTestId('hosts-header-sentence');
    expect(sentence.textContent).toBe('37 machines in the last 7 days.');
    expect(sentence.className).toContain('text-body');
    // The freshness note is sans: mono is for data only.
    const note = screen.getByText('Updated 28 s ago');
    expect(note.className).not.toContain('font-mono');
  });

  // The h1 stood 2 px lower on Alerts, whose line 1 holds a button, than on
  // Hosts. The skeleton of a page draws no actions, so line 1 has the height
  // of a button in both (review 2026-12-06, shell-w2).
  it('gives line 1 the height of a button with and without actions', () => {
    const line1 = (el: HTMLElement) => el.closest('h1')!.parentElement!;
    const { unmount } = render(<PageHeader title="Hosts" />);
    expect(line1(screen.getByRole('heading')).className).toContain('min-h-8');
    unmount();
    render(<PageHeader title="Alerts" actions={<Button>Bulk Investigate</Button>} />);
    expect(line1(screen.getByRole('heading')).className).toContain('min-h-8');
  });

  // A basis of 0 gave the h1 the room that the actions left, so at 390 px
  // "Needs you" took 19 px and broke one letter for each line (review M1).
  // The h1 starts at the width of its words, so the actions wrap first.
  it('starts the h1 at the width of its words, so the actions wrap before the title breaks', () => {
    render(<PageHeader title="Needs you" actions={<Button>Bulk Investigate</Button>} />);
    const h1 = screen.getByRole('heading', { level: 1 });
    expect(h1.className).toContain('flex-[1_1_auto]');
    expect(h1.className.split(' ')).not.toContain('flex-1');
  });

  it('NEGATIVE CONTROL: a header with no sentence draws no second line', () => {
    const { container } = render(<PageHeader title="Status" />);
    expect(container.querySelectorAll('p')).toHaveLength(0);
    expect(screen.getAllByRole('heading')).toHaveLength(1);
  });
});
