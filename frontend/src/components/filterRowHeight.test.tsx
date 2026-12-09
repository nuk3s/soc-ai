// Walk 3 (2026-12-06, shell-x3): one filter row held controls of 28, 34, 36
// and 38 px at two weights. The spec allows 28 and 32 px at weight 500. The
// shared filter controls of a row now stand at 32 px: the search of the list
// toolbar, the MultiSelect trigger and the frame of the time segments.
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ListToolbar } from './ListToolbar';
import { MultiSelect } from './MultiSelect';
import { TimeRangeFilter } from './TimeRangeFilter';

const OPTIONS = [
  { value: 'tp', label: 'True positive' },
  { value: 'fp', label: 'False positive' },
];

describe('the height of a filter row', () => {
  it('gives the toolbar search 32 px', () => {
    render(<ListToolbar search={{ value: '', onChange: () => {}, placeholder: 'Search' }} />);
    const box = screen.getByPlaceholderText('Search');
    expect(box.className).toMatch(/\bh-8\b/);
    expect(box.className).not.toMatch(/\bpy-2\b/);
  });

  it('gives the MultiSelect trigger 32 px, weight 500 and token colors', () => {
    render(<MultiSelect label="Verdict" options={OPTIONS} value={[]} onChange={() => {}} />);
    const trigger = screen.getByTestId('multiselect-trigger');
    expect(trigger.className).toMatch(/\bh-8\b/);
    expect(trigger.className).toMatch(/\bfont-medium\b/);
    expect(trigger.className).not.toMatch(/font-semibold/);
    expect(trigger.getAttribute('style')).toBeNull();
    expect(trigger.className).toMatch(/text-dim/);
  });

  // NEGATIVE CONTROL: an active filter is a selection, so it takes the accent.
  it('marks an active MultiSelect with the accent', () => {
    render(<MultiSelect label="Verdict" options={OPTIONS} value={['tp']} onChange={() => {}} />);
    const trigger = screen.getByTestId('multiselect-trigger');
    expect(trigger.textContent).toContain('Verdict · 1');
    expect(trigger.className).toMatch(/border-accent\/50/);
    expect(trigger.className).not.toMatch(/text-dim/);
  });

  it('gives each time segment 30 px inside a frame of 32 px', () => {
    render(<TimeRangeFilter value="24h" onChange={vi.fn()} />);
    const frame = screen.getByTestId('time-segments');
    expect(frame.className).toMatch(/\bborder\b/);
    for (const seg of frame.querySelectorAll('button')) {
      expect(seg.className).toMatch(/h-\[30px\]/);
    }
  });
});
