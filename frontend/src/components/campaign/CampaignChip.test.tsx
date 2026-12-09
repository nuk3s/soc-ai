import { fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { STAGE_COLOR } from '../../lib/campaignViz';
import { forbiddenWords } from '../../test/analystWords';
import { LINK, LINK_DIFFERS } from '../../test/campaign';
import { CampaignChip } from './CampaignChip';

function mount(node: ReactNode) {
  return render(<MemoryRouter>{node}</MemoryRouter>);
}

describe('CampaignChip', () => {
  it('links to the campaign and names its title and its stage', () => {
    mount(<CampaignChip campaign={LINK} />);
    const chip = screen.getByRole('link', {
      name: 'Campaign 7 · Open: actor-a against web-1. Stage reached: Action on the target, 4 of 5.',
    });
    expect(chip).toHaveAttribute('href', '/campaigns/7');
    expect(chip).toHaveAttribute('title', chip.getAttribute('aria-label'));
    expect(chip.textContent).toBe('Campaign 7 · Open');
    expect(chip.querySelector('svg')).not.toBeNull();
    expect(screen.getByTestId('campaign-chip-dot').style.background).toBe(STAGE_COLOR.action);
    expect(chip).toHaveAttribute('data-differs', 'false');
  });

  it('states that the verdict differs on a session of the campaign', () => {
    mount(<CampaignChip campaign={LINK_DIFFERS} />);
    const chip = screen.getByRole('link');
    expect(chip.getAttribute('title')).toBe(
      'Campaign 7 · Open: actor-a against web-1. Stage reached: Action on the target, 4 of 5. ' +
        'Same session as this campaign. The verdict differs.',
    );
    expect(chip).toHaveAccessibleName(chip.getAttribute('title')!);
    expect(chip).toHaveAttribute('data-differs', 'true');
  });

  it('says "No proven stage" for a campaign with no stage, in the gray dot', () => {
    mount(<CampaignChip campaign={{ ...LINK, stage: null }} />);
    expect(screen.getByRole('link')).toHaveAccessibleName('Campaign 7 · Open: actor-a against web-1. No proven stage.');
    expect(screen.getByTestId('campaign-chip-dot').style.background).not.toBe(STAGE_COLOR.action);
  });

  // Round 3, H8: the state wrapped under the stage dot in a narrow tags
  // column, and the chip read "• · Waits". The middle dot is for the text
  // of the chip only, and the screen shows the state word after the dot.
  it('shows no middle dot after the stage dot, and keeps it in the text of the chip', () => {
    mount(<CampaignChip campaign={{ ...LINK, decision: null, state: 'open' }} />);
    const state = screen.getByTestId('campaign-chip-state');
    const hidden = state.querySelector('.sr-only');
    expect(hidden?.textContent).toBe('· ');
    const shown = Array.from(state.childNodes)
      .filter((n) => n !== hidden)
      .map((n) => n.textContent)
      .join('');
    expect(shown).toBe('Waits');
    // NEGATIVE CONTROL: the text and the name of the chip keep the separator.
    expect(screen.getByRole('link').textContent).toBe('Campaign 7 · Waits');
  });

  // Round "decide once" (DC4): a row of an investigation that a decided
  // campaign holds states the decision in its chip, and no mark says it waits.
  it('states the decision of a decided campaign: "Campaign 7 · Closed"', () => {
    mount(<CampaignChip campaign={{ ...LINK, decision: 'closed', state: 'closed' }} />);
    const chip = screen.getByRole('link');
    expect(chip.textContent).toBe('Campaign 7 · Closed');
    expect(chip).toHaveAccessibleName(/^Campaign 7 · Closed: actor-a against web-1\./);
    const state = screen.getByTestId('campaign-chip-state');
    expect(state).toHaveAttribute('data-state', 'closed');
    expect(state.className).not.toMatch(/warn|danger/);
    expect(chip.textContent).not.toMatch(/Open|wait/i);
  });

  it('states each decision in force, and Waits in the warning tone while the campaign waits', () => {
    for (const [decision, word] of [
      ['authorized', 'Authorized'],
      ['case', 'Case'],
    ] as const) {
      const { unmount } = mount(<CampaignChip campaign={{ ...LINK, decision, state: decision }} />);
      expect(screen.getByRole('link').textContent).toBe(`Campaign 7 · ${word}`);
      unmount();
    }
    // NEGATIVE CONTROL: a campaign with no decision waits, and its chip says so.
    mount(<CampaignChip campaign={{ ...LINK, decision: null, state: 'open' }} />);
    expect(screen.getByRole('link').textContent).toBe('Campaign 7 · Waits');
    expect(screen.getByRole('link')).toHaveAccessibleName(
      'Campaign 7 · Waits: actor-a against web-1. State: Open. Stage reached: Action on the target, 4 of 5.',
    );
    expect(screen.getByTestId('campaign-chip-state').className).toContain('text-warn');
  });

  // The amber rule (design system 2026-12-05): amber marks a wait only. An
  // ended campaign that waits reads "Waits", and an ended campaign with a
  // decision, or of a server that sends no decision, reads "Ended" in the
  // neutral tone. The chip has no bordered box.
  it('shows amber for a wait only, never for the plain state "Ended", in no box', () => {
    const { unmount } = mount(<CampaignChip campaign={{ ...LINK, status: 'ended', decision: null, state: 'ended' }} />);
    expect(screen.getByRole('link').textContent).toBe('Campaign 7 · Waits');
    expect(screen.getByRole('link')).toHaveAccessibleName(/State: Ended\./);
    unmount();
    mount(<CampaignChip campaign={{ ...LINK, status: 'ended', state: 'ended' }} />);
    const chip = screen.getByRole('link');
    expect(chip.textContent).toBe('Campaign 7 · Ended');
    expect(screen.getByTestId('campaign-chip-state').className).not.toMatch(/warn/);
    expect(chip.className).not.toMatch(/(^|\s)border(\s|-)/);
  });

  // Seam X4: in a cell narrower than about 140 px the state wrapped under the
  // stage dot. The chip now holds one line, and the cell wraps the chip as a
  // whole. The chip still cuts no word.
  it('never breaks inside and never cuts its words', () => {
    mount(<CampaignChip campaign={{ ...LINK, decision: 'authorized', state: 'authorized' }} />);
    const chip = screen.getByRole('link');
    expect(chip.className.split(/\s+/)).toContain('whitespace-nowrap');
    expect(chip.className).not.toMatch(/flex-wrap|max-w-full/);
    expect(chip.className).not.toMatch(/truncate|line-clamp|text-ellipsis|overflow-hidden/);
    // NEGATIVE CONTROL: no inner part sets its own wrap rule against the chip.
    for (const el of Array.from(chip.querySelectorAll('*'))) {
      expect(String(el.getAttribute('class') ?? '')).not.toMatch(/flex-wrap|whitespace-normal|break-words/);
    }
  });

  // NEGATIVE CONTROL. An investigation in no campaign, and a server of an
  // earlier release, render no chip.
  it('renders nothing with no campaign', () => {
    for (const campaign of [null, undefined]) {
      const { container, unmount } = mount(<CampaignChip campaign={campaign} />);
      expect(container).toBeEmptyDOMElement();
      unmount();
    }
  });

  it('opens the campaign and does not open the row it sits on', () => {
    const onRow = vi.fn();
    mount(
      <div onClick={onRow} onKeyDown={onRow}>
        <CampaignChip campaign={LINK} />
      </div>,
    );
    fireEvent.click(screen.getByRole('link'));
    fireEvent.keyDown(screen.getByRole('link'), { key: 'Enter' });
    expect(onRow).not.toHaveBeenCalled();
  });

  it('holds no forbidden word', () => {
    const { container } = mount(
      <>
        <CampaignChip campaign={LINK} />
        <CampaignChip campaign={LINK_DIFFERS} />
      </>,
    );
    expect(forbiddenWords(container)).toEqual([]);
  });

  // Review 2026-12-06, hunt-x7 and hunt-x14: in the narrow tags column of the
  // Hunts table the chip of 133px reached under the row actions. With `fit`
  // the chip shrinks to its name, and the dot and the state go to a second
  // line together. No word is cut.
  it('breaks between the name and the state only, with fit', () => {
    mount(<CampaignChip campaign={LINK} fit />);
    const chip = screen.getByRole('link');
    expect(chip.className).toMatch(/\bflex-wrap\b/);
    expect(chip.className).not.toMatch(/\bflex-none\b/);
    expect(chip.className).not.toMatch(/truncate|ellipsis|overflow-hidden/);
    // The name holds together, and so do the dot and the state.
    expect(screen.getByTestId('campaign-chip-name').className).toMatch(/\bwhitespace-nowrap\b/);
    const tail = screen.getByTestId('campaign-chip-dot').parentElement!;
    expect(tail).toContainElement(screen.getByTestId('campaign-chip-state'));
    expect(tail.className).toMatch(/\bwhitespace-nowrap\b/);
    // The text of the chip is the same.
    expect(chip.textContent).toBe('Campaign 7 · Open');
  });

  it('keeps its one line in a row of flex items, with no fit', () => {
    // NEGATIVE CONTROL: with no fit, the chip does not shrink.
    mount(<CampaignChip campaign={LINK} />);
    expect(screen.getByRole('link').className).toMatch(/\bflex-none\b/);
  });
});
