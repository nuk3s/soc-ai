// The chips of the tags column. A campaign chip in the tags column may
// shrink to its name (review 2026-12-06, hunt-x7 and hunt-x14). The type chip
// and the hunt subject chip have one form (triage-w12).
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it } from 'vitest';

import { CHIP_SUBJECT_HUNT, detectionKindTitle } from '../lib/tooltips';
import { LINK } from '../test/campaign';
import { RowTags } from './RowTags';

afterEach(cleanup);

describe('the tags column', () => {
  it('lets the campaign chip shrink to its name', () => {
    render(
      <MemoryRouter>
        <RowTags campaign={LINK} campaignTestId="c" />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('c').className).not.toMatch(/\bflex-none\b/);
    expect(screen.getByTestId('c').className).toMatch(/\bflex-wrap\b/);
  });

  // Review 2026-12-06, triage-w12: the row read the chip "lead" beside the
  // plain word "hunt".
  it('gives the type chip and the hunt subject chip one form', () => {
    render(<RowTags kind={'lead' as never} subjectHunt subjectTestId="s" />);
    const subject = screen.getByTestId('s');
    const type = screen.getByTitle(detectionKindTitle('lead'));
    expect(subject.textContent).toBe('hunt');
    expect(subject.getAttribute('title')).toBe(CHIP_SUBJECT_HUNT);
    expect(subject.className).toBe(type.className);
    // NEGATIVE CONTROL: the form is the chip on the raised surface, not
    // plain text.
    expect(subject.className).toMatch(/\bbg-surface-3\b/);
    expect(subject.className).toMatch(/\bfont-mono\b/);
  });
});
