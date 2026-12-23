// The chip of a hunt page read "recorded investigation" under the line "Lead
// hunt" (final review R52). The chip names the object of its page.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { RecordedRunChip } from './Badges';

describe('RecordedRunChip', () => {
  it.each(['hunt', 'investigation'] as const)('names the %s in its text and its hover', (type) => {
    render(<RecordedRunChip type={type} />);
    expect(screen.getByText(`recorded ${type}`)).toBeInTheDocument();
    expect(
      screen.getByTitle(`soc-ai ran this ${type} earlier and recorded it. You are replaying the recording.`),
    ).toBeInTheDocument();
  });
});
