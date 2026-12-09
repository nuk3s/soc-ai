// The words of the Dismiss of a failed investigation (owner, 2026-11-24). The
// dismissed line of the page and the title of the "Dismissed" chip state the
// actor and the time of the Dismiss. A row dismissed before the store held an
// actor states the time alone. A page with no time keeps the old line.
import { describe, expect, it } from 'vitest';

import { errorDismissedLine, errorDismissedTitle } from './errorDismissal';

const AT = '2026-11-24T10:02:41.120000+00:00';

describe('the dismissed line', () => {
  it('names the actor and the time in UTC', () => {
    expect(errorDismissedLine(AT, 'casey')).toBe(
      'Dismissed by casey at 2026-11-24 10:02 UTC. Status does not count this investigation.',
    );
    expect(errorDismissedLine(AT, 'token:ci')).toBe(
      'Dismissed by token:ci at 2026-11-24 10:02 UTC. Status does not count this investigation.',
    );
  });

  it('states the time alone for a row with no actor', () => {
    expect(errorDismissedLine(AT, null)).toBe(
      'Dismissed at 2026-11-24 10:02 UTC. Status does not count this investigation.',
    );
    expect(errorDismissedLine(AT, '  ')).toBe(
      'Dismissed at 2026-11-24 10:02 UTC. Status does not count this investigation.',
    );
  });

  it('NEGATIVE CONTROL: a page with no time keeps the line of before, with or without an actor', () => {
    const before = 'Dismissed. Status does not count this investigation.';
    expect(errorDismissedLine(null, null)).toBe(before);
    expect(errorDismissedLine(undefined, 'casey')).toBe(before);
    expect(errorDismissedLine('', 'casey')).toBe(before);
    expect(errorDismissedLine('not a time', 'casey')).toBe(before);
  });

  it('converts a time with an offset to UTC', () => {
    expect(errorDismissedLine('2026-11-24T10:02:41Z', 'casey')).toContain('at 2026-11-24 10:02 UTC.');
    expect(errorDismissedLine('2026-11-24T12:02:41+02:00', 'casey')).toContain('at 2026-11-24 10:02 UTC.');
  });
});

describe('the title of the Dismissed chip', () => {
  it('states the same actor and time as the line, and the Undo', () => {
    expect(errorDismissedTitle(AT, 'casey')).toBe(
      'Dismissed by casey at 2026-11-24 10:02 UTC. Status does not count this investigation. ' +
        'The investigation page offers Undo.',
    );
    expect(errorDismissedTitle(AT, null)).toBe(
      'Dismissed at 2026-11-24 10:02 UTC. Status does not count this investigation. ' +
        'The investigation page offers Undo.',
    );
  });

  it('keeps the title of before when the row holds no time', () => {
    expect(errorDismissedTitle(null, null)).toBe(
      'An operator dismissed this failure. Status does not count it. The investigation page offers Undo.',
    );
  });
});
