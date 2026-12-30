// The words of the archive on the record pages. The archive takes each record
// out of the lists, and only a record that waits leaves Needs you or comes
// back to it (visual dogfood 2, HHC-24).
import { describe, expect, it } from 'vitest';
import { ARCHIVED_CHIP_TITLE, ARCHIVED_EFFECT } from './archiveViews';

describe('the words of the archive', () => {
  it('says that a record leaves Needs you only when it waits', () => {
    expect(ARCHIVED_EFFECT).toBe(
      'The archive takes the record out of the lists. If it waits, it leaves Needs you too. Restore puts it back.',
    );
    expect(ARCHIVED_CHIP_TITLE).toBe(
      'Show the archived records only. Restore puts a record back in the lists. If it waits, it comes back to Needs you too.',
    );
  });
});
