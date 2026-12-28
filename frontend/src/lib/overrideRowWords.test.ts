// The row of an override with no reason (panel 1.6.2, L17).
//
// The server sends "Before <name> set the verdict, soc-ai wrote: <sentence>"
// for such a row. The console takes a stored prefix and field paths off a
// headline, so these tests hold the words whole on the three lists.
import { describe, expect, it } from 'vitest';
import { rowBottomLine } from '../screens/NeedsYou';
import { firstSentence, plainReason } from './alertReason';

const SAID = 'Before j.chen set the verdict, soc-ai wrote: The MSSQL traffic is a known backup job.';

describe('the row of an override with no reason', () => {
  it('keeps the words whole on Alerts and Investigations', () => {
    expect(firstSentence(plainReason(SAID))).toEqual({ line: SAID, rest: '' });
  });

  it('keeps the words whole on Needs you, with no second name', () => {
    expect(rowBottomLine({ headline: SAID })).toEqual({ line: SAID, rest: '', setBy: null });
  });
});
