// The key sheet: Escape clears a selection, j and k have one sentence on each
// page, and the chat key promises no scope (visual dogfood 2, WK2-12, WK2-17).
import { describe, expect, it } from 'vitest';
import { LEAD_ROW_KEY_HELP, NEEDS_YOU_ROW_KEY_HELP } from '../lib/triageKeys';
import { GLOBAL_KEY_HELP, ROW_KEY_HELP, rowHelpNote } from './KeyHelpOverlay';

describe('the key help', () => {
  const label = (keys: readonly { keys: string; label: string }[], key: string) =>
    keys.find((k) => k.keys === key)?.label;

  it('says that Escape clears the selection (WK2-12)', () => {
    expect(label(GLOBAL_KEY_HELP, 'esc')).toBe('Close the open panel, or clear the selection');
  });

  it('has one sentence for j and k on each page (WK2-12)', () => {
    expect(label(ROW_KEY_HELP, 'j / k')).toBe('Move to the next or the previous alert group');
    expect(label(NEEDS_YOU_ROW_KEY_HELP, 'j / k')).toBe('Move to the next or the previous item');
    expect(label(LEAD_ROW_KEY_HELP, 'j / k')).toBe('Move to the next or the previous lead');
  });

  it('has the field sentence of the other pages at the end of the note of Alerts (WK2-12)', () => {
    expect(rowHelpNote).toMatch(/ The keys do not fire while you type in a field\.$/);
    expect(rowHelpNote).not.toContain('They do not act in a field.');
  });

  it('gives no key that selects a row on Needs you, because the page has none (E-33)', () => {
    expect(label(NEEDS_YOU_ROW_KEY_HELP, 'x')).toBeUndefined();
  });

  it('promises no chat about the open page (WK2-17)', () => {
    expect(label(GLOBAL_KEY_HELP, 'c')).toBe('Open Ask soc-ai');
  });
});
