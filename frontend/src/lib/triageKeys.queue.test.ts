// The row keys of Needs you (finding queue-17): the guard order of the
// Alerts keys, and the keys of the decisions of the queue.
import { describe, expect, it } from 'vitest';
import { NEEDS_YOU_ROW_KEY_HELP, onNeedsYouPage, queueKeyMiss, resolveQueueKey, type TriageKeyContext, type TriageKeyEvent } from './triageKeys';

const key = (k: string, mods: Partial<TriageKeyEvent> = {}): TriageKeyEvent => ({
  key: k,
  metaKey: false,
  ctrlKey: false,
  altKey: false,
  ...mods,
});

const ctx = (o: Partial<TriageKeyContext> = {}): TriageKeyContext => ({
  paletteOpen: false,
  modalOpen: false,
  keyHelpOpen: false,
  targetIsEditable: false,
  rowCount: 3,
  hasFocusedRow: true,
  ...o,
});

describe('resolveQueueKey', () => {
  it('moves, opens and presses the decision of the highlighted row', () => {
    expect(resolveQueueKey(key('j'), ctx())).toEqual({ kind: 'move', delta: 1 });
    expect(resolveQueueKey(key('ArrowUp'), ctx())).toEqual({ kind: 'move', delta: -1 });
    expect(resolveQueueKey(key('Enter'), ctx())).toEqual({ kind: 'open' });
    expect(resolveQueueKey(key('h'), ctx())).toEqual({ kind: 'handled' });
    expect(resolveQueueKey(key('e'), ctx())).toEqual({ kind: 'escalate' });
    expect(resolveQueueKey(key('d'), ctx())).toEqual({ kind: 'dismiss' });
    expect(resolveQueueKey(key('u'), ctx())).toEqual({ kind: 'undo' });
    expect(resolveQueueKey(key('?'), ctx())).toEqual({ kind: 'open-help' });
    // NEGATIVE CONTROL: the undo key needs a highlighted row.
    expect(resolveQueueKey(key('u'), ctx({ hasFocusedRow: false }))).toBeNull();
  });

  it('NEGATIVE CONTROL: no key fires while the analyst types, a modal is open or a modifier is held', () => {
    expect(resolveQueueKey(key('d'), ctx({ targetIsEditable: true }))).toBeNull();
    expect(resolveQueueKey(key('e'), ctx({ modalOpen: true }))).toBeNull();
    expect(resolveQueueKey(key('j'), ctx({ paletteOpen: true }))).toBeNull();
    expect(resolveQueueKey(key('h', { ctrlKey: true }), ctx())).toBeNull();
    // The help sheet owns the keys while it is open.
    expect(resolveQueueKey(key('d'), ctx({ keyHelpOpen: true }))).toBeNull();
    expect(resolveQueueKey(key('Escape'), ctx({ keyHelpOpen: true }))).toEqual({ kind: 'close-help' });
  });

  it('NEGATIVE CONTROL: a decision key needs a highlighted row, and "a" is no key of the queue', () => {
    expect(resolveQueueKey(key('d'), ctx({ hasFocusedRow: false }))).toBeNull();
    expect(resolveQueueKey(key('j'), ctx({ hasFocusedRow: false }))).toEqual({ kind: 'move', delta: 1 });
    expect(resolveQueueKey(key('j'), ctx({ rowCount: 0 }))).toBeNull();
    expect(resolveQueueKey(key('a'), ctx())).toBeNull();
  });

  it('lists each key in the help and knows the page', () => {
    expect(NEEDS_YOU_ROW_KEY_HELP.map((k) => k.keys)).toEqual(['j / k', 'o  ↵', 'h', 'e', 'd', 'u']);
    // The arrows share the line of j and k: the sheet names each action once.
    expect(NEEDS_YOU_ROW_KEY_HELP[0].alt).toBe('↓ / ↑');
    expect(onNeedsYouPage('/app/needs-you')).toBe(true);
    expect(onNeedsYouPage('/app/needs-you/rule/abc')).toBe(false);
  });
});

// Review 2026-12-06, decide-f2: a decision key on a row with no step for it
// states what the key does and where the decision is.
describe('queueKeyMiss', () => {
  it('names the key and the place of the decision', () => {
    expect(queueKeyMiss('handled', 'lead')).toBe('The key h marks an investigation as handled. Open the lead to decide.');
    expect(queueKeyMiss('dismiss', 'campaign')).toBe(
      'The key d dismisses a waiting action of an investigation or a lead. Open the campaign to decide.',
    );
    expect(queueKeyMiss('escalate', 'investigation')).toBe(
      'The key e escalates an investigation to a case. This investigation does not offer that step.',
    );
    expect(queueKeyMiss('undo', 'lead')).toBe('The key u undoes a decision on this page. This item holds no decision to undo.');
  });
});
