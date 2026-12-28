// The rows of a list wait for the notices above them, and not for longer than
// the limit (pipeline repair 2026-12-27, review 1).
import { renderHook } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { NOTICE_WAIT_MS, noticeLanded, useNoticeLanded } from './noticeWait';

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

async function settled(wait: Promise<void>, ms = 0): Promise<boolean> {
  let done = false;
  void wait.then(() => {
    done = true;
  });
  await vi.advanceTimersByTimeAsync(ms);
  return done;
}

it('ends with the read, also when the read fails', async () => {
  let land = () => {};
  const wait = noticeLanded(new Promise<void>((resolve) => (land = resolve)));
  expect(await settled(wait)).toBe(false);
  land();
  expect(await settled(wait)).toBe(true);
  expect(await settled(noticeLanded(Promise.reject(new Error('Network error.'))))).toBe(true);
});

it('ends at the limit when the read does not answer', async () => {
  const wait = noticeLanded(new Promise(() => {}));
  expect(await settled(wait, NOTICE_WAIT_MS - 1)).toBe(false);
  expect(await settled(wait, 1)).toBe(true);
});

it('ends when the answer of another component is known', async () => {
  const { result, rerender } = renderHook(({ known }) => useNoticeLanded(known), { initialProps: { known: false } });
  const wait = result.current;
  expect(await settled(wait)).toBe(false);
  rerender({ known: true });
  expect(result.current).toBe(wait);
  expect(await settled(wait)).toBe(true);
});
