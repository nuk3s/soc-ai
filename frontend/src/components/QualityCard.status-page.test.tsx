// The empty Verdict quality panel states one fact one time (dogfood 2, SS-23).
import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { QualityFreshness } from '../lib/api';
import { QualityCard } from './QualityCard';

const FRESH: QualityFreshness = {
  latest_ts: null, scheduled: false, stale: false, last_attempt_at: null, last_exit_code: null, last_detail: null,
};
const text = (freshness: QualityFreshness | null) =>
  render(<QualityCard points={[]} error={null} loading={false} freshness={freshness} />).container.textContent!;

describe('Verdict quality with no trend', () => {
  it('leads with the one fact when no eval has run', () => {
    const words = text(FRESH);
    expect(words).toMatch(/^No eval has run on this deployment\. Select Run now, or turn on the nightly eval/);
    expect(words.split('No eval has run on this deployment.')).toHaveLength(2);
    expect(words).not.toContain('No quality history.');
  });

  it('keeps "No quality history." and the last attempt after an attempt', () => {
    const words = text({ ...FRESH, last_attempt_at: new Date(Date.now() - 6 * 3_600_000).toISOString(), last_detail: 'no alert' });
    expect(words).toMatch(/^No quality history\. /);
    expect(words).toContain('Last attempt 6h ago: no alert');
  });

  it('claims no missing eval while the attempts are not read', () => {
    const words = text(null);
    expect(words).toMatch(/^No quality history\. /);
    expect(words).not.toMatch(/No eval has run|Last attempt/);
  });
});
