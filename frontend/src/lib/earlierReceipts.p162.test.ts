// CI-10: a person opened the case of a campaign, and the alert of this
// investigation is on it. After an override the page named no person and no case.
import { describe, expect, it } from 'vitest';
import { earlierReceiptWords } from './earlierReceipts';
import type { EarlierReceipt } from './types';

const receipt = (over: Partial<EarlierReceipt>): EarlierReceipt => ({
  action: 'escalated',
  by: 'analyst1',
  at: '2026-01-01T21:53:00+00:00',
  caseId: 'case-77',
  already: false,
  campaignTitle: 'actor-a against web-1',
  ...over,
});

describe('the receipt of a campaign case', () => {
  it('names the campaign and claims no write on the alert', () => {
    const words = earlierReceiptWords(receipt({}));
    expect(words).toBe(
      'opened the case case-77 for the campaign actor-a against web-1. The case holds this alert. The verdict does not close the case.',
    );
    expect(words).not.toMatch(/acknowledge/i);
  });

  it('control: an escalate with no campaign keeps its words', () => {
    for (const campaignTitle of [undefined, null, ' ']) {
      expect(earlierReceiptWords(receipt({ campaignTitle }))).toBe(
        'put the alert on the case case-77 in Security Onion. The verdict does not close the case.',
      );
    }
  });
});
