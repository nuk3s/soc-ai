// The words of the rule strip (visual dogfood, NY-02 and NY-23). The chip
// "High or critical" listed rules of Low severity, because the hold reason
// also takes malware and exploit alerts. Its count had no unit, and "5 rules
// hold 54%." named no object.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ruleReasonLabel, ruleSummaryWords, type NeedsYouRuleFacts } from '../../lib/needsYouItems';
import { RuleStrip } from './NeedsYouRules';

const FACTS = {
  rules: 11,
  false_positives: 13,
  top_rules: 5,
  top_share: 54,
  reasons: { high_stakes: 12, weak: 1 },
} as unknown as NeedsYouRuleFacts;

describe('the hold reason of the chips (NY-02)', () => {
  it('names the whole reason', () => {
    expect(ruleReasonLabel('high_stakes')).toBe('High, critical, malware or exploit');
  });

  it('states the unit of the counts one time, before the chips', () => {
    render(<RuleStrip facts={FACTS} reason={null} onReason={() => {}} open={false} onToggle={null} />);
    const nav = screen.getByRole('navigation', { name: 'Filter the rules by hold reason' });
    expect(nav.textContent).toBe('Open false positives by hold reasonHigh, critical, malware or exploit12Weak evidence1');
  });

  it('NEGATIVE CONTROL: a strip with no chip states no unit', () => {
    render(<RuleStrip facts={{ ...FACTS, reasons: {} }} reason={null} onReason={() => {}} open={false} onToggle={null} />);
    expect(screen.queryByText('Open false positives by hold reason')).toBeNull();
  });
});

describe('the share of the largest rules (NY-23)', () => {
  it('names the object of the percent', () => {
    expect(ruleSummaryWords(FACTS)).toBe('11 rules, 13 open false positives. 5 rules hold 54% of the open false positives.');
    expect(ruleSummaryWords({ ...FACTS, rules: 2, top_rules: 1, top_share: 90 })).toBe(
      '2 rules, 13 open false positives. 1 rule holds 90% of the open false positives.',
    );
  });

  it('NEGATIVE CONTROL: a short list states no share', () => {
    expect(ruleSummaryWords({ ...FACTS, rules: 5 })).toBe('5 rules, 13 open false positives.');
  });
});
