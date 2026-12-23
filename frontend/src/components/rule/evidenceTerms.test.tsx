// "Checked evidence" and "Weak evidence" had no help in the console (review
// F3). The guide alone defined them, behind Help and "Open the guide". The
// filter chip, the legend of the rule page and the count of a rule row now
// state the meaning on a hover, and How this flows lists the hold and the two
// groups under its chart.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { NeedsYouItem, NeedsYouRuleFacts } from '../../lib/api';
import { RULE_REASON_CHIPS } from '../../lib/needsYouItems';
import { DEFINE_RULE_HOLD, EVIDENCE_CHECKED, EVIDENCE_WEAK, HOLDS_ACKNOWLEDGE } from '../../lib/tooltips';
import { FLOW_SENTENCES } from '../HowThisFlows';
import { RuleStrip } from '../queue/NeedsYouRules';
import { RuleDayBars } from './RuleDayBars';
import { RuleRowFacts } from './RuleRowFacts';

const FACTS: NeedsYouRuleFacts = {
  rules: 2,
  false_positives: 5,
  top_rules: 1,
  top_share: 0.8,
  reasons: { high_stakes: 3, weak: 2 },
  auto_ack_failed: null,
};

describe('the words of the two groups of evidence', () => {
  it('define each group in one sentence of the guide', () => {
    expect(EVIDENCE_CHECKED).toMatch(/^Checked evidence means that the evidence guards passed\./);
    expect(EVIDENCE_WEAK).toMatch(/^Weak evidence means that an evidence guard held the acknowledge\./);
    expect(HOLDS_ACKNOWLEDGE).toContain('writes no acknowledge to Security Onion');
  });

  it('give the chip Weak evidence its meaning on a hover', () => {
    expect(RULE_REASON_CHIPS.find((c) => c.value === 'weak')?.title).toBe(EVIDENCE_WEAK);
    render(<RuleStrip facts={FACTS} reason={null} onReason={() => {}} open={false} onToggle={() => {}} />);
    expect(screen.getByTestId('needs-you-reason-weak')).toHaveAttribute('title', EVIDENCE_WEAK);
    // NEGATIVE CONTROL: a chip that names a plain hold reason has no hover.
    expect(screen.getByTestId('needs-you-reason-high_stakes')).not.toHaveAttribute('title');
  });

  it('give each group of the legend of the rule page its meaning on a hover', () => {
    render(<RuleDayBars days={[{ day: '2026-12-01', confident: 3, weak: 2 }]} confident={3} weak={2} />);
    expect(screen.getByTestId('rule-day-legend-confident')).toHaveAttribute('title', EVIDENCE_CHECKED);
    expect(screen.getByTestId('rule-day-legend-weak')).toHaveAttribute('title', EVIDENCE_WEAK);
  });

  it('give the count of a rule row both meanings on a hover', () => {
    const item = { type: 'rule', count: 3, confident: 2, weak: 1 } as NeedsYouItem;
    render(<RuleRowFacts item={item} />);
    const count = screen.getByTestId('needs-you-rule-count');
    expect(count.getAttribute('title')).toContain(EVIDENCE_CHECKED);
    expect(count.getAttribute('title')).toContain(EVIDENCE_WEAK);
  });

  it('list the hold and the two groups under the chart of How this flows, after Needs you', () => {
    expect(DEFINE_RULE_HOLD).toContain(HOLDS_ACKNOWLEDGE);
    expect(DEFINE_RULE_HOLD).toContain(EVIDENCE_CHECKED);
    expect(DEFINE_RULE_HOLD).toContain(EVIDENCE_WEAK);
    const at = FLOW_SENTENCES.indexOf(DEFINE_RULE_HOLD);
    expect(at).toBeGreaterThan(0);
    expect(FLOW_SENTENCES[at - 1]).toMatch(/^Needs you lists the work/);
  });
});
