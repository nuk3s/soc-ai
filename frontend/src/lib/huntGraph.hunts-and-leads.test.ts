// The host and finding map after the second visual dogfood (lane
// hunts-and-leads). Every address is a documentation address.
import { describe, expect, it } from 'vitest';
import { HUNT_COLOR, huntGraphView } from './huntGraph';
import type { HuntFinding } from './types';

const finding = (over: Record<string, unknown> = {}): HuntFinding =>
  ({
    title: 'Beacon to a rare address',
    detail: 'x',
    severity: 'medium',
    category: 'threat',
    hosts: ['10.20.30.40'],
    citations: ['doc-1'],
    ...over,
  }) as HuntFinding;
const judged = (verdict: string, over: Record<string, unknown> = {}) =>
  finding({ investigationId: 'INV-1', investigationStatus: 'complete', verdict, ...over });
const meta = (view: ReturnType<typeof huntGraphView>['view']) => view.nodes[0].lines.slice(-1)[0].text;
const labels = (view: ReturnType<typeof huntGraphView>['view']) => (view.legend ?? []).map((l) => l.label);

describe('HHC2-17: a false positive finding on the map', () => {
  it('draws a neutral node, a neutral edge, and its own key entry', () => {
    const { view } = huntGraphView([judged('false_positive')]);
    const node = view.nodes[0];
    expect(meta(view)).toBe('medium · false positive');
    expect(node.color).toBe(HUNT_COLOR.falsePositive);
    // A neutral node is no visibility gap.
    expect(HUNT_COLOR.falsePositive).not.toBe(HUNT_COLOR.gap);
    expect(node.tooltip).toContain('The verdict is false positive.');
    expect(view.edges[0]).toMatchObject({ threat: false, width: 1, color: HUNT_COLOR.line });
    expect(labels(view)).toContain('false positive finding');
    expect(labels(view)).not.toContain('threat finding · severity color');
    expect(labels(view)).not.toContain('a threat finding lists this host');
    // The count of the threat findings of the host stays true.
    expect(view.nodes[1].tooltip).toContain('Named in 1 threat finding.');
  });
  it('NEGATIVE CONTROL: another verdict and another category keep their marks', () => {
    for (const f of [finding(), judged('true_positive'), judged('needs_more_info')]) {
      const { view } = huntGraphView([f]);
      expect(meta(view)).toBe('medium · threat');
      expect(view.edges[0].threat).toBe(true);
      expect(labels(view)).not.toContain('false positive finding');
    }
    const { view } = huntGraphView([judged('false_positive', { category: 'observation' })]);
    expect(meta(view)).toBe('medium · observation');
  });
});
