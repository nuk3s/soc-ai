// The evidence read "Prevalence check: rarity=first-seen" and "Address look-up:
// blocklist_hits=[]", the raw output of a tool (visual dogfood 2026-12-25,
// NY-11). Both readers of a tool citation use one map of the known pairs.
import { describe, expect, it } from 'vitest';
import { citedToolWords } from '../screens/NeedsYou';
import { citationWords, toolLabel } from './toolLabels';

const PAIRS: [string, string, string][] = [
  // The tool gives this value for a pair that it saw on one day, and also for
  // a pair with no event at all. Each of the two has no baseline.
  ['t_prevalence', 'rarity=first-seen', 'No baseline in the window'],
  ['t_prevalence', 'rarity=rare', 'Rare'],
  ['t_prevalence', 'rarity=concentrated', 'Many events on few days'],
  ['t_prevalence', 'rarity=common', 'Common'],
  // The three look-ups give this pair, so the words name no address.
  ['t_enrich_ip', 'blocklist_hits=[]', 'No blocklist hit in the result'],
  ['t_enrich_domain', 'blocklist_hits=[]', 'No blocklist hit in the result'],
  ['t_enrich_hash', 'blocklist_hits=[]', 'No blocklist hit in the result'],
];

describe('the known result pairs of a tool', () => {
  it.each(PAIRS)('%s %s reads in words in each reader', (tool, pair, words) => {
    expect(citedToolWords({ text: `tool ${tool}:${pair}`, target: tool }).result).toBe(words);
    for (const raw of [`${tool}:${pair}`, `${tool}: ${pair}`, `${tool} ${pair}`, `${tool}(${pair})`, `${tool}:result.${pair}`]) {
      expect(citationWords(raw)).toBe(`${toolLabel(tool)}: ${words}`);
    }
  });

  it('maps each known pair of a list, and keeps the rest of the list', () => {
    expect(citedToolWords({ text: 'tool t_prevalence:rarity=rare, total_events=3', target: 't_prevalence' }).result).toBe(
      'Rare, total_events=3',
    );
  });

  // The look-up gives an empty list also when no feed was checked: no feed
  // loaded, a stale feed, a failed look-up or an internal address. "No
  // blocklist lists the address" was then false (review 1 of the lane).
  it('makes no clean statement for a look-up that checked no feed', () => {
    const raw = 'blocklist_hits=[], reputation_status=not_checked';
    const words = 'No blocklist hit in the result, reputation_status=not_checked';
    expect(citedToolWords({ text: `tool t_enrich_ip:${raw}`, target: 't_enrich_ip' }).result).toBe(words);
    expect(citationWords(`t_enrich_ip: ${raw}`)).toBe(`Address look-up: ${words}`);
  });

  it('NEGATIVE CONTROL: an unknown pair, a hit and a sentence stay', () => {
    for (const rest of ['destination.port=4444', 'blocklist_hits=["feed-a"]', 'rarity=rare-ish', 'the answer has rarity=rare in it']) {
      expect(citedToolWords({ text: `tool t_prevalence:${rest}`, target: 't_prevalence' }).result).toBe(rest);
      expect(citationWords(`t_prevalence: ${rest}`)).toBe(`Prevalence check: ${rest}`);
    }
  });
});

describe('the label of the tool search (CI-16)', () => {
  it('is a noun, as the label of each other tool', () => {
    expect(toolLabel('search_tools')).toBe('Tool search');
  });
});
