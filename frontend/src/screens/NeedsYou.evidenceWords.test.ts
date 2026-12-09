// Walk 3 2026-12-06, decide-x2: the evidence of a Needs you row printed
// "Rule history: result.summary", the rule tags as a raw JSON list, and the
// same payload twice. A field path of a tool answer is no result, a JSON list
// of strings reads as words, and one value shows once with each field name.
import { describe, expect, it } from 'vitest';
import { alsoCitedWords, citedToolWords, fieldValueWords, groupCitedFields } from './NeedsYou';

describe('the cited evidence of a Needs you row', () => {
  it('drops a result that is only a field path of the tool answer', () => {
    expect(citedToolWords({ text: 'tool t_rule_prevalence:result.summary', target: 't_rule_prevalence' }).result).toBe('');
    expect(citedToolWords({ text: 'tool t_prevalence:result.hits.total', target: 't_prevalence' }).result).toBe('');
  });

  it('NEGATIVE CONTROL: a real result stays, also a one-word result and a sentence that names result', () => {
    expect(citedToolWords({ text: 'tool t_host_dossier:10.1.10.11', target: 't_host_dossier' }).result).toBe('10.1.10.11');
    expect(citedToolWords({ text: 'tool t_prevalence:result', target: 't_prevalence' }).result).toBe('result');
    expect(citedToolWords({ text: 'tool t_prevalence:result.summary shows 3 hosts', target: 't_prevalence' }).result).toBe(
      'result.summary shows 3 hosts',
    );
  });

  it('reads a JSON list of strings as words with commas', () => {
    expect(fieldValueWords('["attack_target Server", "deployment Perimeter"]')).toBe(
      'attack_target Server, deployment Perimeter',
    );
  });

  it('NEGATIVE CONTROL: any other value stays as it is', () => {
    expect(fieldValueWords('[1, 2]')).toBe('[1, 2]');
    expect(fieldValueWords('[]')).toBe('[]');
    expect(fieldValueWords('[not json')).toBe('[not json');
    expect(fieldValueWords('POST /x HTTP/1.1')).toBe('POST /x HTTP/1.1');
    // The blank lines at the end of a payload go.
    expect(fieldValueWords('GET / HTTP/1.1\r\nHost: x\r\n\r\n')).toBe('GET / HTTP/1.1\r\nHost: x');
  });

  it('shows one value once with the names of each field that holds it', () => {
    const groups = groupCitedFields([
      { target: 'alert.payload_printable', value: 'GET /' },
      { target: 'alert.rule_metadata.signature_severity', value: 'Critical' },
      { target: 'community_id_events.1.payload_printable', value: 'GET /' },
    ]);
    expect(groups.map((g) => g.value)).toEqual(['GET /', 'Critical']);
    // The two payload fields have one name: the name shows once.
    expect(groups[0].fields.map((f) => f.target)).toEqual(['alert.payload_printable']);
  });

  it('NEGATIVE CONTROL: two values stay two rows', () => {
    const groups = groupCitedFields([
      { target: 'alert.payload_printable', value: 'GET /' },
      { target: 'community_id_events.1.payload_printable', value: 'POST /' },
    ]);
    expect(groups).toHaveLength(2);
  });
});

// Walk 4 2026-12-07, decide-y9: two rows of "Cited by the verdict." stated
// no result. The checks with no result now read as one sentence.
describe('alsoCitedWords', () => {
  it('joins the checks in one sentence', () => {
    expect(alsoCitedWords(['Rule history', 'Prevalence check'])).toBe('Rule history and prevalence check.');
    expect(alsoCitedWords(['Rule history', 'DNS lookup', 'Prevalence check'])).toBe(
      'Rule history, DNS lookup and prevalence check.',
    );
  });
  it('NEGATIVE CONTROL: one check stands alone', () => {
    expect(alsoCitedWords(['Rule history'])).toBe('Rule history.');
  });
});
