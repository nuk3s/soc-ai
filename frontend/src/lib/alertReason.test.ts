import { describe, expect, it } from 'vitest';
import { firstSentence, plainReason } from './alertReason';

describe('plainReason (triage-15)', () => {
  it('takes out a parenthesised list of field paths', () => {
    expect(
      plainReason(
        'Confirmed CVE-2024-36401 payload, allowed through (alert.payload_printable, alert.rule_metadata.metadata_tags, alert.alert_action).',
      ),
    ).toBe('Confirmed CVE-2024-36401 payload, allowed through.');
  });
  it('takes out a parenthesis of cited ids that starts with cites (triage-x7)', () => {
    expect(plainReason('The host ran the payload (cites FwlrbKABrLbNECWiJCVA, sQlrbKABrLbNECWiIyA5).')).toBe(
      'The host ran the payload.',
    );
    // NEGATIVE CONTROL: a parenthesis of words stays.
    expect(plainReason('The host ran the payload (cites the rule text).')).toBe(
      'The host ran the payload (cites the rule text).',
    );
  });

  it('takes out a parenthesised tool name without the t_ prefix', () => {
    expect(plainReason('The destination is a Tor exit node (host_alert_profile).')).toBe(
      'The destination is a Tor exit node.',
    );
  });
  it('words a field path inside the sentence, so the sentence holds', () => {
    // The phrase "in <field path>" goes. In words it read "exploit payload
    // in payload" (review of triage-15).
    expect(plainReason('Confirmed exploit payload in alert.payload_printable with ET.DROPIP flowbit.')).toBe(
      'Confirmed exploit payload with ET.DROPIP flowbit.',
    );
    expect(plainReason('The cited community_id_events.1.payload_printable shows root.')).toBe(
      'The cited payload shows root.',
    );
  });
  it('words a tool id', () => {
    expect(plainReason('The rule is rare per t_rule_prevalence.')).not.toContain('t_rule_prevalence');
  });
  it('keeps an address, a version, a domain and a plain aside (negative control)', () => {
    const text = 'Host 10.1.10.42 ran deepseek-v4.1-flash against example.com (the jump host).';
    expect(plainReason(text)).toBe(text);
    expect(plainReason('It called java.lang.Runtime.getRuntime.')).toBe('It called java.lang.Runtime.getRuntime.');
  });
  it('takes out the prefix of an analyst verdict', () => {
    expect(plainReason('Verdict set by anonymous: Range recheck 2026-11-23: a test of Close.')).toBe(
      'Range recheck 2026-11-23: a test of Close.',
    );
    expect(plainReason('Verdict set by alice.')).toBe('alice set the verdict.');
  });
  it('takes out a grid document id', () => {
    expect(
      plainReason('Event outcome is failure and no brute-force pattern exists (Ofg17qABpw46kEFmkrec).'),
    ).toBe('Event outcome is failure and no brute-force pattern exists.');
    expect(
      plainReason('The same account authenticated successfully at fm-F_KABTo2F4V2Z8heJ, confirming a typo.'),
    ).toBe('The same account authenticated successfully, confirming a typo.');
    expect(plainReason('Payload wJnSaKABrLbNECWi6VwJ confirms the exploit.')).toBe('Payload confirms the exploit.');
  });
  it('keeps a word, a CVE and a hash that are no document id (negative control)', () => {
    const text = 'Exploit of CVE-2024-36401 by authenticationservice with sha 9f86d081884c7d659a2f.';
    expect(plainReason(text)).toBe(text);
    expect(plainReason('Verdict check found no issue.')).toBe('Verdict check found no issue.');
  });
  // Review 2 A3: the evidence layer cites "(id <es_id>)", and the model
  // copies the form. Only "(cites X)" went whole. The row read "was mapped
  // (id )", "(id, path ...)", "(ids,)" and "(doc )".
  // Panel 1.6.2, L4: a row ended in "(citations:)."
  it('takes out a bracket of references that starts with citations', () => {
    expect(plainReason('Beacon seen (citations: 4d6cTp8BwxVkvmc70vqw, 4t6cTp8BwxVkvmc70vqy).')).toBe('Beacon seen.');
    expect(plainReason('Beacon seen (Citation: 4d6cTp8BwxVkvmc70vqw).')).toBe('Beacon seen.');
    expect(plainReason('Beacon seen (cited 4d6cTp8BwxVkvmc70vqw).')).toBe('Beacon seen.');
    expect(
      plainReason('Beacon seen (citations: alert.rule_metadata.signature_severity, tool t_enrich_ip:ip=192.0.2.77).'),
    ).toBe('Beacon seen.');
    // NEGATIVE CONTROLS: a bracket with words of prose stays whole.
    expect(plainReason('The alert is routine (citations of the vendor).')).toBe(
      'The alert is routine (citations of the vendor).',
    );
    expect(plainReason('The alert is routine (citations: the DNS log and the vendor page).')).toBe(
      'The alert is routine (citations: the DNS log and the vendor page).',
    );
  });
  it('takes out a list of citations in square brackets and at the end of a sentence', () => {
    const id = 'fm-F_KABTo2F4V2Z8heJ';
    for (const cited of [
      `Beacon. Citations: ${id}.`,
      `Beacon. Citations: ${id}, 4t6cTp8BwxVkvmc70vqy and alert.rule_metadata.signature_severity.`,
      `Beacon. Citation: tool t_enrich_ip:ip=192.0.2.77`,
      `Beacon [citations: ${id}].`,
      `Beacon [${id}].`,
      `Beacon [doc ${id}].`,
      `Beacon [alert.rule_metadata.signature_severity].`,
      `Beacon; citations: ${id}.`,
    ]) {
      expect(plainReason(cited)).toBe('Beacon.');
    }
    expect(plainReason(`Beacon. Citations: ${id}. The host is a server.`)).toBe('Beacon. The host is a server.');
    // NEGATIVE CONTROLS: "citations:" inside a sentence is no list of its own.
    expect(plainReason(`The verdict rests on 2 citations: ${id}. The host is a server.`)).toBe(
      'The verdict rests on 2 citations:. The host is a server.',
    );
    expect(plainReason(`Beacon with citations: ${id}.`)).toBe('Beacon with citations:.');
    expect(plainReason('The report has no citations: alert.severity is low.')).toBe(
      'The report has no citations: severity is low.',
    );
    expect(plainReason('Beacon. Citations: alert.severity is low.')).toBe('Beacon. Citations: severity is low.');
    // NEGATIVE CONTROLS: words after "Citations:" and other square brackets stay.
    for (const text of [
      'Beacon. Citations: the vendor page.',
      'Beacon by technique [T1071.001] to [2001:db8::1] and [www.example.com].',
      'The report holds no citations.',
    ]) {
      expect(plainReason(text)).toBe(text);
    }
  });

  it('takes out a bracket of ids that starts with id, ids, doc or cites (review 2 A3)', () => {
    expect(
      plainReason(
        'The full kill chain was captured in Zeek logs: the ADMIN$ share was mapped (id Ofg17qABpw46kEFmkrec), PSEXESVC.exe was written.',
      ),
    ).toBe('The full kill chain was captured in Zeek logs: the ADMIN$ share was mapped, PSEXESVC.exe was written.');
    expect(plainReason('Beacon seen (ids FwlrbKABrLbNECWiJCVA, sQlrbKABrLbNECWiIyA5).')).toBe('Beacon seen.');
    expect(plainReason('Beacon seen (doc wJnSaKABrLbNECWi6VwJ).')).toBe('Beacon seen.');
    expect(plainReason('Beacon seen (cites wJnSaKABrLbNECWi6VwJ).')).toBe('Beacon seen.');
  });
  it('takes out the id item of a mixed bracket and keeps the rest (review 2 A3)', () => {
    expect(plainReason('The share was mapped to 10.20.0.20 (id Ofg17qABpw46kEFmkrec, path \\\\fs01\\ADMIN$).')).toBe(
      'The share was mapped to 10.20.0.20 (path \\\\fs01\\ADMIN$).',
    );
    // NEGATIVE CONTROL: a bracket of words that starts with "id" stays.
    expect(plainReason('The account logged on (id of the help desk).')).toBe('The account logged on (id of the help desk).');
    expect(plainReason('The sensor kept one record (event).')).toBe('The sensor kept one record (event).');
  });
  it('reads an empty reason as empty', () => {
    expect(plainReason(null)).toBe('');
    expect(plainReason('')).toBe('');
  });
});

// Review 2, finding 3: a row with no stored rationale printed the whole
// summary. The row states the first whole sentence, and the rest goes to the
// expanded row.
describe('firstSentence', () => {
  it('splits the first whole sentence from the rest', () => {
    expect(firstSentence('Host 10.20.10.24 sent 34 POST requests to a known C2. The beacon kept a fixed interval. No user was logged on.')).toEqual({
      line: 'Host 10.20.10.24 sent 34 POST requests to a known C2.',
      rest: 'The beacon kept a fixed interval. No user was logged on.',
    });
  });
  it('keeps an abbreviation and a version inside the first sentence', () => {
    expect(firstSentence('The host ran v4.1 of the tool, e.g. the agent. It stopped.').line).toBe(
      'The host ran v4.1 of the tool, e.g. the agent.',
    );
  });
  it('gives a text of one sentence whole, with no rest (negative control)', () => {
    expect(firstSentence('The scan stopped at the firewall.')).toEqual({ line: 'The scan stopped at the firewall.', rest: '' });
    expect(firstSentence('A sentence with no stop')).toEqual({ line: 'A sentence with no stop', rest: '' });
  });
});
