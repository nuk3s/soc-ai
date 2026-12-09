import { describe, expect, it } from 'vitest';
import { plainReason } from './alertReason';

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
  it('reads an empty reason as empty', () => {
    expect(plainReason(null)).toBe('');
    expect(plainReason('')).toBe('');
  });
});
