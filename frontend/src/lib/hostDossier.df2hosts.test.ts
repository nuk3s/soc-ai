// The fact Addressing of a host in words (P-14).
import { describe, expect, it } from 'vitest';
import { removeOutcome, valueText } from './hostDossier';
import type { DossierField } from './types';

describe('the fact Addressing in words', () => {
  it('reads static or DHCP', () => {
    expect(valueText('is_static_addressed', 'yes', null)).toBe('static');
    expect(valueText('is_static_addressed', 'No', null)).toBe('DHCP');
  });

  it('uses the same words in the sentence of the remove button', () => {
    const f = {
      field: 'is_static_addressed',
      inferred_value: 'yes',
      inferred_value_json: null,
      inferred_confidence: 0.5,
      inference_reason: 'low_confidence',
    } as unknown as DossierField;
    expect(removeOutcome(f)).toBe(
      "Remove my declaration. The sweep's answer, static at 0.50, then shows as a low-confidence guess.",
    );
  });

  it('NEGATIVE CONTROL: another field and another value keep the stored text', () => {
    expect(valueText('domain_membership', 'yes', null)).toBe('yes');
    expect(valueText('is_static_addressed', 'mixed', null)).toBe('mixed');
  });
});
