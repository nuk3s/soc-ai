// The space before a sign in the text of a row (visual dogfood, CI-46). A
// rule name such as "DNS Query for .click TLD" lost its space, because the
// three helpers took out the space before each full stop.
import { describe, expect, it } from 'vitest';
import { plainReason } from './alertReason';
import { plainHeadline } from './headline';
import { needsYouHeadline } from './needsYouItems';

const HELPERS: [string, (text: string) => string][] = [
  ['plainHeadline', (t) => plainHeadline(t).text],
  ['plainReason', plainReason],
  ['needsYouHeadline', needsYouHeadline],
];

describe.each(HELPERS)('the signs of %s', (_name, read) => {
  it('keeps the space before a sign that a letter or a digit follows', () => {
    expect(read('One more check for the rule "ET POLICY DNS Query for .click TLD"')).toBe(
      'One more check for the rule "ET POLICY DNS Query for .click TLD"',
    );
    expect(read('The host asked for the .7z file')).toBe('The host asked for the .7z file');
  });

  it('NEGATIVE CONTROL: takes out the space before a sign that ends a word', () => {
    expect(read('The answer is clear .')).toBe('The answer is clear.');
    expect(read('The host , and the server ; both')).toBe('The host, and the server; both');
  });
});
