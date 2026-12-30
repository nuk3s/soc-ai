// HHC-19 and HHC-29: the line that names the activity of a lead hunt. The
// Hunts list and the Leads list read one set of text rules.
import { describe, expect, it } from 'vitest';
import { leadReason, observationLine, observationsReason } from './leadReason';

const FIVE =
  'The connection rate on Friday 10:00 EST is 19 per hour. The baseline expects 2 per hour at that hour of the week. ' +
  'That is 9.5 times the expected rate. The departure lasted 3 hours. The baseline holds 168 values over 21 days.';
const lead = (...lines: string[]) => ({
  objective: ['[lead 1] Investigate srv-a. The lead formed from a departure.', 'Observations:', ...lines.map((l) => `- ${l}`)].join('\n'),
});

describe('observationLine', () => {
  it('holds the first sentence of an observation', () => {
    expect(observationLine(FIVE)).toBe('The connection rate on Friday 10:00 EST is 19 per hour.');
  });

  it('does not stop at the dots of an address or of a number', () => {
    expect(observationLine('192.0.2.7 sends 9.5 times the bytes. More text.')).toBe('192.0.2.7 sends 9.5 times the bytes.');
  });

  it('keeps a rule name whole and drops its old verdict', () => {
    expect(observationLine('ET SCAN Nmap: true positive at 0.92')).toBe('ET SCAN Nmap');
    // A stop inside a rule name ends no sentence.
    expect(observationLine('ET INFO Example Inc. Update Check: needs more info')).toBe('ET INFO Example Inc. Update Check');
    expect(observationLine('first connection to 192.0.2.7')).toBe('first connection to 192.0.2.7');
  });

  // Two lead hunts on one host differ only in the fields that the analytic
  // quotes (soc_ai/hunting/sources.py).
  it.each(['1 document', '3 documents', '1 event', '3 events'])(
    'keeps the threat and the action that an analytic quotes after "(%s)"',
    (count) => {
      const hit = (quoted: string) => `Microsoft Defender detects a threat on a server: srv-a (${count}). ${quoted}`;
      const one = hit('threat: Trojan:Win64/Example; action: Quarantine.');
      const two = hit('threat: HackTool:Win32/Example; path: C:\\Example Inc. Tools\\a.exe; action: Allow.');
      expect(observationLine(one)).toBe(one);
      expect(observationLine(two)).toBe(two);
    },
  );

  it('keeps a title whole: a text that ends with no stop is a name', () => {
    expect(observationLine('Connections to Example Inc. servers from srv-a')).toBe(
      'Connections to Example Inc. servers from srv-a',
    );
  });

  it.each([
    '2 events in the last 24 h. None of the 40 profiled hosts holds it. ',
    'None of the 40 profiled hosts holds it. ',
    '1 of 40 profiled hosts holds it. ',
    'The sweep saw it 2 times. ',
    '',
  ])('keeps the whole name of a new value before "%s"', (rest) => {
    const text = `New process name for this host: Example Inc. Updater.exe. ${rest}The baseline holds 12 values over 21 days.`;
    expect(observationLine(text)).toBe('New process name for this host: Example Inc. Updater.exe.');
  });

  it('keeps the attempt of a logon chain, which names the new host', () => {
    const chain = (target: string) =>
      `srv-a received a session from srv-b (192.0.2.7) at 10:02 UTC. 3.5 minutes later srv-a made its first SMB attempt to ${target}, and the attempt was failed.`;
    const rest = ' The learned edge set of srv-a held 2 outbound edges over 14 days.';
    expect(observationLine(chain('srv-c') + rest)).toBe(chain('srv-c'));
    expect(observationLine(chain('srv-d') + rest)).toBe(chain('srv-d'));
  });

  it('keeps the first feature of a network outlier', () => {
    const outlier = (feature: string) =>
      `srv-a departs from learned group 3 of 12 hosts. Its network outlier score is 0.71. The group median is 0.42. ${feature} The peer median is 1.5. Peers: 40. The peer median is 6.`;
    expect(observationLine(outlier('Ports: 9.5.'))).toBe('srv-a departs from learned group 3 of 12 hosts. Ports: 9.5.');
    expect(observationLine(outlier('Bytes out: 7.'))).toBe('srv-a departs from learned group 3 of 12 hosts. Bytes out: 7.');
  });
});

describe('observationsReason', () => {
  it('counts the observations and names the first one', () => {
    expect(observationsReason([])).toBe('');
    expect(observationsReason([FIVE])).toBe('Hunted on: The connection rate on Friday 10:00 EST is 19 per hour.');
    expect(observationsReason(['ET SCAN Nmap: true positive', 'x'])).toBe('One of the 2 observations that the hunt read: ET SCAN Nmap');
  });

  it('states no count when the list can hold more', () => {
    expect(observationsReason(['a', 'b'], false)).toBe('One of the observations: a');
  });
});

describe('leadReason', () => {
  it('reads the observations of the objective of a lead hunt', () => {
    expect(leadReason(lead(FIVE, 'b'))).toBe(
      'One of the 2 observations that the hunt read: The connection rate on Friday 10:00 EST is 19 per hour.',
    );
    // The server writes at most 12 observations, so 12 lines state no count.
    expect(leadReason(lead(...Array.from({ length: 12 }, () => 'a')))).toBe('One of the observations: a');
  });

  it('is empty for another hunt', () => {
    expect(leadReason({ objective: 'Look for beacons.' })).toBe('');
    expect(leadReason({ objective: '[lead 1] Investigate srv-a.' })).toBe('');
  });
});

describe('observationLine: a value that several hosts gained in one sweep', () => {
  it.each([
    '3 hosts gained the process Example Inc. Updater.exe in one sweep.',
    '1 host gained the process Example Inc. Updater.exe in one sweep.',
  ])('keeps the whole first sentence of "%s"', (first) => {
    expect(observationLine(`${first} 2 hosts held it before.`)).toBe(first);
    expect(observationLine(first)).toBe(first);
  });
  it('NEGATIVE CONTROL: another text with the word gained ends at its first sentence', () => {
    expect(observationLine('3 hosts gained a peer. The next text is in one sweep.')).toBe('3 hosts gained a peer.');
  });
});
