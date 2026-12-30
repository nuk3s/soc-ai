// The entries that the visual dogfood of 1.6.2 changes: CI-15 and AL-15,
// CI-03, NY-28, HHC-15.
import { describe, expect, it } from 'vitest';
import { GLOSSARY } from './glossary';

const of = (term: string) => GLOSSARY.find((e) => e.term === term)?.definition;

describe('the glossary after the dogfood of 1.6.2', () => {
  it('defines Same two machines, and no longer Same flow', () => {
    expect(of('Same two machines')).toBe(
      'Same two machines counts the other alert groups between the two machines of an alert. ' +
        'They share a connection within 1 hour, or they are within 5 minutes.',
    );
    expect(of('Same flow')).toBeUndefined();
  });

  it('defines Started by, and no longer Run by', () => {
    expect(of('Started by')).toBe(
      'Started by names the analyst or the part of soc-ai that started the investigation.',
    );
    expect(of('Run by')).toBeUndefined();
  });

  it('says that only a record that waits leaves Needs you at an Archive (HHC-24)', () => {
    expect(of('Archive')).toBe(
      'Archive takes a record out of the default lists, and a record that waits also leaves Needs you. Restore puts it back.',
    );
  });

  it('names each subject of a threat finding', () => {
    expect(of('Finding')).toContain('names a machine, an address, a user or a domain.');
  });

  it('says events for the records of a lead', () => {
    expect(of('Left to you')).toContain('a lead with no events.');
  });
});
