// The header of the host and finding map after the second visual dogfood (lane
// hunts-and-leads). Every address is a documentation address.
import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { HuntFinding } from '../lib/types';
import { HuntVisuals } from './HuntVisuals';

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

describe('HHC2-18: the header of the map', () => {
  const note = (title: string) => {
    const { unmount } = render(
      <MemoryRouter>
        <HuntVisuals findings={[finding({ title })]} />
      </MemoryRouter>,
    );
    const text = document.body.textContent ?? '';
    unmount();
    return text;
  };
  it('says that the title of a finding holds the other address', () => {
    expect(note('Data from 10.20.30.40 to 10.20.30.41')).toContain('1 finding · 1 host · 1 more internal address in a title');
    expect(note('10.20.30.41 and 10.20.30.42 and 203.0.113.5')).toContain(
      '1 host · 2 more internal addresses in titles · 1 more external address in a title',
    );
  });
});
