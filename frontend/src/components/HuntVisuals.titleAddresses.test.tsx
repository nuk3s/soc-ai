// HHC-12: the header of the map counts each address that only the title of a
// finding names, and the table of the map lists it.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { HuntFinding } from '../lib/types';
import { HuntVisuals } from './HuntVisuals';

function finding(o: Partial<HuntFinding> = {}): HuntFinding {
  return { title: 'f', detail: '', severity: 'info', category: 'observation', hosts: [], citations: [], ...o };
}
const mount = (findings: HuntFinding[]) =>
  render(
    <MemoryRouter>
      <HuntVisuals findings={findings} />
    </MemoryRouter>,
  );
const mapTable = () => screen.getByText(/^Host and finding map ·/).closest('table') as HTMLElement;

describe('HuntVisuals, the addresses of the finding titles', () => {
  it('counts the external address in the header and lists it in the table', () => {
    mount([finding({ title: 'Partial evidence: 10.20.50.41 to 198.51.100.249', hosts: ['10.20.50.41'] })]);
    expect(screen.getByText('1 finding · 1 host · 1 more external address in a title')).toBeInTheDocument();
    expect(within(mapTable()).getByText('Other addresses in the title')).toBeInTheDocument();
    expect(within(mapTable()).getByText('198.51.100.249')).toBeInTheDocument();
  });

  it('counts the internal and the external addresses apart, with no host', () => {
    mount([finding({ title: '10.20.50.11 to 10.20.50.21 and 203.0.113.9' })]);
    expect(screen.getByText('1 finding · 0 hosts · 2 internal addresses in titles · 1 external address in a title')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: adds no count and no column when no title names another address', () => {
    mount([finding({ title: 'Lookups of 10.20.50.41', hosts: ['10.20.50.41'] })]);
    expect(screen.getByText('1 finding · 1 host')).toBeInTheDocument();
    expect(within(mapTable()).queryByText('Other addresses in the title')).toBeNull();
  });
});
