// Review 2026-12-06, hunt-x12: the back link of a lead page or a hunt page
// opened the list at the top. Browser Back kept the place.
import { fireEvent, render, screen } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useLocation, useNavigationType } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { useBackLinkClick } from './backLink';

function Probe() {
  const l = useLocation();
  const type = useNavigationType();
  return <div data-testid="where">{`${type} ${l.pathname}${l.search}`}</div>;
}

function Detail({ fromPrevious }: { fromPrevious: boolean }) {
  const onBack = useBackLinkClick(fromPrevious);
  return (
    <>
      <Link to="/hunts?tab=hunts" onClick={onBack}>
        Hunts
      </Link>
      <Link to="#hunt-finding-1">Finding 1</Link>
      <Link to="#hunt-finding-2">Finding 2</Link>
    </>
  );
}

const mount = (fromPrevious: boolean, entries = ['/hunts?tab=hunts']) =>
  render(
    <MemoryRouter initialEntries={entries}>
      <Routes>
        <Route path="/hunts" element={<Link to="/hunts/H-1">Open the hunt</Link>} />
        <Route path="/hunts/:id" element={<Detail fromPrevious={fromPrevious} />} />
      </Routes>
      <Probe />
    </MemoryRouter>,
  );

describe('the back link of an object page', () => {
  it('goes one step back in the history after a link from the list', () => {
    mount(true);
    fireEvent.click(screen.getByText('Open the hunt'));
    expect(screen.getByTestId('where').textContent).toBe('PUSH /hunts/H-1');
    fireEvent.click(screen.getByText('Hunts'));
    // A POP, so the list puts its scroll place back.
    expect(screen.getByTestId('where').textContent).toBe('POP /hunts?tab=hunts');
  });

  // Release 1.6.1: a finding link adds an entry of the same page with a hash.
  // One step back stayed on the hunt page, so the list needed two presses.
  it('goes back past the entries that a link inside the page added', () => {
    mount(true);
    fireEvent.click(screen.getByText('Open the hunt'));
    fireEvent.click(screen.getByText('Finding 1'));
    fireEvent.click(screen.getByText('Finding 2'));
    expect(screen.getByTestId('where').textContent).toBe('PUSH /hunts/H-1');
    fireEvent.click(screen.getByText('Hunts'));
    expect(screen.getByTestId('where').textContent).toBe('POP /hunts?tab=hunts');
  });

  it('NEGATIVE CONTROL: a page that opened first keeps the plain link after a finding link', () => {
    mount(true, ['/hunts/H-1']);
    fireEvent.click(screen.getByText('Finding 1'));
    fireEvent.click(screen.getByText('Hunts'));
    expect(screen.getByTestId('where').textContent).toBe('PUSH /hunts?tab=hunts');
  });

  it('NEGATIVE CONTROL: a page that opened first keeps the plain link', () => {
    mount(true, ['/hunts/H-1']);
    fireEvent.click(screen.getByText('Hunts'));
    expect(screen.getByTestId('where').textContent).toBe('PUSH /hunts?tab=hunts');
  });

  it('NEGATIVE CONTROL: a link that names another page keeps the plain link', () => {
    mount(false);
    fireEvent.click(screen.getByText('Open the hunt'));
    fireEvent.click(screen.getByText('Hunts'));
    expect(screen.getByTestId('where').textContent).toBe('PUSH /hunts?tab=hunts');
  });
});
