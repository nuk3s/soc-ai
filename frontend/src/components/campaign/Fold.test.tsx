// The name of a fold button is its heading, and aria-expanded is its state
// (panel of 1.6.2, A.L13). A screen reader said "Expand Alerts, collapsed".
import { fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { CollapseChevron } from '../Panel';
import { Fold } from './Fold';

function OneFold({ tone }: { tone?: 'danger' }) {
  const [open, setOpen] = useState(false);
  return (
    <Fold title="Alerts" count={3} open={open} onToggle={() => setOpen((o) => !o)} testId="fold" tone={tone}>
      <p>The table</p>
    </Fold>
  );
}

function OneChevron() {
  const [collapsed, setCollapsed] = useState(true);
  return <CollapseChevron collapsed={collapsed} onToggle={() => setCollapsed((c) => !c)} section="Alerts" />;
}

describe('a fold button says its state one time', () => {
  it.each([
    ['Fold', <OneFold key="f" />],
    ['Fold in the danger tone', <OneFold key="d" tone="danger" />],
    ['CollapseChevron', <OneChevron key="c" />],
  ])('%s: the name stays the heading, and aria-expanded changes', (_name, fold) => {
    render(fold);
    const button = screen.getByRole('button');
    expect(button).toHaveAccessibleName('Alerts');
    expect(button).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(button);
    expect(button).toHaveAccessibleName('Alerts');
    expect(button).toHaveAttribute('aria-expanded', 'true');
  });
});
