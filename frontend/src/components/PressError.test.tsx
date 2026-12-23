import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';

import { DEMO_ACTION_NOTE } from '../lib/demo';
import { PressError } from './PressError';

const READ_ONLY = 'The demo is read-only. It replays stored investigations. This action is off.';

describe('PressError', () => {
  it.each([READ_ONLY, DEMO_ACTION_NOTE])('shows a demo refusal in the neutral tone: %s', (text) => {
    render(<PressError alert text={text} className="mt-2 basis-full text-meta text-danger" />);
    const box = screen.getByRole('status');
    expect(box).toHaveTextContent(text);
    expect(box.className).toContain('mt-2');
    expect(box.className).toContain('basis-full');
    expect(box.className).not.toContain('text-danger');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('keeps the red text, the role and the element of each other error', () => {
    render(<PressError as="span" alert text="The hunt did not start. Try again." className="text-danger" />);
    const box = screen.getByRole('alert');
    expect(box.tagName).toBe('SPAN');
    expect(box.className).toBe('text-danger');
    expect(screen.queryByTestId('demo-refusal')).toBeNull();
  });

  it('shows nothing with no error', () => {
    const { container } = render(<PressError text={null} className="text-danger" />);
    expect(container.innerHTML).toBe('');
  });
});
