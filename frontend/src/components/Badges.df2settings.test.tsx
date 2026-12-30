// SS-32 of the second visual dogfood: the badge printed the words of the wire.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { ApplyBadge, SourceBadge } from './Badges';

afterEach(cleanup);

describe('ApplyBadge', () => {
  it.each([
    ['hot-apply', 'applies at once'],
    ['restart', 'needs a restart'],
  ] as const)('writes %s as "%s"', (apply, words) => {
    const { container } = render(<ApplyBadge apply={apply} />);
    expect(container).toHaveTextContent(new RegExp(`^${words}$`));
  });
});

describe('SourceBadge', () => {
  it.each(['default', 'env'] as const)('keeps the origin %s', (source) => {
    render(<SourceBadge source={source} />);
    expect(screen.getByTestId('source-badge')).toHaveTextContent(source);
  });
});
