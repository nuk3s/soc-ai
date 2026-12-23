// The error text of a press, in one place. A refusal of the demo is no fault
// of the visitor, so it shows in the neutral tone (lib/demo DemoRefusal). Each
// other error keeps its red text and its place. Before, each control drew its
// own red line, and a demo refusal was red on most of them.
import { DemoRefusal, isDemoSentence } from '../lib/demo';

/** The classes that place the text. The color and the size of the red text
 *  have no use on the frame of a demo sentence. */
function placeOf(className: string): string {
  return className
    .split(/\s+/)
    .filter((c) => /^-?(m[trblxy]?|p[lr]|basis|w|max-w|flex)-/.test(c) && !c.startsWith('max-w-['))
    .join(' ');
}

export function PressError({
  text,
  className,
  as: Tag = 'div',
  alert = false,
  testId,
}: {
  text: string | null | undefined;
  /** The classes of the red text. */
  className: string;
  as?: 'div' | 'span' | 'p';
  /** True when a screen reader must announce the red text at once. */
  alert?: boolean;
  testId?: string;
}) {
  if (!text) return null;
  if (isDemoSentence(text)) return <DemoRefusal text={text} className={placeOf(className)} />;
  return (
    <Tag data-testid={testId} role={alert ? 'alert' : undefined} className={className}>
      {text}
    </Tag>
  );
}
