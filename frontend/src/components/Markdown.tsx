import { Children, Suspense, type ReactNode } from 'react';
import { Link } from 'react-router-dom';

import { lazyWithReload } from '../lib/lazyWithReload';
import { TimeText } from './TimeText';

/** The text of an element with the local time in the tooltip of each time. */
function withTimes(children: ReactNode): ReactNode {
  return Children.map(children, (c) => (typeof c === 'string' ? <TimeText text={c} /> : c));
}

/** A same-app path: one leading "/" and no scheme. `safeUrl` has already
 *  dropped every other kind of target. */
export function isAppPath(href: string | undefined): href is string {
  return typeof href === 'string' && href.startsWith('/') && !href.startsWith('//');
}

/**
 * Explicit URL allow-list for links in agent output. Agent markdown is derived
 * from attacker-influenced data (payloads, hostnames, rule names), so link hrefs
 * are untrusted. Only http/https/mailto and scheme-less (relative/anchor) targets
 * pass; anything with another scheme (javascript:, data:, vbscript:, …) is dropped.
 * Pinning this in code means link safety no longer depends on react-markdown's
 * default urlTransform, which a library upgrade could silently change. The
 * scheme-detection matches react-markdown's own default: a ':' is only a scheme
 * delimiter when it precedes the first '/', '?', or '#'.
 */
export function safeUrl(url: string): string {
  // Protocol-relative ("//host/path") has no ':' at all, so it would otherwise
  // fall into the no-scheme "safe" branch below — but a browser resolves it
  // against the CURRENT scheme, so it still navigates (or, for an <img>, loads)
  // off-app to an attacker-controlled host, just without a visible scheme. The
  // app never needs one — same-origin paths already start with a single '/'.
  // Strip leading C0 controls/space first (a browser's URL parser does the
  // same) so a whitespace-padded "  //evil.example" can't dodge the check.
  if (url.replace(/^[\x00-\x20]+/, '').startsWith('//')) return '';
  const colon = url.indexOf(':');
  if (colon === -1) return url; // no scheme → relative/anchor, safe
  const firstSpecial = Math.min(
    ...['/', '?', '#'].map((c) => {
      const i = url.indexOf(c);
      return i === -1 ? Infinity : i;
    }),
  );
  if (colon > firstSpecial) return url; // ':' is part of the path, not a scheme
  const scheme = url.slice(0, colon).toLowerCase();
  return scheme === 'http' || scheme === 'https' || scheme === 'mailto' ? url : '';
}

// react-markdown (+ remark-gfm) is ~159 KB (48 KB gzipped). A static import
// here put that on the critical path of every chat-bearing route (Dashboard,
// Alerts, Investigation, InvestigationPage, HostDetail, HuntDetail, Runbooks):
// it had to download and evaluate before the route module ran, yet it renders
// nothing until a chat bubble actually holds assistant text. Load it lazily
// instead — the chunk detaches from all seven route graphs, and a bubble shows
// its raw text (the Suspense fallback) for the instant before the chunk lands.
// remark-gfm rides in the same async chunk (imported together here), so the
// table/strikethrough support never costs a second round-trip.
//
// lazyWithReload, not bare lazy: this is a NEW dynamic-import site, so after a
// deploy an already-open tab's first bubble-render would 404 the dead-hash
// chunk. lazyWithReload self-heals that with one in-place reload (the same
// protection every route import gets) instead of throwing to the screen-level
// error boundary.
const LazyMarkdown = lazyWithReload(async () => {
  const [{ default: ReactMarkdown }, { default: remarkGfm }] = await Promise.all([
    import('react-markdown'),
    import('remark-gfm'),
  ]);
  function RenderedMarkdown({ children, appLinks }: { children: string; appLinks?: boolean }) {
    return (
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        urlTransform={safeUrl}
        components={{
          // Prose holds to 80 characters a line: a longer line loses the eye
          // at each return (design system, 2026-12-05, finding system-11).
          p: ({ children }) => <p className="mb-1.5 max-w-[80ch] last:mb-0">{withTimes(children)}</p>,
          ul: ({ children }) => (
            <ul className="mb-1.5 ml-4 max-w-[80ch] list-disc space-y-0.5 last:mb-0">{children}</ul>
          ),
          ol: ({ children }) => (
            <ol className="mb-1.5 ml-4 max-w-[80ch] list-decimal space-y-0.5 last:mb-0">{children}</ol>
          ),
          li: ({ children }) => <li className="leading-[1.5]">{withTimes(children)}</li>,
          strong: ({ children }) => <strong className="font-semibold text-text">{withTimes(children)}</strong>,
          em: ({ children }) => <em className="italic">{withTimes(children)}</em>,
          code: ({ children }) => (
            // A command is data: neutral mono on the raised surface. Amber
            // is for a wait only (design system, 2026-12-05, system-8).
            <code className="rounded-chip bg-surface-3 px-1 py-px font-mono text-meta text-text-2">
              {children}
            </code>
          ),
          pre: ({ children }) => (
            <pre className="mb-1.5 overflow-x-auto rounded-control border border-border bg-bg p-2 font-mono text-meta leading-[1.5] last:mb-0">
              {children}
            </pre>
          ),
          h1: ({ children }) => (
            <div className="mb-1 mt-2 text-body font-semibold text-text first:mt-0">{withTimes(children)}</div>
          ),
          h2: ({ children }) => (
            <div className="mb-1 mt-2 text-body font-semibold text-text first:mt-0">{withTimes(children)}</div>
          ),
          h3: ({ children }) => (
            <div className="mb-1 mt-2 text-body font-semibold text-text-2 first:mt-0">{withTimes(children)}</div>
          ),
          h4: ({ children }) => <h4>{withTimes(children)}</h4>,
          h5: ({ children }) => <h5>{withTimes(children)}</h5>,
          h6: ({ children }) => <h6>{withTimes(children)}</h6>,
          // With `appLinks`, a same-app path opens in the console. The chat
          // answer's addresses, leads and investigations are such links
          // (lib/chatLinks.ts). Every other link opens a new tab.
          a: ({ children, href }) =>
            appLinks && isAppPath(href) ? (
              <Link to={href} className="text-accent underline">
                {withTimes(children)}
              </Link>
            ) : (
              <a href={href} target="_blank" rel="noopener noreferrer" className="text-accent underline">
                {withTimes(children)}
              </a>
            ),
          // Tables always get an overflow-x-auto wrapper: at narrow widths (the
          // 400px chat dock) a multi-column table scrolls horizontally instead of
          // crushing; on wide surfaces the wrapper is inert (no scrollbar when it
          // fits). Header cells stay on one line so columns can't collapse below
          // their label width — that's what forces the scroll instead of the crush.
          table: ({ children }) => (
            <div className="mb-1.5 overflow-x-auto last:mb-0">
              <table className="w-full border-collapse text-meta">{children}</table>
            </div>
          ),
          th: ({ children }) => (
            <th className="whitespace-nowrap border border-border px-2 py-1 text-left font-semibold">
              {withTimes(children)}
            </th>
          ),
          td: ({ children }) => <td className="border border-border px-2 py-1">{withTimes(children)}</td>,
        }}
      >
        {children}
      </ReactMarkdown>
    );
  }
  return { default: RenderedMarkdown };
});

/** Renders assistant Markdown into the dark theme — tight spacing for chat.
 *  `appLinks` opens a same-app path in the console. The renderer needs a
 *  router above it then. */
export function Markdown({ children, appLinks = false }: { children: string; appLinks?: boolean }) {
  return (
    // Fallback = the raw text: a bubble shows plaintext for the instant before
    // the react-markdown chunk loads, never a blank or a spinner.
    <Suspense fallback={<span className="whitespace-pre-wrap">{children}</span>}>
      <LazyMarkdown appLinks={appLinks}>{children}</LazyMarkdown>
    </Suspense>
  );
}
