/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // surfaces & text (dark, cool-neutral)
        bg: 'rgb(var(--bg) / <alpha-value>)',
        'surface-1': 'rgb(var(--surface-1) / <alpha-value>)',
        'surface-2': 'rgb(var(--surface-2) / <alpha-value>)',
        'surface-3': 'rgb(var(--surface-3) / <alpha-value>)',
        'surface-hover': 'rgb(var(--surface-hover) / <alpha-value>)',
        'surface-card': 'rgb(var(--surface-card) / <alpha-value>)',
        border: 'rgb(var(--border) / <alpha-value>)',
        'border-2': 'rgb(var(--border-2) / <alpha-value>)',
        'border-strong': 'rgb(var(--border-strong) / <alpha-value>)',
        'border-faint': 'rgb(var(--border-faint) / <alpha-value>)',
        'border-input': 'rgb(var(--border-input) / <alpha-value>)',
        text: 'rgb(var(--text) / <alpha-value>)',
        'text-2': 'rgb(var(--text-2) / <alpha-value>)',
        dim: 'rgb(var(--dim) / <alpha-value>)',
        faint: 'rgb(var(--faint) / <alpha-value>)',
        ghost: 'rgb(var(--ghost) / <alpha-value>)',
        // accent & status
        accent: 'rgb(var(--accent) / <alpha-value>)',
        'accent-deep': 'rgb(var(--accent-deep) / <alpha-value>)',
        // The states of a control, mixed from the tokens above (review
        // 2026-12-06, round 4, decide-w14). Hover lifts the fill, a press
        // sinks it. Button.test.tsx measures the contrast of each label.
        'accent-hover': 'color-mix(in srgb, rgb(var(--accent-deep)) 80%, rgb(var(--accent)))',
        'accent-press': 'color-mix(in srgb, rgb(var(--accent-deep)) 80%, rgb(var(--bg)))',
        'control-hover': 'color-mix(in srgb, rgb(var(--surface-3)) 94%, rgb(var(--text)))',
        focus: 'rgb(var(--focus) / <alpha-value>)',
        success: 'rgb(var(--success) / <alpha-value>)',
        'success-btn': 'rgb(var(--success-btn) / <alpha-value>)',
        'success-btn-border': 'rgb(var(--success-btn-border) / <alpha-value>)',
        warn: 'rgb(var(--warn) / <alpha-value>)',
        danger: 'rgb(var(--danger) / <alpha-value>)',
        // verdict
        'verdict-tp': 'rgb(var(--verdict-tp) / <alpha-value>)',
        'verdict-fp': 'rgb(var(--verdict-fp) / <alpha-value>)',
        'verdict-nmi': 'rgb(var(--verdict-nmi) / <alpha-value>)',
        'verdict-untriaged': 'rgb(var(--verdict-untriaged) / <alpha-value>)',
        // severity — ONE canonical ramp (green is never a severity)
        'sev-critical': 'rgb(var(--sev-critical) / <alpha-value>)',
        'sev-high': 'rgb(var(--sev-high) / <alpha-value>)',
        'sev-medium': 'rgb(var(--sev-medium) / <alpha-value>)',
        'sev-low': 'rgb(var(--sev-low) / <alpha-value>)',
        'sev-info': 'rgb(var(--sev-info) / <alpha-value>)',
        // detection kind
        'kind-suricata': 'rgb(var(--kind-suricata) / <alpha-value>)',
        'kind-sigma': 'rgb(var(--kind-sigma) / <alpha-value>)',
        'kind-notice': 'rgb(var(--kind-notice) / <alpha-value>)',
        // misc mono accents / graph nodes
        'mono-amber': 'rgb(var(--mono-amber) / <alpha-value>)',
        'mono-green': 'rgb(var(--mono-green) / <alpha-value>)',
        'node-host': 'rgb(var(--node-host) / <alpha-value>)',
        'node-c2': 'rgb(var(--node-c2) / <alpha-value>)',
        'node-dc': 'rgb(var(--node-dc) / <alpha-value>)',
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', 'system-ui', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'monospace'],
      },
      fontSize: {
        // The six type roles of the design system (spec "calm instrument",
        // 2026-12-05). A role sets the size and the line height only. The
        // weight is a separate class: 400 body, 500 row headline and button,
        // 600 page title and section title. Never below 11 px.
        micro: ['11px', { lineHeight: '16px' }], // caps label, count badge, key cap
        meta: ['12px', { lineHeight: '18px' }], // meta line, chip, small button, data cell
        body: ['13px', { lineHeight: '20px' }], // default text, row headline, button, input
        lead: ['15px', { lineHeight: '24px' }], // the answer sentence of a brief, section title
        title: ['20px', { lineHeight: '28px', letterSpacing: '-0.015em' }], // the one h1 of a page
        numeral: ['28px', { lineHeight: '32px' }], // a large count, mono with tabular-nums
      },
      letterSpacing: {
        // The one letter spacing of a caps label (.label-caps in index.css).
        caps: '0.06em',
      },
      borderRadius: {
        // The three radius values: chip 4, control 8, panel 12. `rounded-full`
        // is for a dot, an avatar, a toggle and a spinner only.
        chip: '4px',
        control: '8px',
        panel: '12px',
      },
      transitionDuration: {
        // Motion: 120 ms for hover and focus colour, 160 ms for a popover and
        // a dialog, 240 ms for a drawer and the Ask panel.
        120: '120ms',
        160: '160ms',
        240: '240ms',
      },
      boxShadow: {
        drawer: '-30px 0 80px rgba(0,0,0,.5)',
        dropdown: '0 20px 54px rgba(0,0,0,.6)',
        palette: '0 30px 80px rgba(0,0,0,.6)',
        'login-card': '0 24px 60px rgba(0,0,0,.5)',
        'logo-glow': 'inset 0 0 0 1px rgba(255,255,255,.14), 0 0 0 1px rgba(75,139,245,.4), 0 8px 24px rgba(75,139,245,.28)',
      },
      transitionTimingFunction: {
        drawer: 'cubic-bezier(.2,.8,.2,1)',
      },
      keyframes: {
        spin: { to: { transform: 'rotate(360deg)' } },
        pulseDot: { '0%,100%': { opacity: '1' }, '50%': { opacity: '.25' } },
        pulseRing: { '0%,100%': { opacity: '.45' }, '50%': { opacity: '.12' } },
        // The dim bar of a skeleton (components/States.tsx). Only the
        // opacity moves, so the bar keeps its place.
        skeleton: { '0%,100%': { opacity: '1' }, '50%': { opacity: '.5' } },
        blink: { '0%,100%': { opacity: '.15' }, '50%': { opacity: '1' } },
        slideIn: { from: { transform: 'translateX(24px)', opacity: '0' }, to: { transform: 'translateX(0)', opacity: '1' } },
        // The individual `translate` property, never `transform`. The fill
        // mode `both` keeps the last frame, and a `transform` frame replaced
        // the `-translate-x-1/2 -translate-y-1/2` that centres a dialog: the
        // shortcut help sat half off the screen (dogfood 2026-10-19, R1-D13).
        // `translate` composes with `transform`, so the centring holds.
        fadeUp: { from: { translate: '0 8px', opacity: '0' }, to: { translate: '0 0', opacity: '1' } },
        // translateX is relative to the BAR's own width (~35-40%), so the end
        // value must overshoot 100% for the bar to sweep fully across + exit.
        scanline: { '0%': { transform: 'translateX(-120%)' }, '100%': { transform: 'translateX(340%)' } },
        barGrow: { from: { transform: 'scaleX(0)' }, to: { transform: 'scaleX(1)' } },
        dash: { to: { strokeDashoffset: '-24' } },
      },
      animation: {
        spin: 'spin .8s linear infinite',
        pulseDot: 'pulseDot 2s infinite',
        'pulseDot-slow': 'pulseDot 2.4s infinite',
        pulseRing: 'pulseRing 2s infinite',
        skeleton: 'skeleton 1.6s ease-in-out infinite',
        blink: 'blink 1s infinite',
        slideIn: 'slideIn .26s cubic-bezier(.2,.8,.2,1) both',
        fadeUp: 'fadeUp .16s ease both',
        'fadeUp-slow': 'fadeUp .2s ease both',
        scanline: 'scanline 1.3s linear infinite',
        'scanline-slow': 'scanline 1.4s linear infinite',
        barGrow: 'barGrow .5s ease both',
        dash: 'dash .6s linear infinite',
      },
      maxWidth: {
        permalink: '860px',
        workstation: '1380px',
      },
    },
  },
  plugins: [],
}
