import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

/**
 * A short label with a longer explanation behind it.
 *
 * The browser's own `title` tooltip is not dependable for text people must read: it appears
 * only after the pointer rests still for about a second, it does not come back until the
 * pointer leaves and returns, and it never shows on a touch screen or for keyboard users.
 * This shows the explanation at once on hover or keyboard focus. A click or tap keeps it open
 * so the text can be read and copied; Escape or a click elsewhere closes it.
 *
 * A small circled "i" after the label tells people there is more to read and gives them
 * something to click or tap. Pass `mark={false}` to leave it out.
 */
export const HoverNote: React.FC<{
  note: string;
  children: React.ReactNode;
  style?: React.CSSProperties;
  /** Render the trigger as a block (own line) instead of inline. */
  block?: boolean;
  /** Show the circled "i" after the label. Default true. */
  mark?: boolean;
}> = ({ note, children, style, block, mark = true }) => {
  const id = useId();
  const trigger = useRef<HTMLSpanElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const closeTimer = useRef<number | undefined>(undefined);
  const [hover, setHover] = useState(false);
  const [pinned, setPinned] = useState(false);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  const open = hover || pinned;

  const show = useCallback(() => { window.clearTimeout(closeTimer.current); setHover(true); }, []);
  // A short delay lets the pointer cross the gap from the label into the explanation.
  const hide = useCallback(() => {
    window.clearTimeout(closeTimer.current);
    closeTimer.current = window.setTimeout(() => setHover(false), 120);
  }, []);
  useEffect(() => () => window.clearTimeout(closeTimer.current), []);

  // Place the panel under the label, inside the window; above it when there is no room below.
  useLayoutEffect(() => {
    if (!open) { setPos(null); return; }
    const place = () => {
      const t = trigger.current?.getBoundingClientRect();
      const p = panel.current?.getBoundingClientRect();
      if (!t || !p) return;
      const margin = 8;
      const left = Math.max(margin, Math.min(t.left, window.innerWidth - p.width - margin));
      const below = t.bottom + 6;
      const top = below + p.height + margin <= window.innerHeight ? below : Math.max(margin, t.top - p.height - 6);
      setPos({ left, top });
    };
    place();
    window.addEventListener('scroll', place, true);
    window.addEventListener('resize', place);
    return () => { window.removeEventListener('scroll', place, true); window.removeEventListener('resize', place); };
  }, [open, note]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setPinned(false); setHover(false); } };
    const onDown = (e: MouseEvent) => {
      const n = e.target as Node;
      if (trigger.current?.contains(n) || panel.current?.contains(n)) return;
      setPinned(false); setHover(false);
    };
    document.addEventListener('keydown', onKey);
    document.addEventListener('mousedown', onDown);
    return () => { document.removeEventListener('keydown', onKey); document.removeEventListener('mousedown', onDown); };
  }, [open]);

  return (
    <>
      <span
        ref={trigger}
        role="button"
        tabIndex={0}
        aria-describedby={open ? id : undefined}
        aria-expanded={open}
        onMouseEnter={show}
        onMouseLeave={hide}
        onFocus={show}
        onBlur={hide}
        onClick={e => { e.stopPropagation(); setPinned(p => !p); }}
        onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setPinned(p => !p); } }}
        style={{ display: block ? 'block' : 'inline-block', cursor: 'pointer', ...style }}
      >
        {children}
        {mark && (
          <span
            aria-hidden="true"
            style={{
              display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
              width: '1.15em', height: '1.15em', marginLeft: '0.4em', verticalAlign: '-0.12em',
              borderRadius: '50%', border: '1px solid currentColor', boxSizing: 'border-box',
              fontFamily: 'Georgia, "Times New Roman", serif', fontStyle: 'italic', fontWeight: 700,
              fontSize: '0.85em', lineHeight: 1, textTransform: 'none',
              background: open ? 'currentColor' : 'transparent',
            }}
          >
            <span style={{ color: open ? '#ffffff' : 'inherit' }}>i</span>
          </span>
        )}
      </span>
      {open && createPortal(
        <div
          ref={panel}
          id={id}
          role="tooltip"
          onMouseEnter={show}
          onMouseLeave={hide}
          onClick={e => e.stopPropagation()}
          style={{
            position: 'fixed', zIndex: 10000,
            left: pos?.left ?? 0, top: pos?.top ?? 0, visibility: pos ? 'visible' : 'hidden',
            maxWidth: 'min(34rem, calc(100vw - 16px))',
            padding: '0.6rem 0.75rem', borderRadius: '6px',
            background: '#0f172a', color: '#e2e8f0', border: '1px solid rgba(148, 163, 184, 0.35)',
            boxShadow: '0 8px 24px rgba(0, 0, 0, 0.45)',
            fontSize: '0.78rem', fontWeight: 400, lineHeight: 1.5,
            whiteSpace: 'normal', textAlign: 'left', textTransform: 'none', letterSpacing: 'normal',
          }}
        >
          {note}
        </div>,
        document.body,
      )}
    </>
  );
};
