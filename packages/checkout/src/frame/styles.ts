/**
 * The styles of the checkout frame. The frame adopts them as a constructed stylesheet, so its
 * document needs no inline style and no style file.
 */
export const FRAME_CSS = `
:root {
  --co-accent: #1f2937;
  --co-on-accent: #ffffff;
  --co-radius: 10px;
  --co-button-height: 48px;
  --co-font: system-ui, -apple-system, "Segoe UI", "Hiragino Sans", "Noto Sans JP", sans-serif;
  --co-text: #111827;
  --co-muted: #6b7280;
  --co-line: #d1d5db;
  --co-surface: #ffffff;
  --co-soft: #f3f4f6;
  --co-danger: #b91c1c;
  color-scheme: light;
}
* { box-sizing: border-box; }
html, body { margin: 0; background: transparent; }
body { font: 16px/1.5 var(--co-font); color: var(--co-text); -webkit-text-size-adjust: 100%; }
.co {
  background: var(--co-surface); padding: 20px; display: grid; gap: 16px;
  font-family: var(--co-font);
}
.co[data-presentation="modal"] { border-radius: 16px; }
.co-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.co-title { margin: 0; font-size: 20px; line-height: 1.3; font-weight: 650; }
.co-close {
  width: 40px; height: 40px; border: 0; border-radius: 50%; background: transparent;
  color: var(--co-muted); font-size: 22px; line-height: 1; cursor: pointer;
}
.co-close:hover { background: var(--co-soft); color: var(--co-text); }
.co-summary { border: 1px solid var(--co-line); border-radius: var(--co-radius); padding: 0 14px; }
.co-summary > summary {
  display: flex; justify-content: space-between; gap: 12px; padding: 12px 0;
  cursor: pointer; font-weight: 600; list-style: none;
}
.co-summary > summary::-webkit-details-marker { display: none; }
.co-lines { margin: 0; padding: 0 0 12px; list-style: none; display: grid; gap: 6px; }
.co-lines li { display: flex; justify-content: space-between; gap: 12px; color: var(--co-muted); }
.co-amount { font-variant-numeric: tabular-nums; white-space: nowrap; }
.co-form, .co-form > form { display: grid; gap: 16px; margin: 0; }
.co-form > form:empty { display: none; }
.co-methods { border: 0; margin: 0; padding: 0; min-width: 0; display: grid; gap: 8px; }
.co-methods > legend { padding: 0 0 8px; font-weight: 600; }
.co-method {
  border: 1px solid var(--co-line); border-radius: var(--co-radius); background: var(--co-surface);
}
.co-method:has(input:checked) { border-color: var(--co-accent); box-shadow: 0 0 0 1px var(--co-accent); }
.co-method > label {
  display: flex; align-items: center; gap: 10px; min-height: 48px; padding: 0 14px; cursor: pointer;
}
.co-method input { width: 18px; height: 18px; margin: 0; accent-color: var(--co-accent); }
.co[data-layout="tabs"] .co-methods { grid-template-columns: repeat(auto-fit, minmax(96px, 1fr)); }
.co[data-layout="tabs"] .co-method > label { justify-content: center; text-align: center; padding: 4px 8px; }
.co[data-layout="tabs"] .co-method input { position: absolute; opacity: 0; pointer-events: none; }
.co[data-layout="tabs"] .co-method:has(input:focus-visible) { outline: 2px solid var(--co-accent); outline-offset: 2px; }
.co-panel { display: grid; gap: 12px; }
.co[data-layout="accordion"] .co-method > .co-panel { padding: 0 14px 14px; }
.co-field { display: grid; gap: 6px; }
.co-field > span { font-size: 14px; font-weight: 600; }
.co-field > input, .co-field > select {
  height: 44px; padding: 0 12px; border: 1px solid var(--co-line); border-radius: var(--co-radius);
  font: inherit; color: inherit; background: var(--co-surface); width: 100%;
}
.co-field > input:focus-visible, .co-pay:focus-visible, .co-close:focus-visible, .co-link:focus-visible {
  outline: 2px solid var(--co-accent); outline-offset: 2px;
}
.co-field > [aria-invalid="true"] { border-color: var(--co-danger); }
.co-field-error { margin: 0; color: var(--co-danger); font-size: 14px; }
.co-field-error:empty { display: none; }
.co-provider { min-height: 44px; }
.co-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
.co-screen h2:focus { outline: none; }
.co-pay {
  height: var(--co-button-height); width: 100%; border: 0; border-radius: var(--co-radius);
  background: var(--co-accent); color: var(--co-on-accent); font: inherit; font-weight: 650; cursor: pointer;
}
.co-pay:disabled { opacity: 0.45; cursor: default; }
.co-error { margin: 0; color: var(--co-danger); font-size: 14px; }
.co-error:empty { display: none; }
/* The live region stays in the page when it is empty, so a new text is announced. */
.co-status:empty { position: absolute; }
.co-status { margin: 0; color: var(--co-muted); font-size: 14px; }
.co-screen { display: grid; gap: 12px; justify-items: center; text-align: center; padding: 20px 0 4px; }
.co-screen h2 { margin: 0; font-size: 20px; line-height: 1.3; }
.co-screen p { margin: 0; color: var(--co-muted); }
.co-mark {
  width: 56px; height: 56px; border-radius: 50%; display: grid; place-items: center;
  background: var(--co-accent); color: var(--co-on-accent); font-size: 28px; line-height: 1;
}
.co-spinner {
  width: 32px; height: 32px; border-radius: 50%;
  border: 3px solid var(--co-soft); border-top-color: var(--co-accent);
  animation: co-spin 0.8s linear infinite;
}
a.co-pay { display: grid; place-items: center; text-decoration: none; }
.co-link {
  border: 0; background: transparent; color: var(--co-text); font: inherit;
  text-decoration: underline; cursor: pointer; padding: 8px;
}
.co-facts {
  margin: 0; width: 100%; text-align: left; border: 1px solid var(--co-line);
  border-radius: var(--co-radius); padding: 4px 14px;
}
.co-facts > div { display: flex; justify-content: space-between; gap: 12px; padding: 8px 0; }
.co-facts > div + div { border-top: 1px solid var(--co-soft); }
.co-facts dt { color: var(--co-muted); }
.co-facts dd { margin: 0; font-weight: 650; font-variant-numeric: tabular-nums; text-align: right; }
.co-account { display: flex; align-items: center; justify-content: space-between; gap: 8px; color: var(--co-muted); font-size: 14px; }
.co-saved { display: grid; gap: 8px; }
.co-saved > .co-pay { background: var(--co-surface); color: var(--co-text); border: 1px solid var(--co-line); }
.co-check { display: flex; align-items: center; gap: 8px; font-size: 14px; }
.co-back {
  width: 40px; height: 40px; border: 0; border-radius: 50%; background: transparent;
  color: var(--co-text); font-size: 20px; line-height: 1; cursor: pointer;
}
.co-back:hover { background: var(--co-soft); }
.co-back:focus-visible { outline: 2px solid var(--co-accent); outline-offset: 2px; }
.co-orders-head { display: flex; align-items: center; gap: 4px; margin-left: -8px; }
.co-orders-head h2 { margin: 0; font-size: 18px; line-height: 1.3; }
.co-orders-head h2:focus { outline: none; }
.co-note { margin: 0; color: var(--co-muted); font-size: 14px; }
.co-orders {
  margin: 0; padding: 0 14px; list-style: none; border: 1px solid var(--co-line);
  border-radius: var(--co-radius);
}
.co-order { display: flex; justify-content: space-between; gap: 12px; padding: 10px 0; }
.co-order + .co-order { border-top: 1px solid var(--co-soft); }
.co-order-main { display: grid; gap: 2px; justify-items: start; min-width: 0; }
.co-order-name { font-weight: 600; overflow-wrap: anywhere; }
.co-order-side { text-align: right; display: grid; justify-items: end; align-content: start; gap: 4px; }
.co-order small { color: var(--co-muted); font-size: 14px; }
.co-state { font-size: 13px; padding: 1px 8px; border-radius: 999px; background: var(--co-soft); }
.co-state[data-state="paid"] { background: #dcfce7; color: #14532d; }
.co-state[data-state="waiting"] { background: #fef3c7; color: #78350f; }
.co-order .co-link { padding: 4px 0; font-size: 14px; }
.co-check input { width: 18px; height: 18px; margin: 0; accent-color: var(--co-accent); }
@keyframes co-spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .co-spinner { animation-duration: 2.4s; } }
`;
