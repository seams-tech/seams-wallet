import { secureRandomId } from '@shared/utils/secureRandomId';
import { createFrame as createFrameIn } from './frameTransport';
import {
  STAGE_HOST_VERSION,
  type FrameSpec,
  type Stage,
  type StageHost,
  type StageRequest,
} from './stageHost';
import { StageRules } from './stageStyles';

export type InlineStage = StageHost & {
  /** Removes the stage's frames and rules. */
  dispose(): void;
};

/**
 * A stage host in an element of the app's page, not in a dialog. A stage fills the element's
 * width and takes the height that its owner gives. Nothing covers the page, so a stage has no
 * dismissal. Like the dialog, it sets no style attribute: its rules are in the frame kit's sheet.
 */
export function createInlineStage(element: HTMLElement): InlineStage {
  const rules = new StageRules(element.ownerDocument);
  const frames = new Set<HTMLIFrameElement>();
  let current: { readonly instance: string; readonly layer: HTMLElement } | null = null;

  const selector = (layer: HTMLElement): string =>
    `[data-seams-inline-layer="${layer.dataset.seamsInlineLayer}"]`;

  function setLayer(layer: HTMLElement, declarations: Readonly<Record<string, string>>): void {
    rules.adopt();
    rules.set(selector(layer), {
      display: 'block',
      width: '100%',
      border: '0',
      margin: '0',
      padding: '0',
      background: 'transparent',
      'color-scheme': 'normal',
      ...declarations,
    });
  }

  function hide(layer: HTMLElement): void {
    setLayer(layer, { height: '0', visibility: 'hidden' });
  }

  function mark(layer: HTMLElement): void {
    layer.dataset.seamsInlineLayer = secureRandomId('layer', 9);
    hide(layer);
  }

  return {
    stageHostVersion: STAGE_HOST_VERSION,
    placement: 'page',
    createFrame(spec: FrameSpec): HTMLIFrameElement {
      const frame = createFrameIn(element, spec);
      mark(frame);
      frames.add(frame);
      return frame;
    },
    show(request: StageRequest): Stage {
      const layer =
        request.content.kind === 'frame' ? request.content.frame : request.content.element;
      if (!layer.dataset.seamsInlineLayer) mark(layer);
      if (layer.parentElement !== element) element.append(layer);
      if (current && current.layer !== layer) hide(current.layer);
      const entry = { instance: secureRandomId('stage', 16), layer };
      current = entry;
      layer.setAttribute('aria-label', request.title);
      // An element measures itself. A frame stays hidden until its first size.
      if (request.content.kind === 'element') setLayer(layer, { height: 'auto' });
      const isCurrent = (): boolean => current === entry;
      return {
        instance: entry.instance,
        isCurrent,
        resize(size) {
          if (isCurrent()) setLayer(layer, { height: `${Math.ceil(size.heightCssPx)}px` });
        },
        isUnobstructed() {
          if (!isCurrent() || !layer.isConnected) return false;
          const box = layer.getBoundingClientRect();
          if (box.width === 0 || box.height === 0) return false;
          const hit = element.ownerDocument.elementFromPoint(
            box.left + box.width / 2,
            box.top + box.height / 2,
          );
          return hit === layer || layer.contains(hit);
        },
        close() {
          if (!isCurrent()) return;
          current = null;
          hide(layer);
        },
      };
    },
    dispose() {
      current = null;
      for (const frame of frames) {
        rules.delete(selector(frame));
        frame.remove();
      }
      frames.clear();
    },
  };
}
