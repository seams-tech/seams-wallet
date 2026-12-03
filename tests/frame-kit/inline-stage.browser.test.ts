import { expect, test } from '@playwright/test';
import { FRAME_ORIGIN, openFrameKitApp } from './harness';

// The inline stage: stages in an element of the app page, not in a dialog.

const BLANK_FRAME = '<!doctype html><html><body>Account</body></html>';

test('a frame stage in the page is hidden until its size, follows each size and hides at close', async ({
  page,
}) => {
  await openFrameKitApp(page, { blank: BLANK_FRAME });
  const state = () =>
    page.evaluate(() => {
      const frame = document.querySelector<HTMLIFrameElement>('#slot iframe')!;
      return {
        inSlot: frame.parentElement?.id,
        height: frame.getBoundingClientRect().height,
        width: frame.getBoundingClientRect().width,
        visibility: getComputedStyle(frame).visibility,
        styled: document.querySelectorAll('[style]').length,
        dialogs: document.querySelectorAll('dialog').length,
      };
    });
  await page.evaluate((origin) => {
    const slot = document.createElement('div');
    slot.id = 'slot';
    document.body.append(slot);
    const host = globalThis.frameKit.createInlineStage(slot);
    const frame = host.createFrame({ url: `${origin}/blank`, title: 'Account', permissions: [] });
    const stage = host.show({
      content: { kind: 'frame', frame },
      title: 'Sign in',
      presentation: 'modal',
    });
    Object.assign(globalThis, { inlineHost: host, inlineStage: stage });
  }, FRAME_ORIGIN);
  expect(await state()).toMatchObject({
    inSlot: 'slot',
    height: 0,
    visibility: 'hidden',
    styled: 0,
    dialogs: 0,
  });

  await page.evaluate(() =>
    (globalThis as unknown as { inlineStage: { resize(size: object): void } }).inlineStage.resize({
      widthCssPx: 420,
      heightCssPx: 312.4,
    }),
  );
  const sized = await state();
  expect(sized).toMatchObject({ height: 313, visibility: 'visible', styled: 0 });
  expect(sized.width).toBe(await page.evaluate(() => document.getElementById('slot')!.clientWidth));
  expect(
    await page.evaluate(
      () => (globalThis as unknown as { inlineHost: { placement: string } }).inlineHost.placement,
    ),
  ).toBe('page');

  await page.evaluate(() =>
    (globalThis as unknown as { inlineStage: { close(): void } }).inlineStage.close(),
  );
  expect(await state()).toMatchObject({ height: 0, visibility: 'hidden' });
  await page.evaluate(() =>
    (globalThis as unknown as { inlineHost: { dispose(): void } }).inlineHost.dispose(),
  );
  expect(await page.locator('#slot iframe').count()).toBe(0);
});
