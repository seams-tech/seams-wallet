import { expect, test } from '@playwright/test';
import { textOn } from '../../packages/checkout/src/frame/view';
import {
  parseFrameMessage,
  parseOpenMessage,
  parsePageCommand,
} from '../../packages/checkout/src/shared/protocol';

const OPEN = {
  type: 'open',
  publishableKey: 'pk_1',
  environmentId: null,
  clientToken: 'token',
  stage: 'stage-1',
  presentation: 'inline',
  layout: 'list',
  methods: null,
  theme: {},
  locale: 'ja',
  loginToken: null,
  signIn: false,
};

test('the frame accepts only a complete open message', () => {
  expect(parseOpenMessage(OPEN)).toEqual(OPEN);
  const wrong = [
    { layout: 'grid' },
    { locale: 'ja-JP' },
    { presentation: 'popup' },
    { methods: ['jpyc'] },
    { clientToken: '' },
    { loginToken: 'x'.repeat(8193) },
    { extra: true },
  ];
  for (const change of wrong) {
    expect(parseOpenMessage({ ...OPEN, ...change }), JSON.stringify(change)).toBeNull();
  }
});

test('a next step that a page can draw has https links only', () => {
  const step = (change: object) =>
    parseFrameMessage({
      type: 'next_step',
      method: 'paypay',
      step: { kind: 'redirect', ...change },
    });
  expect(step({ url: 'https://provider.example.test/x' })).not.toBeNull();
  expect(step({ url: 'javascript:alert(1)' })).toBeNull();
  expect(step({ url: 'http://provider.example.test/x' })).toBeNull();
  expect(step({ url: 5 })).toBeNull();
  const voucher = (instructionsUrl: unknown) =>
    parseFrameMessage({
      type: 'next_step',
      method: 'konbini',
      step: { kind: 'voucher', deadlineMs: 1, instructionsUrl, codes: [] },
    });
  expect(voucher(null)).not.toBeNull();
  expect(voucher('data:text/html,x')).toBeNull();
});

test('the saved cards of the frame and the one-tap command take only their own form', () => {
  const card = {
    id: 'pm_1',
    rail: 'stripe',
    brand: 'Visa',
    last4: '4242',
    expMonth: 4,
    expYear: 2030,
  };
  const methods = (savedCards: unknown) =>
    parseFrameMessage({ type: 'methods', order: {}, methods: [], savedCards });
  expect(methods([card])).toMatchObject({ savedCards: [card] });
  expect(methods([])).not.toBeNull();
  for (const wrong of [null, {}, [{ ...card, last4: '42a2' }], [{ ...card, id: '' }], ['pm_1']]) {
    expect(methods(wrong), JSON.stringify(wrong)).toBeNull();
  }
  expect(parseFrameMessage({ type: 'methods', order: {}, methods: [] })).toBeNull();
  expect(parsePageCommand({ type: 'pay_saved', savedCard: 'pm_1' })).toEqual({
    type: 'pay_saved',
    savedCard: 'pm_1',
  });
  for (const savedCard of ['', 5, null, 'x'.repeat(600)]) {
    expect(parsePageCommand({ type: 'pay_saved', savedCard }), String(savedCard)).toBeNull();
  }
  expect(parsePageCommand({ type: 'pay_saved', savedCard: 'pm_1', extra: 1 })).toBeNull();
});

test('the text on the accent colour has the larger contrast', () => {
  expect(textOn('#ffee00')).toBe('#000000');
  expect(textOn('#fff')).toBe('#000000');
  expect(textOn('#1f2937')).toBe('#ffffff');
  expect(textOn('#2b7a52')).toBe('#ffffff');
  expect(textOn('#000')).toBe('#ffffff');
});
