import type { CheckoutLocale } from '../shared/api';
import type { CheckoutMethod, CustomerField, KonbiniStore } from '../shared/methods';

/** Each text of the checkout frame. The provider's fields get the same locale. */
type Texts = {
  readonly title: string;
  readonly close: string;
  readonly orderSummary: string;
  readonly shipping: string;
  readonly total: string;
  readonly methodsLabel: string;
  readonly methods: Readonly<Record<CheckoutMethod, string>>;
  readonly fields: Readonly<Record<CustomerField, string>>;
  readonly continue: string;
  readonly pay: (amount: string) => string;
  readonly loading: string;
  readonly preparing: string;
  readonly confirming: string;
  readonly paidTitle: string;
  readonly paidBody: string;
  readonly pendingTitle: string;
  readonly pendingBody: string;
  readonly done: string;
  readonly closedTitle: Readonly<Record<'expired' | 'cancelled' | 'unavailable', string>>;
  readonly noMethods: string;
  readonly errorGeneric: string;
  readonly errorDeclined: string;
  /** The customer gave no value, or a value of another form, for a field. */
  readonly errorField: (field: string) => string;
  /** The provider did not accept the details. */
  readonly errorDetails: string;
  /** Another payment of the order is at the provider, and it cannot be cancelled any more. */
  readonly errorLastStep: string;
  readonly offlineTitle: string;
  readonly offlineBody: string;
  readonly editDetails: string;
  readonly retry: string;
  readonly walletUnavailable: (method: string) => string;
  readonly stores: Readonly<Record<KonbiniStore, string>>;
  readonly voucherTitle: string;
  readonly payEasyTitle: string;
  readonly bankTitle: string;
  readonly payBy: (deadline: string) => string;
  readonly paymentCode: string;
  readonly confirmationCode: string;
  readonly instructions: string;
  readonly bank: Readonly<
    Record<'bankName' | 'branchName' | 'accountType' | 'accountNumber' | 'accountHolder', string>
  >;
  readonly accountTypes: Readonly<Record<string, string>>;
  readonly redirectTitle: (method: string) => string;
  readonly redirectBody: string;
  readonly redirectOpen: (method: string) => string;
  readonly otherMethod: string;
  readonly returned: string;
  readonly signInOffer: string;
  readonly signedInAs: (email: string) => string;
  readonly signedIn: string;
  readonly payWithSaved: (brand: string, last4: string) => string;
  readonly saveCard: string;
  readonly savedCards: string;
  readonly yourOrders: string;
  readonly ordersLoading: string;
  readonly noOrders: string;
  readonly olderOrders: string;
  readonly ordersFailed: string;
  readonly showVoucher: string;
  readonly showBankDetails: string;
  readonly showPaymentNumbers: string;
  readonly backToPayment: string;
  readonly backToOrders: string;
  readonly orderStates: {
    readonly paid: string;
    readonly refunded: string;
    readonly waiting: string;
    readonly partlyRefunded: (amount: string) => string;
  };
};

const en: Texts = {
  title: 'Checkout',
  close: 'Close',
  orderSummary: 'Order summary',
  shipping: 'Shipping',
  total: 'Total',
  methodsLabel: 'Payment method',
  methods: {
    card: 'Card',
    apple_pay: 'Apple Pay',
    google_pay: 'Google Pay',
    konbini: 'Convenience store',
    bank_transfer: 'Bank transfer',
    pay_easy: 'Pay-easy',
    paypay: 'PayPay',
    rakuten_pay: 'Rakuten Pay',
    merpay: 'Merpay',
    au_pay: 'au PAY',
    d_barai: 'd Payment',
    paidy: 'Paidy',
  },
  fields: {
    email: 'Email address',
    full_name: 'Full name',
    family_name: 'Family name',
    given_name: 'Given name',
    family_name_kana: 'Family name (katakana)',
    given_name_kana: 'Given name (katakana)',
    phone: 'Phone number',
    konbini_store: 'Store',
  },
  continue: 'Continue',
  pay: (amount) => `Pay ${amount}`,
  loading: 'Loading the order',
  preparing: 'Preparing the payment',
  confirming: 'Confirming your payment',
  paidTitle: 'Payment complete',
  paidBody: 'Thank you for your order.',
  pendingTitle: 'We are confirming your payment',
  pendingBody: 'This can take a few minutes. You can close this window.',
  done: 'Done',
  closedTitle: {
    expired: 'This order expired',
    cancelled: 'This order was cancelled',
    unavailable: 'This order cannot be paid here',
  },
  noMethods: 'No payment method is available for this order.',
  errorGeneric: 'The payment did not start. Try again.',
  errorDeclined: 'The payment was declined. Check the details or use another method.',
  errorField: (field) => `Enter a valid value: ${field}`,
  errorDetails: 'The payment provider did not accept the details. Check them and try again.',
  errorLastStep: 'Another payment of this order is in its last step. Wait a moment.',
  offlineTitle: 'The checkout has no connection',
  offlineBody: 'Check your internet connection, and try again.',
  editDetails: 'Change your details',
  retry: 'Try again',
  walletUnavailable: (method) =>
    `${method} is not available in this browser. Use another payment method.`,
  stores: {
    seven_eleven: '7-Eleven',
    lawson: 'Lawson',
    family_mart: 'FamilyMart',
    ministop: 'Ministop',
    daily_yamazaki: 'Daily Yamazaki',
    seicomart: 'Seicomart',
  },
  voucherTitle: 'Pay at the store',
  payEasyTitle: 'Pay with Pay-easy at your bank',
  bankTitle: 'Send the bank transfer',
  payBy: (deadline) => `Pay by ${deadline}`,
  paymentCode: 'Payment code',
  confirmationCode: 'Confirmation number',
  instructions: 'Open the payment instructions',
  bank: {
    bankName: 'Bank',
    branchName: 'Branch',
    accountType: 'Account type',
    accountNumber: 'Account number',
    accountHolder: 'Account holder',
  },
  accountTypes: {
    futsu: 'Ordinary',
    normal: 'Ordinary',
    toza: 'Current',
    checking: 'Current',
    savings: 'Savings',
  },
  redirectTitle: (method) => `Approve the payment with ${method}`,
  redirectBody: 'The page opens in a new tab. Come back here after you approve the payment.',
  redirectOpen: (method) => `Open ${method}`,
  otherMethod: 'Use another payment method',
  returned: 'You can close this window and go back to the shop.',
  signInOffer: 'Sign in for saved cards and order history',
  signedInAs: (email) => `Signed in as ${email}`,
  signedIn: 'Signed in',
  payWithSaved: (brand, last4) => `Pay with ${brand} ending ${last4}`,
  saveCard: 'Save this card for next time',
  savedCards: 'Saved cards',
  yourOrders: 'Your orders',
  ordersLoading: 'Loading your orders',
  noOrders: 'No orders yet. The orders that you pay while you are signed in show here.',
  olderOrders: 'Show older orders',
  ordersFailed: 'Your orders did not load. Try again.',
  showVoucher: 'Show the voucher',
  showBankDetails: 'Show the bank details',
  showPaymentNumbers: 'Show the payment numbers',
  backToPayment: 'Back to the payment',
  backToOrders: 'Back to your orders',
  orderStates: {
    paid: 'Paid',
    refunded: 'Refunded',
    waiting: 'Waiting for payment',
    partlyRefunded: (amount) => `Refunded ${amount}`,
  },
};

const ja: Texts = {
  title: 'お支払い',
  close: '閉じる',
  orderSummary: 'ご注文内容',
  shipping: '送料',
  total: '合計',
  methodsLabel: 'お支払い方法',
  methods: {
    card: 'クレジットカード',
    apple_pay: 'Apple Pay',
    google_pay: 'Google Pay',
    konbini: 'コンビニ払い',
    bank_transfer: '銀行振込',
    pay_easy: 'ペイジー',
    paypay: 'PayPay',
    rakuten_pay: '楽天ペイ',
    merpay: 'メルペイ',
    au_pay: 'au PAY',
    d_barai: 'd払い',
    paidy: 'ペイディ',
  },
  fields: {
    email: 'メールアドレス',
    full_name: 'お名前',
    family_name: '姓',
    given_name: '名',
    family_name_kana: '姓（カタカナ）',
    given_name_kana: '名（カタカナ）',
    phone: '電話番号',
    konbini_store: 'コンビニ',
  },
  continue: '次へ',
  pay: (amount) => `${amount}を支払う`,
  loading: 'ご注文を読み込んでいます',
  preparing: 'お支払いを準備しています',
  confirming: 'お支払いを確認しています',
  paidTitle: 'お支払いが完了しました',
  paidBody: 'ご注文ありがとうございます。',
  pendingTitle: 'お支払いを確認しています',
  pendingBody: '数分かかる場合があります。この画面は閉じても問題ありません。',
  done: '完了',
  closedTitle: {
    expired: 'このご注文は期限切れです',
    cancelled: 'このご注文はキャンセルされました',
    unavailable: 'このご注文はここではお支払いできません',
  },
  noMethods: 'このご注文で利用できるお支払い方法がありません。',
  errorGeneric: 'お支払いを開始できませんでした。もう一度お試しください。',
  errorDeclined:
    'お支払いが承認されませんでした。内容をご確認いただくか、別の方法をお試しください。',
  errorField: (field) => `${field}を正しく入力してください`,
  errorDetails: '入力内容が受け付けられませんでした。ご確認のうえ、もう一度お試しください。',
  errorLastStep: 'このご注文の別のお支払いが処理中です。しばらくお待ちください。',
  offlineTitle: '接続できませんでした',
  offlineBody: 'インターネット接続をご確認のうえ、もう一度お試しください。',
  editDetails: '入力内容を変更する',
  retry: 'もう一度試す',
  walletUnavailable: (method) =>
    `このブラウザでは${method}をご利用いただけません。別のお支払い方法をお選びください。`,
  stores: {
    seven_eleven: 'セブン-イレブン',
    lawson: 'ローソン',
    family_mart: 'ファミリーマート',
    ministop: 'ミニストップ',
    daily_yamazaki: 'デイリーヤマザキ',
    seicomart: 'セイコーマート',
  },
  voucherTitle: 'コンビニでお支払いください',
  payEasyTitle: 'ペイジーでお支払いください',
  bankTitle: '銀行振込でお支払いください',
  payBy: (deadline) => `お支払い期限：${deadline}`,
  paymentCode: 'お支払い番号',
  confirmationCode: '確認番号',
  instructions: 'お支払い方法の詳細を開く',
  bank: {
    bankName: '銀行名',
    branchName: '支店名',
    accountType: '口座種別',
    accountNumber: '口座番号',
    accountHolder: '口座名義',
  },
  accountTypes: {
    futsu: '普通',
    normal: '普通',
    toza: '当座',
    checking: '当座',
    savings: '貯蓄',
  },
  redirectTitle: (method) => `${method}でお支払いを承認してください`,
  redirectBody: '新しいタブで開きます。承認後、この画面に戻ってください。',
  redirectOpen: (method) => `${method}を開く`,
  otherMethod: '別のお支払い方法を選ぶ',
  returned: 'この画面を閉じて、ショップにお戻りください。',
  signInOffer: 'ログインすると、保存したカードと注文履歴を使えます',
  signedInAs: (email) => `${email}でログイン中`,
  signedIn: 'ログイン中',
  payWithSaved: (brand, last4) => `${brand}（末尾${last4}）で支払う`,
  saveCard: '次回のためにこのカードを保存する',
  savedCards: '保存したカード',
  yourOrders: '注文履歴',
  ordersLoading: '注文履歴を読み込んでいます',
  noOrders: 'まだご注文はありません。ログインしてお支払いいただいたご注文がここに表示されます。',
  olderOrders: 'さらに表示',
  ordersFailed: '注文履歴を読み込めませんでした。もう一度お試しください。',
  showVoucher: '払込票を表示',
  showBankDetails: '振込先を表示',
  showPaymentNumbers: 'お支払い番号を表示',
  backToPayment: 'お支払いに戻る',
  backToOrders: '注文履歴に戻る',
  orderStates: {
    paid: 'お支払い済み',
    refunded: '返金済み',
    waiting: 'お支払い待ち',
    partlyRefunded: (amount) => `${amount}を返金済み`,
  },
};

export type FrameTexts = Texts;

export function textsFor(locale: CheckoutLocale): FrameTexts {
  return locale === 'ja' ? ja : en;
}
