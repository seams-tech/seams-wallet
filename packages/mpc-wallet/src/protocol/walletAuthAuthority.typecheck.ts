import {
  canonicalWalletAuthorityBindingDigestInput,
  emailOtpWalletAuthAuthorityEmailHashHex,
  emailOtpWalletAuthAuthorityProvider,
  emailOtpWalletAuthAuthorityProviderUserId,
  walletAuthAuthorityRef,
  walletAuthorityBindingDigest,
  type AuthFactorIdentity,
  type EmailOtpFactorIdentity,
  type EmailOtpWalletAuthAuthority,
  type PasskeyFactorIdentity,
  type PasskeyWalletAuthAuthority,
  type WalletAuthAuthority,
  type WalletAuthAuthorityRef,
} from './walletAuthAuthority';
import {
  parseEmailOtpProviderUserId,
  parseWalletAuthorityBindingDigest,
  parseWalletAuthMethodId,
  parseWalletId,
  parseWebAuthnCredentialIdB64u,
  parseWebAuthnRpId,
} from './domainIds';

function unwrapDomainId<T>(result: { ok: true; value: T } | { ok: false }): T {
  if (!result.ok) throw new Error('invalid wallet auth authority type fixture domain id');
  return result.value;
}

const rpId = unwrapDomainId(parseWebAuthnRpId('wallet.example.test'));
const credentialIdB64u = unwrapDomainId(parseWebAuthnCredentialIdB64u('credential-id'));
const providerUserId = unwrapDomainId(parseEmailOtpProviderUserId('google:alice'));
const walletId = unwrapDomainId(parseWalletId('alice.testnet'));
const authorityDigest = unwrapDomainId(parseWalletAuthorityBindingDigest('digest'));
const emailHashHex = 'email-hash';

const passkeyAuthority = {
  walletId,
  factor: {
    kind: 'passkey',
    credentialIdB64u,
  },
  verifier: {
    kind: 'webauthn',
    rpId,
  },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('passkey:wallet.example.test:credential-id')),
} satisfies PasskeyWalletAuthAuthority;
void passkeyAuthority;

const passkeyFactor = {
  kind: 'passkey',
  credentialIdB64u,
} satisfies PasskeyFactorIdentity;
void passkeyFactor;

const emailOtpAuthority = {
  walletId,
  factor: {
    kind: 'email_otp',
    provider: 'google',
    providerUserId,
  },
  verifier: {
    kind: 'email_otp_wallet_auth_method',
    emailHashHex,
  },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('email_otp:alice.testnet:email-hash')),
} satisfies EmailOtpWalletAuthAuthority;
void emailOtpAuthority;
void (emailOtpWalletAuthAuthorityProvider(emailOtpAuthority) satisfies 'google' | 'email');
void (emailOtpWalletAuthAuthorityProviderUserId(emailOtpAuthority) satisfies typeof providerUserId);
void (emailOtpWalletAuthAuthorityEmailHashHex(emailOtpAuthority) satisfies string);

const emailOtpFactor = {
  kind: 'email_otp',
  provider: 'google',
  providerUserId,
} satisfies EmailOtpFactorIdentity;
void emailOtpFactor;

void ({
  walletId,
  factor: passkeyFactor,
  verifier: { kind: 'webauthn', rpId },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('passkey:wallet.example.test:credential-id')),
} satisfies WalletAuthAuthority);

void ({
  walletId,
  factor: {
    kind: 'email_otp',
    provider: 'email',
    providerUserId,
  },
  verifier: {
    kind: 'email_otp_wallet_auth_method',
    emailHashHex,
  },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('email_otp:alice.testnet:email-hash')),
} satisfies WalletAuthAuthority);

// @ts-expect-error passkey wallet auth authority cannot use the old flat method kind.
void ({ kind: 'passkey', rpId, credentialIdB64u } satisfies WalletAuthAuthority);

const invalidPasskeyAuthorityWithEmailProvider = {
  walletId,
  factor: passkeyFactor,
  verifier: { kind: 'webauthn', rpId },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('passkey:wallet.example.test:credential-id')),
  providerUserId,
};
// @ts-expect-error passkey wallet auth authority cannot carry Email OTP provider identity.
void (invalidPasskeyAuthorityWithEmailProvider satisfies WalletAuthAuthority);

// @ts-expect-error Email OTP wallet auth authority cannot use the old flat method kind.
void ({ kind: 'email_otp', provider: 'google', providerUserId } satisfies WalletAuthAuthority);

const invalidEmailOtpAuthorityWithoutProviderUser = {
  walletId,
  factor: {
    kind: 'email_otp',
    provider: 'google',
  },
  verifier: {
    kind: 'email_otp_wallet_auth_method',
    emailHashHex,
  },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('email_otp:alice.testnet:email-hash')),
};
// @ts-expect-error Email OTP wallet auth authority requires providerUserId.
void (invalidEmailOtpAuthorityWithoutProviderUser satisfies WalletAuthAuthority);

void ({
  factor: passkeyFactor,
  verifier: { kind: 'webauthn', rpId },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('passkey:wallet.example.test:credential-id')),
  // @ts-expect-error passkey wallet auth authority requires walletId.
} satisfies WalletAuthAuthority);

const invalidPasskeyAuthorityWithoutBinding = {
  walletId,
  factor: passkeyFactor,
  verifier: { kind: 'webauthn', rpId },
};
// @ts-expect-error passkey wallet auth authority requires bindingId.
void (invalidPasskeyAuthorityWithoutBinding satisfies WalletAuthAuthority);

void ({
  kind: 'passkey',
  credentialIdB64u,
} satisfies AuthFactorIdentity);

void ({
  kind: 'email_otp',
  provider: 'email',
  providerUserId,
} satisfies AuthFactorIdentity);

void ({
  kind: 'passkey',
  credentialIdB64u,
  // @ts-expect-error passkey factor identity cannot carry RP verifier context.
  rpId,
} satisfies AuthFactorIdentity);

const invalidEmailOtpFactorWithCredential = {
  kind: 'email_otp',
  provider: 'google',
  providerUserId,
  credentialIdB64u,
};
// @ts-expect-error Email OTP factor identity cannot carry passkey credential identity.
void (invalidEmailOtpFactorWithCredential satisfies AuthFactorIdentity);

void ({
  kind: 'passkey',
  credentialIdB64u,
  // @ts-expect-error factor identity cannot carry wallet-bound verifier fields.
  walletId,
  verifier: { kind: 'webauthn', rpId },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('passkey:wallet.example.test:credential-id')),
} satisfies AuthFactorIdentity);

void ({
  kind: 'email_otp',
  provider: 'google',
  providerUserId,
  // @ts-expect-error factor identity cannot carry wallet-bound verifier fields.
  walletId,
  verifier: {
    kind: 'email_otp_enrollment',
    enrollmentId: unwrapDomainId(parseWalletAuthMethodId('email_otp:alice.testnet:hash')),
  },
  bindingId: unwrapDomainId(parseWalletAuthMethodId('email_otp:alice.testnet:hash')),
} satisfies AuthFactorIdentity);

void ({
  kind: 'wallet_auth_authority_ref',
  walletId,
  authorityDigest,
  walletAuthMethodId: emailOtpAuthority.bindingId,
} satisfies WalletAuthAuthorityRef);

void canonicalWalletAuthorityBindingDigestInput({ authority: emailOtpAuthority });
void walletAuthorityBindingDigest({ authority: emailOtpAuthority });
void walletAuthAuthorityRef({ authority: emailOtpAuthority });

void canonicalWalletAuthorityBindingDigestInput({
  authority: emailOtpAuthority,
  // @ts-expect-error authority digest helpers derive wallet identity from the bound authority.
  walletId,
});

void ({
  kind: 'wallet_auth_authority_ref',
  walletId,
  authorityDigest,
  walletAuthMethodId: emailOtpAuthority.bindingId,
  // @ts-expect-error authority refs carry stable digest and binding identity, not raw authority data.
  authority: emailOtpAuthority,
} satisfies WalletAuthAuthorityRef);

// VoiceID binds a device key to one method. It cannot inherit another factor's verifier.
declare const voiceIdAuthority: import('./walletAuthAuthority').VoiceIdWalletAuthAuthority;
declare const deviceKeyId: import('../../../shared-ts/src/utils/canonicalPrimitives').DigestB64u;
void ({ kind: 'voiceid', deviceKeyId } satisfies AuthFactorIdentity);
// @ts-expect-error VoiceID requires a device key digest.
void ({ kind: 'voiceid' } satisfies AuthFactorIdentity);
// @ts-expect-error A spread must not add a passkey credential to the VoiceID factor.
void ({ ...voiceIdAuthority.factor, credentialIdB64u } satisfies AuthFactorIdentity);
// @ts-expect-error A VoiceID authority cannot carry a WebAuthn verifier.
void ({ ...voiceIdAuthority, verifier: { kind: 'webauthn', rpId } } satisfies WalletAuthAuthority);
// @ts-expect-error A branded device digest cannot come from a raw string.
void ({ kind: 'voiceid', deviceKeyId: 'unparsed' } satisfies AuthFactorIdentity);
