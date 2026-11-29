import { walletMethodChanged, type WalletMethod } from '@/account/walletMethodChanged';
import { readAccountMethod, type AccountMethod } from '@/account/walletAccount';
import { WALLET_AUTH_METHODS } from '@protocol/signerDomain';
import type {
  RegisterWalletInput,
  RegistrationAuthMethodInput,
} from '@protocol/registration/registrationAuthMethodInput';
import { prepareVoiceIdActivation } from '@/core/authMethods/voiceId/prepareActivation';
import {
  readVoiceIdAvailability,
  writeAuthMethodEnabled,
  hasOtherActiveAuthMethod,
  removeVoiceEnrollments,
} from '@/core/authMethods/availability';
import { walletAuthMethodPluginEnabled } from '@/core/authMethods/plugins';
import type { WalletSessionCommands } from '@/SeamsWeb/publicApi/auth';
import type {
  RegistrationCapability,
  RegistrationWebContext,
} from '@/SeamsWeb/signingSurface/types';
import type { RegistrationResult } from '@/core/types/seams';
import type {
  WalletRegistrationCommand,
  WalletRegistrationCommands,
} from '@/SeamsWeb/publicApi/createPublicApi';
import {
  addSigner as addSignerWithUnifiedCeremony,
  registerWallet as registerWalletWithUnifiedCeremony,
} from '@/SeamsWeb/operations/registration/registration';
import { addPasskeyWalletAuthMethod } from '@/SeamsWeb/operations/authMethods/passkey/addPasskey';
import { revokeWalletAuthMethodOperation } from '@/SeamsWeb/operations/authMethods/revokeAuthMethod';
import { addEmailOtpWalletAuthMethod } from '@/SeamsWeb/operations/authMethods/emailOtp/addEmailOtp';
import { readNearProvisioningState } from '@/core/signingEngine/flows/registration/nearProvisioningRegistry';
import { cloneAuthenticatorOptions } from '@/core/types/authenticatorOptions';
import { toWalletId } from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import { loadWalletAuthMethodHostPlugin } from '@/core/authMethods/hostRegistry';
import { findWalletApproval } from '@/core/transactionFeatures/plugins';
import { deleteVoiceTemplate } from '@/core/transactionFeatures/voiceTemplate';
import { parseWebAuthnRpId, type WalletId } from '@protocol/domainIds';
import { readOperationCredential } from './handlers/speakToSignPorts';

export function createWalletHostRegistrationCommands(
  getContext: () => RegistrationWebContext,
  auth: Pick<WalletSessionCommands, 'lock' | 'getSession'>,
  /** The origin of the app page that embeds this wallet. */
  appOrigin: string,
): WalletRegistrationCommands {
  return {
    registerWallet: registerWallet.bind(null, getContext, appOrigin),
    getNearAccountState: getNearAccountState.bind(null, getContext),
    addSigner: addSigner.bind(null, getContext),
    addPasskey: addPasskey.bind(null, getContext),
    activateAuthMethod: activateAuthMethod.bind(null, getContext),
    getAuthMethodAvailability: getAuthMethodAvailability.bind(null, getContext),
    setAuthMethodEnabled: setAuthMethodEnabled.bind(null, getContext, auth),
    removeAuthMethod: removeAuthMethod.bind(null, getContext, auth),
    addEmail: addEmail.bind(null, getContext),
    addAccountMethod: addAccountMethod.bind(null, getContext, appOrigin),
  };
}

/** The wallet and its first method: what the page names, or the account and its method. */
function registrationSubject(
  args: WalletRegistrationCommand,
  account: AccountMethod | null,
  rpId: string,
): { authMethod: RegistrationAuthMethodInput; wallet: RegisterWalletInput } {
  if (args.authMethod.kind !== 'account')
    return { authMethod: args.authMethod, wallet: args.wallet };
  if (!account) throw new Error('The wallet has no account');
  const { walletId, methodId, email } = account;
  const wallet = { kind: 'provided', walletId, accountMethodId: methodId } as const;
  if (account.credentialIdB64u) {
    const parsedRpId = parseWebAuthnRpId(rpId);
    if (!parsedRpId.ok) throw new Error(parsedRpId.error.message);
    return { authMethod: { kind: WALLET_AUTH_METHODS.passkey, rpId: parsedRpId.value }, wallet };
  }
  if (!email) throw new Error('Sign in with a passkey or an email code to create the wallet.');
  const { emailOtp } = WALLET_AUTH_METHODS;
  return {
    authMethod: { kind: emailOtp, proofKind: 'account', email, providerSubject: email },
    wallet,
  };
}

async function registerWallet(
  getContext: () => RegistrationWebContext,
  appOrigin: string,
  args: WalletRegistrationCommand,
): Promise<RegistrationResult> {
  const context = getContext();
  const account =
    args.authMethod.kind === 'account' ? await readContextAccount(context, appOrigin) : null;
  return await registerWalletWithUnifiedCeremony({
    context,
    completion: args.completion,
    ...registrationSubject(args, account, context.signingEngine.getRpId()),
    account,
    signerSelection: args.signerSelection,
    options: args.options || {},
    authenticatorOptions: cloneAuthenticatorOptions(context.configs.webauthn.authenticatorOptions),
  });
}

async function getNearAccountState(
  getContext: () => RegistrationWebContext,
  args: Parameters<RegistrationCapability['getNearAccountState']>[0],
): ReturnType<RegistrationCapability['getNearAccountState']> {
  const walletId = toWalletId(args.walletId);

  const live = readNearProvisioningState(walletId);
  if (live) return live;
  return await getContext().signingEngine.getWalletNearProvisioningState(walletId);
}

async function addSigner(
  getContext: () => RegistrationWebContext,
  args: Parameters<RegistrationCapability['addSigner']>[0],
): Promise<RegistrationResult> {
  return await addSignerWithUnifiedCeremony({
    context: getContext(),
    walletId: args.walletId,
    rpId: args.rpId,
    signerSelection: args.signerSelection,
    options: args.options || {},
  });
}

/**
 * Adds a method of the signed-in account. The account has it already, so there is nothing to
 * report.
 */
async function addAccountMethod(
  getContext: () => RegistrationWebContext,
  appOrigin: string,
  args: Parameters<RegistrationCapability['addAccountMethod']>[0],
): ReturnType<RegistrationCapability['addAccountMethod']> {
  const context = getContext();
  const { walletId, options } = args;
  const account = await readContextAccount(context, appOrigin, args.methodId);
  if (account.credentialIdB64u) {
    const rpId = context.signingEngine.getRpId();
    return await addPasskeyWalletAuthMethod({ context, walletId, rpId, account, options });
  }
  if (!account.email) throw new Error('This sign-in method does not unlock a wallet.');
  const emailAddress = account.email;
  return await addEmailOtpWalletAuthMethod({ context, walletId, emailAddress, account, options });
}

/** A new method is reported, so that it also becomes a method of the account. */
async function reported<Added extends WalletMethod>(adding: Promise<Added>): Promise<Added> {
  const added = await adding;
  walletMethodChanged(added);
  return added;
}

async function readContextAccount(
  context: RegistrationWebContext,
  appOrigin: string,
  methodId?: string,
): Promise<AccountMethod> {
  const { publishableKey, projectEnvironmentId } = context.configs.registration;
  const app = { publishableKey, environmentId: projectEnvironmentId, appOrigin };
  return await readAccountMethod(app, methodId);
}

async function addPasskey(
  getContext: () => RegistrationWebContext,
  args: Parameters<RegistrationCapability['addPasskey']>[0],
): Promise<Awaited<ReturnType<RegistrationCapability['addPasskey']>>> {
  const context = getContext();
  const { walletId, rpId, options } = args;
  return await reported(
    addPasskeyWalletAuthMethod({ context, walletId, rpId, account: null, options }),
  );
}

async function activateAuthMethod(
  getContext: () => RegistrationWebContext,
  args: Parameters<RegistrationCapability['activateAuthMethod']>[0],
): ReturnType<RegistrationCapability['activateAuthMethod']> {
  const context = getContext();
  const plugin = await loadWalletAuthMethodHostPlugin(context.configs.authMethods, args.method);
  const walletId = toWalletId(args.walletId);
  return await plugin.activate({
    walletId,
    surfaceMeasurementBinding: context.signingEngine.getWalletIframeSurfaceMeasurementBinding(),
    prepareActivation: prepareVoiceIdActivation.bind(null, context, walletId),
  });
}

async function removeAuthMethod(
  getContext: () => RegistrationWebContext,
  auth: Pick<WalletSessionCommands, 'getSession'>,
  args: Parameters<RegistrationCapability['removeAuthMethod']>[0],
): Promise<Awaited<ReturnType<RegistrationCapability['removeAuthMethod']>>> {
  const walletId = toWalletId(args.walletId);
  const availability = await readVoiceIdAvailability(walletId);
  if (
    availability.kind !== 'not_enrolled' &&
    availability.walletAuthMethodId === args.walletAuthMethodId
  ) {
    await deleteSpokenVoiceTemplate(getContext(), auth, walletId);
  }
  const result = await revokeWalletAuthMethodOperation({
    context: getContext(),
    walletId: args.walletId,
    walletAuthMethodId: args.walletAuthMethodId,
  });
  walletMethodChanged(result);
  if (result.authMethod.kind === 'voiceid') {
    await removeVoiceEnrollments(result.walletId, result.walletAuthMethodId);
  }
  return result;
}

async function addEmail(
  getContext: () => RegistrationWebContext,
  args: Parameters<RegistrationCapability['addEmail']>[0],
): Promise<Awaited<ReturnType<RegistrationCapability['addEmail']>>> {
  const context = getContext();
  const { walletId, emailAddress, options } = args;
  return await reported(
    addEmailOtpWalletAuthMethod({ context, walletId, emailAddress, account: null, options }),
  );
}

async function getAuthMethodAvailability(
  getContext: () => RegistrationWebContext,
  args: Parameters<RegistrationCapability['getAuthMethodAvailability']>[0],
): ReturnType<RegistrationCapability['getAuthMethodAvailability']> {
  if (!walletAuthMethodPluginEnabled(getContext().configs.authMethods, args.method))
    throw new Error('Enable the authentication plugin in the SDK first.');
  return readVoiceIdAvailability(toWalletId(args.walletId));
}
async function setAuthMethodEnabled(
  getContext: () => RegistrationWebContext,
  auth: Pick<WalletSessionCommands, 'lock' | 'getSession'>,
  args: Parameters<RegistrationCapability['setAuthMethodEnabled']>[0],
): ReturnType<RegistrationCapability['setAuthMethodEnabled']> {
  if (typeof args.enabled !== 'boolean')
    throw new Error('Authentication method availability must be a boolean.');
  const walletId = toWalletId(args.walletId);
  const availability = await getAuthMethodAvailability(getContext, args);
  if (availability.kind === 'not_enrolled') throw new Error('Enroll VoiceID before enabling it.');
  const session = await auth.getSession(walletId);
  if (
    session.authentication.kind !== 'authenticated' ||
    session.authentication.walletId !== walletId
  )
    throw new Error('Unlock this wallet before managing VoiceID.');
  if (args.enabled && session.authentication.authMethod === 'voiceid')
    throw new Error('Unlock with a passkey or Email OTP before enabling VoiceID.');
  if (!args.enabled && !(await hasOtherActiveAuthMethod(walletId, availability.walletAuthMethodId)))
    throw new Error('Add another authentication method before turning off VoiceID.');
  if (!args.enabled) await deleteSpokenVoiceTemplate(getContext(), auth, walletId);
  await writeAuthMethodEnabled(walletId, availability.walletAuthMethodId, args.enabled);
  if (!args.enabled && session.authentication.authMethod === 'voiceid') await auth.lock();
  return args.enabled
    ? { kind: 'enabled', walletAuthMethodId: availability.walletAuthMethodId }
    : { kind: 'disabled', walletAuthMethodId: availability.walletAuthMethodId };
}

/**
 * Deletes the owner's voice template at the lane's Speak-to-Sign verifier before VoiceID goes
 * off. The Seams co-signer accepts a verdict whatever the local switch says, so only the delete
 * stops spoken approvals at the verifier. A failure stops the change, and the owner can try
 * again. A wallet without Speak-to-Sign, or whose backend keeps no template here, has nothing to
 * delete.
 */
async function deleteSpokenVoiceTemplate(
  context: RegistrationWebContext,
  auth: Pick<WalletSessionCommands, 'getSession'>,
  walletId: WalletId,
): Promise<void> {
  const feature = findWalletApproval(context.configs.approvals, 'spoken');
  const serverUrl = String(context.configs.network.relayer?.url || '').trim();
  if (!feature || !serverUrl) return;
  const session = await auth.getSession(walletId);
  const owner = session.appIdentity.kind === 'resolved' ? session.appIdentity.nearAccountId : null;
  if (!owner) return;
  const deletion = await deleteVoiceTemplate({
    serverUrl,
    operationCredential: await readOperationCredential(walletId),
    network: feature.network,
    owner,
    fetch: (url, init) => fetch(url, init),
  });
  if (deletion.kind === 'failed') {
    throw new Error(
      `The verifier did not delete the voice template (${deletion.code}). Try again.`,
    );
  }
}
