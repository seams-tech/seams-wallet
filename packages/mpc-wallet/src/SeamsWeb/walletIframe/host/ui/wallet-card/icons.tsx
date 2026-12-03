/** @jsxImportSource preact */
import type { ComponentChildren } from 'preact';
import { cardIcon } from '@/core/signingEngine/uiConfirm/ui/preact/cardIcon';

export const fingerprintIcon = (): ComponentChildren => cardIcon('fingerprint');
export const passkeyRingIcon = (): ComponentChildren => cardIcon('passkeyRing');
export const passkeySuccessIcon = (): ComponentChildren => cardIcon('passkeySuccess');
export const accountDropdownIcon = (): ComponentChildren => cardIcon('accountDropdown');
export const backIcon = (): ComponentChildren => cardIcon('back');
export const closeIcon = (): ComponentChildren => cardIcon('close');
export const linkDeviceIcon = (): ComponentChildren => cardIcon('linkDevice');
export const recoveryIcon = (): ComponentChildren => cardIcon('recovery');
export const mailIcon = (): ComponentChildren => cardIcon('mail');
export const linkFailedIcon = (): ComponentChildren => cardIcon('linkFailed');
export const rerollIcon = (): ComponentChildren => cardIcon('reroll');
export const googleIcon = (): ComponentChildren => cardIcon('google');
export const chevronIcon = (): ComponentChildren => cardIcon('chevron');
export const alertIcon = (): ComponentChildren => cardIcon('alert');
export const voiceMethodIcon = (): ComponentChildren => cardIcon('voiceMethod');
