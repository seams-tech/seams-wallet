import type { RegistrationSignerSetSelection } from '@protocol/registration/registrationSignerPlan';

type RegistrationSignerSetRequest = RegistrationSignerSetSelection;

export function registrationSignerSetRequestSelection(
  selection: RegistrationSignerSetRequest,
): RegistrationSignerSetSelection {
  return selection;
}
