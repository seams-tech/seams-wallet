import { base64UrlDecode } from '@shared/utils/base64';
import { secureRandomId } from '@shared/utils/secureRandomId';
import { isNonEmptyString, isPlainObject } from '@shared/utils/validation';
import type { CheckoutSession, StartAttemptInput } from '../shared/api';
import type { SavedCard } from '../shared/methods';
import { connectRail, projectConfig, type CheckoutContext, type ProjectConfig } from './context';
import { verifyIdentityToken, type Customer } from './identity';
import { CheckoutError } from './payments';
import { RailError, soon, type RailCustomer } from './rails/rail';
import {
  getProject,
  insertChallenge,
  listCustomerRefs,
  useChallenge,
  type OrderRow,
} from './store';

/** A one-tap challenge is valid this long. */
const CHALLENGE_TTL_MS = 5 * 60_000;
/** The frame shows the newest saved cards. Each one is a call to the provider. */
const MAX_SAVED_CARDS = 5;

/** The project's login, or null when the project has none. */
export async function projectIdentity(context: CheckoutContext, projectId: string) {
  const project = await getProject(context.db, projectId);
  return project ? (projectConfig(project).identity ?? null) : null;
}

/**
 * The customer of a login token, for the project's login. A missing or bad token gives null,
 * and the customer pays as a guest (D9).
 */
export async function customerOf(
  context: CheckoutContext,
  identity: ProjectConfig['identity'] | null,
  token: string | null,
): Promise<Customer | null> {
  if (!identity || !token) return null;
  try {
    return await verifyIdentityToken(token, identity, context.jwks, context.now());
  } catch {
    // The key set cannot be loaded now. The customer can still pay as a guest.
    return null;
  }
}

/** The cards that a customer saved at a rail. */
async function savedCards(
  context: CheckoutContext,
  customer: { projectId: string; issuer: string; subject: string; railId: string },
): Promise<SavedCard[]> {
  const { projectId, railId: rail } = customer;
  const connected = await connectRail(context, projectId, rail).catch(() => null);
  const list = connected?.savedCards?.bind(connected);
  if (!list) return [];
  const refs = await listCustomerRefs(context.db, customer, MAX_SAVED_CARDS);
  const read = async (ref: string): Promise<SavedCard[]> => {
    try {
      return (await soon(list(ref))).map((card) => ({ ...card, rail }));
    } catch (error) {
      // A provider with no answer shows no saved card. The customer can enter a card.
      if (!(error instanceof RailError)) throw error;
      return [];
    }
  };
  return (await Promise.all(refs.map(read))).flat();
}

/** What the frame shows of the customer: a sign-in offer, or the saved cards. */
export async function customerView(
  context: CheckoutContext,
  order: OrderRow,
  identity: ProjectConfig['identity'] | null,
  customer: Customer | null,
  /**
   * The rail of the card method: a card saved at another provider cannot pay here. Without
   * `withCards`, the saved cards are not read.
   */
  card: { readonly rail: string | undefined; readonly withCards: boolean },
): Promise<CheckoutSession['customer']> {
  if (!identity) return { kind: 'none' };
  // An order of another customer shows nothing of this one.
  if (!customer || (order.customer_subject && order.customer_subject !== customer.subject)) {
    return { kind: 'guest' };
  }
  return {
    kind: 'signed_in',
    email: customer.email,
    savedCards:
      card.rail && card.withCards
        ? await savedCards(context, {
            projectId: order.project_id,
            issuer: identity.issuer,
            subject: customer.subject,
            railId: card.rail,
          })
        : [],
    oneTap: context.proofs !== null,
  };
}

/** Issues the challenge of a one-tap payment for this order and this customer. */
export async function issueOneTapChallenge(
  context: CheckoutContext,
  order: OrderRow,
  customer: Customer | null,
): Promise<{ readonly challenge: string }> {
  if (!customer || !context.proofs) {
    throw new CheckoutError('unauthorized', 'A one-tap payment needs a signed-in customer');
  }
  const challenge = secureRandomId('chk', 24);
  await insertChallenge(context.db, {
    challenge,
    orderId: order.order_id,
    subject: customer.subject,
    expiresAtMs: context.now() + CHALLENGE_TTL_MS,
  });
  return { challenge };
}

/** The challenge that a statement names. The proof check then checks the whole statement. */
function challengeOf(statement: string): string | null {
  try {
    const claims: unknown = JSON.parse(
      new TextDecoder().decode(base64UrlDecode(statement.split('.')[1] ?? '')),
    );
    return isPlainObject(claims) && isNonEmptyString(claims.challenge) ? claims.challenge : null;
  } catch {
    return null;
  }
}

/**
 * The customer of a rail call. An order that names its customer, or that has one, takes no other
 * signed-in customer. A one-tap payment also needs a statement that the customer proved a login
 * method for this order's challenge: a stolen login token alone cannot charge a saved card.
 */
export async function railCustomer(
  context: CheckoutContext,
  order: OrderRow,
  railId: string,
  customer: Customer | null,
  input: StartAttemptInput,
): Promise<RailCustomer | null> {
  if (!customer) {
    if (input.oneTap || input.saveMethod)
      throw new CheckoutError('unauthorized', 'The customer is not signed in');
    return null;
  }
  if (order.customer_subject && order.customer_subject !== customer.subject) {
    throw new CheckoutError('unauthorized', 'Another customer has this order');
  }
  const identity = await projectIdentity(context, order.project_id);
  if (!identity) throw new CheckoutError('unauthorized', 'The project has no login');
  const { issuer } = identity;
  const { subject } = customer;
  const own = await listCustomerRefs(
    context.db,
    { projectId: order.project_id, issuer, subject, railId },
    MAX_SAVED_CARDS,
  );
  let savedCard: string | null = null;
  if (input.oneTap) {
    const challenge = challengeOf(input.oneTap.proof);
    if (!context.proofs || own.length === 0 || !challenge) {
      throw new CheckoutError('unauthorized', 'The one-tap proof is not valid');
    }
    const proved = await context.proofs(input.oneTap.proof, {
      jwks: await context.jwks.get(identity.jwksUrl),
      issuer: identity.issuer,
      challenge,
    });
    const used =
      proved?.subject === customer.subject &&
      (await useChallenge(
        context.db,
        { challenge, orderId: order.order_id, subject: customer.subject },
        context.now(),
      ));
    if (!used) throw new CheckoutError('unauthorized', 'The one-tap proof is not valid');
    savedCard = input.oneTap.savedCard;
  }
  return { issuer, subject, refs: own, save: input.saveMethod === true, savedCard };
}
