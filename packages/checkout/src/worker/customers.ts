import { base64UrlDecode } from '@shared/utils/base64';
import { secureRandomId } from '@shared/utils/secureRandomId';
import { isNonEmptyString, isPlainObject } from '@shared/utils/validation';
import type { CheckoutSession, StartAttemptInput } from '../shared/api';
import type { SavedCard } from '../shared/methods';
import { connectRail, projectConfig, type CheckoutContext, type ProjectConfig } from './context';
import { verifyIdentityToken, type Customer } from './identity';
import { CheckoutError } from './payments';
import { RailError, type RailCustomer } from './rails/rail';
import {
  bindOrderCustomer,
  getProject,
  insertChallenge,
  listCustomerRefs,
  putCustomerRef,
  useChallenge,
  type OrderRow,
} from './store';

/** A one-tap challenge is valid this long. */
const CHALLENGE_TTL_MS = 5 * 60_000;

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

/** The cards that a customer saved, at each connected rail that keeps cards. */
async function savedCards(
  context: CheckoutContext,
  projectId: string,
  subject: string,
): Promise<SavedCard[]> {
  const cards: SavedCard[] = [];
  for (const { rail_id: rail, rail_customer_ref: ref } of await listCustomerRefs(
    context.db,
    projectId,
    subject,
  )) {
    const connected = await connectRail(context, projectId, rail).catch(() => null);
    if (!connected?.savedCards) continue;
    try {
      cards.push(...(await connected.savedCards(ref)).map((card) => ({ ...card, rail })));
    } catch (error) {
      // A provider with no answer shows no saved card. The customer can enter a card.
      if (!(error instanceof RailError)) throw error;
    }
  }
  return cards;
}

/** What the frame shows of the customer: a sign-in offer, or the saved cards. */
export async function customerView(
  context: CheckoutContext,
  order: OrderRow,
  identity: ProjectConfig['identity'] | null,
  customer: Customer | null,
  /** The rail of the card method. A card saved at another provider cannot pay here. */
  cardRail: string | undefined,
): Promise<CheckoutSession['customer']> {
  if (!identity) return { kind: 'none' };
  // An order of another customer shows nothing of this one.
  if (!customer || (order.customer_subject && order.customer_subject !== customer.subject)) {
    return { kind: 'guest' };
  }
  return {
    kind: 'signed_in',
    email: customer.email,
    savedCards: (await savedCards(context, order.project_id, customer.subject)).filter(
      (card) => card.rail === cardRail,
    ),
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
 * The customer of a rail call. A signed-in customer names the order once. A one-tap payment
 * also needs a statement that the customer proved a login method for this order's challenge:
 * a stolen login token alone cannot charge a saved card.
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
  if (!(await bindOrderCustomer(context.db, order.order_id, customer.subject))) {
    throw new CheckoutError('unauthorized', 'Another customer has this order');
  }
  const refs = await listCustomerRefs(context.db, order.project_id, customer.subject);
  const own = refs
    .filter((candidate) => candidate.rail_id === railId)
    .map((candidate) => candidate.rail_customer_ref);
  let savedCard: string | null = null;
  if (input.oneTap) {
    const identity = await projectIdentity(context, order.project_id);
    const challenge = challengeOf(input.oneTap.proof);
    if (!identity || !context.proofs || own.length === 0 || !challenge) {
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
  return { subject: customer.subject, refs: own, save: input.saveMethod === true, savedCard };
}

/** Keeps the provider customer that a rail made for a signed-in customer. */
export async function keepCustomerRef(
  context: CheckoutContext,
  order: OrderRow,
  railId: string,
  customer: RailCustomer | null,
  ref: string | undefined,
): Promise<void> {
  if (!customer || !ref || customer.refs.includes(ref)) return;
  await putCustomerRef(
    context.db,
    { projectId: order.project_id, subject: customer.subject, railId, ref },
    context.now(),
  );
}
