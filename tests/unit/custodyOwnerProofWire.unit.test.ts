import { expect, test } from '@playwright/test';
import { parseCustodyOwnerProof } from '../../packages/mpc-wallet-server/src/router/transport/fetch/routes/walletCustodyRequestBoundary';

// The Email OTP proof of a custody operation carries the code that the Gateway sent, or the Auth
// Worker's statement for the code that it sent. It carries one of them, never both.

const proof = {
  kind: 'email_otp',
  provider_subject_id: 'provider-1',
  challenge_id: 'challenge-1',
  challenge_digest: 'digest-1',
};

test('a custody proof takes either the code or the statement of its challenge', () => {
  expect(parseCustodyOwnerProof({ ...proof, otp_code: '123456' })).toEqual({
    ...proof,
    otp_code: '123456',
  });
  expect(parseCustodyOwnerProof({ ...proof, statement: 'signed.statement' })).toEqual({
    ...proof,
    statement: 'signed.statement',
  });
});

test('a custody proof with both, or with neither, is refused', () => {
  expect(() =>
    parseCustodyOwnerProof({ ...proof, otp_code: '123456', statement: 'signed.statement' }),
  ).toThrow('unsupported fields');
  expect(() => parseCustodyOwnerProof(proof)).toThrow('unsupported fields');
  expect(() => parseCustodyOwnerProof({ ...proof, statement: ' ' })).toThrow('statement');
});
