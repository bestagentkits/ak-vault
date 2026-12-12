/**
 * Resumed verification checks one signature per new event, whatever the chain's
 * length; full replay checks one per event of the chain.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as signing from '../src/signing.js';
import {
  b64encode,
  buildGenesisEvent,
  createDeviceKeys,
  nextMembershipEvent,
  randomBytes,
  randomId,
  resumeMembershipChain,
  verifyMembershipChainForResume,
  type MembershipEvent,
} from '../src/index.js';

vi.mock('../src/signing.js', async (importOriginal) => {
  const mod = await importOriginal<typeof import('../src/signing.js')>();
  const verifyObject = vi.fn((...args: Parameters<typeof mod.verifyObject>) => mod.verifyObject(...args));
  return { ...mod, verifyObject };
});
const verifications = vi.mocked(signing.verifyObject);

/** A synthetic personal chain of `length` events: genesis, then rekeys. */
function chainOf(length: number): MembershipEvent[] {
  const owner = createDeviceKeys({ account: 'acct-synthetic', role: 'owner', kind: 'human' });
  const recovery = createDeviceKeys({ account: 'acct-synthetic', role: 'owner', kind: 'human' });
  const genesis = buildGenesisEvent(
    {
      vault_id: randomId(),
      ts: 1,
      author: owner.record.device_id,
      body: { vault_kind: 'personal', owner_account: 'acct-synthetic', recovery_sign_pub: recovery.record.sign_pub, devices: [owner.record as never], wraps_digest: b64encode(randomBytes(32)) },
    },
    owner.signSecret,
  );
  const events = [genesis];
  let point = verifyMembershipChainForResume(events);
  while (events.length < length) {
    const state = point.state;
    const next = nextMembershipEvent(
      state,
      { type: 'rekey', ts: events.length + 1, author: owner.record.device_id, body: { new_key_epoch: state.key_epoch + 1, wraps_digest: b64encode(randomBytes(32)), needs_rotate: [] } },
      owner.signSecret,
    );
    events.push(next);
    point = resumeMembershipChain(point, state.head, [next]);
  }
  return events;
}

describe('append cost', () => {
  beforeEach(() => {
    verifications.mockClear();
  });

  it.each([8, 64, 512])('a chain of %i events: one verification to append, one per event to replay', (length) => {
    const events = chainOf(length);
    const prefix = verifyMembershipChainForResume(events.slice(0, -1));
    verifications.mockClear();
    const resumed = resumeMembershipChain(prefix, prefix.state.head, events.slice(-1));
    expect(verifications).toHaveBeenCalledTimes(1);
    verifications.mockClear();
    expect(verifyMembershipChainForResume(events)).toEqual(resumed);
    expect(verifications).toHaveBeenCalledTimes(length);
  });
});
