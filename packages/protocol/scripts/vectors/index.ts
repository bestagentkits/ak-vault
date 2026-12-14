/** Assemble every vector file: file name -> serialized JSON text. */
import { canonicalJsonVectors, kidVectors, aeadVectors } from './primitives.js';
import { itemVectors, passwordWrapVectors, recoveryWrapVectors, x25519WrapVectors } from './item-and-wraps.js';
import { membershipVectors } from './membership.js';
import { membershipResumeVectors } from './membership-resume.js';
import { recordVectors } from './records.js';
import { auditVectors, checkpointVectors } from './checkpoints-audit.js';
import { policyVectors, proofVectors } from './policy-proof.js';
import { policyBindingVectors } from './policy-binding.js';
import { recoveryBundleVectors, rekeyWrapsVectors } from './bundle-rekey.js';
import { edgeCaseVectors } from './edge-cases.js';
import { deviceAddWrapsVectors } from './device-add-wraps.js';
import { removalFenceVectors } from './removal-fence.js';
import { roleHistoryVectors } from './role-history.js';
import { nameTagVectors, sealedOpVectors, sealKeyVectors } from './seal-and-name-tag.js';
import { writeIntentVectors } from './write-intent.js';
import { approvalVectors } from './approval.js';
import { inputSealVectors } from './input-seal.js';
import { leaseVectors } from './lease.js';
import { kitBackupVectors } from './kit-backup.js';
import { enrollCodeVectors } from './enroll-codes.js';
import { enrollCommitVectors } from './enroll-commit.js';
import { inviteVectors } from './invite.js';
import { profileVectors } from './profile-provenance.js';
import { relayFrameVectors } from './relay-frames.js';
import { vaultTokenLifetimeVectors } from './vault-token.js';
import { changesHeadTagVectors } from './changes-head.js';
import { issuerVectors } from './issuer.js';

const BUILDERS: Record<string, () => Record<string, unknown>> = {
  'canonical-json.json': canonicalJsonVectors,
  'kid.json': kidVectors,
  'aead.json': aeadVectors,
  'item.json': itemVectors,
  'wrap-x25519.json': x25519WrapVectors,
  'wrap-password.json': passwordWrapVectors,
  'wrap-recovery.json': recoveryWrapVectors,
  'membership.json': membershipVectors,
  'membership-resume.json': membershipResumeVectors,
  'records.json': recordVectors,
  'checkpoints.json': checkpointVectors,
  'audit.json': auditVectors,
  'policy.json': policyVectors,
  'policy-binding.json': policyBindingVectors,
  'proof.json': proofVectors,
  'recovery-bundle.json': recoveryBundleVectors,
  'rekey-wraps.json': rekeyWrapsVectors,
  'device-add-wraps.json': deviceAddWrapsVectors,
  'removal-fence.json': removalFenceVectors,
  'role-history.json': roleHistoryVectors,
  'edge-cases.json': edgeCaseVectors,
  'seal-key.json': sealKeyVectors,
  'sealed-op.json': sealedOpVectors,
  'name-tag.json': nameTagVectors,
  'write-intent.json': writeIntentVectors,
  'approval.json': approvalVectors,
  'input-seal.json': inputSealVectors,
  'lease.json': leaseVectors,
  'kit-backup.json': kitBackupVectors,
  'enroll-codes.json': enrollCodeVectors,
  'enroll-commit.json': enrollCommitVectors,
  'invite.json': inviteVectors,
  'profile.json': profileVectors,
  'relay-frames.json': relayFrameVectors,
  'vault-token-lifetime.json': vaultTokenLifetimeVectors,
  'changes-head-tag.json': changesHeadTagVectors,
  'issuer.json': issuerVectors,
};

export const VECTOR_FILES = Object.keys(BUILDERS);

/** Build all vector files. Output is deterministic: identical on every run. */
export function buildAllVectors(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [file, build] of Object.entries(BUILDERS)) {
    const { version, description, ...rest } = build();
    out[file] = JSON.stringify({ version, description, ...rest }, null, 2) + '\n';
  }
  return out;
}
