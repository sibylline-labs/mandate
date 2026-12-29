export {
  createMemoryAuthority,
  makeMandateFake,
  type MemoryAuthority,
  type MemoryAuthorityNode,
  type MemoryAuthorityOptions,
} from "./memory-authority.js";
export type { MemorySpendDoors, MemorySpendHoldRequest, MemorySpendReserveRequest, MemorySpendResult } from "./memory-types.js";
export {
  createSoftAuthenticator,
  type SignAssertionOverrides,
  type SoftAuthenticator,
  type SoftAuthenticatorOptions,
} from "./soft-authenticator.js";
