package consts

// SoraAdvisoryLockID was the id of the shared advisory lock every running instance once
// held for its lifetime. Nothing takes that lock any more (its exclusive counterpart in
// sora-admin was removed long ago, and a session-level lock cannot survive a
// transaction-pooling proxy anyway), but the constant stays: SoraMigrationLeaderLockID
// is derived from it, and that id must not change across versions or a rolling restart
// that mixes builds would elect two migration leaders.
const SoraAdvisoryLockID = 42734581 // A randomly chosen integer

// SoraMigrationLeaderLockID is a unique integer used for a PostgreSQL advisory lock
// held by whoever runs migrations: the leader elected among starting instances, and
// sora-admin migrate up/down/force. It is taken transaction-scoped inside a
// db.AdvisoryLockTx.
const SoraMigrationLeaderLockID = SoraAdvisoryLockID + 1

// SoraFTSOrphanSweepLockClassID is the class ID used for transaction-scoped advisory locks
// coordinating FTS delivery staging (shared) and orphan sweep deletion (exclusive).
const SoraFTSOrphanSweepLockClassID = int32(0x46545332) // "FTS2" in hex = 1179997490

// SoraVacationClaimLockClassID separates per-response claims from other users of
// PostgreSQL's two-integer advisory lock namespace.
const SoraVacationClaimLockClassID = int32(0x56414341) // "VACA"

// SoraMailboxACLLockClassID is the class ID of the transaction-scoped advisory lock,
// keyed by hashint8(mailbox_id), that serialises every ACL write on a mailbox.
const SoraMailboxACLLockClassID = int32(0x41434C31) // "ACL1" in hex = 1094929457

// SoraContentRekeyLockClassID is the class ID of the transaction-scoped advisory lock,
// keyed by hashint8(account_id). COPY and MOVE take it shared for their source
// accounts. Content rekey and failed-upload deletion take it exclusively.
const SoraContentRekeyLockClassID = int32(0x524B4559) // "RKEY" in hex = 1380664665

// SoraMetadataLimitLockClassID is the class ID of the transaction-scoped advisory lock,
// keyed by hashint8(account_id), that serialises the [metadata] limit check and write of
// db.SetMetadata per account, so two SETMETADATA commands cannot both pass a limit.
const SoraMetadataLimitLockClassID = int32(0x4D455441) // "META" in hex = 1296389185

// SoraSieveScriptLimitLockClassID is the class ID of the transaction-scoped advisory lock,
// keyed by hashint8(account_id), that serialises Sieve script creates and name changes
// (db.CreateScript, db.CreateOrUpdateScript, db.UpdateScript, db.RenameScript) per account.
const SoraSieveScriptLimitLockClassID = int32(0x53494556) // "SIEV" in hex = 1397310806

// SoraSieveScriptActivateLockClassID is the class ID of the transaction-scoped advisory
// lock, keyed by hashint8(account_id), that serialises Sieve script activations
// (db.SetScriptActive, db.SetScriptActiveByName) per account.
const SoraSieveScriptActivateLockClassID = int32(0x53414354) // "SACT" in hex = 1396786004

// SoraPrimaryIdentityLockClassID is the class ID of the transaction-scoped advisory lock,
// keyed by hashint8(account_id), that serialises changes of an account's primary identity
// (db.AddCredential with IsPrimary, db.UpdateAccount with MakePrimary).
const SoraPrimaryIdentityLockClassID = int32(0x5052494D) // "PRIM" in hex = 1347569997

// SoraMailboxCreateLimitLockClassID is the class ID of the transaction-scoped advisory
// lock, keyed by hashint8(account_id), that serialises the capped mailbox creates of
// Sieve fileinto :create at delivery (GetOrCreateMailboxByNameCappedWithRetry) per
// account, so concurrent deliveries cannot both pass the count.
const SoraMailboxCreateLimitLockClassID = int32(0x4D424C4D) // "MBLM" in hex = 1296190541
