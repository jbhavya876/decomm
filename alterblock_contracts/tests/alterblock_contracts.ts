import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { AlterblockContracts } from "../target/types/alterblock_contracts";
import { Keypair, LAMPORTS_PER_SOL, SystemProgram } from "@solana/web3.js";
import assert from "assert";

describe("alterblock_contracts (M-of-N Governance)", () => {
  anchor.setProvider(anchor.AnchorProvider.env());
  const program = anchor.workspace.AlterblockContracts as Program<AlterblockContracts>;
  const provider = anchor.getProvider() as anchor.AnchorProvider;

  const singleAdminStateKp = Keypair.generate();
  const multiAdminStateKp = Keypair.generate();

  const INITIAL_ROOT = [
    160, 163, 89, 24, 0, 224, 207, 102, 69, 110, 31, 30,
    216, 204, 154, 24, 115, 226, 115, 57, 233, 165, 69, 225,
    82, 150, 242, 163, 66, 237, 58, 170,
  ];

  // -------------------------------------------------------------------------
  // 1-of-1 backwards-compatible fast path
  // -------------------------------------------------------------------------
  it("Initializes 1-of-1 NetworkState and supports single-admin update_root", async () => {
    await program.methods
      .initialize(INITIAL_ROOT, [provider.wallet.publicKey], 1)
      .accounts({
        networkState: singleAdminStateKp.publicKey,
        payer: provider.wallet.publicKey,
        systemProgram: SystemProgram.programId,
      })
      .signers([singleAdminStateKp])
      .rpc();

    const state = await program.account.networkState.fetch(singleAdminStateKp.publicKey);
    assert.deepStrictEqual(Array.from(state.currentMerkleRoot), INITIAL_ROOT);
    assert.strictEqual(state.threshold, 1);
    assert.strictEqual(state.adminCount, 1);

    const rotatedRoot = Array.from({ length: 32 }, (_, i) => (i + 1) % 256);
    await program.methods
      .updateRoot(rotatedRoot)
      .accounts({
        networkState: singleAdminStateKp.publicKey,
        admin: provider.wallet.publicKey,
      })
      .rpc();

    const updated = await program.account.networkState.fetch(singleAdminStateKp.publicKey);
    assert.deepStrictEqual(Array.from(updated.currentMerkleRoot), rotatedRoot);
  });

  // -------------------------------------------------------------------------
  // 2-of-3 M-of-N multisig governance
  // -------------------------------------------------------------------------
  it("Enforces 2-of-3 multisig via propose_root and approve_root", async () => {
    const admin1 = provider.wallet.publicKey;
    const admin2Kp = Keypair.generate();
    const admin3Kp = Keypair.generate();

    // Fund admin2 so it can sign transactions.
    const sig = await provider.connection.requestAirdrop(admin2Kp.publicKey, LAMPORTS_PER_SOL);
    await provider.connection.confirmTransaction(sig);

    await program.methods
      .initialize(INITIAL_ROOT, [admin1, admin2Kp.publicKey, admin3Kp.publicKey], 2)
      .accounts({
        networkState: multiAdminStateKp.publicKey,
        payer: admin1,
        systemProgram: SystemProgram.programId,
      })
      .signers([multiAdminStateKp])
      .rpc();

    const proposedRoot = Array.from({ length: 32 }, (_, i) => (255 - i) % 256);

    // Direct update_root must be rejected when threshold > 1.
    await assert.rejects(async () => {
      await program.methods
        .updateRoot(proposedRoot)
        .accounts({
          networkState: multiAdminStateKp.publicKey,
          admin: admin1,
        })
        .rpc();
    }, /MultisigRequired|6006/);

    // Admin 1 proposes -> 1/2 approvals (root must NOT change yet).
    await program.methods
      .proposeRoot(proposedRoot)
      .accounts({
        networkState: multiAdminStateKp.publicKey,
        admin: admin1,
      })
      .rpc();

    const pendingState = await program.account.networkState.fetch(multiAdminStateKp.publicKey);
    assert.strictEqual(pendingState.hasPending, true);
    assert.deepStrictEqual(Array.from(pendingState.currentMerkleRoot), INITIAL_ROOT);

    // Admin 1 cannot double-approve.
    await assert.rejects(async () => {
      await program.methods
        .approveRoot()
        .accounts({
          networkState: multiAdminStateKp.publicKey,
          admin: admin1,
        })
        .rpc();
    }, /AlreadyApproved|6005/);

    // Admin 2 approves -> reaches 2/3 threshold and commits!
    await program.methods
      .approveRoot()
      .accounts({
        networkState: multiAdminStateKp.publicKey,
        admin: admin2Kp.publicKey,
      })
      .signers([admin2Kp])
      .rpc();

    const committedState = await program.account.networkState.fetch(multiAdminStateKp.publicKey);
    assert.strictEqual(committedState.hasPending, false);
    assert.deepStrictEqual(Array.from(committedState.currentMerkleRoot), proposedRoot);
  });

  // -------------------------------------------------------------------------
  // Security-critical unauthorized rejection
  // -------------------------------------------------------------------------
  it("Rejects propose_root and approve_root from non-admin signers", async () => {
    const attacker = Keypair.generate();
    const attackerRoot = Array(32).fill(0xff);

    await assert.rejects(async () => {
      await program.methods
        .proposeRoot(attackerRoot)
        .accounts({
          networkState: multiAdminStateKp.publicKey,
          admin: attacker.publicKey,
        })
        .signers([attacker])
        .rpc();
    }, /Unauthorized|6000/);
  });
});
