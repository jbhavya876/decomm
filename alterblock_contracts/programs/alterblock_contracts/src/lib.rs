use anchor_lang::prelude::*;

declare_id!("BG3beAeCStRxXspt2NbyrfgWR6HTq4BwvfhaEPmWQop8");

pub const MAX_ADMINS: usize = 5;

#[program]
pub mod alterblock_contracts {
    use super::*;

    /// Initializes the network state with the genesis Merkle root and an M-of-N
    /// multi-admin governance set (`1 <= threshold <= admins.len() <= MAX_ADMINS`).
    pub fn initialize(
        ctx: Context<Initialize>,
        initial_root: [u8; 32],
        admins: Vec<Pubkey>,
        threshold: u8,
    ) -> Result<()> {
        require!(
            !admins.is_empty() && admins.len() <= MAX_ADMINS,
            ErrorCode::InvalidAdminConfig
        );
        require!(
            threshold >= 1 && (threshold as usize) <= admins.len(),
            ErrorCode::InvalidThreshold
        );

        let mut admin_slots = [Pubkey::default(); MAX_ADMINS];
        for (i, admin_key) in admins.iter().enumerate() {
            require!(*admin_key != Pubkey::default(), ErrorCode::InvalidAdminConfig);
            for prev in &admins[..i] {
                require!(prev != admin_key, ErrorCode::DuplicateAdmin);
            }
            admin_slots[i] = *admin_key;
        }

        let state = &mut ctx.accounts.network_state;
        state.current_merkle_root = initial_root;
        state.threshold = threshold;
        state.admin_count = admins.len() as u8;
        state.admins = admin_slots;
        state.has_pending = false;
        state.pending_root = [0u8; 32];
        state.approvals = [false; MAX_ADMINS];

        msg!(
            "AlterBlock Network Initialized ({}-of-{} admin threshold).",
            threshold,
            admins.len()
        );
        Ok(())
    }

    /// Propose a new Merkle root. Counts the proposer's signature as the first
    /// approval and commits immediately if `threshold == 1`.
    pub fn propose_root(ctx: Context<AdminAction>, new_root: [u8; 32]) -> Result<()> {
        let state = &mut ctx.accounts.network_state;
        let idx = find_admin_index(state, &ctx.accounts.admin.key())?;

        state.pending_root = new_root;
        state.has_pending = true;
        state.approvals = [false; MAX_ADMINS];
        state.approvals[idx] = true;

        if state.threshold <= 1 {
            commit_pending_root(state);
            msg!("AlterBlock Network State Updated (1-of-N immediate commit).");
        } else {
            msg!(
                "AlterBlock Root Proposal Submitted (1/{} approvals).",
                state.threshold
            );
        }

        Ok(())
    }

    /// Co-sign the active pending root proposal. Commits `pending_root` to
    /// `current_merkle_root` once distinct admin approvals reach `threshold`.
    pub fn approve_root(ctx: Context<AdminAction>) -> Result<()> {
        let state = &mut ctx.accounts.network_state;
        let idx = find_admin_index(state, &ctx.accounts.admin.key())?;

        require!(state.has_pending, ErrorCode::NoPendingProposal);
        require!(!state.approvals[idx], ErrorCode::AlreadyApproved);

        state.approvals[idx] = true;
        let count = state.approvals[..state.admin_count as usize]
            .iter()
            .filter(|&&approved| approved)
            .count();

        if count >= state.threshold as usize {
            commit_pending_root(state);
            msg!(
                "AlterBlock Network State Updated ({}/{} threshold reached).",
                count,
                state.threshold
            );
        } else {
            msg!(
                "AlterBlock Root Proposal Approved ({}/{} approvals).",
                count,
                state.threshold
            );
        }

        Ok(())
    }

    /// Single-step root rotation shortcut, strictly restricted to `threshold == 1`.
    /// Multi-admin deployments (`threshold >= 2`) must use `propose_root` + `approve_root`.
    pub fn update_root(ctx: Context<AdminAction>, new_root: [u8; 32]) -> Result<()> {
        let state = &mut ctx.accounts.network_state;
        let _idx = find_admin_index(state, &ctx.accounts.admin.key())?;
        require!(state.threshold == 1, ErrorCode::MultisigRequired);

        state.current_merkle_root = new_root;
        state.has_pending = false;
        state.pending_root = [0u8; 32];
        state.approvals = [false; MAX_ADMINS];
        msg!("AlterBlock Network State Updated. New Merkle Root broadcasted.");

        Ok(())
    }
}

fn find_admin_index(state: &NetworkState, signer: &Pubkey) -> Result<usize> {
    let count = state.admin_count as usize;
    require!(count <= MAX_ADMINS, ErrorCode::InvalidAdminConfig);
    state.admins[..count]
        .iter()
        .position(|k| k == signer)
        .ok_or_else(|| error!(ErrorCode::Unauthorized))
}

fn commit_pending_root(state: &mut NetworkState) {
    state.current_merkle_root = state.pending_root;
    state.has_pending = false;
    state.pending_root = [0u8; 32];
    state.approvals = [false; MAX_ADMINS];
}

// --- ACCOUNT VALIDATION INSTRUCTIONS ---

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = payer,
        space = NetworkState::SPACE
    )]
    pub network_state: Account<'info, NetworkState>,

    #[account(mut)]
    pub payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AdminAction<'info> {
    #[account(mut)]
    pub network_state: Account<'info, NetworkState>,
    pub admin: Signer<'info>,
}

// --- THE ON-CHAIN STATE ---

#[account]
pub struct NetworkState {
    /// Kept at byte offset 8..40 so host `fetch_onchain_root` reads `&data[8..40]`.
    pub current_merkle_root: [u8; 32],
    pub threshold: u8,
    pub admin_count: u8,
    pub admins: [Pubkey; MAX_ADMINS],
    pub has_pending: bool,
    pub pending_root: [u8; 32],
    pub approvals: [bool; MAX_ADMINS],
}

impl NetworkState {
    pub const SPACE: usize = 8 + 32 + 1 + 1 + (32 * MAX_ADMINS) + 1 + 32 + MAX_ADMINS;
}

// --- CUSTOM ERRORS ---

#[error_code]
pub enum ErrorCode {
    #[msg("SEC-FAULT: You are not authorized to govern the AlterBlock network state.")]
    Unauthorized,
    #[msg("Invalid admin configuration: 1..=5 non-zero admins required.")]
    InvalidAdminConfig,
    #[msg("Invalid threshold: must be >= 1 and <= admin_count.")]
    InvalidThreshold,
    #[msg("Duplicate admin key provided.")]
    DuplicateAdmin,
    #[msg("No pending root proposal exists to approve.")]
    NoPendingProposal,
    #[msg("This admin has already approved the pending root proposal.")]
    AlreadyApproved,
    #[msg("Direct update_root is disabled when threshold > 1; use propose_root + approve_root.")]
    MultisigRequired,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state(admin1: Pubkey, admin2: Pubkey, inactive_slot: Pubkey) -> NetworkState {
        let mut admins = [Pubkey::default(); MAX_ADMINS];
        admins[0] = admin1;
        admins[1] = admin2;
        admins[2] = inactive_slot;
        NetworkState {
            current_merkle_root: [0x11; 32],
            threshold: 2,
            admin_count: 2,
            admins,
            has_pending: false,
            pending_root: [0u8; 32],
            approvals: [false; MAX_ADMINS],
        }
    }

    #[test]
    fn network_state_space_matches_serialized_layout() {
        let state = sample_state(
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([2u8; 32]),
            Pubkey::default(),
        );
        let serialized = state.try_to_vec().expect("borsh serialize NetworkState");
        assert_eq!(8 + serialized.len(), NetworkState::SPACE);
        assert_eq!(NetworkState::SPACE, 240);
        assert_eq!(&serialized[0..32], &[0x11; 32]);
    }

    #[test]
    fn find_admin_index_respects_admin_count() {
        let admin1 = Pubkey::new_from_array([1u8; 32]);
        let admin2 = Pubkey::new_from_array([2u8; 32]);
        let inactive_slot = Pubkey::new_from_array([3u8; 32]);
        let outsider = Pubkey::new_from_array([4u8; 32]);
        let state = sample_state(admin1, admin2, inactive_slot);

        assert_eq!(find_admin_index(&state, &admin1).unwrap(), 0);
        assert_eq!(find_admin_index(&state, &admin2).unwrap(), 1);
        assert!(find_admin_index(&state, &inactive_slot).is_err());
        assert!(find_admin_index(&state, &outsider).is_err());
    }

    #[test]
    fn commit_pending_root_promotes_and_clears_state() {
        let mut state = sample_state(
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([2u8; 32]),
            Pubkey::default(),
        );
        state.has_pending = true;
        state.pending_root = [0xAB; 32];
        state.approvals[0] = true;
        state.approvals[1] = true;

        commit_pending_root(&mut state);

        assert_eq!(state.current_merkle_root, [0xAB; 32]);
        assert!(!state.has_pending);
        assert_eq!(state.pending_root, [0u8; 32]);
        assert_eq!(state.approvals, [false; MAX_ADMINS]);
    }
}
