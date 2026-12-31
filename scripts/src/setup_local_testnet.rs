//! Devnet provisioner for the SUM Chain local/smoke/topology devnets.
//!
//! Modes (`--mode`):
//!   * `local`     — DEFAULT, legacy behaviour, UNCHANGED without options.
//!     Generates three validators + a test account and writes the
//!     tracked-name `genesis/local_genesis.json` + `keys/` relative
//!     to the working directory. This is what the `deploy/health-e2e-
//!     harness.sh` (#120) harness invokes with no arguments, so it
//!     is preserved verbatim for backward compatibility. Issue #311:
//!     `--output-dir <dir>` writes the same layout under `<dir>`
//!     instead (an existing, empty directory outside the repository),
//!     plus a per-node config file that only moves each node's
//!     health server, so the printed commands start on one host.
//!   * `smoke`     — issue #119. Generates EXACTLY ONE validator plus all funded
//!     roles (three archives, one verifier, one client, one funder)
//!     and a runnable genesis, ALL under an explicit `--output-dir`
//!     (required, outside the repository). Never writes a tracked
//!     genesis file. Chain id 1337; compute-pool + beacon gates
//!     dormant (`None`).
//!   * `topology`  — issue #118. A SYNTHETIC test topology: `--validator-count`
//!     validators (default 5, at least 5) plus the same funded
//!     roles and a consensus-only runnable genesis (chain id 1337,
//!     compute-pool + beacon gates `None`), ALL under an explicit
//!     `--output-dir` (required): outside the repository, or
//!     exactly the ignored `./devnet` that
//!     `deploy/snip-local-mirror.yaml` reads. The keys are
//!     throwaway devnet keys; this is never a production
//!     validator-set change.
//!   * `ecosystem` — issue #119, DEFERRED. Hard-fails with an explicit blocker
//!     message and generates nothing.
//!
//! Issue #311 options, `local` and `smoke` only (refused elsewhere):
//!   * `--enable <gate>[=<height>]` (repeatable) opens an activation gate in
//!     the genesis, e.g. `--enable omninode` (height 0) or `--enable v2=0`.
//!     Any `*_enabled_from_height` field of `ChainParams`; the genesis is then
//!     validated as usual, so gates the chain refuses stay refused.
//!   * `--fund <address>[=<amount>]` (repeatable) funds an extra account at
//!     genesis, by default with 1e18 base units.

use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::{Parser, ValueEnum};
use sumchain_crypto::KeyPair;
use sumchain_genesis::{ChainParams, Genesis};
use sumchain_scripts::{
    apply_gate_overrides, fund_entries, provision_smoke_with, provision_topology,
    validate_local_output_dir, DevnetOptions, FundEntry, GateOverride, ECOSYSTEM_DEFERRED_MSG,
    TOPOLOGY_DEFAULT_VALIDATORS,
};

/// Provisioning mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    /// Legacy three-validator local testnet (writes genesis/local_genesis.json).
    Local,
    /// Issue #119 single-validator smoke devnet (writes into --output-dir).
    Smoke,
    /// Issue #118 synthetic >= 5-validator, consensus-only devnet (writes into
    /// --output-dir; `./devnet` is what deploy/snip-local-mirror.yaml reads).
    Topology,
    /// Issue #119 five-validator pool — DEFERRED, hard-fails.
    Ecosystem,
}

#[derive(Parser, Debug)]
#[command(
    name = "setup-local-testnet",
    about = "Provision a SUM Chain local/smoke/topology devnet (issues #118, #119)"
)]
struct Cli {
    /// Provisioning mode.
    #[arg(long, value_enum, default_value = "local")]
    mode: Mode,

    /// Number of validators to generate. `smoke`: must be 1 (its default).
    /// `topology`: 5 to 16 (default 5, the number deploy/snip-local-mirror.yaml
    /// runs). REJECTED for `local` (always exactly 3) and `ecosystem`
    /// (deferred) rather than silently ignored.
    #[arg(long)]
    validator_count: Option<usize>,

    /// Output directory for ALL generated keys + the runnable genesis.
    /// REQUIRED for `smoke` and `topology` (their keys/genesis are written only
    /// here, never a tracked path). Optional for `local` (issue #311): without
    /// it, ./genesis + ./keys; with it, the same layout under this directory,
    /// which must exist, be empty and lie outside the repository.
    #[arg(long)]
    output_dir: Option<PathBuf>,

    /// Open an activation gate in the generated genesis: `<gate>[=<height>]`,
    /// height 0 if omitted. `<gate>` is a `ChainParams` field with or without
    /// its `_enabled_from_height` suffix, e.g. `omninode`, `v2`,
    /// `archive_unbonding`. Repeatable. `local` and `smoke` only (issue #311).
    #[arg(long = "enable", value_name = "GATE[=HEIGHT]")]
    enable: Vec<GateOverride>,

    /// Fund an extra account at genesis: `<address>[=<amount>]`, the amount in
    /// base units (default 1e18). Repeatable. `local` and `smoke` only
    /// (issue #311).
    #[arg(long = "fund", value_name = "ADDRESS[=AMOUNT]")]
    fund: Vec<FundEntry>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let opts = DevnetOptions {
        gates: cli.enable,
        fund: cli.fund,
    };

    match cli.mode {
        Mode::Ecosystem => {
            // Hard-fail BEFORE creating anything, with the blockers named.
            bail!("{ECOSYSTEM_DEFERRED_MSG}");
        }
        Mode::Smoke => run_smoke(cli.output_dir, cli.validator_count.unwrap_or(1), &opts),
        Mode::Topology => {
            // The topology genesis is the one the tracked template describes
            // (`check_topology_shape`, tests/topology_template.rs): no extras.
            if opts != DevnetOptions::default() {
                bail!(
                    "--enable and --fund are not supported with --mode topology (its genesis is \
                     the consensus-only one genesis/snip-mirror-genesis.template.json describes). \
                     Use --mode local or --mode smoke."
                );
            }
            run_topology(
                cli.output_dir,
                cli.validator_count.unwrap_or(TOPOLOGY_DEFAULT_VALIDATORS),
            )
        }
        Mode::Local => {
            // Fail closed: `local` is the fixed legacy 3-validator mode. Reject
            // arguments it does not support instead of silently ignoring them.
            if cli.validator_count.is_some() {
                bail!(
                    "--validator-count is not supported with --mode local (it always \
                     generates exactly 3 validators). Use --mode smoke (1 validator), \
                     --mode topology (synthetic >= 5-validator consensus-only devnet) or \
                     --mode ecosystem (deferred five-validator pool)."
                );
            }
            run_local(cli.output_dir, &opts)
        }
    }
}

/// Issue #119 smoke provisioning. `--output-dir` is required so the hardcoded
/// tracked path can never be taken.
fn run_smoke(
    output_dir: Option<PathBuf>,
    validator_count: usize,
    opts: &DevnetOptions,
) -> Result<()> {
    let output_dir = output_dir.ok_or_else(|| {
        anyhow::anyhow!(
            "smoke mode requires --output-dir <path>: all keys and the runnable \
             genesis are written there (point it at a mktemp dir OUTSIDE the repo). \
             Smoke mode never writes a tracked genesis file."
        )
    })?;

    println!("=== SUM Chain Smoke Devnet Setup (issue #119) ===\n");
    println!("Output directory: {}", output_dir.display());

    let artifacts = provision_smoke_with(&output_dir, validator_count, opts)?;

    println!(
        "\nGenerated 1 validator + {} funded roles:",
        artifacts.roles.len()
    );
    println!("  validator: {}", artifacts.validator_pubkey_b58);
    println!("    address: {}", artifacts.validator_address_b58);
    for role in &artifacts.roles {
        println!("  {:<9} address: {}", role.name, role.address_b58);
    }
    println!(
        "\n  chain id:          {}",
        sumchain_scripts::DEVNET_CHAIN_ID
    );
    println!("  compute-pool gate: None (dormant)");
    println!("  beacon gate:       None (dormant)");
    print_options(opts);
    println!("\n  Runnable genesis: {}", artifacts.genesis_path.display());
    println!("  Manifest:         {}", artifacts.manifest_path.display());
    println!(
        "  Keys:             {}/keys/ (private material — do not commit)",
        output_dir.display()
    );
    println!("\nBoot the single validator with:");
    println!("  sumchain run \\");
    println!("    --genesis {} \\", artifacts.genesis_path.display());
    println!("    --data-dir {}/data \\", output_dir.display());
    println!(
        "    --validator-key {} \\",
        artifacts.validator_key_path.display()
    );
    println!("    --p2p-addr /ip4/127.0.0.1/tcp/30301 \\");
    println!("    --rpc-addr 127.0.0.1:8545");

    Ok(())
}

/// Issue #118 synthetic topology provisioning. `--output-dir` is required so the
/// hardcoded tracked path can never be taken. SYNTHETIC: throwaway devnet keys,
/// never a production validator set.
fn run_topology(output_dir: Option<PathBuf>, validator_count: usize) -> Result<()> {
    let output_dir = output_dir.ok_or_else(|| {
        anyhow::anyhow!(
            "topology mode requires --output-dir <path>: all keys and the runnable \
             genesis are written there. Use `mkdir -m 0700 devnet` and \
             `--output-dir devnet` for deploy/snip-local-mirror.yaml, or a mktemp dir \
             OUTSIDE the repo. Topology mode never writes a tracked genesis file."
        )
    })?;

    println!("=== SUM Chain Synthetic Topology Devnet Setup (issue #118) ===\n");
    println!("SYNTHETIC TEST TOPOLOGY: throwaway devnet keys, not a production validator set.");
    println!("Output directory: {}", output_dir.display());

    let artifacts = provision_topology(&output_dir, validator_count)?;

    println!(
        "\nGenerated {} validators (round-robin order) + {} funded roles:",
        artifacts.validators.len(),
        artifacts.roles.len()
    );
    for v in &artifacts.validators {
        println!("  {:<11} pubkey:  {}", v.name, v.pubkey_b58);
        println!("  {:<11} address: {}", "", v.address_b58);
    }
    for role in &artifacts.roles {
        println!("  {:<11} address: {}", role.name, role.address_b58);
    }
    println!(
        "\n  chain id:          {}",
        sumchain_scripts::DEVNET_CHAIN_ID
    );
    println!("  compute-pool gate: None (dormant)");
    println!("  beacon gate:       None (dormant)");
    println!("\n  Runnable genesis: {}", artifacts.genesis_path.display());
    println!("  Manifest:         {}", artifacts.manifest_path.display());
    println!(
        "  Keys:             {}/keys/ (private material — do not commit)",
        output_dir.display()
    );
    println!("\nWith --output-dir devnet, run the five-validator compose preset:");
    println!("  GIT_HASH=$(git rev-parse HEAD) \\");
    println!("    docker compose -f deploy/snip-local-mirror.yaml up -d --build");

    Ok(())
}

/// Legacy three-validator local testnet — UNCHANGED behaviour without
/// options. Writes `genesis/local_genesis.json` + `keys/` relative to the
/// working directory, or (issue #311) under `output_dir`. Always generates
/// exactly three validators (no `--validator-count` knob). `opts` opens gates
/// and funds extra accounts (issue #311).
fn run_local(output_dir: Option<PathBuf>, opts: &DevnetOptions) -> Result<()> {
    println!("=== SUM Chain Local Testnet Setup ===\n");

    // Issue #311: the same layout under an existing, empty directory outside
    // the repository, checked before anything is written. Without it, the
    // working directory, exactly as before.
    if let Some(dir) = &output_dir {
        validate_local_output_dir(dir)?;
    }
    let root = output_dir.clone().unwrap_or_default();

    // Create directories
    fs::create_dir_all(root.join("keys"))?;
    fs::create_dir_all(root.join("genesis"))?;

    // Generate validator keys
    println!("Generating validator keys...");
    let mut validators = Vec::new();
    // Collected, then checked for duplicate accounts before any map is built
    // (#276).
    let mut alloc_entries: Vec<(String, u128)> = Vec::new();

    for i in 1..=3 {
        let keypair = KeyPair::generate();
        let pubkey = keypair.public_key().to_base58();
        let address = keypair.address().to_base58();

        // Save private key
        let key_path = root.join(format!("keys/validator{i}.json"));
        let key_json = serde_json::to_string_pretty(keypair.private_key().as_bytes())?;
        fs::write(&key_path, &key_json)?;

        println!("  Validator {}: {}", i, pubkey);
        println!("    Address: {}", address);
        println!("    Key saved to: {}", key_path.display());

        validators.push(pubkey);
        alloc_entries.push((address, 1_000_000_000_000_000_000u128)); // 1e18 SUM tokens
    }

    // Generate an extra account for testing
    println!("\nGenerating test account...");
    let test_keypair = KeyPair::generate();
    let _test_pubkey = test_keypair.public_key().to_base58();
    let test_address = test_keypair.address().to_base58();

    let key_json = serde_json::to_string_pretty(test_keypair.private_key().as_bytes())?;
    let test_key_path = root.join("keys/test_account.json");
    fs::write(&test_key_path, &key_json)?;

    println!("  Test account: {}", test_address);
    println!("    Key saved to: {}", test_key_path.display());

    alloc_entries.push((test_address, 1_000_000_000_000_000_000u128));
    // Issue #311: extra accounts (archives, a gateway, an operator).
    alloc_entries.extend(fund_entries(opts));
    let alloc = sumchain_genesis::alloc_from_entries(alloc_entries)?;

    // Create genesis
    println!("\nCreating genesis file...");
    let mut genesis = Genesis::new(
        1337, // Local testnet chain ID
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
        validators,
        alloc,
        ChainParams {
            block_time_ms: 2000,
            max_block_bytes: 1_000_000,
            max_txs_per_block: 1000,
            min_fee: 1,
            finality_depth: 3,             // 3 block confirmations for finality
            storage_fee_per_byte: 100,     // 100 base units per byte
            max_metadata_bytes: 16384,     // 16 KB max metadata
            min_contract_gas: 21000,       // Minimum gas for contract transactions
            max_contract_gas: 10_000_000,  // Maximum gas limit per transaction
            staking: None,                 // Use default staking params
            messaging: None,               // Use default messaging params
            docclass: None,                // Use default docclass params
            max_access_list_bytes: 16_384, // SNIP V2: 16 KB byte cap
            activation_grace_blocks: 50,   // SNIP V2: ~100s at 2s blocks
            abandonment_fee_percent: 10,   // SNIP V2: 10% retained on abandonment
            max_chunk_count_per_file: 1_048_576, // SNIP V2 v3.2: 1 TB at CHUNK_SIZE = 1 MB
            max_chunk_indices_per_tx: 65_536, // SNIP V2 v3.2: AcceptAssignmentV2 tx cap
            assignment_replication_factor: 3, // SNIP V2 v3.2: baseline R=3
            v2_enabled_from_height: Some(0), // local testnet: V2 active from genesis
            omninode_enabled_from_height: None, // OmniNode subprotocol off by default; opt in per-genesis
            education_enabled_from_height: Some(0), // local/dev: SRC-817/818 Education active from genesis (local only; mainnet/testnet stay None)
            contracts_enabled_from_height: None, // smart contracts dormant; coordinated consensus-breaking activation only
            governance_enabled_from_height: None, // on-chain governance dormant; coordinated activation only
            governance: None,                     // no governance params configured
            archive_unbonding_enabled_from_height: None, // issue #20: archive withdrawal dormant
            archive_unbonding_period_blocks: 201_600, // ~7 days at 3s blocks
            archive_reassignment_enabled_from_height: None, // issue #62: chunk reassignment dormant
            por_assignment_targeting_enabled_from_height: None, // issue #97: legacy PoR targeting
            service_grants_enabled_from_height: None, // 800B correction: claiming dormant
            monetary_policy_enabled_from_height: None, // 800B correction: gov release/mint dormant
            validator_inactivity_window_blocks: 20_160, // dormant design param
            validator_inactivity_warn_bps: 1_000, // dormant
            validator_inactivity_inactive_bps: 3_300, // dormant
            validator_inactivity_removal_bps: 5_000, // dormant
            validator_reclaim_delay_blocks: 201_600, // dormant
            assignment_aware_por_scheduler_enabled_from_height: None, // issue #100: scheduler dormant
            max_assignment_aware_challenges_per_block: 16,            // issue #100
            max_files_sampled_per_interval: 8,                        // issue #100
            max_chunks_sampled_per_file: 4,                           // issue #100
            inference_settlement_enabled_from_height: None, // issue #61: settlement dormant
            inference_settlement_max_dispute_window_blocks: 201_600,
            inference_settlement_max_session_duration_blocks: 2_592_000,
            inference_settlement_dispute_threshold_bps: None,
            inference_settlement_consistency_enabled_from_height: None, // issue #77: dormant
            inference_verifier_bonding_enabled_from_height: None,       // issue #78: dormant
            inference_verifier_unbonding_period_blocks: 201_600,
            omninode_sponsored_attestation_enabled_from_height: None, // issue #79: dormant
            compute_pool_enabled_from_height: None, // issue #118: compute-pool gate dormant (Genesis::validate refuses any Some)
            beacon_enabled_from_height: None, // issue #118: beacon gate dormant (Genesis::validate refuses any Some)
            // The application journal's own activation gate. `None` = the revert
            // boundary is OBSERVED from this node's journal history, which is the
            // production rule and not an off position: the write side is ungated,
            // so the first block a node publishes establishes the boundary.
            application_journal_enabled_from_height: None,
            // The account-state commitment's activation gate. Dormant, which is
            // the production configuration: turning it on changes the block
            // hash, so it is a coordinated consensus-breaking activation and
            // never a local default.
            //
            // `ChainParams::validate` requires the journal gate to be set and
            // no later than this one whenever this one is set; `None` here is
            // what makes the pair above legal rather than a startup refusal.
            account_root_enabled_from_height: None,
            // The eleven remediation gates from the activation audit. All
            // dormant, all for the same reason: each changes what a block
            // means, so each is a coordinated consensus-breaking activation and
            // none is a local convenience. `None` here is what an absent field
            // resolves to, so a testnet built from this file behaves exactly as
            // one built before the fields existed.
            nft_receipt_failure_enabled_from_height: None,
            docclass_stake_escrow_enabled_from_height: None,
            docclass_subject_index_split_enabled_from_height: None,
            docclass_revocation_standing_enabled_from_height: None,
            healthcare_authorization_enabled_from_height: None,
            legal_authorization_enabled_from_height: None,
            finance_authorization_enabled_from_height: None,
            employment_authorization_enabled_from_height: None,
            property_authorization_enabled_from_height: None,
            tax_authorization_enabled_from_height: None,
            subsystem_block_timestamp_enabled_from_height: None,
            subsystem_tx_index_enabled_from_height: None,
            subsystem_allocation_bound_enabled_from_height: None,
            subsystem_tx_write_set_bound_enabled_from_height: None,
            tax_proof_lifecycle_enabled_from_height: None,
            nft_token_authority_enabled_from_height: None,
            agreement_signature_integrity_enabled_from_height: None,
            healthcare_state_precondition_enabled_from_height: None,
            subsystem_proof_presence_enabled_from_height: None,
            nft_update_path_parity_enabled_from_height: None,
            subsystem_no_op_receipt_enabled_from_height: None,
            peer_protocol_declaration_required_from_height: None,
            docclass_issuer_authority_enabled_from_height: None,
            docclass_revocation_record_enabled_from_height: None,
            docclass_credential_schema_enabled_from_height: None,
            docclass_identity_binding_enabled_from_height: None,
            docclass_issuer_stake_requirement_enabled_from_height: None,
            nft_charged_receipt_enabled_from_height: None,
            nft_index_symmetry_enabled_from_height: None,
            nft_collection_id_nonce_enabled_from_height: None,
            subsystem_proof_unsupported_enabled_from_height: None,
            property_state_precondition_enabled_from_height: None,
            property_asset_relationship_enabled_from_height: None,
            agreement_party_authority_unsupported_enabled_from_height: None,
            healthcare_consent_subject_signature_enabled_from_height: None,
            subsystem_issuer_self_registration_unsupported_enabled_from_height: None,
            property_proof_submission_unsupported_enabled_from_height: None,
            nft_unpayable_royalty_refused_enabled_from_height: None,
            docclass_signature_unsupported_enabled_from_height: None,
            docclass_credential_validity_bound_enabled_from_height: None,
            docclass_unknown_attribute_refused_enabled_from_height: None,
            subsystem_ambiguous_policy_id_refused_enabled_from_height: None,
            nft_royalty_operation_unsupported_enabled_from_height: None,
            credential_schema_validation_enabled_from_height: None,
            contract_error_rollback_enabled_from_height: None,
            messaging_timestamp_units_enabled_from_height: None,
            node_registry_update_status_unsupported_enabled_from_height: None,
            archive_unbonding_own_challenges_enabled_from_height: None,
            por_attested_targets_enabled_from_height: None,
            strict_transaction_signatures_enabled_from_height: None,
            staking_submit_evidence_unsupported_enabled_from_height: None,
            messaging_sponsored_envelope_verification_enabled_from_height: None,
            messaging_fee_nonce_accounting_enabled_from_height: None,
            contract_metering_enabled_from_height: None,
            max_block_contract_gas: None,
            max_contract_deploy_gas: None,
            // C5 registry ingress (#128): dormant, refused if set.
            registry_enabled_from_height: None,
            registry_min_timelock_blocks: None,
            registry_max_approval_window: None,
            registry_test_limits: None,
            // Planned validator maintenance (#248): dormant, refused if set.
            validator_maintenance_enabled_from_height: None,
            validator_maintenance_test_limits: None,
            beacon_params: None, // issue #127: beacon parameter surface absent by default
            beacon_schedule: None, // issue #127: beacon height->epoch schedule absent by default
            compute_pool_params: None, // issue #215: compute-pool parameter surface absent by default
            messaging_sponsored_registration_enabled_from_height: None, // issue #145: sponsored registration dormant (coordinated activation only)
            membership: None, // issue #351: G5 membership surface dormant, refused at every genesis load
        },
    );
    // Issue #311: gates the caller opened, then the usual validation.
    apply_gate_overrides(&mut genesis.params, &opts.gates)?;

    genesis.validate()?;
    let genesis_path = root.join("genesis/local_genesis.json");
    genesis.to_file(&genesis_path)?;
    println!("  Genesis saved to: {}", genesis_path.display());
    print_options(opts);

    println!("\n=== Setup Complete ===");
    if let Some(dir) = &output_dir {
        return print_output_dir_recipe(dir);
    }

    println!("\nTo start the testnet, run:");
    println!("  # Terminal 1 - Validator 1");
    println!("  cargo run --bin sumchain -- run \\");
    println!("    --genesis genesis/local_genesis.json \\");
    println!("    --data-dir data/validator1 \\");
    println!("    --validator-key keys/validator1.json \\");
    println!("    --p2p-addr /ip4/0.0.0.0/tcp/30301 \\");
    println!("    --rpc-addr 127.0.0.1:8545 \\");
    println!("    --health-addr 127.0.0.1:9101");
    println!();
    println!("  # Terminal 2 - Validator 2");
    println!("  cargo run --bin sumchain -- run \\");
    println!("    --genesis genesis/local_genesis.json \\");
    println!("    --data-dir data/validator2 \\");
    println!("    --validator-key keys/validator2.json \\");
    println!("    --p2p-addr /ip4/0.0.0.0/tcp/30302 \\");
    println!("    --rpc-addr 127.0.0.1:8546 \\");
    println!("    --health-addr 127.0.0.1:9102 \\");
    println!("    --bootnodes /ip4/127.0.0.1/tcp/30301");
    println!();
    println!("  # Terminal 3 - Validator 3");
    println!("  cargo run --bin sumchain -- run \\");
    println!("    --genesis genesis/local_genesis.json \\");
    println!("    --data-dir data/validator3 \\");
    println!("    --validator-key keys/validator3.json \\");
    println!("    --p2p-addr /ip4/0.0.0.0/tcp/30303 \\");
    println!("    --rpc-addr 127.0.0.1:8547 \\");
    println!("    --health-addr 127.0.0.1:9103 \\");
    println!("    --bootnodes /ip4/127.0.0.1/tcp/30301");
    println!();
    println!("  # Terminal 4 - Full Node (non-validator)");
    println!("  cargo run --bin sumchain -- run \\");
    println!("    --genesis genesis/local_genesis.json \\");
    println!("    --data-dir data/fullnode \\");
    println!("    --p2p-addr /ip4/0.0.0.0/tcp/30304 \\");
    println!("    --rpc-addr 127.0.0.1:8548 \\");
    println!("    --health-addr 127.0.0.1:9104 \\");
    println!("    --bootnodes /ip4/127.0.0.1/tcp/30301");

    Ok(())
}

/// The issue #311 options in force, if any.
fn print_options(opts: &DevnetOptions) {
    for g in &opts.gates {
        println!("  enabled gate:      {} = {}", g.field, g.height);
    }
    for f in &opts.fund {
        println!(
            "  funded:            {} ({} base units)",
            f.address, f.amount
        );
    }
}

/// Issue #311: the start commands for a `--mode local --output-dir <dir>`
/// testnet, with absolute paths.
///
/// Every node also gets `<dir>/config/<node>.toml`, a config file holding only
/// its health/readiness address. The health server otherwise binds
/// `0.0.0.0:8546` for every node, which validator 2's JSON-RPC address and the
/// other nodes' health servers collide with on one host (sum-chain #353).
fn print_output_dir_recipe(dir: &std::path::Path) -> Result<()> {
    let dir = dir.canonicalize()?;
    let config_dir = dir.join("config");
    fs::create_dir(&config_dir)?;
    let nodes = [
        ("Validator 1", "validator1", Some("keys/validator1.json"), 1),
        ("Validator 2", "validator2", Some("keys/validator2.json"), 2),
        ("Validator 3", "validator3", Some("keys/validator3.json"), 3),
        ("Full Node (non-validator)", "fullnode", None, 4),
    ];
    println!("\nTo start the testnet, run (from the repository):");
    for (title, name, key, n) in nodes {
        let config = config_dir.join(format!("{name}.toml"));
        fs::write(&config, format!("[health]\naddr = \"127.0.0.1:910{n}\"\n"))?;
        println!();
        println!("  # Terminal {n} - {title}");
        println!("  cargo run --bin sumchain -- run \\");
        println!("    --config {} \\", config.display());
        println!(
            "    --genesis {} \\",
            dir.join("genesis/local_genesis.json").display()
        );
        println!(
            "    --data-dir {} \\",
            dir.join("data").join(name).display()
        );
        if let Some(key) = key {
            println!("    --validator-key {} \\", dir.join(key).display());
        }
        println!("    --p2p-addr /ip4/0.0.0.0/tcp/3030{n} \\");
        if n == 1 {
            println!("    --rpc-addr 127.0.0.1:8545");
        } else {
            println!("    --rpc-addr 127.0.0.1:854{} \\", 4 + n);
            println!("    --bootnodes /ip4/127.0.0.1/tcp/30301");
        }
    }
    Ok(())
}
