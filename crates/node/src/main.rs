//! SUM Chain Node
//!
//! Full node implementation that ties together all components.

use std::panic;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
#[allow(unused_imports)]
use sumchain_consensus::ConsensusEngine; // Used via trait object
use sumchain_crypto::{sign, KeyPair};
use sumchain_genesis::Genesis;
use sumchain_p2p::NetworkConfig;
use sumchain_rpc::{RateLimitConfig, RpcAuthConfig};
use sumchain_state::StateManager;
use sumchain_storage::Database;
use tracing::{error, info};
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

mod config;
mod consensus_wrapper;
mod docclass_cli;
mod employment_cli;
mod finality_signer;
mod finality_verifier;
mod node;
mod tx_broadcaster;

use config::NodeConfig;
use node::Node;
pub use tx_broadcaster::{TxBroadcaster, TxBroadcasterConfig, TxBroadcasterStats};

/// Node version from Cargo.toml
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Git commit hash (set at build time, or "unknown")
pub const GIT_HASH: &str = match option_env!("GIT_HASH") {
    Some(hash) => hash,
    None => "unknown",
};

#[derive(Parser)]
#[command(name = "sumchain")]
#[command(about = "SUM Chain Node", long_about = None)]
// `-V` prints the package version; `--version` prints the exact commit this
// binary was built from. The commit is how a running validator is identified
// against a rollout record -- the package version alone spans hundreds of
// commits. clap has no const way to join the two strings, so they are the two
// forms of the same flag rather than one line.
#[command(version, long_version = GIT_HASH)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a full node
    Run {
        /// Path to node config file (TOML format)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Path to genesis file (overrides config)
        #[arg(short, long)]
        genesis: Option<PathBuf>,

        /// Data directory (overrides config)
        #[arg(short, long)]
        data_dir: Option<PathBuf>,

        /// RPC listen address (overrides config)
        #[arg(long)]
        rpc_addr: Option<String>,

        /// Health/readiness server listen address (overrides config
        /// `[health] addr`; default 0.0.0.0:8546). Give each node on one host
        /// its own, as it is bound whether or not anything probes it
        #[arg(long)]
        health_addr: Option<String>,

        /// P2P listen address (overrides config)
        #[arg(long)]
        p2p_addr: Option<String>,

        /// Bootstrap nodes (overrides config)
        #[arg(long)]
        bootnodes: Option<Vec<String>>,

        /// Validator key file (overrides config)
        #[arg(long)]
        validator_key: Option<PathBuf>,

        /// RPC API key for authentication (overrides config)
        #[arg(long)]
        rpc_api_key: Option<String>,

        /// Enable RPC rate limiting (overrides config)
        #[arg(long)]
        rpc_rate_limit: Option<bool>,

        /// RPC rate limit: requests per second per IP (overrides config)
        #[arg(long)]
        rpc_rps: Option<u32>,

        /// RPC rate limit: burst size (overrides config)
        #[arg(long)]
        rpc_burst: Option<u32>,

        /// Serve the DEPRECATED DocClass custodial signing methods, which take a
        /// caller's private key (overrides config; default false)
        #[arg(long)]
        rpc_unsafe_custodial_docclass_methods: Option<bool>,

        /// Serve the DEPRECATED employment custodial signing methods, which take
        /// a caller's private key (overrides config; default false)
        #[arg(long)]
        rpc_unsafe_custodial_employment_methods: Option<bool>,

        /// Log level (overrides config)
        #[arg(long)]
        log_level: Option<String>,

        /// Output logs in JSON format (overrides config)
        #[arg(long)]
        log_json: Option<bool>,
    },

    /// Initialize a new chain from genesis
    Init {
        /// Path to genesis file
        #[arg(short, long)]
        genesis: PathBuf,

        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,
    },

    /// Generate a new keypair
    Keygen {
        /// Output file path
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Show node info
    Info {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,
    },

    /// Generate a new RPC API key
    GenApiKey,

    /// Generate an example configuration file
    GenConfig {
        /// Output file path
        #[arg(short, long, default_value = "config.toml")]
        output: PathBuf,
    },

    /// Create a backup of the database
    Backup {
        /// Data directory to backup
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// Backup destination directory
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Restore database from a backup
    ///
    /// Not part of any upgrade or recovery procedure, and never run over
    /// accepted history. It refuses to change the existing database's migration
    /// provenance: the consensus-configuration record and its history must be
    /// identical in the backup, and a start marker the existing database holds
    /// must be held by the backup at the same record state. A backup whose
    /// provenance cannot be read is refused. There is no flag that bypasses
    /// this.
    Restore {
        /// Backup directory to restore from
        #[arg(short, long)]
        backup: PathBuf,

        /// Target data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// Overwrite an existing target. Does not bypass the provenance check
        /// above.
        #[arg(long)]
        force: bool,

        /// Acknowledge that a MISSING target path is a new node's data
        /// directory. Required when the backup holds no start marker: such a
        /// backup predates every normal start of this binary on that database,
        /// and restoring it into an empty path yields a database the binary
        /// cannot tell from one that was never moved. Not a bypass: an existing
        /// target keeps the provenance comparison whatever this flag says.
        #[arg(long)]
        new_node: bool,
    },

    /// List available backups
    ListBackups {
        /// Directory containing backups
        #[arg(short, long, default_value = "backups")]
        backups_dir: PathBuf,
    },

    /// Compact database to reclaim space
    Compact {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,
    },

    /// Show key info (public key and address) from a key file
    KeyInfo {
        /// Path to key file
        #[arg(short, long)]
        key: PathBuf,
    },

    /// Transfer Koppa to another address
    Transfer {
        /// Sender's key file
        #[arg(short, long)]
        key: PathBuf,

        /// Recipient address (base58)
        #[arg(short, long)]
        to: String,

        /// Amount in Koppa (e.g., "100" or "1.5")
        #[arg(short, long)]
        amount: String,

        /// RPC endpoint URL
        #[arg(long, default_value = "http://localhost:8545")]
        rpc: String,

        /// Transaction fee in base units (default: 1000000 = 0.001 Koppa)
        #[arg(long, default_value = "1000000")]
        fee: u128,
    },

    /// DocClass issuer and academic-credential transactions, built and signed
    /// locally; the key never leaves this machine
    Docclass(docclass_cli::DocclassArgs),

    /// Employment issuer and credential transactions, built and signed
    /// locally; the key never leaves this machine
    Employment(employment_cli::EmploymentArgs),

    /// Wipe employment data (SRC-88X) from the database
    WipeEmployment {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
    },

    /// Roll back the chain tip to a target height (recovery tool).
    /// Node must be stopped. Reverts state diffs, deletes blocks above target,
    /// and resets latest_block_hash / latest_block_height.
    Rollback {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// Target height to roll back to (must be < current tip)
        #[arg(long)]
        to_height: u64,

        /// Maximum number of blocks allowed to roll back (safety guard)
        #[arg(long, default_value = "10")]
        max_blocks: u64,

        /// Genesis file, so the chain's own application-journal activation
        /// height is honoured exactly.
        ///
        /// Without it the boundary is OBSERVED from the journal history this
        /// database holds, which is right for the production `None` gate and
        /// may differ from a chain that pins one. Pass it on any chain that
        /// sets `application_journal_enabled_from_height`.
        #[arg(long)]
        genesis: Option<PathBuf>,

        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
    },

    /// Record the disk budget this node is provisioned for, so it stops
    /// PRODUCING blocks before it runs out of space.
    ///
    /// Pruning ships disabled, so the undo families grow for the life of the
    /// database. With a budget recorded, a node warns at 80% and refuses to
    /// produce at 95%; unbudgeted (the default) nothing changes. Producing is
    /// braked and importing is not, so this DELAYS exhaustion rather than
    /// preventing it — the remedy is more disk, or a pruner.
    SetDiskBudget {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// Budget in bytes. `0` clears it and restores unbudgeted behaviour.
        #[arg(long)]
        bytes: u64,
    },

    /// Export every registered SRC-201 messaging public key to NDJSON.
    ///
    /// Read-only, and the diagnostic half of the pair: two operators who suspect
    /// their registries disagree export and diff. The import half will only
    /// replay an export into a database at genesis with an empty registry — see
    /// `import-registered-keys` — so this is not a migration path for a running
    /// chain. On a running chain a diverged registry is repaired by resync.
    ///
    /// Node must be stopped on the source data dir.
    ExportRegisteredKeys {
        /// Data directory to read from
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// Output file path. Use "-" or omit to write to stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Seed the SRC-201 messaging public-key registry from NDJSON — AT GENESIS
    /// ONLY.
    ///
    /// REFUSED unless this database has executed no block above genesis, holds
    /// no registration of its own, and has not already been seeded.
    /// `MESSAGING_PUBLIC_KEYS` is read by consensus, so a node whose copy
    /// differs from its peers' produces different receipts for identical
    /// blocks — and nothing afterwards can tell a seeded row from a registered
    /// one, which is why a mid-chain import has no remedy but a resync. Above
    /// genesis, resync is the answer; this command will not pretend otherwise.
    ///
    /// A seed is a COORDINATED INITIAL CONDITION, exactly like a genesis edit:
    /// every validator must seed the same set, or they are forked from block
    /// one. The command records a permanent marker carrying a digest of what it
    /// wrote, reported in the startup log on every later start and served on
    /// `chain_getSyncCapability`, so the set can be compared across the
    /// validator set before the first messaging transaction.
    ///
    /// Node must be stopped on the target data dir.
    ImportRegisteredKeys {
        /// Data directory to write to
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// Input file path. Use "-" or omit to read from stdin.
        #[arg(short, long)]
        input: Option<PathBuf>,

        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
    },

    /// Acknowledge a change to this database's consensus-configuration
    /// baseline (#268). Node must be stopped.
    ///
    /// A node refuses to start when the configuration it computes from its
    /// genesis and binary differs from the baseline recorded in its database in
    /// anything other than an activation height still ahead of the chain. After
    /// a coordinated binary or genesis change, the operator names BOTH
    /// commitments here — the recorded one and the one this binary computes —
    /// and the change is appended to the database's transition history.
    ///
    /// Local only. It records that this operator accepted the change on this
    /// node; it makes no other node agree, activates nothing, edits no genesis
    /// and rewrites no block. It refuses a change to a gate the chain has
    /// passed, to the chain identity, or to a consensus rule code.
    AcknowledgeConsensusConfig {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// Genesis file the node will start with
        #[arg(short, long)]
        genesis: PathBuf,

        /// The commitment recorded in this database, exactly
        #[arg(long)]
        old: String,

        /// The commitment this binary computes from --genesis, exactly
        #[arg(long)]
        new: String,

        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
    },

    /// Move this database's consensus-configuration baseline (#268) to the
    /// configuration schema this binary records, on a stopped node.
    ///
    /// The recorded rules are re-encoded, not changed: every field the newer
    /// schema adds is recorded absent, which is the behaviour the node already
    /// runs. The previous encoding stays in the append-only history. The
    /// operator names BOTH commitments: `--show` prints them without writing,
    /// and the node prints them at start when a transition is available.
    ///
    /// Local only. It authorizes nothing on the network and activates nothing.
    /// A binary that records the schema the database already holds refuses.
    /// Until a normal start is first attempted on the moved record,
    /// `revert-consensus-config-schema` can undo the move; that attempt closes
    /// the revert, whatever the start then does.
    AcknowledgeConsensusConfigSchema {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// The commitment recorded in this database, exactly
        #[arg(long, required_unless_present = "show")]
        old: Option<String>,

        /// The commitment of the recorded configuration in the newer schema, exactly
        #[arg(long, required_unless_present = "show")]
        new: Option<String>,

        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,

        /// Print the move this binary would make, with both commitments exactly
        /// as `--old` and `--new` take them, and exit. Opens the database
        /// read-only and writes nothing; meant for a stopped node.
        #[arg(long, conflicts_with_all = ["old", "new", "yes"])]
        show: bool,
    },

    /// PRE-START ONLY: undo this binary's consensus-configuration schema move
    /// (#268) on a stopped node that has not run on the moved record.
    ///
    /// For an upgrade abandoned after `acknowledge-consensus-config-schema`
    /// and before the node's first start: a binary that does not read the
    /// newer schema refuses the moved record. This writes back exactly the
    /// record the move replaced, which the move kept, and removes the move's
    /// history entry, so the configuration rows are byte for byte what they
    /// were before the move. It touches no block, no state and no other row;
    /// it is not a rollback of the chain.
    ///
    /// Refused unless the move is the last recorded change, no normal start
    /// has been attempted since (every start writes a marker first, before any
    /// other write, whatever the start then does), and the chain is still
    /// exactly at the height the move was made at, with no block above it.
    /// Once a start has been attempted on the moved record, recovery is forward
    /// only, with a binary that reads the newer schema. The operator names
    /// BOTH commitments: `--show` prints them, the head and the start marker
    /// without writing.
    RevertConsensusConfigSchema {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// The commitment recorded in this database (the moved record), exactly
        #[arg(long, required_unless_present = "show")]
        old: Option<String>,

        /// The commitment the move replaced, which is restored, exactly
        #[arg(long, required_unless_present = "show")]
        new: Option<String>,

        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,

        /// Print the revert this binary would make, with both commitments
        /// exactly as `--old` and `--new` take them, or why none is available,
        /// and exit. Opens the database read-only and writes nothing.
        #[arg(long, conflicts_with_all = ["old", "new", "yes"])]
        show: bool,
    },

    /// Inspect SNIP V2 metadata rows in the database (read-only). Used as a
    /// pre-flight before deploying any V2 schema-bump binary: a non-zero file
    /// or owner-index count means the positional bincode shape on disk must
    /// match the binary, so a schema-changing upgrade is unsafe without a
    /// versioned-row migration. Safe to run on a stopped node; opens the DB
    /// read-only.
    InspectV2Rows {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,
    },

    /// Check a STOPPED node's local finality record exactly as this binary's
    /// start does, and write nothing. Run it with the new binary on every
    /// validator's data directory before installing it: a start refuses a
    /// record that cannot be read, holds one key without the other, is above
    /// the head or does not name the canonical block at its height. Opens the
    /// database read-only; exits 2 when the start would refuse. It checks the
    /// finality record only, not everything a start checks.
    CheckFinalityRecord {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,
    },

    /// Check a STOPPED node's stored validator-set rows before an upgrade to
    /// the validator-set rules, and write nothing: the rules' stored-row check,
    /// run against the schedule given by --epoch-length and
    /// --activation-height, must find no legacy validator_sets row, no vset/
    /// row and no malformed key. Opens the database read-only. Exit status: 0
    /// when it finds none; 2 when it finds one or cannot scan the rows; 1 when
    /// nothing was checked (no schedule, an epoch length of 0, no data
    /// directory, no database, no head).
    CheckMembershipRows {
        /// Data directory
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,

        /// The schedule's epoch length L, above 0 (required)
        #[arg(long)]
        epoch_length: Option<u64>,

        /// The schedule's activation height A (required)
        #[arg(long)]
        activation_height: Option<u64>,
    },

    /// The durable finality signer (#350, G2-b): `init` once on a stopped
    /// validator, `status` to inspect it read-only. DORMANT: this binary
    /// produces no finality votes, and `run` never opens the signer.
    Signer(finality_signer::SignerArgs),
}

#[tokio::main]
async fn main() -> Result<()> {
    // Set up panic hook for better crash reporting
    setup_panic_hook();

    let cli = Cli::parse();

    match cli.command {
        Commands::Run {
            config,
            genesis,
            data_dir,
            rpc_addr,
            health_addr,
            p2p_addr,
            bootnodes,
            validator_key,
            rpc_api_key,
            rpc_rate_limit,
            rpc_rps,
            rpc_burst,
            rpc_unsafe_custodial_docclass_methods,
            rpc_unsafe_custodial_employment_methods,
            log_level,
            log_json,
        } => {
            // Load config file if provided, otherwise use defaults
            let mut cfg = match &config {
                Some(path) => {
                    NodeConfig::from_file(path)
                        .with_context(|| format!("Failed to load config from {:?}", path))?
                }
                None => NodeConfig::default(),
            };

            // Apply CLI overrides (CLI takes precedence over config file)
            if let Some(g) = genesis {
                cfg.node.genesis = g;
            }
            if let Some(d) = data_dir {
                cfg.node.data_dir = d;
            }
            if let Some(v) = validator_key {
                cfg.node.validator_key = Some(v);
            }
            if let Some(addr) = p2p_addr {
                cfg.network.listen_addr = addr;
            }
            if let Some(nodes) = bootnodes {
                cfg.network.bootnodes = nodes;
            }
            if let Some(addr) = rpc_addr {
                cfg.rpc.addr = addr;
            }
            if let Some(addr) = health_addr {
                cfg.health.addr = addr;
            }
            if let Some(key) = rpc_api_key {
                cfg.rpc.api_key = Some(key);
            }
            if let Some(enabled) = rpc_rate_limit {
                cfg.rpc.rate_limit_enabled = enabled;
            }
            if let Some(rps) = rpc_rps {
                cfg.rpc.rate_limit_rps = rps;
            }
            if let Some(burst) = rpc_burst {
                cfg.rpc.rate_limit_burst = burst;
            }
            if let Some(on) = rpc_unsafe_custodial_docclass_methods {
                cfg.rpc.unsafe_custodial_docclass_methods = on;
            }
            if let Some(on) = rpc_unsafe_custodial_employment_methods {
                cfg.rpc.unsafe_custodial_employment_methods = on;
            }
            if let Some(level) = log_level {
                cfg.logging.level = level;
            }
            if let Some(json) = log_json {
                cfg.logging.json = json;
            }

            // Initialize logging
            init_logging(&cfg.logging.level, cfg.logging.json)?;

            // Print startup banner
            print_banner();

            if config.is_some() {
                info!("Loaded configuration from {:?}", config.as_ref().unwrap());
            }

            // Load genesis
            let genesis_file = &cfg.node.genesis;
            let genesis = Genesis::from_file(genesis_file)
                .with_context(|| format!("Failed to load genesis from {:?}", genesis_file))?;

            info!("Loaded genesis for chain {}", genesis.chain_id);

            // Load validator key if provided
            let validator_key = if let Some(key_path) = &cfg.node.validator_key {
                let key_json = std::fs::read_to_string(key_path)
                    .with_context(|| format!("Failed to read validator key from {:?}", key_path))?;
                let key_bytes: [u8; 32] = serde_json::from_str(&key_json)
                    .with_context(|| "Failed to parse validator key")?;
                Some(KeyPair::from_bytes(key_bytes))
            } else {
                None
            };

            // Setup RPC authentication
            let rpc_auth_config = match &cfg.rpc.api_key {
                Some(key) => {
                    info!("RPC authentication enabled");
                    RpcAuthConfig::with_api_key(key.clone())
                }
                None => RpcAuthConfig::disabled(),
            };

            // Setup RPC rate limiting
            let rpc_rate_limit_config = if cfg.rpc.rate_limit_enabled {
                info!("RPC rate limiting enabled: {} req/s, burst {}",
                    cfg.rpc.rate_limit_rps, cfg.rpc.rate_limit_burst);
                RateLimitConfig::with_limits(cfg.rpc.rate_limit_rps, cfg.rpc.rate_limit_burst)
            } else {
                RateLimitConfig::disabled()
            };

            // Create node with persistent node key
            let node_key_file = cfg.node.data_dir.join("node.key");
            let mut node = Node::with_rpc_config(
                cfg.node.data_dir.clone(),
                genesis,
                validator_key,
                NetworkConfig {
                    listen_addr: cfg.network.listen_addr,
                    bootnodes: cfg.network.bootnodes,
                    node_key_file: Some(node_key_file),
                    ..Default::default()
                },
                cfg.rpc.addr.parse().context("Invalid RPC address")?,
                cfg.health.addr.parse().context("Invalid health address")?,
                rpc_auth_config,
                rpc_rate_limit_config,
                cfg.consensus,
            )?;
            node.apply_rpc_contract_limits(&cfg.rpc);
            node.apply_rpc_custodial_signing(&cfg.rpc);
            node.apply_mempool_policy(&cfg.mempool);

            // Run node
            node.run().await?;
        }

        Commands::Init { genesis, data_dir } => {
            init_logging("info", false)?;

            info!("Initializing chain from genesis");

            let genesis = Genesis::from_file(&genesis)
                .with_context(|| format!("Failed to load genesis from {:?}", genesis))?;

            // Create data directory
            std::fs::create_dir_all(&data_dir)?;

            // Open database
            let db = Database::open_default(&data_dir)?;
            let state = StateManager::new(Arc::new(db), genesis.chain_id);

            // Initialize state from genesis
            state.init_from_genesis(&genesis)?;

            info!("Chain initialized successfully");
            info!("Chain ID: {}", genesis.chain_id);
            info!("Validators: {}", genesis.validators.len());
            info!("Prefunded accounts: {}", genesis.alloc.len());
        }

        Commands::Keygen { output } => {
            let keypair = KeyPair::generate();

            // Save private key as JSON
            let key_json = serde_json::to_string_pretty(keypair.private_key().as_bytes())?;
            std::fs::write(&output, &key_json)?;

            println!("Generated new keypair");
            println!("Public key: {}", keypair.public_key().to_base58());
            println!("Address: {}", keypair.address().to_base58());
            println!("Private key saved to: {:?}", output);
        }

        Commands::Info { data_dir } => {
            init_logging("info", false)?;

            // Read-only: a stopped node's directory is inspected, never
            // changed, and no start marker is written.
            let db = Database::open_read_only(&data_dir)
                .with_context(|| format!("cannot open {data_dir:?} read-only"))?;
            let block_store = sumchain_storage::BlockStore::new(&db);

            match block_store.get_latest()? {
                Some(block) => {
                    println!("SUM Chain Node v{}", VERSION);
                    println!();
                    println!("Chain info:");
                    println!("  Latest height: {}", block.height());
                    println!("  Latest hash:   {}", block.hash());
                    println!("  State root:    {}", block.header.state_root);

                    // Show finality info if available
                    if let Ok(Some(finalized_height)) = block_store.get_finalized_height() {
                        let finalized_hash = block_store.get_finalized_hash()?.unwrap_or_default();
                        println!();
                        println!("Finality:");
                        println!("  Finalized height: {}", finalized_height);
                        println!("  Finalized hash:   {}", finalized_hash);
                        println!("  Pending blocks:   {}", block.height().saturating_sub(finalized_height));
                    }
                }
                None => {
                    println!("Chain not initialized. Run 'sumchain init' first.");
                }
            }
        }

        Commands::GenApiKey => {
            let api_key = sumchain_rpc::generate_api_key();
            println!("Generated RPC API key:");
            println!("{}", api_key);
            println!();
            println!("Use it with: sumchain run --rpc-api-key {}", api_key);
        }

        Commands::GenConfig { output } => {
            let config = NodeConfig::example_config();
            std::fs::write(&output, &config)
                .with_context(|| format!("Failed to write config to {:?}", output))?;
            println!("Example configuration written to: {:?}", output);
            println!();
            println!("Edit the file to customize your node settings, then run:");
            println!("  sumchain run --config {:?}", output);
        }

        Commands::Backup { data_dir, output } => {
            init_logging("info", false)?;

            info!("Creating database backup");

            // Open database in read-only mode
            let db = Database::open_default(&data_dir)?;

            // Create backup
            let backup_info = db.create_backup(&output)?;

            println!("Backup created successfully!");
            println!("  Path: {:?}", backup_info.path);
            println!("  Size: {}", backup_info.size_human());
        }

        Commands::Restore {
            backup,
            data_dir,
            force,
            new_node,
        } => {
            use sumchain_consensus::consensus_config as ccfg;

            init_logging("info", false)?;

            // Check if target exists
            if data_dir.exists() && !force {
                anyhow::bail!(
                    "Target directory {:?} already exists. Use --force to overwrite.",
                    data_dir
                );
            }

            // The backup's migration provenance, read from the backup itself
            // (a checkpoint is a complete database): its start marker and its
            // consensus-configuration rows. Unreadable means refused.
            let backup_provenance = {
                let b = Database::open_read_only(&backup).with_context(|| {
                    format!(
                        "refusing to restore: cannot open the backup {backup:?} read-only, so \
                         its migration provenance cannot be established"
                    )
                })?;
                ccfg::migration_provenance(&b).map_err(|e| {
                    anyhow::anyhow!(
                        "refusing to restore: the backup's migration provenance cannot be \
                         established ({e})"
                    )
                })?
            };
            // A missing target has nothing to compare with. A backup that holds
            // no start marker predates every normal start of this binary on
            // that database; restored into an empty path it comes back as a
            // database the binary cannot tell from one that was never moved,
            // which is how a validator's directory moved aside and a pre-move
            // copy restored in its place would look. So that restore needs the
            // operator's explicit word that the path is a new node's. The
            // backup's head and record schema are printed first.
            if !data_dir.exists() {
                let b = Database::open_read_only(&backup).with_context(|| {
                    format!("refusing to restore: cannot open the backup {backup:?} read-only")
                })?;
                let blocks = sumchain_storage::schema::BlockStore::new(&b);
                let head = match (blocks.get_latest_height()?, blocks.get_latest_hash()?) {
                    (Some(h), Some(hash)) => format!("{h} {hash}"),
                    _ => "none".to_string(),
                };
                let schema = ccfg::read_record(&b)
                    .ok()
                    .flatten()
                    .map_or("none".to_string(), |r| r.config.schema().number.to_string());
                drop(b);
                println!("The target {data_dir:?} does not exist.");
                println!("  Backup head:                   {head}");
                println!("  Backup configuration schema:   {schema}");
                println!(
                    "  Backup start marker:           {}",
                    match &backup_provenance.marker {
                        Some(m) => format!("attempt {} at {:?}", m.attempt, m.record),
                        None => "none".to_string(),
                    }
                );
                if backup_provenance.marker.is_none() && !new_node {
                    anyhow::bail!(
                        "refusing to restore into the missing target {data_dir:?}: the backup \
                         holds no start marker, so the result would be a database this binary \
                         cannot tell from one that was never moved (the way a validator's \
                         directory moved aside and a pre-move copy restored in its place would \
                         look). If this path is a new node's data directory, pass --new-node. \
                         Nothing was created"
                    );
                }
            }
            // An existing database keeps its protection: the record history
            // and the start marker's record state must survive the restore.
            // There is no flag that bypasses this, --new-node included.
            if data_dir.exists() {
                let current = {
                    let t = Database::open_read_only(&data_dir).with_context(|| {
                        format!(
                            "refusing to restore: cannot open the existing database \
                             {data_dir:?} read-only, so its migration provenance cannot be \
                             established"
                        )
                    })?;
                    ccfg::migration_provenance(&t).map_err(|e| {
                        anyhow::anyhow!(
                            "refusing to restore: the existing database's migration \
                             provenance cannot be established ({e})"
                        )
                    })?
                };
                ccfg::restore_preserves_provenance(&current, &backup_provenance).map_err(
                    |why| {
                        anyhow::anyhow!(
                            "refusing to restore: {why}. Nothing was changed. There is no \
                             force bypass; recovery after a consensus-configuration schema \
                             move is forward only"
                        )
                    },
                )?;
            }

            info!("Restoring database from backup");

            Database::restore_from_backup(&backup, &data_dir)?;
            println!(
                "Migration provenance preserved: start marker {}, {} consensus-configuration \
                 row(s)",
                match &backup_provenance.marker {
                    Some(m) => format!("attempt {} at {:?}", m.attempt, m.record),
                    None => "none".to_string(),
                },
                backup_provenance
                    .rows
                    .iter()
                    .filter(|(k, _)| k.starts_with(b"consensus_config/"))
                    .count()
            );

            println!("Database restored successfully!");
            println!("  From: {:?}", backup);
            println!("  To:   {:?}", data_dir);
        }

        Commands::ListBackups { backups_dir } => {
            let backups = Database::list_backups(&backups_dir)?;

            if backups.is_empty() {
                println!("No backups found in {:?}", backups_dir);
            } else {
                println!("Available backups in {:?}:", backups_dir);
                println!();
                for (i, backup) in backups.iter().enumerate() {
                    let datetime = chrono_format_timestamp(backup.timestamp);
                    println!(
                        "  {}. {:?}",
                        i + 1,
                        backup.path.file_name().unwrap_or_default()
                    );
                    println!("     Size: {}", backup.size_human());
                    println!("     Created: {}", datetime);
                    println!();
                }
            }
        }

        Commands::Compact { data_dir } => {
            init_logging("info", false)?;

            info!("Compacting database");

            let db = Database::open_default(&data_dir)?;

            // Get size before
            let size_before = db.approximate_size();

            // Compact
            db.compact()?;

            // Get size after
            let size_after = db.approximate_size();

            println!("Database compacted successfully!");
            println!("  Size before: {} bytes", size_before);
            println!("  Size after:  {} bytes", size_after);
            if size_before > size_after {
                println!(
                    "  Saved:       {} bytes",
                    size_before.saturating_sub(size_after)
                );
            }
        }

        Commands::KeyInfo { key } => {
            let key_json = std::fs::read_to_string(&key)
                .with_context(|| format!("Failed to read key file: {:?}", key))?;
            let key_bytes: [u8; 32] = serde_json::from_str(&key_json)
                .with_context(|| "Failed to parse key file (expected JSON array of 32 bytes)")?;

            let keypair = KeyPair::from_bytes(key_bytes);

            println!("Key Info:");
            println!("  File:       {:?}", key);
            println!("  Public Key: {}", keypair.public_key().to_base58());
            println!("  Address:    {}", keypair.address().to_base58());
        }

        Commands::Transfer {
            key,
            to,
            amount,
            rpc,
            fee,
        } => {
            use sumchain_primitives::{Address, SignedTransaction, TransactionV2};

            // Load sender key
            let key_json = std::fs::read_to_string(&key)
                .with_context(|| format!("Failed to read key file: {:?}", key))?;
            let key_bytes: [u8; 32] = serde_json::from_str(&key_json)
                .with_context(|| "Failed to parse key file")?;
            let keypair = KeyPair::from_bytes(key_bytes);

            // Parse recipient address
            let to_addr = Address::from_base58(&to)
                .or_else(|_| Address::from_hex(&to))
                .with_context(|| format!("Invalid recipient address: {}", to))?;

            // Parse amount (Koppa to base units, 9 decimals)
            let amount_base: u128 = if amount.contains('.') {
                let parts: Vec<&str> = amount.split('.').collect();
                let whole: u128 = parts[0].parse().with_context(|| "Invalid amount")?;
                let frac_str = parts.get(1).unwrap_or(&"0");
                let frac_padded = format!("{:0<9}", frac_str);
                let frac: u128 = frac_padded[..9].parse().with_context(|| "Invalid amount")?;
                whole * 1_000_000_000 + frac
            } else {
                let whole: u128 = amount.parse().with_context(|| "Invalid amount")?;
                whole * 1_000_000_000
            };

            println!("Transfer Details:");
            println!("  From:   {}", keypair.address().to_base58());
            println!("  To:     {}", to_addr.to_base58());
            println!("  Amount: {} Koppa ({} base units)", amount, amount_base);
            println!("  Fee:    {} base units", fee);
            println!("  RPC:    {}", rpc);
            println!();

            // Query chain ID and nonce from RPC
            let client = reqwest::blocking::Client::new();

            // Get chain ID
            let chain_id_resp: serde_json::Value = client
                .post(&rpc)
                .json(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "chain_id",
                    "params": [],
                    "id": 1
                }))
                .send()
                .with_context(|| "Failed to connect to RPC")?
                .json()
                .with_context(|| "Failed to parse chain_id response")?;

            let chain_id = chain_id_resp["result"]
                .as_u64()
                .with_context(|| "Invalid chain_id response")?;

            // Get nonce
            let nonce_resp: serde_json::Value = client
                .post(&rpc)
                .json(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "get_nonce",
                    "params": [keypair.address().to_base58()],
                    "id": 2
                }))
                .send()
                .with_context(|| "Failed to get nonce")?
                .json()
                .with_context(|| "Failed to parse nonce response")?;

            let nonce = nonce_resp["result"]
                .as_u64()
                .with_context(|| "Invalid nonce response")?;

            println!("  Chain ID: {}", chain_id);
            println!("  Nonce:    {}", nonce);
            println!();

            // Build transaction
            let tx = TransactionV2::transfer(
                chain_id,
                keypair.address(),
                to_addr,
                amount_base,
                fee,
                nonce,
            );

            // Sign transaction
            let signing_hash = tx.signing_hash();
            let signature = sign(signing_hash.as_bytes(), keypair.private_key());
            let signed_tx = SignedTransaction::new_v2(
                tx,
                signature.to_bytes(),
                *keypair.public_key().as_bytes(),
            );

            // Send transaction
            let tx_hex = signed_tx.to_hex();
            let send_resp: serde_json::Value = client
                .post(&rpc)
                .json(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "send_raw_transaction",
                    "params": [tx_hex],
                    "id": 3
                }))
                .send()
                .with_context(|| "Failed to send transaction")?
                .json()
                .with_context(|| "Failed to parse send response")?;

            if let Some(error) = send_resp.get("error") {
                anyhow::bail!("Transaction failed: {}", error);
            }

            let tx_hash = send_resp["result"]["tx_hash"]
                .as_str()
                .with_context(|| "Missing tx_hash in response")?;

            println!("Transaction sent successfully!");
            println!("  TX Hash: {}", tx_hash);
        }

        Commands::Docclass(args) => {
            docclass_cli::execute(args)?;
        }

        Commands::Employment(args) => {
            employment_cli::execute(args)?;
        }

        Commands::WipeEmployment { data_dir, yes } => {
            use sumchain_storage::cf;

            init_logging("info", false)?;

            // Employment column families to wipe
            let employment_cfs = [
                cf::EMPLOYMENT_ISSUERS,
                cf::EMPLOYMENT_CREDENTIALS,
                cf::EMPLOYMENT_INCOME_ATTESTATIONS,
                cf::EMPLOYMENT_PROOFS,
                cf::EMPLOYMENT_EMPLOYEE_INDEX,
                cf::EMPLOYMENT_EMPLOYEE_ADDRESS_INDEX,
                cf::EMPLOYMENT_INCOME_HOLDER_ADDRESS_INDEX,
                cf::EMPLOYMENT_EMPLOYER_INDEX,
                cf::EMPLOYMENT_SUBJECT_INCOME_INDEX,
                cf::EMPLOYMENT_SYSTEM_EVENTS,
            ];

            println!("WARNING: This will wipe all employment data (SRC-88X) from the database!");
            println!("Data directory: {:?}", data_dir);
            println!();
            println!("Column families to wipe:");
            for cf_name in &employment_cfs {
                println!("  - {}", cf_name);
            }
            println!();

            if !yes {
                println!("Are you sure you want to proceed? Type 'yes' to confirm:");
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if input.trim().to_lowercase() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            info!("Opening database at {:?}", data_dir);
            let db = Database::open_default(&data_dir)?;

            info!("Wiping employment column families...");
            let deleted = db.wipe_column_families(&employment_cfs)?;

            println!();
            println!("Employment data wiped successfully!");
            println!("  Total entries deleted: {}", deleted);
        }

        Commands::Rollback {
            data_dir,
            to_height,
            max_blocks,
            genesis,
            yes,
        } => {
            // ── the operator rollback, through the reorg path's own unwind ───
            //
            // This command used to walk the tip down with its own loop,
            // reverting ACCOUNT rows out of `cf::STATE_DIFFS` and nothing else:
            // no contract diff, no compute-pool or beacon journal, no generic
            // application journal, and no question about where the activation
            // boundary is. Past activation that under-reverts — it reports
            // success while leaving every row outside `cf::STATE` applied under
            // a chain that no longer contains the blocks that wrote them.
            //
            // It is now `sumchain_consensus::reorg::plan_rollback` +
            // `execute_rollback`, which is the same unwind a reorg performs: one
            // atomic batch, the per-block journal classification, the
            // missing-record halt, the activation checkpoint, and the refusal to
            // go deeper than this node's undo history reaches. Those live in the
            // consensus crate rather than here because a correctness-critical
            // unwind only a binary can reach is one no test can reach either.
            use sumchain_consensus::consensus_config as ccfg;
            use sumchain_consensus::reorg::{
                execute_rollback, plan_rollback, refuse_rollback_across_certified,
            };
            use sumchain_state::reorg_undo::ActivatedJournal;
            use sumchain_state::StateManager;
            use sumchain_storage::journal::ActivationSource;
            use sumchain_storage::subsystem_journal::SubsystemGates;
            use sumchain_storage::schema::BlockStore;

            init_logging("info", false)?;

            // Where this chain's generic journal becomes authoritative. From the
            // genesis document when one is supplied, so a pinned gate is honoured
            // exactly; otherwise observed from the journal history on disk, which
            // is the production `None` rule.
            //
            // The document is read BEFORE the database is opened, as `run`,
            // `init` and `acknowledge-consensus-config` read theirs: one this
            // binary refuses (an unknown field, #268) stops the command before
            // the data directory or database is created or touched.
            let configured = match &genesis {
                Some(path) => {
                    let g = sumchain_genesis::Genesis::from_file(path)
                        .with_context(|| format!("failed to load genesis from {:?}", path))?;
                    Some((
                        ActivationSource::from_configured_height(
                            g.params.application_journal_enabled_from_height,
                        ),
                        SubsystemGates {
                            compute_pool: g.params.compute_pool_enabled_from_height,
                            beacon: g.params.beacon_enabled_from_height,
                        },
                    ))
                }
                None => None,
            };

            info!("Opening database at {:?}", data_dir);
            let db = std::sync::Arc::new(Database::open_default(&data_dir)?);

            // The same gate the node runs at boot. An operator tool that
            // REWRITES state must not run against journal history this binary
            // cannot read: it would be deciding what to restore from records it
            // does not understand.
            let format = sumchain_storage::journal::validate_startup(&db)
                .context("application journal format check failed")?;

            // The same certified-finality audit the node runs at start (#341):
            // the rollback below is checked against the certified block, and
            // that check trusts the stored pointer only once this has passed.
            sumchain_storage::certified_guard::audit_at_start(&db)
                .map_err(|e| anyhow::anyhow!("refusing to roll back: {e}"))?;

            // The migration provenance — the start marker and the
            // consensus-configuration record with its history — must be
            // readable now and identical afterwards. A rollback never reopens
            // the pre-start schema revert: that revert is decided by the start
            // marker, which no block or journal row carries, so the unwind
            // below cannot touch it; this establishes and then verifies that.
            // While a schema move awaits its first start or its revert, nothing
            // but those two may change the database.
            let provenance = ccfg::migration_provenance(&db).map_err(|e| {
                anyhow::anyhow!(
                    "refusing to roll back: the migration provenance cannot be established \
                     ({e})"
                )
            })?;
            if ccfg::pending_schema_revert(&db).is_ok() {
                anyhow::bail!(
                    "refusing to roll back: a consensus-configuration schema move awaits its \
                     first start or its pre-start revert on this database. Decide the abort \
                     first (`revert-consensus-config-schema`) or start the node; nothing was \
                     changed"
                );
            }

            let (source, gates) = match configured {
                Some(configured) => configured,
                None => {
                    println!(
                        "NOTE: no --genesis given, so the journal activation boundary is \
                         OBSERVED from this database ({:?}). On a chain that pins \
                         application_journal_enabled_from_height, pass --genesis so this \
                         tool uses the same boundary the node does.",
                        format.observed_boundary
                    );
                    // Without genesis the subsystem gates are unknown, so they
                    // are taken as dormant: any compute-pool or beacon undo
                    // record then REFUSES the rollback rather than being
                    // replayed on a guess (#253). Pass --genesis on a chain
                    // that has activated either subsystem.
                    (ActivationSource::ObservedFromChain, SubsystemGates::DORMANT)
                }
            };

            // The one row that says what history this node holds. Reported here
            // because it is what makes an OBSERVED boundary trustworthy: an
            // empty journal family on a restored database looks exactly like a
            // genuine pre-journal chain, and only this row tells them apart. If
            // it is set, the boundary below is `floor + 1` no matter what the
            // genesis document pins.
            if let Some(floor) = format.undo_history_floor {
                println!(
                    "NOTE: this database was populated by a snapshot restore or fast sync \
                     at height {floor}. It holds NO undo records at or below that height \
                     — journals are node-local and are never transmitted — so nothing \
                     below {} can be rolled back here, and this tool will refuse to try.",
                    floor + 1
                );
            }
            let journals = ActivatedJournal::resolve(&db, source, gates)
                .map_err(|e| anyhow::anyhow!("cannot resolve the journal boundary: {}", e))?;

            let block_store = BlockStore::new(&db);
            let current_height = block_store
                .get_latest_height()?
                .context("No latest block height found in DB (chain not initialized?)")?;

            // Planning writes nothing, and refuses everything it cannot justify:
            // a target at or above the tip, a gap in the range, a range past the
            // operator's own limit, and a range deeper than this node's undo
            // history reaches.
            let plan = plan_rollback(&block_store, to_height, max_blocks, &journals.activation())
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            // A target below the certified block, or replacing it, is refused
            // here, before the confirmation prompt; `execute_rollback` checks
            // the same again before it stages anything.
            refuse_rollback_across_certified(&db, &plan).map_err(|e| anyhow::anyhow!("{e}"))?;
            let target_hash = plan.target.hash();

            println!("WARNING: Rolling back {} block(s).", plan.depth());
            println!("  Data directory: {:?}", data_dir);
            println!("  Current tip:    {}", current_height);
            println!("  Target tip:     {} (hash {})", to_height, target_hash);
            println!(
                "  Undo boundary:  {:?} (usable depth {})",
                journals.activation().boundary(),
                journals
                    .activation()
                    .advertisable_reorg_depth(current_height, sumchain_consensus::poa::MAX_REORG_WALK),
            );
            println!();
            println!("This will, in ONE atomic write:");
            println!("  - Restore every column family the rolled-back blocks wrote, from");
            println!("    their own undo journals, validated against current state first");
            println!("  - Delete those journals, the blocks, the height index, receipts");
            println!("    and the transaction indexes");
            println!("  - Reset the chain tip, and finality if it had advanced past target");
            println!();
            println!("An interruption leaves either the old tip or the target, never a");
            println!("half-rolled-back chain.");
            println!();
            println!("The node must be stopped before running this command.");
            println!();

            if !yes {
                println!("Type 'yes' to proceed:");
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if input.trim().to_lowercase() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            let state = StateManager::new(db.clone(), 0);
            let report = execute_rollback(&db, &state, &plan, &journals, journals.policy())
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            // A tripwire, not a tested branch: no correct rollback can change the
            // provenance (the unwind touches blocks, journals, indexes, the head
            // and finality only), so nothing can make this fire. It is here so
            // that a future unwind that did touch those rows would be reported,
            // and its presence is pinned by a source tripwire in
            // `tests/acknowledge_consensus_config_guard.rs`.
            let after = ccfg::migration_provenance(&db).map_err(|e| {
                anyhow::anyhow!("the rollback left the migration provenance unreadable ({e})")
            })?;
            if after != provenance {
                anyhow::bail!(
                    "the rollback changed the migration provenance (the start marker or the \
                     consensus-configuration rows); this must not happen. Stop and report; \
                     do not start the node"
                );
            }
            println!(
                "Migration provenance preserved: start marker {}, {} consensus-configuration \
                 row(s)",
                match &after.marker {
                    Some(m) => format!("attempt {} at {:?}", m.attempt, m.record),
                    None => "none".to_string(),
                },
                after
                    .rows
                    .iter()
                    .filter(|(k, _)| k.starts_with(b"consensus_config/"))
                    .count()
            );

            println!();
            println!("Rollback complete.");
            println!("  New tip: {} ({})", to_height, target_hash);
            println!(
                "  Unwound {} block(s), replaying {} record(s) with {} current-value check(s)",
                report.blocks, report.records, report.checks
            );
            if report.tolerated_absences > 0 {
                println!();
                println!(
                    "  WARNING: {} block(s) had no undo journal and were skipped. Their \
                     effects on state were NOT reverted and remain applied under a chain \
                     that no longer contains them. This is only possible below the journal \
                     activation boundary.",
                    report.tolerated_absences
                );
            }
            println!();
            println!("Start the node to resume block production.");
        }

        Commands::SetDiskBudget { data_dir, bytes } => {
            init_logging("info", false)?;
            let db = Database::open_default(&data_dir)?;
            sumchain_storage::pruner::record_disk_budget(&db, bytes)?;
            let used = db.approximate_size();
            let guard = sumchain_storage::pruner::CapacityGuard::new(bytes);
            println!("Disk budget recorded.");
            if bytes == 0 {
                println!("  Budget:  unbounded (the brake is off)");
            } else {
                println!("  Budget:  {} bytes", bytes);
                println!("  In use:  {} bytes ({}%)", used, used.saturating_mul(100) / bytes);
                println!(
                    "  Warns at {}%, stops producing at {}%",
                    sumchain_storage::pruner::CAPACITY_WARN_PERCENT,
                    sumchain_storage::pruner::CAPACITY_STOP_PERCENT,
                );
                println!("  Current verdict: {:?}", guard.assess(used));
            }
            println!();
            println!("Pruning is disabled in this build, so the undo families grow for the");
            println!("life of the database. This brake stops block PRODUCTION only; import");
            println!("continues, so it delays exhaustion rather than preventing it.");
        }

        Commands::ExportRegisteredKeys { data_dir, output } => {
            use std::io::Write;
            use sumchain_storage::messaging_store::MessagingStore;

            init_logging("info", false)?;

            info!("Opening database at {:?}", data_dir);
            let db = Database::open_default(&data_dir)?;
            let store = MessagingStore::new(&db);

            let entries = store
                .iter_all_pubkeys()
                .context("Failed to iterate registered public keys")?;

            // Stable order — sort by address bytes — so diffs across snapshots are clean.
            let mut entries = entries;
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

            let mut writer: Box<dyn Write> = match output.as_deref() {
                None => Box::new(std::io::stdout()),
                Some(p) if p.as_os_str() == "-" => Box::new(std::io::stdout()),
                Some(p) => Box::new(std::fs::File::create(p).with_context(|| {
                    format!("Failed to create output file {:?}", p)
                })?),
            };

            for (address, key) in &entries {
                let record = serde_json::json!({
                    "address": address.to_base58(),
                    "public_key": format!("0x{}", hex::encode(key.public_key)),
                    "registered_at_block": key.registered_at_block,
                    "registered_at": key.registered_at,
                    "updated_at_block": key.updated_at_block,
                });
                writeln!(writer, "{}", serde_json::to_string(&record)?)
                    .context("Failed to write output")?;
            }

            // If we wrote to stdout, just flush. If file, also report count to stderr.
            writer.flush().ok();
            eprintln!("Exported {} registered public key(s).", entries.len());
        }

        Commands::ImportRegisteredKeys {
            data_dir,
            input,
            yes,
        } => {
            use std::io::BufRead;
            use sumchain_primitives::{Address, RegisteredPublicKey};
            use sumchain_storage::messaging_store::MessagingStore;

            init_logging("info", false)?;

            // Read all records up front so we can show a count and prompt before mutating.
            let reader: Box<dyn std::io::Read> = match input.as_deref() {
                None => Box::new(std::io::stdin()),
                Some(p) if p.as_os_str() == "-" => Box::new(std::io::stdin()),
                Some(p) => Box::new(std::fs::File::open(p).with_context(|| {
                    format!("Failed to open input file {:?}", p)
                })?),
            };
            let buf = std::io::BufReader::new(reader);

            #[derive(serde::Deserialize)]
            struct Record {
                address: String,
                public_key: String,
                registered_at_block: u64,
                registered_at: u64,
                updated_at_block: u64,
            }

            let mut records: Vec<(Address, RegisteredPublicKey)> = Vec::new();
            for (lineno, line) in buf.lines().enumerate() {
                let line = line.context("Failed to read input line")?;
                if line.trim().is_empty() {
                    continue;
                }
                let r: Record = serde_json::from_str(&line).with_context(|| {
                    format!("Failed to parse JSON on line {}", lineno + 1)
                })?;

                let address = Address::from_base58(&r.address)
                    .or_else(|_| Address::from_hex(&r.address))
                    .map_err(|e| {
                        anyhow::anyhow!("Invalid address on line {}: {}", lineno + 1, e)
                    })?;

                let pubkey_hex = r.public_key.strip_prefix("0x").unwrap_or(&r.public_key);
                let pubkey_bytes = hex::decode(pubkey_hex).with_context(|| {
                    format!("Invalid public_key hex on line {}", lineno + 1)
                })?;
                if pubkey_bytes.len() != 32 {
                    anyhow::bail!(
                        "Public key on line {} is {} bytes, expected 32",
                        lineno + 1,
                        pubkey_bytes.len()
                    );
                }
                let mut pubkey = [0u8; 32];
                pubkey.copy_from_slice(&pubkey_bytes);

                // Sanity: the address in the record must match the address derived from the pubkey.
                let derived = Address::from_public_key(&pubkey);
                if derived != address {
                    anyhow::bail!(
                        "Address/pubkey mismatch on line {}: record address {} but pubkey derives to {}",
                        lineno + 1,
                        address.to_base58(),
                        derived.to_base58()
                    );
                }

                records.push((
                    address,
                    RegisteredPublicKey {
                        public_key: pubkey,
                        address,
                        registered_at_block: r.registered_at_block,
                        registered_at: r.registered_at,
                        updated_at_block: r.updated_at_block,
                    },
                ));
            }

            // ── the refusal, before anything is written and before anyone is
            //    asked to type "yes" ──────────────────────────────────────────
            //
            // OC-2. This command used to loop `set_public_key` over the records
            // at any height, with `--skip-existing` to merge them into whatever
            // was already there. `cf::MESSAGING_PUBLIC_KEYS` is read by
            // consensus at three sites — `SendMessage` requires the sender to
            // hold a registered key, and both the plain and the sponsored
            // `RegisterPublicKey` refuse a duplicate — so a node that ran it
            // accepts transactions its peers refuse. The receipts differ, the
            // receipts are folded into the state root, and the roots differ.
            // That is the previous halt's exact shape, produced by an operator
            // command with no consensus event to explain it.
            //
            // It is also unobservable afterwards: a seeded row and a registered
            // row are the same bytes, so an operator who ran it mid-chain cannot
            // be told which rows to remove. There is no repair, only a resync.
            //
            // So the command is narrowed to the ONE shape that is not a mutation
            // of executed state — an initial condition on a database that has
            // executed no block above genesis and holds no registration of its
            // own — and `--skip-existing` is gone, because a registry that must
            // be empty has nothing to skip.
            //
            // The refusal is checked here and AGAIN, unconditionally, inside
            // `MessagingStore::seed_registry_at_genesis`. This copy exists so the
            // operator is refused with the reason instead of being asked to
            // confirm an operation that cannot succeed; the library copy is the
            // one that makes the unsafe write unreachable, including from any
            // caller written later.
            info!("Opening database at {:?}", data_dir);
            let db = Database::open_default(&data_dir)?;
            let store = MessagingStore::new(&db);
            let tip = sumchain_storage::schema::BlockStore::new(&db).get_latest_height()?;

            if let Some(height) = tip {
                if height > 0 {
                    anyhow::bail!(
                        "Refusing to seed the SRC-201 public-key registry: this database is \
                         at height {height}.\n\
                         \n\
                         MESSAGING_PUBLIC_KEYS is read by consensus. Writing it here changes \
                         the receipts this node produces for blocks it has ALREADY executed, \
                         and nothing afterwards can tell a seeded row from a registered one \
                         — there is no repair for it, only a resync.\n\
                         \n\
                         Seeding is permitted only on a database that has executed no block \
                         above genesis. To correct a diverged registry on a running chain, \
                         resync this node."
                    );
                }
            }
            if let Some(existing) = sumchain_storage::messaging_store::registry_seed(&db)? {
                anyhow::bail!(
                    "Refusing to seed the SRC-201 public-key registry: this node was already \
                     seeded at height {} with {} key(s), digest {}.\n\
                     \n\
                     A second seed would leave this node unable to say what its registry \
                     contains, which is the whole point of the marker.",
                    existing.seeded_at_height,
                    existing.key_count,
                    existing.digest
                );
            }
            if !store.iter_all_pubkeys()?.is_empty() {
                anyhow::bail!(
                    "Refusing to seed the SRC-201 public-key registry: it already holds at \
                     least one registration.\n\
                     \n\
                     A seed is an initial condition, not a merge. A partial overwrite leaves \
                     a registry no operator can describe and no peer can compare."
                );
            }

            println!(
                "This will SEED {} registration(s) into MESSAGING_PUBLIC_KEYS",
                records.len()
            );
            println!(
                "  in data dir {:?}, which is at genesis and holds none.",
                data_dir
            );
            println!();
            println!("That family is read by consensus. A seed is a COORDINATED initial");
            println!("condition: every validator on this chain must seed the SAME set, or");
            println!("they are forked from block one. The digest printed below is what you");
            println!("compare across the validator set.");
            println!();
            println!("The node must be stopped before running this command.");
            println!();

            if !yes {
                println!("Type 'yes' to proceed:");
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
                if s.trim().to_lowercase() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            // The rows and the marker recording that an operator put them there
            // go in ONE batch, inside the store. The caller does not get to
            // choose that ordering: a crash between them would leave a seeded
            // registry that does not say it was seeded, which is the exact fact
            // this change exists to preserve.
            let seed = store.seed_registry_at_genesis(tip, &records)?;

            println!();
            println!("Registry seeded.");
            println!("  Keys:   {}", seed.key_count);
            println!("  Height: {}", seed.seeded_at_height);
            println!("  Digest: {}", seed.digest);
            println!();
            println!("This node will report the seed in its startup log on every later start");
            println!("and on chain_getSyncCapability. Compare the digest with every other");
            println!("validator before trusting any messaging receipt on this chain.");
        }

        Commands::AcknowledgeConsensusConfig {
            data_dir,
            genesis,
            old,
            new,
            yes,
        } => {
            use sumchain_consensus::consensus_config as ccfg;
            use sumchain_storage::schema::BlockStore;

            init_logging("info", false)?;

            // The configuration is recomputed from a genesis that has passed the
            // same validation a node start applies, by THIS binary. Nothing the
            // operator types becomes part of it; the two commitments only have
            // to match what is recorded and what is computed.
            let genesis = Genesis::from_file(&genesis)
                .with_context(|| format!("failed to load genesis from {genesis:?}"))?;
            sumchain_consensus::poa::check_protocol_v1(&genesis)?;
            sumchain_state::account_root::validate_runtime_activation(&genesis.params)
                .map_err(|e| anyhow::anyhow!("chain activation parameters are unsound: {e}"))?;
            let old = sumchain_primitives::Hash::from_hex(&old)
                .map_err(|e| anyhow::anyhow!("--old is not a commitment: {e}"))?;
            let new = sumchain_primitives::Hash::from_hex(&new)
                .map_err(|e| anyhow::anyhow!("--new is not a commitment: {e}"))?;

            // Opening takes RocksDB's exclusive lock on the data directory, so
            // this fails while a node holds it.
            let db = Database::open_default(&data_dir).with_context(|| {
                format!("cannot open {data_dir:?}; the node must be stopped before acknowledging")
            })?;
            sumchain_storage::journal::validate_startup(&db)
                .context("application journal format check failed")?;
            let height = BlockStore::new(&db).get_latest_height()?.unwrap_or(0);

            println!("Acknowledging a consensus configuration change on this node only.");
            println!("  Data directory: {data_dir:?}");
            println!("  Chain height:   {height}");
            println!("  Recorded:       {old}");
            println!("  Computed:       {new}");
            println!();
            println!("This records that you accept the change locally. It does not make");
            println!("any other node agree, and it cannot be undone: the history is");
            println!("append-only.");
            if !yes {
                println!();
                println!("Type 'yes' to proceed:");
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if input.trim().to_lowercase() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            let done = ccfg::acknowledge(&db, &genesis, height, old, new)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!();
            println!("Recorded transition {} ({} -> {}):", done.seq, done.from, done.to);
            for change in &done.changes {
                println!("  {change}");
            }
        }

        Commands::AcknowledgeConsensusConfigSchema {
            data_dir,
            old,
            new,
            yes,
            show,
        } => {
            use sumchain_consensus::consensus_config as ccfg;
            use sumchain_storage::schema::BlockStore;

            init_logging("info", false)?;

            if show {
                // Read-only: no lock, no write. The record is read and its
                // whole history verified, exactly as a start would.
                let db = Database::open_read_only(&data_dir)
                    .with_context(|| format!("cannot open {data_dir:?} read-only"))?;
                let record = ccfg::read_record(&db).map_err(|e| anyhow::anyhow!("{e}"))?;
                match (
                    record.as_ref(),
                    ccfg::pending_schema_transition_for(record.as_ref(), &ccfg::PRODUCTION),
                ) {
                    (_, Some(p)) => {
                        println!(
                            "Recorded in schema {}; this binary records schema {}.",
                            p.from_schema, p.to_schema
                        );
                        println!("  --old {}", p.old);
                        println!("  --new {}", p.new);
                    }
                    (Some(r), None) => println!(
                        "Recorded in schema {} (commitment {}); this binary records schema \
                         {}. There is no schema transition to make.",
                        r.config.schema().number,
                        r.commitment,
                        ccfg::PRODUCTION.writes.number
                    ),
                    (None, None) => println!(
                        "No consensus configuration baseline is recorded; the next start \
                         records one in schema {}.",
                        ccfg::PRODUCTION.writes.number
                    ),
                }
                return Ok(());
            }
            let (Some(old), Some(new)) = (old, new) else {
                anyhow::bail!("--old and --new are both required");
            };

            let old = sumchain_primitives::Hash::from_hex(&old)
                .map_err(|e| anyhow::anyhow!("--old is not a commitment: {e}"))?;
            let new = sumchain_primitives::Hash::from_hex(&new)
                .map_err(|e| anyhow::anyhow!("--new is not a commitment: {e}"))?;

            // Opening takes RocksDB's exclusive lock on the data directory, so
            // this fails while a node holds it.
            let db = Database::open_default(&data_dir).with_context(|| {
                format!("cannot open {data_dir:?}; the node must be stopped before acknowledging")
            })?;
            sumchain_storage::journal::validate_startup(&db)
                .context("application journal format check failed")?;
            let height = BlockStore::new(&db).get_latest_height()?.unwrap_or(0);

            println!(
                "Moving the consensus configuration record to schema {} on this node only.",
                ccfg::PRODUCTION.writes.number
            );
            println!("  Data directory: {data_dir:?}");
            println!("  Chain height:   {height}");
            println!("  Recorded:       {old}");
            println!("  Re-encoded:     {new}");
            println!();
            println!("The recorded rules are unchanged; fields the newer schema adds are");
            println!("recorded absent. This does not make any other node agree. Until a");
            println!("normal start is first attempted on this node, `revert-consensus-config-schema`");
            println!("can undo it; that attempt closes the revert, whatever the start then does.");
            if !yes {
                println!();
                println!("Type 'yes' to proceed:");
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if input.trim().to_lowercase() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            let done = ccfg::acknowledge_schema_transition(&db, height, old, new)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!();
            println!(
                "Recorded transition {}: schema {} -> {} ({} -> {}), {} field(s) added absent",
                done.seq,
                done.from_schema,
                done.to_schema,
                done.from,
                done.to,
                done.added.len()
            );
        }

        Commands::RevertConsensusConfigSchema {
            data_dir,
            old,
            new,
            yes,
            show,
        } => {
            use sumchain_consensus::consensus_config as ccfg;

            init_logging("info", false)?;

            if show {
                // Read-only: no lock, no write. The record, its whole history
                // and the chain position are checked exactly as the revert
                // checks them.
                let db = Database::open_read_only(&data_dir)
                    .with_context(|| format!("cannot open {data_dir:?} read-only"))?;
                // The start marker and the head, as they are, before the verdict:
                // what a pair-wide check compares across nodes.
                match ccfg::read_start_marker(&db) {
                    Ok(None) => println!("Start marker: none (no normal start recorded)"),
                    Ok(Some(m)) => println!(
                        "Start marker: attempt {}, configuration record {:?}, head {:?}",
                        m.attempt, m.record, m.head
                    ),
                    Err(e) => println!("Start marker: UNREADABLE ({e})"),
                }
                {
                    let blocks = sumchain_storage::schema::BlockStore::new(&db);
                    match (blocks.get_latest_height()?, blocks.get_latest_hash()?) {
                        (Some(h), Some(hash)) => println!("Head: {h} {hash}"),
                        _ => println!("Head: none"),
                    }
                }
                match ccfg::pending_schema_revert(&db) {
                    Ok(p) => {
                        println!(
                            "Recorded in schema {} by schema transition {} at height {}; the \
                             chain is still at height {}, and no normal start has been \
                             attempted since the move. This binary can restore schema {}.",
                            p.from_schema, p.seq, p.at_height, p.at_height, p.to_schema
                        );
                        println!("  --old {}", p.old);
                        println!("  --new {}", p.new);
                    }
                    Err(ccfg::ConfigError::Refused(why)) => {
                        println!("No pre-start revert is available: {why}");
                    }
                    Err(e) => anyhow::bail!("{e}"),
                }
                return Ok(());
            }
            let (Some(old), Some(new)) = (old, new) else {
                anyhow::bail!("--old and --new are both required");
            };
            let old = sumchain_primitives::Hash::from_hex(&old)
                .map_err(|e| anyhow::anyhow!("--old is not a commitment: {e}"))?;
            let new = sumchain_primitives::Hash::from_hex(&new)
                .map_err(|e| anyhow::anyhow!("--new is not a commitment: {e}"))?;

            // Opening takes RocksDB's exclusive lock on the data directory, so
            // this fails while a node holds it.
            let db = Database::open_default(&data_dir).with_context(|| {
                format!("cannot open {data_dir:?}; the node must be stopped before reverting")
            })?;
            sumchain_storage::journal::validate_startup(&db)
                .context("application journal format check failed")?;

            println!("Reverting this node's consensus configuration schema move (pre-start only).");
            println!("  Data directory: {data_dir:?}");
            println!("  Recorded:       {old}");
            println!("  Restored:       {new}");
            println!();
            println!("This restores the record the move replaced and removes the move's");
            println!("history entry. It touches no block and no state, and it is refused");
            println!("if a normal start was attempted since the move or if any block above");
            println!("the move's height exists.");
            if !yes {
                println!();
                println!("Type 'yes' to proceed:");
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if input.trim().to_lowercase() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            let done = ccfg::revert_schema_transition(&db, old, new)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!();
            println!(
                "Reverted transition {} at height {}: schema {} -> {} ({} -> {})",
                done.seq, done.at_height, done.from_schema, done.to_schema, done.from, done.to
            );
        }

        Commands::InspectV2Rows { data_dir } => {
            // Reports counts of every V2 keyspace prefix the chain writes, so
            // the operator can decide whether a schema-changing binary swap
            // is safe (zero file rows + zero owner-index rows = no positional
            // bincode rows on disk to break). Only the file-row prefix is
            // deserialized; owner-index and attestation entries are tallied
            // by prefix-iterating their key prefixes.
            init_logging("info", false)?;

            info!("Opening database (read-only) at {:?}", data_dir);
            let cf_metadata = sumchain_storage::cf::STORAGE_METADATA_V2;
            let cf_attestations = sumchain_storage::cf::ASSIGNMENT_ATTESTATIONS_V2;

            // True read-only open: no CF creation, no repair, no WAL writes.
            // Opens every CF that exists on disk — V2 CFs absent on pre-V2
            // DBs surface as `NotFound` from `prefix_iter` below and are
            // reported as zero rows.
            let db = Database::open_read_only(&data_dir)?;

            // Treat a missing CF (pre-V2 DB) as "zero rows for this prefix".
            // Any other storage error is fatal — we don't want to silently
            // under-count an existing V2 row.
            fn iter_or_empty<'a>(
                db: &'a Database,
                cf: &str,
                prefix: &[u8],
            ) -> Result<Box<dyn Iterator<Item = (Box<[u8]>, Box<[u8]>)> + 'a>> {
                match db.prefix_iter(cf, prefix) {
                    Ok(it) => Ok(Box::new(it)),
                    Err(sumchain_storage::StorageError::NotFound(_)) => {
                        Ok(Box::new(std::iter::empty()))
                    }
                    Err(e) => Err(e).context("prefix_iter on read-only DB"),
                }
            }

            // File rows: [b'F', b'2', merkle_root_32] = 34 bytes.
            let mut file_total: u64 = 0;
            let mut pending: u64 = 0;
            let mut active: u64 = 0;
            let mut abandoned: u64 = 0;
            let mut undeserializable: u64 = 0;
            for (key, value) in iter_or_empty(&db, cf_metadata, &[b'F', b'2'])? {
                if key.len() != 34 || key[0] != b'F' || key[1] != b'2' {
                    continue;
                }
                file_total += 1;
                match bincode::deserialize::<sumchain_primitives::StorageMetadataV2>(&value) {
                    Ok(row) => match row.lifecycle {
                        sumchain_primitives::FileLifecycleV2::Pending => pending += 1,
                        sumchain_primitives::FileLifecycleV2::Active => active += 1,
                        sumchain_primitives::FileLifecycleV2::Abandoned => abandoned += 1,
                    },
                    Err(_) => undeserializable += 1,
                }
            }

            // Owner index: [b'O', b'2', owner_20, merkle_root_32] = 54 bytes.
            // Counted only — never deserialized; the value is `[1]` sentinel.
            let mut owner_index: u64 = 0;
            for (key, _) in iter_or_empty(&db, cf_metadata, &[b'O', b'2'])? {
                if key.len() == 54 && key[0] == b'O' && key[1] == b'2' {
                    owner_index += 1;
                }
            }

            // Attestations CF (separate CF). Counted only.
            let mut attestation_rows: u64 = 0;
            for (_key, _value) in iter_or_empty(&db, cf_attestations, &[b'A'])? {
                attestation_rows += 1;
            }

            println!("SNIP V2 row inventory for {:?}", data_dir);
            println!("  CF '{}'", cf_metadata);
            println!("    file rows (prefix [b'F', b'2']):           {}", file_total);
            println!("      lifecycle = Pending:                     {}", pending);
            println!("      lifecycle = Active:                      {}", active);
            println!("      lifecycle = Abandoned:                   {}", abandoned);
            if undeserializable > 0 {
                println!(
                    "      undeserializable (schema mismatch?):     {}",
                    undeserializable
                );
            }
            println!("    owner-index rows (prefix [b'O', b'2']):    {}", owner_index);
            println!("  CF '{}'", cf_attestations);
            println!("    attestation rows (prefix [b'A']):          {}", attestation_rows);

            // Tripwire summary the operator's runbook keys off.
            let total_v2_rows = file_total
                .saturating_add(owner_index)
                .saturating_add(attestation_rows);
            if total_v2_rows == 0 {
                println!();
                println!(
                    "Result: SAFE_TO_BUMP_SCHEMA — zero V2 rows on disk; \
                     a positional-bincode field addition is safe."
                );
            } else {
                println!();
                println!(
                    "Result: UNSAFE_TO_BUMP_SCHEMA — {} V2 row(s) present. \
                     Do NOT deploy a binary that changes the StorageMetadataV2 layout.",
                    total_v2_rows
                );
                // Non-zero exit so a script can branch on the result.
                std::process::exit(2);
            }
        }

        Commands::CheckFinalityRecord { data_dir } => {
            init_logging("warn", false)?;
            if !check_finality_record(&data_dir)? {
                // Non-zero exit so a script can branch on the result, as
                // `inspect-v2-rows` does.
                std::process::exit(2);
            }
        }

        Commands::CheckMembershipRows {
            data_dir,
            epoch_length,
            activation_height,
        } => {
            init_logging("warn", false)?;
            if !check_membership_rows(&data_dir, epoch_length, activation_height)? {
                // As `check-finality-record`: 2 is the refusal.
                std::process::exit(2);
            }
        }

        Commands::Signer(args) => {
            init_logging("warn", false)?;
            let code = finality_signer::run_cli(args)?;
            if code != 0 {
                std::process::exit(code);
            }
        }
    }

    Ok(())
}

/// `sumchain check-finality-record`: what this binary's start would make of a
/// stopped node's local finality record.
///
/// `Ok(true)` when the start accepts the record, `Ok(false)` when it refuses
/// it, and an error when there is nothing to check (no directory, no database,
/// no head). The verdict is `BlockStore::checked_finality_record`, the check
/// `PoAEngine::load_chain` applies at start, on a read-only handle: nothing is
/// created, locked, repaired or written.
fn check_finality_record(data_dir: &std::path::Path) -> Result<bool> {
    use sumchain_storage::schema::{BlockStore, FinalityRecordError};

    // `open_read_only` creates nothing either; this only says so plainly.
    if !data_dir.is_dir() {
        anyhow::bail!("no data directory at {data_dir:?}; nothing was checked or created");
    }
    let db = Database::open_read_only(data_dir)
        .with_context(|| format!("cannot open {data_dir:?} read-only"))?;
    let store = BlockStore::new(&db);

    // A start reads the record only once the database names a head
    // (`PoAEngine::load_chain`).
    let head = store
        .get_latest()
        .context("reading the recorded head")?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{data_dir:?} records no chain head, so a start checks no finality record \
                 there; is this the validator's data directory?"
            )
        })?;
    println!("Data directory:  {} (opened read-only)", data_dir.display());
    println!(
        "Head:            height {} ({})",
        head.height(),
        head.hash()
    );

    match store.checked_finality_record() {
        Ok(Some((height, hash))) => {
            println!("Finality record: height {height}, block {hash}");
            println!("  Whole, at or below the head, and the canonical block at its height.");
            println!("Result: START_ACCEPTS");
            Ok(true)
        }
        Ok(None) => {
            println!("Finality record: absent (neither finalized_height nor finalized_hash)");
            println!("  A start accepts this and treats nothing as finalized until the next");
            println!("  block derives finality again; it logs a warning when the head is above");
            println!("  finality_depth.");
            println!("Result: START_ACCEPTS");
            Ok(true)
        }
        Err(refusal) => {
            println!("Finality record: {refusal}");
            println!(
                "  A start of this binary refuses this database: \"refusing to start: {refusal}\""
            );
            // Which remedies apply depends on what the record holds: the
            // rollback rewrites the pair only when it can read a height above
            // its target, and the previous binary rewrites it only once its
            // head passes the recorded height.
            let rollback_rewrites = matches!(store.get_finalized_height(), Ok(Some(_)));
            let above_head = matches!(refusal, FinalityRecordError::AboveHead { .. });
            println!("Remedies (each rewrites the record; run this check again afterwards):");
            if rollback_rewrites {
                println!(
                    "  - `sumchain rollback --data-dir <dir> --to-height <h>` with <h> below the \
                     recorded height: it writes height and hash together, in its own batch."
                );
            } else {
                println!(
                    "  - not `sumchain rollback`: it rewrites the record only when it can read \
                     finalized_height, so it leaves this record as it is (height absent) or \
                     stops with an error (height undecodable)."
                );
            }
            if !above_head {
                println!(
                    "  - start the previous binary on this directory: it does not check the \
                     record, and it writes height and hash at its next finalized block. Stop it \
                     gracefully once a block has finalized."
                );
            }
            println!(
                "  - restore the pre-upgrade backup of this directory, or resynchronize it from \
                 an empty one."
            );
            println!("Result: START_REFUSES");
            Ok(false)
        }
    }
}

/// `sumchain check-membership-rows`: the pre-upgrade check of the dormant G5
/// validator-set rules (#351, #352). On a stopped validator, a read-only run
/// of `check_stored_rows` against the configured schedule must find no legacy
/// `validator_sets` row, no `vset/` row and no malformed key.
///
/// `Ok(true)` when it finds none, `Ok(false)` when it finds one or cannot scan
/// the rows, and an error when there is nothing to check (no schedule, an
/// epoch length of 0, no directory, no database, no head). The schedule comes
/// from the command line: no configuration carries one yet. Read-only handle:
/// nothing is created, locked, repaired or written, and no configuration is
/// built.
fn check_membership_rows(
    data_dir: &std::path::Path,
    epoch_length: Option<u64>,
    activation_height: Option<u64>,
) -> Result<bool> {
    use sumchain_storage::cf;
    use sumchain_storage::schema::BlockStore;
    use sumchain_storage::validator_set_g5::{check_stored_rows, EpochSchedule, VsetLayout};

    let (Some(epoch_length), Some(activation_height)) = (epoch_length, activation_height) else {
        anyhow::bail!(
            "no schedule: pass both --epoch-length and --activation-height, the values the \
             upgrade configures; nothing was checked"
        );
    };
    let schedule = EpochSchedule::new(epoch_length, activation_height)
        .map_err(|e| anyhow::anyhow!("the schedule is refused ({e}); nothing was checked"))?;
    // `open_read_only` creates nothing either; this only says so plainly.
    if !data_dir.is_dir() {
        anyhow::bail!("no data directory at {data_dir:?}; nothing was checked or created");
    }
    let db = Database::open_read_only(data_dir)
        .with_context(|| format!("cannot open {data_dir:?} read-only"))?;
    // A directory without a chain proves nothing about a validator.
    let head = BlockStore::new(&db)
        .get_latest()
        .context("reading the recorded head")?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{data_dir:?} records no chain head, so there is no chain to check; is this the \
                 validator's data directory?"
            )
        })?;
    println!("Data directory:  {} (opened read-only)", data_dir.display());
    println!(
        "Head:            height {} ({})",
        head.height(),
        head.hash()
    );
    println!("Schedule:        epoch length {epoch_length}, activation height {activation_height}");

    let finding = match check_stored_rows(&db, &schedule) {
        Err(refusal) => Some(refusal.to_string()),
        // It accepts a row for an epoch that is not rowless. Before the rules
        // first govern a database no transition block has written one, so any
        // `vset/` row is a finding here.
        Ok(()) => {
            let prefix = VsetLayout::prefix();
            match db.iter_checked_from(cf::STATE, Some(prefix)) {
                Err(e) => Some(format!("scanning stored validator-set rows failed: {e}")),
                Ok(mut rows) => match rows.next() {
                    Some(Err(e)) => Some(format!("scanning stored validator-set rows failed: {e}")),
                    Some(Ok((key, _))) if key.starts_with(prefix) => {
                        let epoch = <[u8; 8]>::try_from(&key[prefix.len()..]).map_or_else(
                            |_| "?".to_string(),
                            |e| u64::from_be_bytes(e).to_string(),
                        );
                        Some(format!(
                            "a validator-set row is stored for epoch {epoch} (key {key:02x?})"
                        ))
                    }
                    _ => None,
                },
            }
        }
    };
    match finding {
        None => {
            println!(
                "Stored rows:     no legacy validator_sets row, no vset/ row, no malformed key"
            );
            println!("Result: ROWS_CLEAN");
            Ok(true)
        }
        Some(finding) => {
            println!("Stored rows:     {finding}");
            println!(
                "  None may be stored before the validator-set rules first govern a database."
            );
            println!("Result: ROWS_REFUSED");
            Ok(false)
        }
    }
}

/// Format a Unix timestamp as a human-readable date string
fn chrono_format_timestamp(timestamp: u64) -> String {
    use std::time::{Duration, UNIX_EPOCH};

    UNIX_EPOCH
        .checked_add(Duration::from_secs(timestamp))
        .map(|time| {
            let datetime: std::time::SystemTime = time;
            // Simple formatting without chrono dependency
            format!("{:?}", datetime)
        })
        .unwrap_or_else(|| "Unknown".to_string())
}

/// Print startup banner with version info
fn print_banner() {
    info!("================================================");
    info!("  SUM Chain Node v{}", VERSION);
    info!("  Commit: {}", GIT_HASH);
    info!("================================================");
}

/// Initialize logging with optional JSON output and env filter support
fn init_logging(level: &str, json: bool) -> Result<()> {
    // Build filter from RUST_LOG env var, or fall back to provided level
    // Example: RUST_LOG=sumchain=debug,libp2p=warn
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| {
            // Default filter: set global level and reduce noise from dependencies
            EnvFilter::new(format!(
                "{},libp2p=warn,libp2p_gossipsub=warn,yamux=warn,multistream_select=warn",
                level
            ))
        });

    if json {
        // JSON logging for production/log aggregation
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().json())
            .try_init()
            .context("Failed to set tracing subscriber")?;
    } else {
        // Human-readable logging for development
        tracing_subscriber::registry()
            .with(filter)
            .with(
                fmt::layer()
                    .with_target(true)
                    .with_thread_ids(false)
                    .with_file(false)
                    .with_line_number(false),
            )
            .try_init()
            .context("Failed to set tracing subscriber")?;
    }

    Ok(())
}

/// Set up a custom panic hook for better crash reporting
fn setup_panic_hook() {
    let default_hook = panic::take_hook();

    panic::set_hook(Box::new(move |panic_info| {
        // Get location information
        let location = panic_info.location().map_or_else(
            || "unknown location".to_string(),
            |loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
        );

        // Get the panic message
        let message = if let Some(s) = panic_info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = panic_info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "Unknown panic payload".to_string()
        };

        // Log the panic using tracing (if initialized) or stderr
        let crash_report = format!(
            "\n\
            ╔══════════════════════════════════════════════════════════════════╗\n\
            ║                    SUM CHAIN NODE CRASH REPORT                   ║\n\
            ╠══════════════════════════════════════════════════════════════════╣\n\
            ║ Version: {:<55} ║\n\
            ║ Commit:  {:<55} ║\n\
            ╠══════════════════════════════════════════════════════════════════╣\n\
            ║ Location: {:<54} ║\n\
            ║ Message:  {:<54} ║\n\
            ╠══════════════════════════════════════════════════════════════════╣\n\
            ║ Please report this issue at:                                     ║\n\
            ║ https://github.com/sumchain/sum-chain/issues                     ║\n\
            ╚══════════════════════════════════════════════════════════════════╝\n",
            VERSION,
            GIT_HASH,
            truncate_str(&location, 54),
            truncate_str(&message, 54),
        );

        // Try to log via tracing, fall back to stderr
        error!("{}", crash_report);
        eprintln!("{}", crash_report);

        // Call the default hook for backtrace etc.
        default_hook(panic_info);
    }));
}

/// Truncate a string to a maximum length, adding "..." if truncated
fn truncate_str(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else if max_len > 3 {
        format!("{}...", &s[..max_len - 3])
    } else {
        s[..max_len].to_string()
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;
    use clap::CommandFactory;

    /// `--version` is how an operator identifies a running validator against a
    /// rollout record, so it must print the commit the binary was built from.
    /// When the build supplied GIT_HASH (every image build does -- the
    /// Dockerfile refuses otherwise) it must be exactly that commit.
    #[test]
    fn long_version_reports_the_build_commit() {
        let long = Cli::command().render_long_version();
        assert!(long.contains(GIT_HASH), "{long}");
        if let Some(built_from) = option_env!("GIT_HASH") {
            assert_eq!(long.trim(), format!("sumchain {built_from}"));
        }
    }

    /// `-V` keeps reporting the package version, so nothing that parsed it
    /// before breaks.
    #[test]
    fn short_version_reports_the_package_version() {
        let short = Cli::command().render_version();
        assert_eq!(short.trim(), format!("sumchain {VERSION}"));
    }
}
