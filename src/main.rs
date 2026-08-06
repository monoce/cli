mod commands;
mod chunker;
mod client;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "monoce")]
#[command(about = "Monoce distributed storage CLI")]
struct Cli {
    #[arg(long, default_value = "http://localhost:8080")]
    endpoint: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Put {
        #[arg(help = "Path to file")]
        path: String,
        #[arg(long, help = "Target namespace path")]
        name: Option<String>,
        #[arg(short = 'r', long, default_value = "1", help = "Replication factor")]
        replication_factor: u32,
    },
    Get {
        #[arg(help = "CID or namespace path")]
        target: String,
        #[arg(short, long, help = "Output path")]
        output: Option<String>,
    },
    Ls {
        #[arg(default_value = "/")]
        path: String,
    },
    Rm {
        target: String,
    },
    Status {
        #[arg(help = "CID to check")]
        cid: String,
    },
    Cluster,
    /// Issue API tokens. Requires the gateway's MONOCE_AUTH_SECRET.
    Token {
        #[command(subcommand)]
        action: TokenCommands,
    },
}

#[derive(Subcommand)]
enum TokenCommands {
    /// Mint a bearer token and print it to stdout.
    Generate {
        #[arg(long, help = "Token subject — matched against ACL rule subjects")]
        subject: String,
        #[arg(
            long,
            default_value = "3600",
            help = "Lifetime in seconds before the token expires"
        )]
        ttl: u64,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    
    let cli = Cli::parse();
    
    match cli.command {
        Commands::Put { path, name, replication_factor } => {
            commands::put(&cli.endpoint, &path, name.as_deref(), replication_factor).await?;
        }
        Commands::Get { target, output } => {
            commands::get(&cli.endpoint, &target, output.as_deref()).await?;
        }
        Commands::Ls { path } => {
            commands::ls(&cli.endpoint, &path).await?;
        }
        Commands::Rm { target } => {
            commands::rm(&cli.endpoint, &target).await?;
        }
        Commands::Status { cid } => {
            commands::status(&cli.endpoint, &cid).await?;
        }
        Commands::Cluster => {
            commands::cluster(&cli.endpoint).await?;
        }
        Commands::Token { action } => match action {
            TokenCommands::Generate { subject, ttl } => {
                commands::token_generate(&subject, ttl)?;
            }
        },
    }

    Ok(())
}
