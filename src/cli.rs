use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "gdpr", version, about = "Scan websites for GDPR-relevant technologies")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Scan(ScanArgs),
}

#[derive(Debug, Clone, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, clap::Args)]
pub struct ScanArgs {
    pub url: Option<String>,
    #[arg(short = 'v', long, default_value_t = false)]
    pub verbose: bool,
    #[arg(short = 'm', long, default_value_t = false)]
    pub mute: bool,
    #[arg(short = 'f', long, default_value_t = false)]
    pub fonts: bool,
    #[arg(short = 's', long, default_value_t = false)]
    pub ssl: bool,
    #[arg(short = 'p', long, default_value_t = false)]
    pub prefetching: bool,
    #[arg(short = 'a', long, default_value_t = false)]
    pub analytics: bool,
    #[arg(long)]
    pub input_file: Option<String>,
    #[arg(long)]
    pub out: Option<String>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
    #[arg(long, default_value_t = false)]
    pub dynamic: bool,
}
