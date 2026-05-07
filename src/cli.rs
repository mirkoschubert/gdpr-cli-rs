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
    Rules(RulesCommand),
    Baseline(BaselineCommand),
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
}

#[derive(Debug, clap::Args)]
pub struct RulesCommand {
    #[command(subcommand)]
    pub command: RulesSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RulesSubcommand {
    Update(RulesUpdateArgs),
}

#[derive(Debug, clap::Args)]
pub struct RulesUpdateArgs {
    #[arg(long = "source")]
    pub sources: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub struct BaselineCommand {
    #[command(subcommand)]
    pub command: BaselineSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum BaselineSubcommand {
    Run(BaselineRunArgs),
}

#[derive(Debug, clap::Args, Clone)]
pub struct BaselineRunArgs {
    #[arg(long, default_value = "websites.txt")]
    pub websites: String,
    #[arg(long, default_value = "website-examples.md")]
    pub examples: String,
    #[arg(long, default_value = "baseline-report.json")]
    pub out: String,
}
