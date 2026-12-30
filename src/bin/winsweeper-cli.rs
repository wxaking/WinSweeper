use clap::Parser;

fn main() {
    let cli = winsweeper::cli::Cli::parse();
    std::process::exit(winsweeper::runner::execute_cli(cli));
}
