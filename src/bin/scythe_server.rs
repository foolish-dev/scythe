//! The Scythe API server binary.

use std::net::SocketAddr;
use std::sync::Arc;

use clap::Parser;
use scythe::engine::Engine;
use scythe::server::app;

#[derive(Parser)]
#[command(name = "scythe-server", about = "Scythe offensive-security API server")]
struct Args {
    /// Port to listen on (env: SCYTHE_PORT).
    #[arg(long, env = "SCYTHE_PORT", default_value_t = 8888)]
    port: u16,
    /// Address to bind (env: SCYTHE_HOST). Defaults to loopback: the API is
    /// unauthenticated and /api/command runs arbitrary shell, and the in-process
    /// Host guard only blocks DNS-rebinding — it cannot stop a network client
    /// that simply sends `Host: 127.0.0.1`. Bind a routable address only behind
    /// your own auth/proxy, deliberately.
    #[arg(long, env = "SCYTHE_HOST", default_value = "127.0.0.1")]
    host: String,
    /// Verbose (debug) logging.
    #[arg(long)]
    debug: bool,
}

const BANNER: &str = r#"
███████╗ ██████╗██╗   ██╗████████╗██╗  ██╗███████╗
██╔════╝██╔════╝╚██╗ ██╔╝╚══██╔══╝██║  ██║██╔════╝
███████╗██║      ╚████╔╝    ██║   ███████║█████╗
╚════██║██║       ╚██╔╝     ██║   ██╔══██║██╔══╝
███████║╚██████╗   ██║      ██║   ██║  ██║███████╗
╚══════╝ ╚═════╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝╚══════╝
  Offensive Intelligence Core
"#;

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let level = if args.debug { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| format!("scythe={level},scythe_server={level}").into()),
        )
        .init();

    eprintln!("{BANNER}");
    let engine = Arc::new(Engine::new());
    let router = app(engine);

    let addr: SocketAddr = format!("{}:{}", args.host, args.port)
        .parse()
        .expect("invalid host/port");
    tracing::info!("Scythe API server listening on http://{addr}");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind");
    axum::serve(listener, router).await.expect("server error");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_bind_is_loopback() {
        // The whole point of finding #1: an unconfigured scythe-server must not
        // listen on every interface. env: args override clap defaults, so clear
        // them before parsing the empty argv.
        std::env::remove_var("SCYTHE_HOST");
        std::env::remove_var("SCYTHE_PORT");
        let args = Args::parse_from(["scythe-server"]);
        assert_eq!(args.host, "127.0.0.1");
        assert_eq!(args.port, 8888);
    }
}
