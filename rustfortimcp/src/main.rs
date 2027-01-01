//! rustfortimcp: read-only MCP server for Fortinet FortiGate firewalls.
//!
//! **Not tested against a real FortiGate.**

mod server;

use anyhow::{Context as _, Result, bail};
use mecmcp_audit::AuditFileSink;
use mecmcp_auth::{BearerSyntax, CallerCtx, NoGrant, TokenStoreFile};
use mecmcp_runtime::cli::{Cli, Command, TokenAction, Transport};
use mecmcp_runtime::shutdown::GracefulShutdown;
use mecmcp_transport::{
    BearerAuthenticator, BearerBoundary, BearerResponseProfile, HostOriginPolicy,
    HttpTransportConfig, InsecureBindAcknowledgement, LimitsConfig, MalformedArgumentsPolicy,
    TargetField, ToolScopePreflight, TransportIdentity, build_streamable_http_router, serve_router,
};
use rmcp::ServiceExt as _;
use rustfortimcp_core::inventory::DeviceRegistry;
use server::{FortiServer, TOOL_NAMES, WRITE_TOOLS};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Refuse shared flags this server does not implement, rather than ignore them.
fn refuse_unsupported(cli: &Cli) -> Result<()> {
    if cli.allow_no_auth {
        bail!("--allow-no-auth is not supported: streamable-http always requires --tokens-file");
    }
    if cli
        .evidence
        .into_config()
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .is_some()
    {
        bail!("the SSDF evidence pipeline is not supported yet");
    }
    if cli.approval_digest_key_file.is_some() {
        bail!("--approval-digest-key-file is meaningless here: there are no write tools");
    }
    Ok(())
}

/// Install the audit subscriber from the `--audit-*` and `--otel-*` flags.
fn init_audit(cli: &Cli) -> Result<Option<Arc<AuditFileSink>>> {
    let redaction = if cli.audit_redact.trim().is_empty() {
        None
    } else {
        Some(
            mecmcp_audit::AuditRedaction::parse(
                &cli.audit_redact,
                cli.audit_hmac_key_file.as_deref(),
            )
            .map_err(|error| anyhow::anyhow!("invalid --audit-redact: {error}"))?,
        )
    };
    let config = mecmcp_audit::AuditConfig {
        format: mecmcp_audit::AuditFormat::parse(&cli.audit_format),
        audit_log_file: cli.audit_log_file.clone(),
        redaction,
        journald: cli.audit_journald,
        otel: cli
            .otel_endpoint
            .clone()
            .map(|endpoint| mecmcp_audit::OtelConfig {
                endpoint,
                service_name: cli.otel_service_name.clone(),
            }),
    };
    let sink = mecmcp_audit::init_tracing(&config)
        .map_err(|error| anyhow::anyhow!("initializing audit tracing: {error}"))?;
    Ok(sink.map(Arc::new))
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = mecmcp_runtime::cli::parse_for("rustfortimcp", env!("CARGO_PKG_VERSION"));

    if let Some(Command::Token { action }) = cli.command {
        // Tokens carry no device attributes here, so a selector would match nothing.
        if matches!(&action, TokenAction::Add { device_selector, .. } if !device_selector.is_empty())
        {
            bail!("--device-selector is not supported; scope the token with --devices");
        }
        init_audit_for_tokens();
        return mecmcp_runtime::token_cmd::run(action, &[], TOOL_NAMES)
            .map_err(|error| anyhow::anyhow!("{error}"));
    }

    mecmcp_runtime::cli_validate::validate_or_exit(&cli);
    refuse_unsupported(&cli)?;
    let audit_sink = init_audit(&cli)?;

    let registry = Arc::new(DeviceRegistry::load(&cli.device_mapping)?);
    let handler = FortiServer::new(Arc::clone(&registry));

    let signal = GracefulShutdown::new()
        .context("installing the shutdown handlers")?
        .subscribe();
    let shutdown = CancellationToken::new();
    tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            signal.await;
            shutdown.cancel();
        }
    });

    match cli.transport {
        Transport::Stdio => {
            install_reload(registry, None, audit_sink)?;
            let serving = async {
                let service = handler
                    .serve((tokio::io::stdin(), tokio::io::stdout()))
                    .await?;
                service.waiting().await?;
                anyhow::Ok(())
            };
            tokio::select! {
                served = serving => served,
                () = shutdown.cancelled() => Ok(()),
            }
        }
        Transport::StreamableHttp => {
            serve_http(&cli, handler, registry, audit_sink, shutdown).await
        }
    }
}

/// Token commands are audited to stderr, before any server setup.
fn init_audit_for_tokens() {
    // A subscriber that cannot be installed must not block revoking a token.
    let _ = mecmcp_audit::init_tracing(&mecmcp_audit::AuditConfig {
        format: mecmcp_audit::AuditFormat::parse("text"),
        audit_log_file: None,
        redaction: None,
        journald: false,
        otel: None,
    });
}

/// On SIGHUP reload the inventory and tokens and reopen the audit file.
fn install_reload(
    registry: Arc<DeviceRegistry>,
    tokens: Option<Arc<TokenStoreFile<NoGrant>>>,
    audit_sink: Option<Arc<AuditFileSink>>,
) -> std::io::Result<()> {
    mecmcp_runtime::signals::install_hup_handler(move || {
        match registry.reload() {
            Ok(devices) => tracing::info!(target: "audit", devices, "device inventory reloaded"),
            Err(error) => tracing::warn!(
                target: "audit",
                %error,
                "device inventory reload failed; keeping the previous one"
            ),
        }
        if let Some(tokens) = &tokens
            && let Err(error) = tokens.reload()
        {
            tracing::error!(
                target: "audit",
                %error,
                "token store reload failed, so a revoked token still works"
            );
        }
        if let Some(sink) = &audit_sink
            && let Err(error) = sink.reopen()
        {
            tracing::warn!(target: "audit", %error, "audit file reopen failed");
        }
    })
}

async fn serve_http(
    cli: &Cli,
    handler: FortiServer,
    registry: Arc<DeviceRegistry>,
    audit_sink: Option<Arc<AuditFileSink>>,
    shutdown: CancellationToken,
) -> Result<()> {
    let tokens_file = cli
        .tokens_file
        .as_deref()
        .context("streamable-http requires --tokens-file")?;
    let tokens = Arc::new(TokenStoreFile::<NoGrant>::load(tokens_file)?);
    install_reload(registry, Some(Arc::clone(&tokens)), audit_sink)?;

    let authenticator = BearerAuthenticator::new(BearerSyntax::Strict, move |candidate| {
        tokens.store().authenticate(candidate).map(CallerCtx::from)
    });
    let boundary = BearerBoundary::new(
        authenticator,
        BearerResponseProfile::detailed("rustfortimcp"),
    )
    .with_preflight(ToolScopePreflight::new(
        WRITE_TOOLS,
        [TargetField::scalar("device")],
        MalformedArgumentsPolicy::Deny,
    ));
    let limits = LimitsConfig::default();
    let mut config = HttpTransportConfig::authenticated(
        TransportIdentity::new("rustfortimcp", "fortios", "rustfortimcp", ["device"]),
        limits,
        HostOriginPolicy::enforced(cli.allowed_host.clone(), cli.allowed_origin.clone()),
        shutdown,
        boundary,
    );
    if cli.allow_insecure_bind {
        config = config
            .with_insecure_bind(InsecureBindAcknowledgement::operator_allowed_insecure_bind());
    }
    let router =
        build_streamable_http_router(move || Ok::<_, std::io::Error>(handler.clone()), config)?;

    // `validate_or_exit` has already refused half a TLS pair.
    let tls = match (&cli.tls_cert, &cli.tls_key) {
        (Some(cert), Some(key)) => {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let (config, reloader) =
                mecmcp_transport::load_tls_reloadable(cert, key, None, provider)
                    .context("loading listener TLS")?;
            mecmcp_runtime::signals::install_hup_handler(move || {
                if let Err(error) = reloader.reload() {
                    tracing::error!(%error, "TLS reload failed; keeping the previous certificate");
                }
            })?;
            Some(config)
        }
        _ => None,
    };

    let address = format!("{}:{}", cli.host, cli.port).parse()?;
    tracing::info!(target: "audit", %address, tls = tls.is_some(), "starting HTTP listener");
    serve_router(router, address, tls, std::time::Duration::from_secs(30))
        .await
        .context("serving HTTP")
}
