//! Offline only. Stop all writers first. No default Home, ambient auth or manual pin env.
#[cfg(unix)]
fn main() -> Result<(), String> {
    use octopus_descriptors::InterfaceId;
    use octopus_interface_transport::{
        InterfaceLiftContext, resolve_interface_descriptor, spawn_life_config_of,
    };
    use octopus_run_authoring::{ProviderHandoffSession, RunAuthoringResultIdentity};
    use std::{collections::BTreeMap, path::PathBuf};

    let args: Vec<_> = std::env::args().skip(1).collect();
    let (home,id,run,prior) = match args.as_slice() {
        [op,h,i,r] if op=="issue" => (h,i,r,None),
        [op,h,i,r,d] if op=="rotate" && d.len()==64 && d.bytes().all(|c| c.is_ascii_hexdigit()) => (h,i,r,Some(d.as_str())),
        _=>return Err("usage: octopus-writer-anchor issue ABS_HOME INTERFACE RUN | rotate ABS_HOME INTERFACE RUN PREVIOUS_DIGEST".into())
    };
    let home = PathBuf::from(home);
    let private = home.join("interfaces").join(id);
    if !home.is_absolute()
        || [id, run].iter().any(|s| {
            s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
    {
        return Err("expected absolute home and simple identifiers".into());
    }
    for dir in [
        private.clone(),
        home.join("state/runs"),
        home.join("registry"),
        home.join("ledger/blobs"),
    ] {
        if dir.canonicalize().map_err(|e| e.to_string())? != dir || !dir.is_dir() {
            return Err("expected canonical offline Home directories".into());
        }
    }
    let registry = home.join("registry");
    let id = InterfaceId::new(id.as_str());
    let descriptor = resolve_interface_descriptor(&registry, &id)?.ok_or("missing provider")?;
    let identity = RunAuthoringResultIdentity::from_descriptor(&descriptor)?;
    let life = spawn_life_config_of(&registry, &id)?.ok_or("missing provider life")?;
    let [command] = life.processes.as_slice() else {
        return Err("expected a single provider life".into());
    };
    let ledger = home.join("ledger");
    let (tx, _) = tokio::sync::mpsc::channel(1);
    let ctx = InterfaceLiftContext::unprivileged(
        id,
        registry,
        None,
        private,
        ledger.join("movements.jsonl"),
        ledger.join("blobs"),
        ledger.join("ledger-index.sqlite"),
        BTreeMap::from([("run_records_root".into(), home.join("state/runs"))]),
        tx,
        Default::default(),
    )
    .with_host_io_limits(command.io_limits.clone())?;
    let config = identity.current_writer_config(&ctx, run)?;
    let digest = ProviderHandoffSession::issue_writer_anchor(&ctx, &config, prior)?;
    println!("{digest}");
    Ok(())
}

#[cfg(not(unix))]
fn main() -> Result<(), String> {
    Err("requires Unix life ownership".into())
}
