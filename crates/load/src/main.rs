use bearnet_protocol::IdentityKeyPair;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    ffi::OsString,
    fmt::Write as _,
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::ExitCode,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const REPORT_VERSION: u32 = 3;
const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MIN_FORMAL_LINK_BITS_PER_SECOND: u64 = 2_500_000_000;
const MIN_FORMAL_RAM_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const EXPECTED_CIPHER: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const USAGE: &str = "usage:\n  bearnet-load --config <path> [--output-dir <path>]\n  bearnet-load report --config <path> --input <raw.json> --output <report.json> --nic <name> [--formal]\n  bearnet-load preflight --config <path> --nic <name> --formal";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadConfig {
    version: u32,
    profiles: usize,
    mode: String,
    server_listen: SocketAddr,
    client_endpoint: SocketAddr,
    test_endpoint: Ipv4Addr,
    first_tunnel_ipv4: Ipv4Addr,
    mtu_bytes: u32,
    cipher: String,
    streams: u32,
    offered_bits_per_second: u64,
    duration_seconds: u64,
    target_bits_per_second: u64,
}

#[derive(Debug)]
struct GeneratedProfiles {
    profile_count: usize,
    registry_path: PathBuf,
}

#[derive(Serialize)]
struct ClientProfileFile<'a> {
    format_version: u32,
    profile_id: Uuid,
    identity_private_key: &'a str,
    server_public_key: &'a str,
    udp_endpoint: SocketAddr,
    tunnel_ips: [Ipv4Addr; 1],
    mtu: u32,
}

#[derive(Serialize)]
struct PublicProfile {
    id: Uuid,
    public_key: String,
    tunnel_ips: [Ipv4Addr; 1],
}

#[derive(Serialize)]
struct PublicRegistry {
    schema_version: u32,
    server_public_key: String,
    udp_endpoint: SocketAddr,
    profiles: Vec<PublicProfile>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum MeasurementStatus {
    Measured,
    NotMeasured,
    Unverified,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawResults {
    sessions_established: u64,
    throughput: Throughput,
    loss: Loss,
    rtt_microseconds: Option<u64>,
    rtt_status: MeasurementStatus,
    rtt_scope: Option<String>,
    memory_bytes: Option<u64>,
    memory_status: MeasurementStatus,
    memory_by_host: Vec<HostMemory>,
    samples: Vec<MetricSample>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Throughput {
    forward_bits_per_second: Option<u64>,
    reverse_bits_per_second: Option<u64>,
    forward_bytes: Option<u64>,
    reverse_bytes: Option<u64>,
    forward_status: MeasurementStatus,
    reverse_status: MeasurementStatus,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Loss {
    packets: Option<u64>,
    basis_points: Option<u64>,
    status: MeasurementStatus,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HostMemory {
    host: String,
    role: String,
    memory_bytes: Option<u64>,
    status: MeasurementStatus,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HostMemorySample {
    host: String,
    role: String,
    memory_bytes: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProfileProgress {
    profile_id: u64,
    receiver_bytes: u64,
    receiver_total_bytes: u64,
    loaded_rtt_microseconds: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MetricSample {
    elapsed_seconds: u64,
    duration_microseconds: Option<u64>,
    forward_bits_per_second: Option<u64>,
    reverse_bits_per_second: Option<u64>,
    forward_bytes: Option<u64>,
    reverse_bytes: Option<u64>,
    memory_bytes: Option<u64>,
    memory_by_host: Vec<HostMemorySample>,
    profile_progress: Vec<ProfileProgress>,
}

#[derive(Clone, Debug, Serialize)]
struct HostInfo {
    name: String,
    kernel: String,
    cpu_model: String,
    cpu_cores: usize,
    ram_bytes: u64,
    nic: NicInfo,
}

#[derive(Clone, Debug, Serialize)]
struct NicInfo {
    name: String,
    speed_bits_per_second: u64,
    mtu_bytes: u32,
}

#[derive(Serialize)]
struct ReportConfiguration<'a> {
    mode: &'a str,
    server_listen: SocketAddr,
    client_endpoint: SocketAddr,
    test_endpoint: Ipv4Addr,
    mtu_bytes: u32,
    cipher: &'a str,
    streams: u32,
    offered_bits_per_second: u64,
    profiles: usize,
    duration_seconds: u64,
    target_bits_per_second: u64,
}

#[derive(Serialize)]
struct BenchmarkReport<'a> {
    schema_version: u32,
    status: &'a str,
    host: &'a HostInfo,
    configuration: ReportConfiguration<'a>,
    sessions_established: u64,
    throughput: &'a Throughput,
    loss: &'a Loss,
    rtt_microseconds: Option<u64>,
    rtt_status: MeasurementStatus,
    rtt_scope: &'a Option<String>,
    memory_bytes: Option<u64>,
    memory_status: MeasurementStatus,
    memory_by_host: &'a [HostMemory],
    samples: &'a [MetricSample],
}

fn load_config(path: &Path) -> Result<LoadConfig, String> {
    let bytes = fs::read(path).map_err(|_| "cannot read load configuration".to_owned())?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err("load configuration exceeds 64 KiB".to_owned());
    }
    let config: LoadConfig =
        toml::from_slice(&bytes).map_err(|_| "load configuration TOML is invalid".to_owned())?;
    let last_address = u32::from(config.first_tunnel_ipv4)
        .checked_add(config.profiles.saturating_sub(1) as u32)
        .ok_or_else(|| "profile tunnel address range overflows IPv4".to_owned())?;
    let offered_divisor = (config.profiles as u64).saturating_mul(config.streams as u64);
    if config.version != 1
        || !(1..=100).contains(&config.profiles)
        || !matches!(config.mode.as_str(), "namespace-smoke" | "distributed")
        || !(1280..=65_517).contains(&config.mtu_bytes)
        || config.cipher != EXPECTED_CIPHER
        || config.streams == 0
        || config.offered_bits_per_second == 0
        || offered_divisor == 0
        || !config
            .offered_bits_per_second
            .is_multiple_of(offered_divisor)
        || config.duration_seconds == 0
        || config.target_bits_per_second == 0
        || last_address < u32::from(config.first_tunnel_ipv4)
    {
        return Err("load configuration values are invalid".to_owned());
    }
    Ok(config)
}

fn random_identity() -> Result<(Zeroizing<[u8; 32]>, IdentityKeyPair), String> {
    let mut private = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut private[..]).map_err(|_| "cannot generate test identity".to_owned())?;
    let identity = IdentityKeyPair::from_private(private.to_vec())
        .map_err(|_| "cannot generate test identity".to_owned())?;
    Ok((private, identity))
}

fn write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| "cannot create private runtime file".to_owned())?;
        std::io::Write::write_all(&mut file, contents)
            .map_err(|_| "cannot write private runtime file".to_owned())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents).map_err(|_| "cannot write private runtime file".to_owned())
    }
}

fn generate_profiles(config: &LoadConfig, output_dir: &Path) -> Result<GeneratedProfiles, String> {
    if output_dir.exists() {
        return Err(
            "output directory already exists; refusing to reuse runtime material".to_owned(),
        );
    }
    fs::create_dir_all(output_dir).map_err(|_| "cannot create load output directory".to_owned())?;
    let result = generate_profiles_fresh(config, output_dir);
    if result.is_err() {
        let _ = fs::remove_dir_all(output_dir);
    }
    result
}

fn generate_profiles_fresh(
    config: &LoadConfig,
    output_dir: &Path,
) -> Result<GeneratedProfiles, String> {
    let private_dir = output_dir.join("private");
    fs::create_dir(&private_dir)
        .map_err(|_| "cannot create private runtime directory".to_owned())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| "cannot protect private runtime directory".to_owned())?;
    }

    let (server_private, server_identity) = random_identity()?;
    let server_private_hex = Zeroizing::new(hex::encode(&server_private[..]));
    let server_public_hex = hex::encode(server_identity.public_key().as_bytes());
    let mut public_profiles = Vec::with_capacity(config.profiles);
    let mut server_config = Zeroizing::new(String::new());
    writeln!(server_config, "version = 1").map_err(|_| "cannot format server config")?;
    writeln!(server_config, "listen_addr = \"{}\"", config.server_listen)
        .map_err(|_| "cannot format server config")?;
    writeln!(server_config, "tun_name = \"bn8stun\"").map_err(|_| "cannot format server config")?;
    writeln!(server_config, "queue_capacity = 256").map_err(|_| "cannot format server config")?;
    writeln!(server_config, "shard_count = 4").map_err(|_| "cannot format server config")?;
    writeln!(server_config, "cookie_policy = \"require-cookie\"")
        .map_err(|_| "cannot format server config")?;
    writeln!(server_config, "[server]").map_err(|_| "cannot format server config")?;
    writeln!(
        server_config,
        "identity_private_key = \"{}\"",
        server_private_hex.as_str()
    )
    .map_err(|_| "cannot format server config")?;

    for index in 0..config.profiles {
        let (client_private, client_identity) = random_identity()?;
        let client_private_hex = Zeroizing::new(hex::encode(&client_private[..]));
        let client_public_hex = hex::encode(client_identity.public_key().as_bytes());
        let profile_id = Uuid::new_v4();
        let tunnel_ip = Ipv4Addr::from(u32::from(config.first_tunnel_ipv4) + index as u32);
        let profile = ClientProfileFile {
            format_version: 1,
            profile_id,
            identity_private_key: client_private_hex.as_str(),
            server_public_key: &server_public_hex,
            udp_endpoint: config.client_endpoint,
            tunnel_ips: [tunnel_ip],
            mtu: config.mtu_bytes,
        };
        let profile_json = Zeroizing::new(
            serde_json::to_vec_pretty(&profile)
                .map_err(|_| "cannot encode client profile".to_owned())?,
        );
        write_private(
            &private_dir.join(format!("client-{index:03}.bearnet")),
            &profile_json,
        )?;
        writeln!(server_config, "[[profiles]]").map_err(|_| "cannot format server config")?;
        writeln!(server_config, "id = \"{profile_id}\"")
            .map_err(|_| "cannot format server config")?;
        writeln!(server_config, "public_key = \"{client_public_hex}\"")
            .map_err(|_| "cannot format server config")?;
        writeln!(server_config, "tunnel_ips = [\"{tunnel_ip}\"]")
            .map_err(|_| "cannot format server config")?;
        public_profiles.push(PublicProfile {
            id: profile_id,
            public_key: client_public_hex,
            tunnel_ips: [tunnel_ip],
        });
    }
    write_private(&private_dir.join("server.toml"), server_config.as_bytes())?;

    let registry = PublicRegistry {
        schema_version: 1,
        server_public_key: server_public_hex,
        udp_endpoint: config.client_endpoint,
        profiles: public_profiles,
    };
    let registry_path = output_dir.join("public-registry.json");
    let registry_json = serde_json::to_vec_pretty(&registry)
        .map_err(|_| "cannot encode public registry".to_owned())?;
    fs::write(&registry_path, registry_json)
        .map_err(|_| "cannot write public registry".to_owned())?;
    Ok(GeneratedProfiles {
        profile_count: config.profiles,
        registry_path,
    })
}

fn read_raw_results(path: &Path) -> Result<RawResults, String> {
    let bytes = fs::read(path).map_err(|_| "cannot read raw benchmark results".to_owned())?;
    serde_json::from_slice(&bytes).map_err(|_| "raw benchmark results JSON is invalid".to_owned())
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn inspect_host(nic: &str) -> Result<HostInfo, String> {
    if nic.is_empty()
        || !nic
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("NIC name is invalid".to_owned());
    }
    let name = read_trimmed(Path::new("/etc/hostname")).unwrap_or_else(|| "unknown".to_owned());
    let kernel = read_trimmed(Path::new("/proc/sys/kernel/osrelease"))
        .unwrap_or_else(|| "unknown".to_owned());
    let cpu_text = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let cpu_model = cpu_text
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            matches!(key.trim(), "model name" | "Hardware" | "Processor")
                .then(|| value.trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".to_owned());
    let cpu_cores = std::thread::available_parallelism()
        .map_err(|_| "cannot determine CPU core count".to_owned())?
        .get();
    let memory_text =
        fs::read_to_string("/proc/meminfo").map_err(|_| "cannot determine host RAM".to_owned())?;
    let ram_bytes = memory_text
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("MemTotal:")?;
            rest.split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?
                .checked_mul(1024)
        })
        .ok_or_else(|| "cannot determine host RAM".to_owned())?;
    let nic_root = Path::new("/sys/class/net").join(nic);
    let speed_megabits = read_trimmed(&nic_root.join("speed"))
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let mtu_bytes = read_trimmed(&nic_root.join("mtu"))
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| "cannot determine NIC MTU".to_owned())?;
    Ok(HostInfo {
        name,
        kernel,
        cpu_model,
        cpu_cores,
        ram_bytes,
        nic: NicInfo {
            name: nic.to_owned(),
            speed_bits_per_second: speed_megabits.saturating_mul(1_000_000),
            mtu_bytes,
        },
    })
}

fn validate_formal(config: &LoadConfig, host: &HostInfo) -> Result<(), String> {
    if host.nic.speed_bits_per_second < MIN_FORMAL_LINK_BITS_PER_SECOND {
        return Err(
            "formal 1 Gbit/s verification requires a host link of at least 2.5 Gbit/s".to_owned(),
        );
    }
    if config.mode != "distributed" {
        return Err("formal verification requires distributed mode with real hosts".to_owned());
    }
    if config.duration_seconds != 900 {
        return Err("formal verification requires exactly 900 seconds".to_owned());
    }
    if config.profiles != 100 {
        return Err("formal verification requires exactly 100 profiles".to_owned());
    }
    if host.cpu_cores < 4 || host.ram_bytes < MIN_FORMAL_RAM_BYTES {
        return Err("formal verification requires at least 4 CPU cores and 8 GiB RAM".to_owned());
    }
    if config.target_bits_per_second < 1_000_000_000 {
        return Err("formal verification requires a 1 Gbit/s target".to_owned());
    }
    if config.offered_bits_per_second < config.target_bits_per_second {
        return Err("formal offered load must be at least the target".to_owned());
    }
    Ok(())
}

fn validate_formal_results(config: &LoadConfig, raw: &RawResults) -> Result<(), String> {
    if config.mode != "distributed" || config.duration_seconds != 900 || config.profiles != 100 {
        return Err(
            "formal results require the validated distributed 100-profile/900-second configuration"
                .to_owned(),
        );
    }
    if raw.sessions_established != 100 {
        return Err("formal acceptance requires 100 active profiles".to_owned());
    }
    if raw.samples.len() != 900 {
        return Err("formal acceptance requires exactly 900 receiver samples".to_owned());
    }
    if raw.throughput.forward_status != MeasurementStatus::Measured
        || raw
            .throughput
            .forward_bits_per_second
            .is_none_or(|rate| rate < 1_000_000_000 || rate < config.target_bits_per_second)
        || raw.throughput.forward_bytes.is_none()
    {
        return Err("formal acceptance requires at least 1 Gbit/s received aggregate".to_owned());
    }
    if raw.loss.status != MeasurementStatus::Measured
        || raw.loss.packets.is_none()
        || raw.loss.basis_points.is_none()
    {
        return Err("formal acceptance requires measured receiver loss".to_owned());
    }
    if raw.rtt_status != MeasurementStatus::Measured
        || raw.rtt_microseconds.is_none()
        || raw.rtt_scope.as_deref() != Some("under-load")
    {
        return Err("formal acceptance requires loaded RTT measurements".to_owned());
    }
    if raw.memory_status != MeasurementStatus::Measured || raw.memory_bytes.is_none() {
        return Err("formal acceptance requires per-host memory measurements".to_owned());
    }
    for role in ["client", "server"] {
        if !raw.memory_by_host.iter().any(|memory| {
            memory.role == role
                && memory.status == MeasurementStatus::Measured
                && memory.memory_bytes.is_some()
                && !memory.host.is_empty()
        }) {
            return Err(format!(
                "formal acceptance requires {role} memory measurements"
            ));
        }
    }
    let mut previous_totals = vec![0_u64; config.profiles];
    let mut receiver_active = vec![0_usize; config.profiles];
    let mut loaded_active = vec![0_usize; config.profiles];
    let mut receiver_gaps = vec![0_usize; config.profiles];
    let mut loaded_gaps = vec![0_usize; config.profiles];
    for (index, sample) in raw.samples.iter().enumerate() {
        if sample.elapsed_seconds != index as u64 + 1
            || sample
                .duration_microseconds
                .is_none_or(|duration| !(900_000..=1_100_000).contains(&duration))
        {
            return Err(
                "formal samples must be sequential complete one-second intervals".to_owned(),
            );
        }
        if sample.forward_bits_per_second.is_none()
            || sample.forward_bytes.is_none()
            || sample.memory_bytes.is_none()
        {
            return Err("formal samples contain missing receiver or memory data".to_owned());
        }
        if sample.profile_progress.len() != config.profiles {
            return Err(format!(
                "formal sample {} does not contain every profile",
                index + 1
            ));
        }
        let mut seen = vec![false; config.profiles];
        for progress in &sample.profile_progress {
            let profile_id = progress.profile_id as usize;
            if profile_id >= config.profiles || seen[profile_id] {
                return Err(format!(
                    "formal sample {} has an invalid profile identifier",
                    index + 1
                ));
            }
            let expected = previous_totals[profile_id]
                .checked_add(progress.receiver_bytes)
                .ok_or_else(|| "formal profile receiver total overflowed".to_owned())?;
            if progress.receiver_total_bytes != expected {
                return Err(format!(
                    "formal sample {} has inconsistent cumulative receiver progress for profile {profile_id}",
                    index + 1
                ));
            }
            if progress.receiver_bytes > 0 {
                receiver_active[profile_id] += 1;
                receiver_gaps[profile_id] = 0;
            } else {
                receiver_gaps[profile_id] += 1;
            }
            if progress.loaded_rtt_microseconds.is_some() {
                loaded_active[profile_id] += 1;
                loaded_gaps[profile_id] = 0;
            } else {
                loaded_gaps[profile_id] += 1;
            }
            let gap = receiver_gaps[profile_id].max(loaded_gaps[profile_id]);
            if gap > 3 {
                return Err(format!(
                    "formal sample {} has an inactivity gap of {gap} seconds for profile {profile_id}",
                    index + 1
                ));
            }
            seen[profile_id] = true;
            previous_totals[profile_id] = expected;
        }
        for role in ["client", "server"] {
            if !sample.memory_by_host.iter().any(|memory| {
                memory.role == role && memory.memory_bytes.is_some() && !memory.host.is_empty()
            }) {
                return Err(format!("formal sample {} lacks {role} memory", index + 1));
            }
        }
    }
    let required = (raw.samples.len() * 9).div_ceil(10);
    for profile_id in 0..config.profiles {
        if receiver_active[profile_id] == 0 {
            return Err(format!(
                "formal acceptance has zero progress for profile {profile_id}"
            ));
        }
        if receiver_active[profile_id] < required {
            return Err(format!(
                "formal acceptance requires receiver progress in at least 90% of intervals for profile {profile_id}"
            ));
        }
        if loaded_active[profile_id] < required {
            return Err(format!(
                "formal acceptance requires loaded connectivity in at least 90% of intervals for profile {profile_id}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
fn render_report(config: &LoadConfig, host: &HostInfo, raw: RawResults) -> Result<String, String> {
    render_report_with_mode(config, host, raw, false)
}

fn render_report_with_mode(
    config: &LoadConfig,
    host: &HostInfo,
    raw: RawResults,
    formal: bool,
) -> Result<String, String> {
    if formal {
        validate_formal_results(config, &raw)?;
    }
    if raw.samples.is_empty() {
        return Err("raw benchmark results contain no per-second samples".to_owned());
    }
    let report = BenchmarkReport {
        schema_version: REPORT_VERSION,
        status: &config.mode,
        host,
        configuration: ReportConfiguration {
            mode: &config.mode,
            server_listen: config.server_listen,
            client_endpoint: config.client_endpoint,
            test_endpoint: config.test_endpoint,
            mtu_bytes: config.mtu_bytes,
            cipher: &config.cipher,
            streams: config.streams,
            offered_bits_per_second: config.offered_bits_per_second,
            profiles: config.profiles,
            duration_seconds: config.duration_seconds,
            target_bits_per_second: config.target_bits_per_second,
        },
        sessions_established: raw.sessions_established,
        throughput: &raw.throughput,
        loss: &raw.loss,
        rtt_microseconds: raw.rtt_microseconds,
        rtt_status: raw.rtt_status,
        rtt_scope: &raw.rtt_scope,
        memory_bytes: raw.memory_bytes,
        memory_status: raw.memory_status,
        memory_by_host: &raw.memory_by_host,
        samples: &raw.samples,
    };
    let mut json = serde_json::to_string_pretty(&report)
        .map_err(|_| "cannot encode benchmark report".to_owned())?;
    json.push('\n');
    Ok(json)
}

type Options = HashMap<String, OsString>;

fn required_option(arguments: &Options, name: &str) -> Result<OsString, String> {
    arguments
        .get(name)
        .cloned()
        .ok_or_else(|| format!("missing {name}"))
}

fn option_pairs(arguments: Vec<OsString>) -> Result<Options, String> {
    let mut options = HashMap::new();
    let mut arguments = arguments.into_iter();
    while let Some(flag) = arguments.next() {
        let flag = flag.into_string().map_err(|_| USAGE.to_owned())?;
        if !matches!(
            flag.as_str(),
            "--config" | "--output-dir" | "--input" | "--output" | "--nic"
        ) {
            return Err(USAGE.to_owned());
        }
        let value = arguments.next().ok_or_else(|| USAGE.to_owned())?;
        if options.insert(flag, value).is_some() {
            return Err("duplicate load option".to_owned());
        }
    }
    Ok(options)
}

fn ensure_options(options: &Options, allowed: &[&str]) -> Result<(), String> {
    if options.keys().all(|flag| allowed.contains(&flag.as_str())) {
        Ok(())
    } else {
        Err(USAGE.to_owned())
    }
}

fn run(arguments: Vec<OsString>) -> Result<(), String> {
    if arguments
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        println!("{USAGE}");
        return Ok(());
    }
    let command = arguments
        .first()
        .and_then(|argument| argument.to_str())
        .filter(|argument| matches!(*argument, "report" | "preflight"))
        .map(str::to_owned);
    let skip = usize::from(command.is_some());
    let formal = arguments.iter().any(|argument| argument == "--formal");
    let filtered = arguments
        .into_iter()
        .skip(skip)
        .filter(|argument| argument != "--formal")
        .collect::<Vec<_>>();
    let pairs = option_pairs(filtered)?;
    let config_path = PathBuf::from(required_option(&pairs, "--config")?);
    let config = load_config(&config_path)?;
    match command.as_deref() {
        None => {
            ensure_options(&pairs, &["--config", "--output-dir"])?;
            if formal {
                return Err("generation does not take --formal".to_owned());
            }
            let output = pairs
                .get("--output-dir")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("tests/load/.runtime/generated"));
            let generated = generate_profiles(&config, &output)?;
            println!(
                "generated {} isolated test profiles; public registry: {}",
                generated.profile_count,
                generated.registry_path.display()
            );
        }
        Some("preflight") => {
            ensure_options(&pairs, &["--config", "--nic"])?;
            if !formal {
                return Err("preflight requires --formal".to_owned());
            }
            let nic = required_option(&pairs, "--nic")?;
            let host = inspect_host(
                nic.to_str()
                    .ok_or_else(|| "NIC name is not valid UTF-8".to_owned())?,
            )?;
            validate_formal(&config, &host)?;
            println!("formal benchmark preflight passed");
        }
        Some("report") => {
            ensure_options(&pairs, &["--config", "--input", "--output", "--nic"])?;
            let input = PathBuf::from(required_option(&pairs, "--input")?);
            let output = PathBuf::from(required_option(&pairs, "--output")?);
            let nic = required_option(&pairs, "--nic")?;
            let raw = read_raw_results(&input)?;
            let host = inspect_host(
                nic.to_str()
                    .ok_or_else(|| "NIC name is not valid UTF-8".to_owned())?,
            )?;
            if formal {
                validate_formal(&config, &host)?;
            }
            let report = render_report_with_mode(&config, &host, raw, formal)?;
            fs::write(&output, report).map_err(|_| "cannot write benchmark report".to_owned())?;
        }
        Some(_) => unreachable!(),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bearnet-load: {error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::{
        fs,
        path::{Path, PathBuf},
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let sequence = NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "bearnet-load-test-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn config(directory: &TestDir, mode: &str, duration_seconds: u64) -> LoadConfig {
        let path = directory.write(
            "load.toml",
            &format!(
                r#"version = 1
profiles = 2
mode = "{mode}"
server_listen = "10.100.0.2:51820"
client_endpoint = "10.100.0.2:51820"
test_endpoint = "10.200.0.2"
first_tunnel_ipv4 = "10.10.0.2"
mtu_bytes = 1280
cipher = "Noise_IK_25519_ChaChaPoly_BLAKE2s"
streams = 1
offered_bits_per_second = 2000000
duration_seconds = {duration_seconds}
target_bits_per_second = 1000000000
"#
            ),
        );
        load_config(&path).unwrap()
    }

    fn harness() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/load/run-udp.sh")
    }

    fn formal_config_path(directory: &TestDir) -> PathBuf {
        directory.write(
            "formal.toml",
            r#"version = 1
profiles = 100
mode = "distributed"
server_listen = "192.0.2.2:51820"
client_endpoint = "192.0.2.2:51820"
test_endpoint = "192.0.2.3"
first_tunnel_ipv4 = "10.10.0.2"
mtu_bytes = 1280
cipher = "Noise_IK_25519_ChaChaPoly_BLAKE2s"
streams = 4
offered_bits_per_second = 1200000000
duration_seconds = 900
target_bits_per_second = 1000000000
"#,
        )
    }

    fn host(speed_bits_per_second: u64) -> HostInfo {
        HostInfo {
            name: "load-test".to_owned(),
            kernel: "test-kernel".to_owned(),
            cpu_model: "test-cpu".to_owned(),
            cpu_cores: 8,
            ram_bytes: 16 * 1024 * 1024 * 1024,
            nic: NicInfo {
                name: "eth-test".to_owned(),
                speed_bits_per_second,
                mtu_bytes: 1500,
            },
        }
    }

    fn raw_results() -> RawResults {
        serde_json::from_value(json!({
            "sessions_established": 2,
            "throughput": {
                "forward_bits_per_second": 8000000,
                "reverse_bits_per_second": 16000000,
                "forward_bytes": 15000000,
                "reverse_bytes": 30000000,
                "forward_status": "measured",
                "reverse_status": "measured"
            },
            "loss": {"packets": 3, "basis_points": 25, "status": "measured"},
            "rtt_microseconds": 4200,
            "rtt_status": "measured",
            "rtt_scope": "under-load",
            "memory_bytes": 1048576,
            "memory_status": "measured",
            "memory_by_host": [
                {"host": "client-host", "role": "client", "memory_bytes": 1048576, "status": "measured"},
                {"host": "server-host", "role": "server", "memory_bytes": 1048576, "status": "measured"}
            ],
            "samples": [{
                "elapsed_seconds": 1,
                "duration_microseconds": 1000000,
                "forward_bits_per_second": 8000000,
                "reverse_bits_per_second": 16000000,
                "forward_bytes": 1000000,
                "reverse_bytes": 2000000,
                "memory_bytes": 1048576,
                "memory_by_host": [
                    {"host": "client-host", "role": "client", "memory_bytes": 1048576},
                    {"host": "server-host", "role": "server", "memory_bytes": 1048576}
                ],
                "profile_progress": [
                    {"profile_id": 0, "receiver_bytes": 50, "receiver_total_bytes": 50, "loaded_rtt_microseconds": 2500},
                    {"profile_id": 1, "receiver_bytes": 50, "receiver_total_bytes": 50, "loaded_rtt_microseconds": 2500}
                ]
            }]
        }))
        .unwrap()
    }

    fn formal_results(seconds: u64, sessions: u64, bits_per_second: u64) -> RawResults {
        let samples = (1..=seconds)
            .map(|elapsed_seconds| {
                json!({
                    "elapsed_seconds": elapsed_seconds,
                    "duration_microseconds": 1000000,
                    "forward_bits_per_second": bits_per_second,
                    "reverse_bits_per_second": null,
                    "forward_bytes": bits_per_second / 8,
                    "reverse_bytes": null,
                    "memory_bytes": 300000,
                    "memory_by_host": [
                        {"host": "client-host", "role": "client", "memory_bytes": 100000},
                        {"host": "server-host", "role": "server", "memory_bytes": 200000}
                    ],
                    "profile_progress": (0..100).map(|profile_id| json!({
                        "profile_id": profile_id,
                        "receiver_bytes": bits_per_second / 800,
                        "receiver_total_bytes": elapsed_seconds * bits_per_second / 800,
                        "loaded_rtt_microseconds": 2500
                    })).collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        serde_json::from_value(json!({
            "sessions_established": sessions,
            "throughput": {
                "forward_bits_per_second": bits_per_second,
                "reverse_bits_per_second": null,
                "forward_bytes": bits_per_second / 8,
                "reverse_bytes": null,
                "forward_status": "measured",
                "reverse_status": "not-measured"
            },
            "loss": {"packets": 0, "basis_points": 0, "status": "measured"},
            "rtt_microseconds": 2500,
            "rtt_status": "measured",
            "rtt_scope": "under-load",
            "memory_bytes": 300000,
            "memory_status": "measured",
            "memory_by_host": [
                {"host": "client-host", "role": "client", "memory_bytes": 100000, "status": "measured"},
                {"host": "server-host", "role": "server", "memory_bytes": 200000, "status": "measured"}
            ],
            "samples": samples
        }))
        .unwrap()
    }

    #[test]
    fn formal_acceptance_rejects_short_low_and_missing_measurements() {
        let directory = TestDir::new();
        let config = load_config(&formal_config_path(&directory)).unwrap();
        validate_formal_results(&config, &formal_results(900, 100, 1_100_000_000)).unwrap();

        let mut short = formal_results(900, 100, 1_100_000_000);
        short.samples.pop();
        assert!(validate_formal_results(&config, &short).is_err());
        assert!(validate_formal_results(&config, &formal_results(900, 99, 1_100_000_000)).is_err());
        assert!(validate_formal_results(&config, &formal_results(900, 100, 999_999_999)).is_err());

        let mut no_rtt = formal_results(900, 100, 1_100_000_000);
        no_rtt.rtt_microseconds = None;
        no_rtt.rtt_status = MeasurementStatus::Unverified;
        assert!(validate_formal_results(&config, &no_rtt).is_err());

        let mut no_server_memory = formal_results(900, 100, 1_100_000_000);
        no_server_memory.samples[0].memory_by_host.pop();
        assert!(validate_formal_results(&config, &no_server_memory).is_err());

        let mut partial_sample = formal_results(900, 100, 1_100_000_000);
        partial_sample.samples[10].duration_microseconds = None;
        assert!(validate_formal_results(&config, &partial_sample).is_err());
    }

    #[test]
    fn formal_acceptance_allows_isolated_loss_with_bounded_activity() {
        let directory = TestDir::new();
        let config = load_config(&formal_config_path(&directory)).unwrap();
        let mut isolated = formal_results(900, 100, 1_100_000_000);
        isolated.samples[10].profile_progress[99].receiver_bytes = 0;
        isolated.samples[10].profile_progress[99].receiver_total_bytes =
            isolated.samples[9].profile_progress[99].receiver_total_bytes;
        for index in 11..isolated.samples.len() {
            isolated.samples[index].profile_progress[99].receiver_total_bytes -=
                isolated.samples[index].profile_progress[99].receiver_bytes;
        }
        isolated.samples[10].profile_progress[99].loaded_rtt_microseconds = None;

        validate_formal_results(&config, &isolated).unwrap();
    }

    #[test]
    fn formal_acceptance_rejects_inactive_profile_despite_aggregate_totals() {
        let directory = TestDir::new();
        let config = load_config(&formal_config_path(&directory)).unwrap();
        let mut zero_progress = formal_results(900, 100, 1_100_000_000);
        for index in 10..14 {
            zero_progress.samples[index].profile_progress[99].receiver_bytes = 0;
            zero_progress.samples[index].profile_progress[99].receiver_total_bytes =
                zero_progress.samples[index - 1].profile_progress[99].receiver_total_bytes;
            zero_progress.samples[index].profile_progress[99].loaded_rtt_microseconds = None;
        }
        assert!(validate_formal_results(&config, &zero_progress).is_err());
    }

    #[test]
    fn unmeasured_values_are_null_with_explicit_status() {
        let directory = TestDir::new();
        let mut raw = formal_results(1, 2, 400);
        raw.loss.packets = None;
        raw.loss.basis_points = None;
        raw.loss.status = MeasurementStatus::Unverified;
        raw.rtt_microseconds = None;
        raw.rtt_status = MeasurementStatus::NotMeasured;
        raw.memory_bytes = None;
        raw.memory_status = MeasurementStatus::Unverified;
        raw.memory_by_host.clear();
        raw.samples[0].memory_bytes = None;
        raw.samples[0].memory_by_host.clear();

        let report = render_report(
            &config(&directory, "namespace-smoke", 15),
            &host(10_000_000_000),
            raw,
        )
        .unwrap();
        let value: Value = serde_json::from_str(&report).unwrap();
        assert!(value["throughput"]["reverse_bits_per_second"].is_null());
        assert_eq!(value["throughput"]["reverse_status"], "not-measured");
        assert!(value["loss"]["packets"].is_null());
        assert!(value["loss"]["basis_points"].is_null());
        assert_eq!(value["loss"]["status"], "unverified");
        assert!(value["rtt_microseconds"].is_null());
        assert_eq!(value["rtt_status"], "not-measured");
        assert!(value["memory_bytes"].is_null());
        assert_eq!(value["memory_status"], "unverified");
        assert!(value["samples"][0]["memory_bytes"].is_null());
    }

    #[test]
    fn report_has_versioned_fields_and_explicit_units() {
        let directory = TestDir::new();
        let report = render_report(
            &config(&directory, "namespace-smoke", 15),
            &host(10_000_000_000),
            raw_results(),
        )
        .unwrap();
        let value: Value = serde_json::from_str(&report).unwrap();

        assert_eq!(value["schema_version"], 3);
        for pointer in [
            "/host/name",
            "/host/kernel",
            "/host/cpu_model",
            "/host/cpu_cores",
            "/host/ram_bytes",
            "/host/nic/name",
            "/host/nic/speed_bits_per_second",
            "/host/nic/mtu_bytes",
            "/configuration/mtu_bytes",
            "/configuration/cipher",
            "/configuration/streams",
            "/configuration/offered_bits_per_second",
            "/throughput/forward_bits_per_second",
            "/throughput/reverse_bits_per_second",
            "/throughput/forward_bytes",
            "/throughput/reverse_bytes",
            "/loss/packets",
            "/loss/basis_points",
            "/rtt_microseconds",
            "/memory_bytes",
            "/samples/0/elapsed_seconds",
            "/samples/0/memory_bytes",
        ] {
            assert!(!value.pointer(pointer).is_none(), "missing {pointer}");
        }
    }

    #[test]
    fn report_rejects_secret_bearing_raw_input_without_echoing_it() {
        let directory = TestDir::new();
        let private_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let path = directory.write(
            "raw.json",
            &json!({"identity_private_key": private_key}).to_string(),
        );

        let error = read_raw_results(&path).unwrap_err();
        assert!(!error.contains(private_key));
    }

    #[test]
    fn formal_preflight_refuses_links_below_two_point_five_gbit() {
        let directory = TestDir::new();
        let error = validate_formal(
            &config(&directory, "distributed", 900),
            &host(1_000_000_000),
        )
        .unwrap_err();
        assert!(error.contains("2.5 Gbit/s"), "{error}");
    }

    #[test]
    fn generated_registry_is_public_and_profiles_stay_private() {
        let directory = TestDir::new();
        let output = directory.path().join("generated");
        let generated =
            generate_profiles(&config(&directory, "namespace-smoke", 15), &output).unwrap();
        assert_eq!(generated.profile_count, 2);

        let registry = fs::read_to_string(&generated.registry_path).unwrap();
        assert!(!registry.contains("private_key"));
        let first_profile = fs::read_to_string(output.join("private/client-000.bearnet")).unwrap();
        let private_key = serde_json::from_str::<Value>(&first_profile).unwrap()
            ["identity_private_key"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(!registry.contains(&private_key));
        assert!(output.join("private/server.toml").is_file());
    }

    #[test]
    fn shell_rejects_a_material_cli_duration_mismatch() {
        let directory = TestDir::new();
        let output = Command::new("bash")
            .arg("-c")
            .arg("source \"$LOAD_HARNESS\"; parse_arguments --config \"$LOAD_CONFIG\" --duration 15s --distributed --role client --nic eth0 --formal")
            .env("LOAD_HARNESS", harness())
            .env("LOAD_CONFIG", formal_config_path(&directory))
            .output()
            .unwrap();

        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("duration_seconds"));
    }

    #[test]
    fn shell_derives_duration_streams_and_per_stream_offered_rate() {
        let directory = TestDir::new();
        let output = Command::new("bash")
            .arg("-c")
            .arg("source \"$LOAD_HARNESS\"; parse_arguments --config \"$LOAD_CONFIG\" --distributed --role client --nic eth0 --formal; printf '%s %s %s %s\\n' \"$DURATION\" \"$STREAMS\" \"$OFFERED_BITS_PER_SECOND\" \"$(offered_rate_per_stream)\"")
            .env("LOAD_HARNESS", harness())
            .env("LOAD_CONFIG", formal_config_path(&directory))
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "900 4 1200000000 3000000"
        );
    }

    #[test]
    fn distributed_listener_artifacts_are_retrieved_with_secure_scp() {
        let directory = TestDir::new();
        let remote = directory
            .path()
            .join("remote/tests/load/.runtime/internet-receiver");
        fs::create_dir_all(&remote).unwrap();
        fs::write(remote.join("iperf-server-0.json"), "{\"receiver\":true}").unwrap();
        let raw = directory.path().join("client/raw");
        fs::create_dir_all(&raw).unwrap();
        let fake_bin = directory.path().join("bin");
        fs::create_dir(&fake_bin).unwrap();
        let scp_log = directory.path().join("scp.log");
        let scp = fake_bin.join("scp");
        fs::write(
            &scp,
            r#"#!/usr/bin/env python3
import glob
import json
import os
import pathlib
import shutil
import sys
pathlib.Path(os.environ["SCP_LOG"]).write_text(json.dumps(sys.argv[1:]))
source, destination = sys.argv[-2:]
for path in glob.glob(source.split(":", 1)[1]):
    shutil.copy(path, pathlib.Path(destination) / pathlib.Path(path).name)
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&scp).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&scp, permissions).unwrap();
        }
        let output = Command::new("bash")
            .arg("-c")
            .arg("source \"$LOAD_HARNESS\"; MODE=distributed; RAW_DIR=$CLIENT_RAW; collect_listener_results")
            .env("LOAD_HARNESS", harness())
            .env("CLIENT_RAW", &raw)
            .env("SCP_LOG", &scp_log)
            .env("BEARNET_LOAD_INTERNET_SSH", "root@internet")
            .env(
                "BEARNET_LOAD_INTERNET_ROOT",
                directory.path().join("remote"),
            )
            .env(
                "PATH",
                format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(raw.join("iperf-server-0.json")).unwrap(),
            "{\"receiver\":true}"
        );
        let invocation = fs::read_to_string(scp_log).unwrap();
        assert!(invocation.contains("BatchMode=yes"), "{invocation}");
        assert!(
            invocation.contains("StrictHostKeyChecking=yes"),
            "{invocation}"
        );
        assert!(
            invocation.contains("internet-receiver/iperf-server-*.json"),
            "{invocation}"
        );
    }

    #[test]
    fn server_memory_scp_is_strict_and_crosses_filesystems() {
        if !Path::new("/dev/shm").is_dir() {
            return;
        }
        let directory = TestDir::new();
        let remote_root = Path::new("/dev/shm").join(format!(
            "bearnet-server-memory-{}-{}",
            std::process::id(),
            NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let remote = remote_root.join("tests/load/.runtime/server-memory.jsonl");
        fs::create_dir_all(remote.parent().unwrap()).unwrap();
        fs::write(&remote, "{\"memory\":123}\n").unwrap();
        let raw = directory.path().join("client/raw");
        fs::create_dir_all(&raw).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_ne!(
                fs::metadata(&remote).unwrap().dev(),
                fs::metadata(&raw).unwrap().dev()
            );
        }
        let fake_bin = directory.path().join("bin");
        fs::create_dir(&fake_bin).unwrap();
        let scp_log = directory.path().join("scp.log");
        let scp = fake_bin.join("scp");
        fs::write(
            &scp,
            r#"#!/usr/bin/env python3
import json
import os
import pathlib
import shutil
import sys
pathlib.Path(os.environ["SCP_LOG"]).write_text(json.dumps(sys.argv[1:]))
source, destination = sys.argv[-2:]
shutil.copyfile(source.split(":", 1)[1], destination)
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&scp).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&scp, permissions).unwrap();
        }
        let output = Command::new("bash")
            .arg("-c")
            .arg("source \"$LOAD_HARNESS\"; MODE=distributed; RAW_DIR=$CLIENT_RAW; collect_server_memory")
            .env("LOAD_HARNESS", harness())
            .env("CLIENT_RAW", &raw)
            .env("SCP_LOG", &scp_log)
            .env("BEARNET_LOAD_SERVER_SSH", "root@server")
            .env("BEARNET_LOAD_SERVER_ROOT", &remote_root)
            .env(
                "PATH",
                format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(raw.join("memory-server.jsonl")).unwrap(),
            "{\"memory\":123}\n"
        );
        let invocation = fs::read_to_string(scp_log).unwrap();
        assert!(invocation.contains("BatchMode=yes"), "{invocation}");
        assert!(
            invocation.contains("StrictHostKeyChecking=yes"),
            "{invocation}"
        );

        #[cfg(unix)]
        {
            let unsafe_copy = directory.path().join("unsafe-memory.jsonl");
            std::os::unix::fs::symlink(&remote, &unsafe_copy).unwrap();
            let rejected = Command::new("bash")
                .arg("-c")
                .arg("source \"$LOAD_HARNESS\"; MODE=distributed; RAW_DIR=$CLIENT_RAW; collect_server_memory")
                .env("LOAD_HARNESS", harness())
                .env("CLIENT_RAW", &raw)
                .env("BEARNET_LOAD_SERVER_MEMORY_FILE", unsafe_copy)
                .output()
                .unwrap();
            assert!(!rejected.status.success());
            assert!(String::from_utf8_lossy(&rejected.stderr).contains("unsafe"));
        }
        fs::remove_dir_all(remote_root).unwrap();
    }

    #[test]
    fn aggregate_uses_receiver_data_and_loaded_scoped_measurements() {
        let directory = TestDir::new();
        let raw = directory.path().join("raw");
        fs::create_dir(&raw).unwrap();
        fs::write(raw.join("sessions-established"), "1\n").unwrap();
        fs::write(
            raw.join("iperf-0.json"),
            json!({"end": {
                "sum": {
                    "start": 0, "end": 1, "seconds": 1,
                    "bytes": 1000, "bits_per_second": 8000.0, "sender": true
                },
                "sum_received": {
                    "start": 0, "end": 1, "seconds": 1,
                    "bytes": 50, "bits_per_second": 400.0, "sender": false
                }
            }})
            .to_string(),
        )
        .unwrap();
        fs::write(
            raw.join("iperf-server-0.json"),
            json!({
                "intervals": [{"sum": {
                    "start": 0, "end": 1, "seconds": 1,
                    "bytes": 50, "bits_per_second": 400.0,
                    "packets": 2, "omitted": false, "sender": false
                }}],
                "end": {
                    "sum": {
                        "start": 0, "end": 1, "seconds": 1,
                        "bytes": 0, "bits_per_second": 0.0, "sender": false
                    },
                    "sum_received": {
                        "start": 0, "end": 1, "seconds": 1,
                        "bytes": 50, "bits_per_second": 400.0,
                        "lost_packets": 1, "packets": 2, "sender": false
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            raw.join("memory-client.jsonl"),
            "{\"elapsed_seconds\":1,\"duration_microseconds\":1000000,\"host\":\"client-host\",\"role\":\"client\",\"memory_bytes\":100000}\n",
        )
        .unwrap();
        fs::write(
            raw.join("memory-server.jsonl"),
            "{\"elapsed_seconds\":1,\"duration_microseconds\":1000000,\"host\":\"server-host\",\"role\":\"server\",\"memory_bytes\":50000}\n{\"elapsed_seconds\":2,\"duration_microseconds\":1000000,\"host\":\"server-host\",\"role\":\"server\",\"memory_bytes\":200000}\n",
        )
        .unwrap();
        fs::write(
            raw.join("ping-0.log"),
            "1 packets transmitted, 1 received\nrtt min/avg/max = 1/999/2 ms\n",
        )
        .unwrap();
        fs::write(
            raw.join("loaded-ping-0.log"),
            "64 bytes from 10.200.0.2: icmp_seq=1 ttl=64 time=2.5 ms\n1 packets transmitted, 1 received, 0% packet loss\n",
        )
        .unwrap();
        let aggregate_script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/load/aggregate.py");
        let output = Command::new("python3")
            .arg(aggregate_script)
            .arg(&raw)
            .arg("1")
            .arg("--expected-profiles")
            .arg("1")
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value =
            serde_json::from_slice(&fs::read(raw.join("aggregate.json")).unwrap()).unwrap();
        assert_eq!(value["throughput"]["forward_bits_per_second"], 400);
        assert_eq!(value["throughput"]["forward_bytes"], 50);
        assert!(value["throughput"]["reverse_bits_per_second"].is_null());
        assert_eq!(value["throughput"]["reverse_status"], "not-measured");
        assert_eq!(value["loss"]["packets"], 1);
        assert_eq!(value["loss"]["basis_points"], 5000);
        assert_eq!(value["loss"]["status"], "measured");
        assert_eq!(value["rtt_microseconds"], 2500);
        assert_eq!(value["rtt_status"], "measured");
        assert_eq!(value["memory_bytes"], 300000);
        assert_eq!(value["memory_status"], "measured");
        assert_eq!(value["samples"][0]["duration_microseconds"], 1000000);
        assert_eq!(
            value["samples"][0]["memory_by_host"][0]["host"],
            "client-host"
        );
        assert_eq!(
            value["samples"][0]["memory_by_host"][1]["host"],
            "server-host"
        );
    }

    fn write_complete_profile(raw: &Path, index: usize) {
        fs::write(
            raw.join(format!("iperf-{index}.json")),
            json!({"end": {
                "sum": {"bytes": 1000, "bits_per_second": 8000.0, "sender": true},
                "sum_received": {
                    "start": 0, "end": 1, "seconds": 1,
                    "bytes": 50, "bits_per_second": 400.0, "sender": false
                }
            }})
            .to_string(),
        )
        .unwrap();
        fs::write(
            raw.join(format!("iperf-server-{index}.json")),
            json!({
                "intervals": [{"sum": {
                    "start": 0, "end": 1, "seconds": 1,
                    "bytes": 50, "bits_per_second": 400.0,
                    "packets": 2, "omitted": false, "sender": false
                }}],
                "end": {"sum_received": {
                    "start": 0, "end": 1, "seconds": 1,
                    "bytes": 50, "bits_per_second": 400.0,
                    "lost_packets": 0, "packets": 2, "sender": false
                }}
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            raw.join(format!("loaded-ping-{index}.log")),
            "64 bytes from 10.200.0.2: icmp_seq=1 ttl=64 time=2.5 ms\n1 packets transmitted, 1 received, 0% packet loss\n",
        )
        .unwrap();
    }

    fn write_memory_scopes(raw: &Path) {
        for (role, bytes) in [("client", 100000), ("server", 200000)] {
            fs::write(
                raw.join(format!("memory-{role}.jsonl")),
                format!("{{\"elapsed_seconds\":1,\"duration_microseconds\":1000000,\"host\":\"{role}-host\",\"role\":\"{role}\",\"memory_bytes\":{bytes}}}\n"),
            )
            .unwrap();
        }
    }

    fn write_profile_activity(
        raw: &Path,
        index: usize,
        duration: usize,
        zero_intervals: &[usize],
        missing_loaded: &[usize],
    ) {
        let intervals = (1..=duration)
            .map(|second| {
                let inactive = zero_intervals.contains(&second);
                json!({"sum": {
                    "start": second - 1, "end": second, "seconds": 1,
                    "bytes": if inactive { 0 } else { 50 },
                    "bits_per_second": if inactive { 0.0 } else { 400.0 },
                    "packets": 2, "omitted": false, "sender": false
                }})
            })
            .collect::<Vec<_>>();
        let total_bytes = 50 * (duration - zero_intervals.len());
        let total = json!({
            "start": 0, "end": duration, "seconds": duration,
            "bytes": total_bytes, "bits_per_second": 400.0,
            "lost_packets": 0, "packets": 2, "sender": false
        });
        fs::write(
            raw.join(format!("iperf-{index}.json")),
            json!({"end": {"sum_received": total}}).to_string(),
        )
        .unwrap();
        fs::write(
            raw.join(format!("iperf-server-{index}.json")),
            json!({"intervals": intervals, "end": {"sum_received": total}}).to_string(),
        )
        .unwrap();
        let mut log = String::new();
        for sequence in 1..=duration {
            if !missing_loaded.contains(&sequence) {
                log.push_str(&format!(
                    "64 bytes from 10.200.0.2: icmp_seq={sequence} ttl=64 time=2.5 ms\n"
                ));
            }
        }
        log.push_str(&format!(
            "{duration} packets transmitted, {} received, 0% packet loss\n",
            duration - missing_loaded.len()
        ));
        fs::write(raw.join(format!("loaded-ping-{index}.log")), log).unwrap();
    }

    fn write_memory_scopes_for_duration(raw: &Path, duration: usize) {
        for (role, bytes) in [("client", 100000), ("server", 200000)] {
            let mut records = String::new();
            for elapsed_seconds in 1..=duration {
                records.push_str(&format!("{{\"elapsed_seconds\":{elapsed_seconds},\"duration_microseconds\":1000000,\"host\":\"{role}-host\",\"role\":\"{role}\",\"memory_bytes\":{bytes}}}\n"));
            }
            fs::write(raw.join(format!("memory-{role}.jsonl")), records).unwrap();
        }
    }

    #[test]
    fn aggregate_tolerates_isolated_loss_and_rejects_long_gaps() {
        let directory = TestDir::new();
        let raw = directory.path().join("raw-isolated");
        fs::create_dir(&raw).unwrap();
        write_profile_activity(&raw, 0, 15, &[11], &[11]);
        write_memory_scopes_for_duration(&raw, 15);
        fs::write(raw.join("sessions-established"), "1\n").unwrap();
        let aggregate = |directory: &Path, duration: usize| {
            Command::new("python3")
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/load/aggregate.py"))
                .arg(directory)
                .arg(duration.to_string())
                .arg("--expected-profiles")
                .arg("1")
                .output()
                .unwrap()
        };
        let isolated = aggregate(&raw, 15);
        assert!(
            isolated.status.success(),
            "{}",
            String::from_utf8_lossy(&isolated.stderr)
        );
        let value: Value =
            serde_json::from_slice(&fs::read(raw.join("aggregate.json")).unwrap()).unwrap();
        assert_eq!(value["samples"].as_array().unwrap().len(), 15);
        assert_eq!(
            value["samples"][10]["profile_progress"][0]["receiver_bytes"],
            0
        );
        assert!(value["samples"][10]["profile_progress"][0]["loaded_rtt_microseconds"].is_null());

        let gap_raw = directory.path().join("raw-gap");
        fs::create_dir(&gap_raw).unwrap();
        write_profile_activity(&gap_raw, 0, 100, &[41, 42, 43, 44], &[41, 42, 43, 44]);
        write_memory_scopes_for_duration(&gap_raw, 100);
        fs::write(gap_raw.join("sessions-established"), "1\n").unwrap();
        let gap = aggregate(&gap_raw, 100);
        assert!(!gap.status.success());
        assert!(String::from_utf8_lossy(&gap.stderr).contains("gap of 4 seconds"));
    }

    #[test]
    fn aggregate_rejects_zero_progress_and_stale_loaded_intervals() {
        let directory = TestDir::new();
        let raw = directory.path().join("raw");
        fs::create_dir(&raw).unwrap();
        for index in 0..100 {
            write_complete_profile(&raw, index);
        }
        write_memory_scopes(&raw);
        fs::write(raw.join("sessions-established"), "100\n").unwrap();
        let aggregate = || {
            Command::new("python3")
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/load/aggregate.py"))
                .arg(&raw)
                .arg("1")
                .arg("--expected-profiles")
                .arg("100")
                .output()
                .unwrap()
        };
        let inactive = raw.join("iperf-server-99.json");
        let mut value: Value = serde_json::from_slice(&fs::read(&inactive).unwrap()).unwrap();
        value["intervals"][0]["sum"]["bytes"] = json!(0);
        value["intervals"][0]["sum"]["bits_per_second"] = json!(0.0);
        fs::write(&inactive, value.to_string()).unwrap();
        let zero_progress = aggregate();
        assert!(!zero_progress.status.success());
        assert!(String::from_utf8_lossy(&zero_progress.stderr).contains("zero progress"));

        write_complete_profile(&raw, 99);
        fs::write(
            raw.join("loaded-ping-99.log"),
            "64 bytes from 10.200.0.2: icmp_seq=2 ttl=64 time=2.5 ms\n1 packets transmitted, 1 received, 0% packet loss\n",
        )
        .unwrap();
        let stale_loaded = aggregate();
        assert!(!stale_loaded.status.success());
        assert!(String::from_utf8_lossy(&stale_loaded.stderr).contains("loaded connectivity"));
    }

    #[test]
    fn aggregate_rejects_missing_profiles_and_stale_session_count() {
        let directory = TestDir::new();
        let raw = directory.path().join("raw");
        fs::create_dir(&raw).unwrap();
        for index in 0..99 {
            write_complete_profile(&raw, index);
        }
        write_memory_scopes(&raw);
        fs::write(raw.join("sessions-established"), "100\n").unwrap();
        let output = Command::new("python3")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/load/aggregate.py"))
            .arg(&raw)
            .arg("1")
            .arg("--expected-profiles")
            .arg("100")
            .output()
            .unwrap();

        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("missing"));
    }

    #[test]
    fn aggregate_rejects_duplicate_and_unexpected_profile_ids() {
        let directory = TestDir::new();
        let raw = directory.path().join("raw");
        fs::create_dir(&raw).unwrap();
        write_complete_profile(&raw, 0);
        write_memory_scopes(&raw);
        fs::write(raw.join("sessions-established"), "1\n").unwrap();
        fs::copy(raw.join("iperf-0.json"), raw.join("iperf-00.json")).unwrap();
        let aggregate = || {
            Command::new("python3")
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/load/aggregate.py"))
                .arg(&raw)
                .arg("1")
                .arg("--expected-profiles")
                .arg("1")
                .output()
                .unwrap()
        };
        let duplicate = aggregate();
        assert!(!duplicate.status.success());
        assert!(String::from_utf8_lossy(&duplicate.stderr).contains("duplicate"));

        fs::remove_file(raw.join("iperf-00.json")).unwrap();
        fs::write(
            raw.join("loaded-ping-1.log"),
            "1 packets transmitted, 1 received\n",
        )
        .unwrap();
        let unexpected = aggregate();
        assert!(!unexpected.status.success());
        assert!(String::from_utf8_lossy(&unexpected.stderr).contains("unexpected"));
    }

    #[test]
    fn load_monitor_rejects_any_tunnel_pid_exit() {
        let directory = TestDir::new();
        let output_path = directory.path().join("tunnel-status.jsonl");
        let wrapper = directory.write(
            "monitor.sh",
            r#"set -euo pipefail
source "$LOAD_HARNESS"
sleep 30 & first=$!
sleep 30 & second=$!
trap 'kill "$first" "$second" 2>/dev/null || true' EXIT
CLIENT_PIDS=("$first" "$second")
SERVER_PID=""
kill "$second"
wait "$second" 2>/dev/null || true
monitor_tunnel_pids "$OUTPUT" 2
"#,
        );
        let output = Command::new("bash")
            .arg(wrapper)
            .env("LOAD_HARNESS", harness())
            .env("OUTPUT", output_path)
            .output()
            .unwrap();

        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("tunnel profile 1 exited"));
    }

    #[test]
    fn aggregate_bounds_samples_to_the_configured_duration() {
        let directory = TestDir::new();
        let raw = directory.path().join("raw");
        fs::create_dir(&raw).unwrap();
        write_complete_profile(&raw, 0);
        write_memory_scopes(&raw);
        fs::write(raw.join("sessions-established"), "1\n").unwrap();
        let server = raw.join("iperf-server-0.json");
        let mut value: Value = serde_json::from_slice(&fs::read(&server).unwrap()).unwrap();
        value["intervals"]
            .as_array_mut()
            .unwrap()
            .push(json!({"sum": {
                "start": 1, "end": 1.25, "seconds": 0.25,
                "bytes": 1228, "bits_per_second": 4904.0,
                "packets": 1, "omitted": false, "sender": false
            }}));
        fs::write(&server, value.to_string()).unwrap();

        let output = Command::new("python3")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/load/aggregate.py"))
            .arg(&raw)
            .arg("1")
            .arg("--expected-profiles")
            .arg("1")
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let aggregate: Value =
            serde_json::from_slice(&fs::read(raw.join("aggregate.json")).unwrap()).unwrap();
        assert_eq!(aggregate["samples"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn memory_sampling_uses_one_second_cadence_with_slow_pid_reads() {
        let directory = TestDir::new();
        let output_path = directory.path().join("memory.jsonl");
        let fake_bin = directory.path().join("bin");
        fs::create_dir(&fake_bin).unwrap();
        let awk = fake_bin.join("awk");
        fs::write(&awk, "#!/bin/sh\nsleep 0.05\nexec /usr/bin/awk \"$@\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&awk).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&awk, permissions).unwrap();
        }
        let wrapper = directory.write(
            "memory-cadence.sh",
            r#"set -euo pipefail
source "$LOAD_HARNESS"
sample_memory client "$OUTPUT" 3 "$$" "$$" "$$" "$$"
python3 - "$OUTPUT" <<'PY'
import json
import sys
records = [json.loads(line) for line in open(sys.argv[1])]
assert len(records) == 3
assert all(900_000 <= record["duration_microseconds"] <= 1_100_000 for record in records), records
PY
"#,
        );
        let output = Command::new("bash")
            .arg(wrapper)
            .env("LOAD_HARNESS", harness())
            .env("OUTPUT", output_path)
            .env(
                "PATH",
                format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn memory_sampling_does_not_catch_up_after_an_overrun() {
        let directory = TestDir::new();
        let output_path = directory.path().join("memory-overrun.jsonl");
        let fake_bin = directory.path().join("bin");
        fs::create_dir(&fake_bin).unwrap();
        let count = directory.path().join("awk-count");
        let awk = fake_bin.join("awk");
        fs::write(
            &awk,
            "#!/usr/bin/env bash\ncount=0\n[[ -f $FAKE_AWK_COUNT ]] && read -r count < \"$FAKE_AWK_COUNT\"\ncount=$((count + 1))\nprintf '%s\\n' \"$count\" > \"$FAKE_AWK_COUNT\"\nif ((count <= 4)); then sleep 0.3; else sleep 0.05; fi\nexec /usr/bin/awk \"$@\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&awk).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&awk, permissions).unwrap();
        }
        let wrapper = directory.write(
            "memory-overrun.sh",
            r#"set -euo pipefail
source "$LOAD_HARNESS"
sample_memory client "$OUTPUT" 3 "$$" "$$" "$$" "$$"
python3 - "$OUTPUT" <<'PY'
import json
import sys
records = [json.loads(line) for line in open(sys.argv[1])]
assert len(records) == 3
valid = [900_000 <= record["duration_microseconds"] <= 1_100_000 for record in records]
assert valid.count(False) == 1, records
assert valid.count(True) == 2, records
PY
"#,
        );
        let output = Command::new("bash")
            .arg(wrapper)
            .env("LOAD_HARNESS", harness())
            .env("OUTPUT", output_path)
            .env("FAKE_AWK_COUNT", count)
            .env(
                "PATH",
                format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn memory_sampling_does_not_spawn_python_per_interval() {
        let directory = TestDir::new();
        let output_path = directory.path().join("memory-no-python.jsonl");
        let fake_bin = directory.path().join("bin");
        fs::create_dir(&fake_bin).unwrap();
        let python = fake_bin.join("python3");
        fs::write(&python, "#!/bin/sh\nexit 97\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&python).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&python, permissions).unwrap();
        }
        let wrapper = directory.write(
            "memory-no-python.sh",
            r#"set -euo pipefail
source "$LOAD_HARNESS"
sample_memory client "$OUTPUT" 2 "$$" "$$" "$$" "$$"
/usr/bin/python3 - "$OUTPUT" <<'PY'
import json
import sys
records = [json.loads(line) for line in open(sys.argv[1])]
assert len(records) == 2
assert all(900_000 <= record["duration_microseconds"] <= 1_100_000 for record in records), records
PY
"#,
        );
        let output = Command::new("bash")
            .arg(wrapper)
            .env("LOAD_HARNESS", harness())
            .env("OUTPUT", output_path)
            .env(
                "PATH",
                format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn early_distributed_failure_removes_copied_private_profiles() {
        let directory = TestDir::new();
        let runtime = directory.path().join("runtime");
        let private = runtime.join("distributed-generated/private");
        fs::create_dir_all(&private).unwrap();
        fs::write(private.join("server.toml"), "private fixture").unwrap();
        let wrapper = directory.write(
            "early.sh",
            r#"set -euo pipefail
source "$LOAD_HARNESS"
MODE="distributed"
ROLE="client"
RUNTIME_DIR=$PRIVATE_ROOT
mkdir -p "$RUNTIME_DIR"
preflight() { return 1; }
run_distributed
"#,
        );
        let output = Command::new("bash")
            .arg(wrapper)
            .env("LOAD_HARNESS", harness())
            .env("PRIVATE_ROOT", &runtime)
            .output()
            .unwrap();

        assert!(!output.status.success());
        assert!(!private.exists());
    }

    #[test]
    fn early_distributed_cli_failure_also_removes_private_profiles() {
        let directory = TestDir::new();
        let runtime = directory.path().join("runtime");
        let private = runtime.join("distributed-generated/private");
        fs::create_dir_all(&private).unwrap();
        fs::write(private.join("server.toml"), "private fixture").unwrap();
        let wrapper = directory.write(
            "early-cli.sh",
            r#"set -euo pipefail
source "$LOAD_HARNESS"
RUNTIME_DIR=$PRIVATE_ROOT
main --config "$LOAD_CONFIG" --duration 15s --distributed --role client --nic eth0 --formal
"#,
        );
        let output = Command::new("bash")
            .arg(wrapper)
            .env("LOAD_HARNESS", harness())
            .env("LOAD_CONFIG", formal_config_path(&directory))
            .env("PRIVATE_ROOT", &runtime)
            .output()
            .unwrap();

        assert!(!output.status.success());
        assert!(!private.exists());
    }

    #[test]
    fn cleanup_failure_is_nonzero_and_suppresses_pass() {
        let directory = TestDir::new();
        let fake_bin = directory.path().join("bin");
        fs::create_dir(&fake_bin).unwrap();
        let ip = fake_bin.join("ip");
        fs::write(&ip, "#!/bin/sh\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&ip).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&ip, permissions).unwrap();
        }
        let wrapper = directory.write(
            "cleanup-failure.sh",
            r#"set -euo pipefail
source "$LOAD_HARNESS"
PASS_PENDING=1
PASS_MESSAGE="fixture must not pass"
CREATED_NAMESPACES=(bn8-cleanup-failure)
install_traps
exit 0
"#,
        );
        let output = Command::new("bash")
            .arg(wrapper)
            .env("LOAD_HARNESS", harness())
            .env(
                "PATH",
                format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();

        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("PASS"));
    }

    #[test]
    fn cli_options_are_named_and_order_independent() {
        let directory = TestDir::new();
        let config_path = directory.path().join("load.toml");
        let _config = config(&directory, "namespace-smoke", 15);
        let output = directory.path().join("ordered-output");

        run(vec![
            OsString::from("--output-dir"),
            output.clone().into_os_string(),
            OsString::from("--config"),
            config_path.into_os_string(),
        ])
        .unwrap();
        assert!(output.join("public-registry.json").is_file());
    }

    #[test]
    fn cli_rejects_unknown_options() {
        let directory = TestDir::new();
        let config_path = directory.path().join("load.toml");
        let _config = config(&directory, "namespace-smoke", 15);
        let output = directory.path().join("unknown-output");

        run(vec![
            OsString::from("--config"),
            config_path.into_os_string(),
            OsString::from("--unknown"),
            output.clone().into_os_string(),
        ])
        .unwrap_err();
        assert!(!output.exists());
    }

    #[test]
    fn interrupted_harness_cleans_processes_namespaces_and_private_files() {
        let directory = TestDir::new();
        let fake_bin = directory.path().join("bin");
        fs::create_dir(&fake_bin).unwrap();
        let log = directory.path().join("ip.log");
        let ip = fake_bin.join("ip");
        fs::write(&ip, "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$FAKE_IP_LOG\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&ip).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&ip, permissions).unwrap();
        }
        let private = directory.path().join("runtime/work-interrupted");
        let wrapper = directory.write(
            "interrupt.sh",
            r#"set -euo pipefail
source "$LOAD_HARNESS"
RUNTIME_DIR=$PRIVATE_ROOT
WORK_DIR=$PRIVATE_ROOT/work-interrupted
CLIENT_NS=bn8-interrupted-client
SERVER_NS=bn8-interrupted-server
INTERNET_NS=bn8-interrupted-internet
CREATED_NAMESPACES=("$CLIENT_NS" "$SERVER_NS" "$INTERNET_NS")
mkdir -p "$WORK_DIR"
printf 'private fixture' >"$WORK_DIR/client.bearnet"
sleep 30 &
PIDS+=("$!")
setsid bash -c 'sleep 30 & printf "%s\n" "$!" >"$CHILD_PID_FILE"; wait' >/dev/null 2>&1 &
GROUP_PID=$!
printf '%s\n' "$GROUP_PID" >"$GROUP_PID_FILE"
PROCESS_GROUPS+=("$GROUP_PID")
for _ in {1..50}; do
    [[ -s $CHILD_PID_FILE ]] && break
    sleep 0.02
done
install_traps
kill -INT $$
"#,
        );
        let output = Command::new("bash")
            .arg(&wrapper)
            .env(
                "LOAD_HARNESS",
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/load/run-udp.sh"),
            )
            .env("PRIVATE_ROOT", directory.path().join("runtime"))
            .env("FAKE_IP_LOG", &log)
            .env("CHILD_PID_FILE", directory.path().join("child.pid"))
            .env("GROUP_PID_FILE", directory.path().join("group.pid"))
            .env(
                "PATH",
                format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();

        let child_pid = fs::read_to_string(directory.path().join("child.pid"))
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap();
        let group_pid = fs::read_to_string(directory.path().join("group.pid"))
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap();
        let process = Command::new("ps")
            .args(["-o", "stat=", "-p"])
            .arg(child_pid.to_string())
            .output()
            .unwrap();
        let child_alive = process.status.success()
            && !String::from_utf8_lossy(&process.stdout)
                .trim()
                .starts_with('Z');
        let _ = Command::new("kill")
            .args(["-KILL", "--"])
            .arg(format!("-{group_pid}"))
            .status();

        assert!(
            !child_alive,
            "namespaced child process survived group cleanup"
        );
        assert_eq!(
            output.status.code(),
            Some(130),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!private.exists());
        let cleanup = fs::read_to_string(log).unwrap();
        assert!(
            cleanup.contains("netns del bn8-interrupted-client"),
            "{cleanup}"
        );
        assert!(
            cleanup.contains("netns del bn8-interrupted-server"),
            "{cleanup}"
        );
        assert!(
            cleanup.contains("netns del bn8-interrupted-internet"),
            "{cleanup}"
        );
    }
}
