use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use std::sync::{Arc, Mutex};
use std::thread;
use std::env;
use std::io::{self, Write};

// Common service names for well-known ports
fn get_service_name(port: u16) -> &'static str {
    match port {
        21   => "ftp",
        22   => "ssh",
        23   => "telnet",
        25   => "smtp",
        53   => "domain",
        67   => "dhcps",
        68   => "dhcpc",
        80   => "http",
        110  => "pop3",
        111  => "rpcbind",
        119  => "nntp",
        123  => "ntp",
        135  => "msrpc",
        139  => "netbios-ssn",
        143  => "imap",
        194  => "irc",
        389  => "ldap",
        443  => "https",
        445  => "microsoft-ds",
        465  => "smtps",
        500  => "isakmp",
        514  => "syslog",
        515  => "printer",
        587  => "submission",
        631  => "ipp",
        636  => "ldaps",
        993  => "imaps",
        995  => "pop3s",
        1080 => "socks",
        1194 => "openvpn",
        1433 => "ms-sql-s",
        1521 => "oracle",
        1723 => "pptp",
        2049 => "nfs",
        2082 => "cpanel",
        2083 => "cpanels",
        2121 => "ccproxy-ftp",
        2181 => "zookeeper",
        2375 => "docker",
        2376 => "docker-ssl",
        3000 => "http-alt",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        3690 => "svn",
        4369 => "epmd",
        5000 => "upnp",
        5432 => "postgresql",
        5672 => "amqp",
        5900 => "vnc",
        5985 => "wsman",
        5986 => "wsmans",
        6379 => "redis",
        6443 => "k8s-api",
        7001 => "weblogic",
        8000 => "http-alt",
        8080 => "http-proxy",
        8081 => "blackice-icecap",
        8443 => "https-alt",
        8888 => "sun-answerbook",
        9000 => "cslistener",
        9042 => "cassandra",
        9090 => "zeus-admin",
        9092 => "kafka",
        9200 => "elasticsearch",
        9300 => "elasticsearch-c",
        11211=> "memcache",
        15672=> "rabbitmq-mgmt",
        27017=> "mongod",
        27018=> "mongod-shard",
        50000=> "ibm-db2",
        _    => "unknown",
    }
}

#[derive(Clone)]
struct ScanResult {
    port: u16,
    state: String,
    service: String,
}

fn scan_port(host: &str, port: u16, timeout_ms: u64) -> ScanResult {
    let address = format!("{}:{}", host, port);
    let timeout = Duration::from_millis(timeout_ms);

    let state = match address.to_socket_addrs() {
        Ok(mut addrs) => {
            if let Some(addr) = addrs.next() {
                match TcpStream::connect_timeout(&addr, timeout) {
                    Ok(_)  => "open".to_string(),
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("refused") {
                            "closed".to_string()
                        } else {
                            "filtered".to_string()
                        }
                    }
                }
            } else {
                "filtered".to_string()
            }
        }
        Err(_) => "filtered".to_string(),
    };

    ScanResult {
        port,
        state,
        service: get_service_name(port).to_string(),
    }
}

fn parse_port_range(range: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for part in range.split(',') {
        let part = part.trim();
        if part.contains('-') {
            let bounds: Vec<&str> = part.splitn(2, '-').collect();
            if bounds.len() == 2 {
                if let (Ok(start), Ok(end)) = (bounds[0].parse::<u16>(), bounds[1].parse::<u16>()) {
                    for p in start..=end {
                        ports.push(p);
                    }
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            ports.push(p);
        }
    }
    ports
}

fn print_banner() {
    println!();
    println!("Starting RustScan - Port Scanner");
    println!("A fast TCP connect scanner written in Rust");
    println!();
}

fn print_nmap_style(host: &str, results: &[ScanResult], elapsed: std::time::Duration) {
    // Count states
    let open_count   = results.iter().filter(|r| r.state == "open").count();
    let closed_count = results.iter().filter(|r| r.state == "closed").count();
    let filtered_count = results.iter().filter(|r| r.state == "filtered").count();

    println!("Nmap scan report for {}", host);
    println!("Host is up ({:.4}s latency).", elapsed.as_secs_f64());
    println!(
        "Not shown: {} closed ports, {} filtered ports",
        closed_count, filtered_count
    );
    println!();
    println!("{:<10} {:<12} {}", "PORT", "STATE", "SERVICE");

    let mut open_ports: Vec<&ScanResult> = results.iter().filter(|r| r.state == "open").collect();
    open_ports.sort_by_key(|r| r.port);

    if open_ports.is_empty() {
        println!("  (no open ports found)");
    } else {
        for r in &open_ports {
            println!("{:<10} {:<12} {}", format!("{}/tcp", r.port), r.state, r.service);
        }
    }

    println!();
    println!(
        "Nmap done: 1 IP address (1 host up) scanned in {:.2} seconds — {} open port(s)",
        elapsed.as_secs_f64(),
        open_count
    );
    println!();
}

fn main() {
    let args: Vec<String> = env::args().collect();

    // ── Parse simple CLI ──────────────────────────────────────────────────────
    // Usage:
    //   port_scanner <host>
    //   port_scanner <host> -p <ports>          e.g. -p 22,80,443 or -p 1-1024
    //   port_scanner <host> -p <ports> -T <ms>  timeout in ms (default 500)
    // ─────────────────────────────────────────────────────────────────────────
    if args.len() < 2 {
        eprintln!("Usage: {} <host> [-p <port-range>] [-T <timeout_ms>]", args[0]);
        eprintln!("Example: {} scanme.nmap.org -p 1-1024 -T 500", args[0]);
        std::process::exit(1);
    }

    let host = &args[1];
    let mut port_spec = "1-1024".to_string();
    let mut timeout_ms: u64 = 500;
    let mut threads: usize = 100;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "-p" => {
                if i + 1 < args.len() {
                    port_spec = args[i + 1].clone();
                    i += 2;
                } else {
                    eprintln!("Missing value for -p");
                    std::process::exit(1);
                }
            }
            "-T" => {
                if i + 1 < args.len() {
                    timeout_ms = args[i + 1].parse().unwrap_or(500);
                    i += 2;
                } else {
                    eprintln!("Missing value for -T");
                    std::process::exit(1);
                }
            }
            "-t" => {
                if i + 1 < args.len() {
                    threads = args[i + 1].parse().unwrap_or(100);
                    i += 2;
                } else {
                    eprintln!("Missing value for -t");
                    std::process::exit(1);
                }
            }
            _ => { i += 1; }
        }
    }

    let ports = parse_port_range(&port_spec);
    if ports.is_empty() {
        eprintln!("No valid ports specified.");
        std::process::exit(1);
    }

    print_banner();
    println!("Scanning {} port(s) on {} (timeout: {}ms, threads: {})", ports.len(), host, timeout_ms, threads);
    println!();

    let start = std::time::Instant::now();

    // ── Threaded scan ────────────────────────────────────────────────────────
    let results: Arc<Mutex<Vec<ScanResult>>> = Arc::new(Mutex::new(Vec::new()));
    let host_arc = Arc::new(host.clone());
    let ports_arc = Arc::new(ports);

    let chunk_size = ((ports_arc.len() as f64) / threads as f64).ceil() as usize;
    let chunks: Vec<Vec<u16>> = ports_arc.chunks(chunk_size.max(1)).map(|c| c.to_vec()).collect();

    let mut handles = Vec::new();

    let total = ports_arc.len();
    let scanned = Arc::new(Mutex::new(0usize));

    for chunk in chunks {
        let results_clone = Arc::clone(&results);
        let host_clone    = Arc::clone(&host_arc);
        let scanned_clone = Arc::clone(&scanned);
        let t = timeout_ms;

        let handle = thread::spawn(move || {
            for port in chunk {
                let res = scan_port(&host_clone, port, t);
                {
                    let mut r = results_clone.lock().unwrap();
                    r.push(res);
                }
                {
                    let mut s = scanned_clone.lock().unwrap();
                    *s += 1;
                    // Print progress every 50 ports
                    if *s % 50 == 0 || *s == total {
                        print!("\r  Progress: {}/{} ports scanned...", s, total);
                        io::stdout().flush().ok();
                    }
                }
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    let elapsed = start.elapsed();
    println!(); // newline after progress

    let final_results = results.lock().unwrap().clone();
    print_nmap_style(host, &final_results, elapsed);
}
