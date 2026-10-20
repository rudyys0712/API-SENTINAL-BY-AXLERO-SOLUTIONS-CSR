use pcap::Capture;
use serde_json::{json, Map, Value};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

const INGEST_URL: &str = "http://127.0.0.1:8000/ingest";
const METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// Parse one raw Ethernet frame -> JSON (None if not an HTTP request to port 5000)
fn parse_packet(data: &[u8]) -> Option<Value> {
    let start = Instant::now(); // Phase 3: latency timer

    // Ethernet (14 bytes) must carry IPv4 (0x0800)
    if data.len() < 14 + 20 || data[12] != 0x08 || data[13] != 0x00 {
        return None;
    }
    let ip = &data[14..];
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ip[9] != 6 || ip.len() < ihl + 20 {
        return None; // not TCP
    }
    let src_ip = format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]);

    let tcp = &ip[ihl..];
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if dst_port != 5000 {
        return None;
    }
    let off = ((tcp[12] >> 4) as usize) * 4;
    if tcp.len() <= off {
        return None; // no payload (SYN/ACK only)
    }

    let text = String::from_utf8_lossy(&tcp[off..]);
    let text: &str = &text;
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text, ""));
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?;
    let path = first.next()?;
    if !METHODS.contains(&method) {
        return None;
    }

    let mut headers = Map::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_string(), json!(v.trim()));
        }
    }

    let ts = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs_f64();
    Some(json!({
        "timestamp": ts,
        "src_ip": src_ip,
        "method": method,
        "endpoint": path,
        "ebpf_latency_ms": start.elapsed().as_secs_f64() * 1000.0,
        "payload_masked": { "headers": headers, "body": body }
    }))
}

#[tokio::main]
async fn main() {
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();

    // pcap is blocking, so capture on its own thread
    std::thread::spawn(move || {
        let mut cap = Capture::from_device("lo")
            .expect("device 'lo' not found")
            .immediate_mode(true)
            .open()
            .expect("open failed - run with sudo");
        cap.filter("tcp dst port 5000", true).unwrap();
        println!("Sniffing port 5000 on lo...");
        while let Ok(pkt) = cap.next_packet() {
            if let Some(v) = parse_packet(pkt.data) {
                println!("{} {} {} ({:.3} ms)", v["src_ip"], v["method"], v["endpoint"], v["ebpf_latency_ms"]);
                let _ = tx.send(v);
            }
        }
    });

    // Phase 3: forward asynchronously to M3's FastAPI
    let client = reqwest::Client::new();
    while let Some(v) = rx.recv().await {
        let c = client.clone();
        tokio::spawn(async move {
            if let Err(e) = c.post(INGEST_URL).json(&v).send().await {
                eprintln!("forward failed: {e}");
            }
        });
    }
}
