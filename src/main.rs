#![windows_subsystem = "windows"]

use eframe::egui;
use hickory_resolver::config::*;
use hickory_resolver::TokioAsyncResolver;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1020.0, 620.0]) // Dilebarkan untuk lajur Status HTTP
            .with_title("DNS Recon GUI (Rust Edition)"),
        ..Default::default()
    };

    eframe::run_native(
        "DNS Recon GUI",
        options,
        Box::new(|_cc| Ok(Box::new(DnsReconApp::default()))),
    )
}

#[derive(Deserialize, Debug)]
struct RipeResponse {
    data: Option<RipeData>,
}

#[derive(Deserialize, Debug)]
struct RipeData {
    asns: Option<Vec<RipeAsn>>,
}

#[derive(Deserialize, Debug)]
struct RipeAsn {
    asn: u32,
    holder: String,
}

#[derive(Clone)]
struct SubdomainRecord {
    http_status: Option<String>, // Menyimpan kod status seperti "200 OK", "403", "Down"
    host: String,
    ip: String,
    asn: String,
    asn_name: String,
    country: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Subdomain,
    AsnName,
    Country,
    Status,
}

impl SortColumn {
    fn label(self) -> &'static str {
        match self {
            Self::Subdomain => "Subdomain",
            Self::AsnName => "ASN Name",
            Self::Country => "Country",
            Self::Status => "Status",
        }
    }
}

#[derive(Default)]
struct ReconResult {
    ns: Vec<String>,
    mx: Vec<String>,
    txt: Vec<String>,
    subdomains: Vec<SubdomainRecord>,
}

struct DnsReconApp {
    domain_input: String,
    is_scanning: bool,
    is_checking_status: bool,
    show_status_col: bool, // Kawal sama ada lajur Status dipaparkan sebelum Subdomain
    status_msg: String,
    subdomain_filter: String,
    asn_name_filter: String,
    country_filter: String,
    status_filter: String,
    sort_column: SortColumn,
    sort_ascending: bool,
    results: ReconResult,
    rx_scan: Option<Receiver<Result<ReconResult, String>>>,
    rx_status: Option<Receiver<Vec<(String, String)>>>, // (host, status_code)
}

impl Default for DnsReconApp {
    fn default() -> Self {
        Self {
            domain_input: "hotlink.com.my".to_owned(),
            is_scanning: false,
            is_checking_status: false,
            show_status_col: false,
            status_msg: "Enter a domain and click 'Start Scan'.".to_owned(),
            subdomain_filter: String::new(),
            asn_name_filter: String::new(),
            country_filter: String::new(),
            status_filter: String::new(),
            sort_column: SortColumn::Subdomain,
            sort_ascending: true,
            results: ReconResult::default(),
            rx_scan: None,
            rx_status: None,
        }
    }
}

impl DnsReconApp {
    fn start_scan(&mut self, ctx: egui::Context) {
        let domain = self.domain_input.trim().to_string();
        if domain.is_empty() {
            self.status_msg = "⚠️ Please enter a domain name first.".to_owned();
            return;
        }

        self.is_scanning = true;
        self.is_checking_status = false;
        self.show_status_col = false; // Sembunyikan lajur status semula untuk imbasan baharu
        self.status_msg = format!("🔍 Scanning DNS & ASN for {}...", domain);
        self.results = ReconResult::default();

        let (tx, rx) = channel();
        self.rx_scan = Some(rx);

        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let res = rt.block_on(async move { run_dns_recon(&domain).await });
            let _ = tx.send(res);
            ctx.request_repaint();
        });
    }

    fn start_status_check(&mut self, ctx: egui::Context) {
        if self.results.subdomains.is_empty() {
            return;
        }

        self.is_checking_status = true;
        self.show_status_col = true; // Paparkan lajur Status sebelum Subdomain serta-merta
        self.status_msg =
            "🌐 Checking HTTP status (200, 403, 404...) for all subdomains...".to_owned();

        // Tetapkan teks sementara "Checking..." untuk setiap baris
        for item in &mut self.results.subdomains {
            item.http_status = Some("Checking...".to_owned());
        }

        let hosts: Vec<String> = self
            .results
            .subdomains
            .iter()
            .map(|r| r.host.clone())
            .collect();

        let (tx, rx) = channel();
        self.rx_status = Some(rx);

        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let statuses = rt.block_on(async move { check_all_http_statuses(hosts).await });
            let _ = tx.send(statuses);
            ctx.request_repaint();
        });
    }
}

impl eframe::App for DnsReconApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 1. Terima keputusan imbasan DNS
        if let Some(rx) = &self.rx_scan {
            if let Ok(result) = rx.try_recv() {
                self.is_scanning = false;
                self.rx_scan = None;
                match result {
                    Ok(data) => {
                        self.results = data;
                        self.status_msg =
                            "✅ Scan complete! You can click 'Check Status' now.".to_owned();
                    }
                    Err(e) => {
                        self.status_msg = format!("❌ Error: {}", e);
                    }
                }
            }
        }

        // 2. Terima keputusan semakan HTTP Status
        if let Some(rx) = &self.rx_status {
            if let Ok(status_list) = rx.try_recv() {
                self.is_checking_status = false;
                self.rx_status = None;

                let status_map: HashMap<String, String> = status_list.into_iter().collect();
                for item in &mut self.results.subdomains {
                    if let Some(code) = status_map.get(&item.host) {
                        item.http_status = Some(code.clone());
                    }
                }
                self.status_msg = "✅ HTTP status check complete!".to_owned();
            }
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("🌐 DNS Recon, ASN & Hosting Finder");
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label("Target Domain:");
                let text_edit = ui.add_sized(
                    [280.0, 24.0],
                    egui::TextEdit::singleline(&mut self.domain_input)
                        .hint_text("e.g. hotlink.com.my"),
                );

                let enter_pressed =
                    text_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                ui.add_enabled_ui(!self.is_scanning && !self.is_checking_status, |ui| {
                    if ui.button("🔍 Start Scan").clicked() || enter_pressed {
                        self.start_scan(ctx.clone());
                    }
                });

                // Butang "Check Status" HANYA muncul selepas imbasan selesai dan ada subdomain
                if !self.is_scanning && !self.results.subdomains.is_empty() {
                    ui.add_space(8.0);
                    ui.add_enabled_ui(!self.is_checking_status, |ui| {
                        if ui.button("⚡ Check Status").clicked() {
                            self.start_status_check(ctx.clone());
                        }
                    });
                }

                if self.is_scanning || self.is_checking_status {
                    ui.spinner();
                }
            });

            ui.add_space(4.0);
            ui.label(&self.status_msg);
            ui.separator();

            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.collapsing(
                    format!("📡 Name Servers / NS ({})", self.results.ns.len()),
                    |ui| {
                        for ns in &self.results.ns {
                            ui.monospace(ns);
                        }
                    },
                );

                ui.collapsing(
                    format!("✉ Mail Servers / MX ({})", self.results.mx.len()),
                    |ui| {
                        for mx in &self.results.mx {
                            ui.monospace(mx);
                        }
                    },
                );

                ui.collapsing(
                    format!("📝 TXT Records ({})", self.results.txt.len()),
                    |ui| {
                        for txt in &self.results.txt {
                            ui.monospace(txt);
                        }
                    },
                );

                ui.add_space(10.0);
                ui.heading(format!(
                    "📁 Subdomains, IP & Hosting ({})",
                    self.results.subdomains.len()
                ));
                ui.add_space(4.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label("Filter:");
                    ui.add_sized(
                        [160.0, 24.0],
                        egui::TextEdit::singleline(&mut self.subdomain_filter)
                            .hint_text("Subdomain"),
                    );
                    ui.add_sized(
                        [160.0, 24.0],
                        egui::TextEdit::singleline(&mut self.asn_name_filter).hint_text("ASN Name"),
                    );
                    ui.add_sized(
                        [100.0, 24.0],
                        egui::TextEdit::singleline(&mut self.country_filter).hint_text("Country"),
                    );
                    ui.add_sized(
                        [100.0, 24.0],
                        egui::TextEdit::singleline(&mut self.status_filter).hint_text("Status"),
                    );
                    if ui.button("Clear filters").clicked() {
                        self.subdomain_filter.clear();
                        self.asn_name_filter.clear();
                        self.country_filter.clear();
                        self.status_filter.clear();
                    }
                });

                ui.horizontal(|ui| {
                    ui.label("Sort by:");
                    egui::ComboBox::from_id_salt("subdomains_sort_column")
                        .selected_text(self.sort_column.label())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.sort_column,
                                SortColumn::Subdomain,
                                "Subdomain",
                            );
                            ui.selectable_value(
                                &mut self.sort_column,
                                SortColumn::AsnName,
                                "ASN Name",
                            );
                            ui.selectable_value(
                                &mut self.sort_column,
                                SortColumn::Country,
                                "Country",
                            );
                            ui.selectable_value(
                                &mut self.sort_column,
                                SortColumn::Status,
                                "Status",
                            );
                        });
                    if ui
                        .button(if self.sort_ascending {
                            "Ascending"
                        } else {
                            "Descending"
                        })
                        .clicked()
                    {
                        self.sort_ascending = !self.sort_ascending;
                    }
                });

                let mut visible_subdomains: Vec<&SubdomainRecord> = self
                    .results
                    .subdomains
                    .iter()
                    .filter(|item| {
                        matches_text_filter(&item.host, &self.subdomain_filter)
                            && matches_text_filter(&item.asn_name, &self.asn_name_filter)
                            && matches_text_filter(&item.country, &self.country_filter)
                            && matches_text_filter(status_text(item), &self.status_filter)
                    })
                    .collect();
                sort_subdomains(
                    &mut visible_subdomains,
                    self.sort_column,
                    self.sort_ascending,
                );
                ui.label(format!(
                    "Showing {} of {} subdomains",
                    visible_subdomains.len(),
                    self.results.subdomains.len()
                ));
                ui.add_space(4.0);

                // Jadual Subdomain (Lajur Status muncul sebelum Subdomain apabila aktif)
                egui::Grid::new("subdomains_grid")
                    .striped(true)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        if self.show_status_col {
                            ui.strong("Status");
                        }
                        ui.strong("Subdomain");
                        ui.strong("IP Address");
                        ui.strong("ASN");
                        ui.strong("ASN Name");
                        ui.strong("Country");
                        ui.end_row();

                        for item in visible_subdomains {
                            if self.show_status_col {
                                let status_text =
                                    item.http_status.as_deref().unwrap_or("-");

                                // Warna kod status supaya mudah dibezakan
                                let color = if status_text.starts_with("200") {
                                    egui::Color32::from_rgb(80, 220, 120) // Hijau
                                } else if status_text.starts_with('3') {
                                    egui::Color32::from_rgb(100, 180, 255) // Biru (Redirect)
                                } else if status_text.starts_with('4') {
                                    egui::Color32::from_rgb(255, 180, 70) // Oren (403/404)
                                } else if status_text.starts_with('5') {
                                    egui::Color32::from_rgb(255, 90, 90) // Merah (500/502)
                                } else {
                                    egui::Color32::GRAY // Down / Unreachable
                                };

                                ui.colored_label(
                                    color,
                                    egui::RichText::new(status_text).monospace().strong(),
                                );
                            }

                            //ui.monospace(&item.host);
                            ui.hyperlink_to(&item.host, format!("https://{}", item.host));
                            ui.monospace(format_ip_lines(&item.ip));
                            ui.monospace(&item.asn);
                            ui.monospace(format_asn_name(&item.asn_name));
                            ui.monospace(&item.country);
                            ui.end_row();
                        }
                    });
            });
        });
    }
}

fn format_ip_lines(ips: &str) -> String {
    let addresses: Vec<&str> = ips.split(',').map(str::trim).collect();
    addresses
        .chunks(2)
        .map(|line| line.join(", "))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_asn_name(asn_name: &str) -> String {
    match asn_name.split_once(" - ") {
        Some((asn, company)) => format!("{} -\n{}", asn, company),
        None => asn_name.to_owned(),
    }
}

fn matches_text_filter(value: &str, filter: &str) -> bool {
    let filter = filter.trim();
    filter.is_empty() || value.to_lowercase().contains(&filter.to_lowercase())
}

fn status_text(record: &SubdomainRecord) -> &str {
    record.http_status.as_deref().unwrap_or("-")
}

fn sort_subdomains(subdomains: &mut [&SubdomainRecord], sort_column: SortColumn, ascending: bool) {
    subdomains.sort_by(|left, right| {
        let ordering = match sort_column {
            SortColumn::Subdomain => left.host.to_lowercase().cmp(&right.host.to_lowercase()),
            SortColumn::AsnName => left
                .asn_name
                .to_lowercase()
                .cmp(&right.asn_name.to_lowercase()),
            SortColumn::Country => left
                .country
                .to_lowercase()
                .cmp(&right.country.to_lowercase()),
            SortColumn::Status => status_text(left)
                .to_lowercase()
                .cmp(&status_text(right).to_lowercase()),
        };
        if ascending {
            ordering
        } else {
            ordering.reverse()
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{
        format_asn_name, format_ip_lines, matches_text_filter, sort_subdomains, status_text,
        SortColumn, SubdomainRecord,
    };

    fn record(host: &str, asn_name: &str, country: &str) -> SubdomainRecord {
        SubdomainRecord {
            http_status: None,
            host: host.to_owned(),
            ip: String::new(),
            asn: String::new(),
            asn_name: asn_name.to_owned(),
            country: country.to_owned(),
        }
    }

    #[test]
    fn wraps_ip_addresses_after_each_pair() {
        assert_eq!(
            format_ip_lines("192.0.2.1, 192.0.2.2, 192.0.2.3"),
            "192.0.2.1, 192.0.2.2\n192.0.2.3"
        );
    }

    #[test]
    fn places_company_name_on_a_new_line() {
        assert_eq!(
            format_asn_name("MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation"),
            "MICROSOFT-CORP-MSN-AS-BLOCK -\nMicrosoft Corporation"
        );
        assert_eq!(format_asn_name("Unknown"), "Unknown");
    }

    #[test]
    fn text_filter_ignores_case_and_surrounding_spaces() {
        assert!(matches_text_filter("WWW.Example.com", " example "));
        assert!(!matches_text_filter("WWW.Example.com", "other"));
        assert!(matches_text_filter("WWW.Example.com", ""));
    }

    #[test]
    fn sorts_subdomains_by_selected_column_and_direction() {
        let first = record("b.example.com", "Alpha", "US");
        let second = record("a.example.com", "Gamma", "MY");
        let third = record("c.example.com", "Beta", "SG");
        let mut rows = vec![&first, &second, &third];

        sort_subdomains(&mut rows, SortColumn::Subdomain, true);
        assert_eq!(
            rows.iter().map(|row| row.host.as_str()).collect::<Vec<_>>(),
            ["a.example.com", "b.example.com", "c.example.com"]
        );

        sort_subdomains(&mut rows, SortColumn::AsnName, true);
        assert_eq!(
            rows.iter().map(|row| row.host.as_str()).collect::<Vec<_>>(),
            ["b.example.com", "c.example.com", "a.example.com"]
        );

        sort_subdomains(&mut rows, SortColumn::Country, false);
        assert_eq!(
            rows.iter().map(|row| row.host.as_str()).collect::<Vec<_>>(),
            ["b.example.com", "c.example.com", "a.example.com"]
        );
    }

    #[test]
    fn filters_and_sorts_by_http_status() {
        let mut first = record("a.example.com", "Alpha", "US");
        first.http_status = Some("404 Not Found".to_owned());
        let mut second = record("b.example.com", "Beta", "MY");
        second.http_status = Some("200 OK".to_owned());
        let third = record("c.example.com", "Gamma", "SG");
        let mut rows = vec![&first, &second, &third];

        assert!(matches_text_filter(status_text(&first), "404"));
        assert!(!matches_text_filter(status_text(&second), "404"));
        assert!(matches_text_filter(status_text(&third), "-"));

        sort_subdomains(&mut rows, SortColumn::Status, true);
        assert_eq!(
            rows.iter().map(|row| row.host.as_str()).collect::<Vec<_>>(),
            ["c.example.com", "b.example.com", "a.example.com"]
        );
    }
}

/// Fungsi untuk menyemak HTTP status secara serentak (HTTPS dahulu, fallback ke HTTP)
async fn check_all_http_statuses(hosts: Vec<String>) -> Vec<(String, String)> {
    let client = Arc::new(
        reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .danger_accept_invalid_certs(true) // Benarkan self-signed SSL pada staging/dev
            //.redirect(reqwest::redirect::Policy::none()) // Tangkap kod 301/302 asal tanpa ikut redirect
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new()),
    );

    let mut set = JoinSet::new();
    let semaphore = Arc::new(Semaphore::new(30));

    for host in hosts {
        let client_clone = Arc::clone(&client);
        let sem_clone = Arc::clone(&semaphore);

        set.spawn(async move {
            let _permit = sem_clone.acquire().await.unwrap();

            // Cuba HTTPS dahulu
            let https_url = format!("https://{}", host);
            if let Ok(resp) = client_clone.get(&https_url).send().await {
                let code = resp.status();
                let label = format!(
                    "{} {}",
                    code.as_u16(),
                    code.canonical_reason().unwrap_or("")
                )
                .trim()
                .to_string();
                return (host, label);
            }

            // Jika HTTPS gagal, cuba HTTP biasa
            let http_url = format!("http://{}", host);
            match client_clone.get(&http_url).send().await {
                Ok(resp) => {
                    let code = resp.status();
                    let label = format!(
                        "{} {} (HTTP)",
                        code.as_u16(),
                        code.canonical_reason().unwrap_or("")
                    )
                    .trim()
                    .to_string();
                    (host, label)
                }
                Err(e) => {
                    let err_msg = if e.is_timeout() {
                        "Timeout".to_string()
                    } else if e.is_connect() {
                        "Unreachable".to_string()
                    } else {
                        "Error".to_string()
                    };
                    (host, err_msg)
                }
            }
        });
    }

    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(pair) = res {
            results.push(pair);
        }
    }
    results
}

async fn fetch_ip_info(
    client: &reqwest::Client,
    ip: &str,
    cache: &Arc<Mutex<HashMap<String, (String, String, String)>>>,
) -> (String, String, String) {
    if let Ok(parsed_ip) = ip.parse::<std::net::IpAddr>() {
        let is_private = match parsed_ip {
            std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
            std::net::IpAddr::V6(v6) => v6.is_loopback(),
        };
        if is_private {
            return (
                "-".to_string(),
                "Reserved (Local Network)".to_string(),
                "-".to_string(),
            );
        }
    }

    {
        let lock = cache.lock().await;
        if let Some(cached) = lock.get(ip) {
            return cached.clone();
        }
    }

    let ripe_url = format!(
        "https://stat.ripe.net/data/prefix-overview/data.json?resource={}",
        ip
    );
    let mut asn = "Unknown".to_string();
    let mut asn_name = "Unknown".to_string();

    if let Ok(resp) = client.get(&ripe_url).send().await {
        if let Ok(ripe) = resp.json::<RipeResponse>().await {
            if let Some(data) = ripe.data {
                if let Some(asns) = data.asns {
                    if let Some(first_asn) = asns.first() {
                        asn = format!("AS{}", first_asn.asn);
                        asn_name = first_asn.holder.clone();
                    }
                }
            }
        }
    }

    let ipinfo_url = format!("https://ipinfo.io/{}/json", ip);
    let mut country = "-".to_string();

    if let Ok(resp) = client.get(&ipinfo_url).send().await {
        if let Ok(json) = resp.json::<Value>().await {
            if let Some(c) = json["country"].as_str() {
                country = c.to_string();
            }
        }
    }

    let info = (asn, asn_name, country);

    let mut lock = cache.lock().await;
    lock.insert(ip.to_string(), info.clone());
    info
}

async fn run_dns_recon(domain: &str) -> Result<ReconResult, String> {
    let resolver = Arc::new(TokioAsyncResolver::tokio(
        ResolverConfig::google(),
        ResolverOpts::default(),
    ));
    let client = Arc::new(
        reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new()),
    );
    let ip_cache: Arc<Mutex<HashMap<String, (String, String, String)>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let mut result = ReconResult::default();

    // 1. Carian rekod NS, MX, TXT secara serentak
    let (ns_res, mx_res, txt_res) = tokio::join!(
        resolver.ns_lookup(domain),
        resolver.mx_lookup(domain),
        resolver.txt_lookup(domain)
    );

    if let Ok(ns_lookup) = ns_res {
        for ns in ns_lookup.iter() {
            result.ns.push(ns.to_string());
        }
    }

    if let Ok(mx_lookup) = mx_res {
        for mx in mx_lookup.iter() {
            result
                .mx
                .push(format!("{} (Priority: {})", mx.exchange(), mx.preference()));
        }
    }

    if let Ok(txt_lookup) = txt_res {
        for txt in txt_lookup.iter() {
            result.txt.push(txt.to_string());
        }
    }

    // 2. Tarik senarai subdomain menggunakan API HackerTarget (Utama)
    let ht_url = format!("https://api.hackertarget.com/hostsearch/?q={}", domain);
    let mut unique_subs = HashSet::new();

    match client.get(&ht_url).send().await {
        Ok(resp) => {
            let body = resp
                .text()
                .await
                .map_err(|e| format!("Failed to read API response: {}", e))?;

            // Semak jika HackerTarget memulangkan ralat atau had kuota API
            if body.starts_with("error") || body.contains("API count exceeded") {
                return Err(format!("HackerTarget API: {}", body.trim()));
            }

            // Format HackerTarget ialah: subdomain.domain.com,1.2.3.4
            for line in body.lines() {
                if let Some((host, _ip)) = line.split_once(',') {
                    let clean_host = host.trim().to_lowercase();
                    if !clean_host.is_empty() && !clean_host.contains('*') {
                        unique_subs.insert(clean_host);
                    }
                }
            }
        }
        Err(e) => {
            return Err(format!("Failed to connect to HackerTarget: {}", e));
        }
    }

    if unique_subs.is_empty() {
        return Err("No subdomains were found by the HackerTarget API.".to_string());
    }

    // 3. Resolve DNS terkini & dapatkan maklumat ASN / Negara secara serentak
    let mut set = JoinSet::new();
    let semaphore = Arc::new(Semaphore::new(25));

    for sub in unique_subs {
        let resolver_clone = Arc::clone(&resolver);
        let client_clone = Arc::clone(&client);
        let cache_clone = Arc::clone(&ip_cache);
        let sem_clone = Arc::clone(&semaphore);

        set.spawn(async move {
            let _permit = sem_clone.acquire().await.unwrap();

            if let Ok(ip_lookup) = resolver_clone.lookup_ip(&sub).await {
                let ips: Vec<String> = ip_lookup.iter().map(|ip| ip.to_string()).collect();

                if let Some(primary_ip) = ips.first() {
                    let (asn, asn_name, country) =
                        fetch_ip_info(&client_clone, primary_ip, &cache_clone).await;

                    return Some(SubdomainRecord {
                        http_status: None,
                        host: sub,
                        ip: ips.join(", "),
                        asn,
                        asn_name,
                        country,
                    });
                }
            }
            None
        });
    }

    while let Some(task_res) = set.join_next().await {
        if let Ok(Some(record)) = task_res {
            result.subdomains.push(record);
        }
    }

    result.subdomains.sort_by(|a, b| a.host.cmp(&b.host));
    Ok(result)
}