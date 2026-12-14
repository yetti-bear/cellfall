mod rf_channel;
mod scenarios;

use scenarios::{
    run_dtn_blackout_sleep, run_island_wormhole, run_metro_1000, run_spam_flood_attack,
    ScenarioReport,
};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut target = "all".to_string();
    let mut assert_slos = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--scenario" if i + 1 < args.len() => {
                target = args[i + 1].clone();
                i += 1;
            }
            "--assert-slos" => {
                assert_slos = true;
            }
            _ => {}
        }
        i += 1;
    }

    let mut reports: Vec<ScenarioReport> = Vec::new();
    match target.as_str() {
        "metro-1000" => reports.push(run_metro_1000()),
        "dtn-blackout-sleep" => reports.push(run_dtn_blackout_sleep()),
        "spam-flood-attack" => reports.push(run_spam_flood_attack()),
        "island-wormhole" => reports.push(run_island_wormhole()),
        "all" => {
            reports.push(run_metro_1000());
            reports.push(run_dtn_blackout_sleep());
            reports.push(run_spam_flood_attack());
            reports.push(run_island_wormhole());
        }
        other => {
            eprintln!("Unknown scenario: {other}");
            std::process::exit(2);
        }
    }

    println!(
        "=== {} Off-Grid RF & Outage Simulation Benchmark ===",
        mesh_core::BRAND_NAME
    );
    println!(
        "{:<20} | {:>11} | {:>13} | {:>13} | {:>9} | {:>9} | {:>6}",
        "Scenario", "LoRa/Total", "CellFall™ Util", "Flood Demand", "P0 SOS %", "P1 DM %", "SLO"
    );
    println!("{}", "-".repeat(96));
    let mut all_passed = true;
    for r in &reports {
        let flood_str = r
            .naive_flood_raw_demand_pct
            .map(|v| format!("{v:>11.1}%"))
            .unwrap_or_else(|| "        n/a ".into());
        let p0_str = r
            .p0_sos_delivery_pct
            .map(|v| format!("{v:>8.1}%"))
            .unwrap_or_else(|| "     n/a ".into());
        let p1_str = r
            .p1_verified_delivery_pct
            .map(|v| format!("{v:>8.1}%"))
            .unwrap_or_else(|| "     n/a ".into());
        let node_str = format!("{}/{}", r.lora_radios, r.nodes);
        println!(
            "{:<20} | {:>11} | {:>11.2}% | {} | {} | {} | {:>6}",
            r.scenario,
            node_str,
            r.cellfall_avg_repeater_util_pct,
            flood_str,
            p0_str,
            p1_str,
            if r.slo_passed { "PASS" } else { "FAIL" }
        );
        if !r.slo_passed {
            all_passed = false;
        }
    }
    println!(
        "\nJSON Summary:\n{}",
        serde_json::to_string_pretty(&reports).unwrap()
    );

    if assert_slos && !all_passed {
        eprintln!("ERROR: One or more simulation SLOs failed!");
        std::process::exit(1);
    }
}
