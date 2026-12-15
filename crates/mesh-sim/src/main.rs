mod node_store;
mod rf_channel;
mod scenarios;

use scenarios::{
    run_dtn_blackout_sleep, run_island_wormhole, run_metro_1000, run_spam_flood_attack,
    ScenarioReport,
};

/// `N-13`: every argument must be recognised; anything else exits with status `2` and this line.
const USAGE: &str = "usage: mesh-sim [--scenario <metro-1000|dtn-blackout-sleep|spam-flood-attack|island-wormhole|all>] [--assert-slos] [--help]";

/// Scenario names accepted by `--scenario` (`N-13`).
const SCENARIOS: [&str; 5] = [
    "metro-1000",
    "dtn-blackout-sleep",
    "spam-flood-attack",
    "island-wormhole",
    "all",
];

#[derive(Debug, PartialEq, Eq)]
enum CliCommand {
    Help,
    Run { target: String, assert_slos: bool },
}

/// `N-13`: parses `args` (without the program name). Unknown flags, a `--scenario` without a value and
/// unknown scenario names are errors, which `main` reports with `USAGE` and exit status `2`.
fn parse_cli(args: &[String]) -> Result<CliCommand, String> {
    let mut target = "all".to_string();
    let mut assert_slos = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scenario" if i + 1 < args.len() => {
                target = args[i + 1].clone();
                i += 1;
            }
            "--assert-slos" => {
                assert_slos = true;
            }
            "-h" | "--help" => return Ok(CliCommand::Help),
            // Also reached by a trailing `--scenario` with no value.
            other => return Err(format!("unknown or incomplete argument '{other}'")),
        }
        i += 1;
    }
    if !SCENARIOS.contains(&target.as_str()) {
        return Err(format!("unknown scenario '{target}'"));
    }
    Ok(CliCommand::Run {
        target,
        assert_slos,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (target, assert_slos) = match parse_cli(&args) {
        Ok(CliCommand::Help) => {
            println!("{USAGE}");
            return;
        }
        Ok(CliCommand::Run {
            target,
            assert_slos,
        }) => (target, assert_slos),
        Err(msg) => {
            eprintln!("error: {msg}");
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };

    let mut reports: Vec<ScenarioReport> = Vec::new();
    match target.as_str() {
        "metro-1000" => reports.push(run_metro_1000()),
        "dtn-blackout-sleep" => reports.push(run_dtn_blackout_sleep()),
        "spam-flood-attack" => reports.push(run_spam_flood_attack()),
        "island-wormhole" => reports.push(run_island_wormhole()),
        _ => {
            reports.push(run_metro_1000());
            reports.push(run_dtn_blackout_sleep());
            reports.push(run_spam_flood_attack());
            reports.push(run_island_wormhole());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn n13_unknown_or_incomplete_arguments_are_rejected() {
        for bad in [
            &["--bogus"][..],
            &["--assert-slo"][..],
            &["--scenario"][..],
            &["--assert-slos", "--scenario"][..],
            &["--scenario", "metro-1000", "extra"][..],
            &["--scenario", "metro-2000"][..],
        ] {
            assert!(parse_cli(&args(bad)).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn n13_known_arguments_parse() {
        assert_eq!(
            parse_cli(&[]),
            Ok(CliCommand::Run {
                target: "all".into(),
                assert_slos: false
            })
        );
        assert_eq!(
            parse_cli(&args(&["--scenario", "spam-flood-attack", "--assert-slos"])),
            Ok(CliCommand::Run {
                target: "spam-flood-attack".into(),
                assert_slos: true
            })
        );
        assert_eq!(parse_cli(&args(&["--help"])), Ok(CliCommand::Help));
        assert_eq!(parse_cli(&args(&["-h", "--bogus"])), Ok(CliCommand::Help));
    }
}
