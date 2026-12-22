pub mod sim;
#[path = "simulation/sim_baseline.rs"]
mod sim_baseline;
#[path = "simulation/sim_bbr.rs"]
mod sim_bbr;
#[path = "simulation/sim_honk.rs"]
mod sim_honk;
#[path = "simulation/sim_termination.rs"]
mod sim_termination;
#[path = "simulation/sim_transparent.rs"]
mod sim_transparent;

#[test]
#[ignore = "BBRv3 full matrix; run with --ignored --nocapture"]
fn bbr_full_matrix() {
    sim_bbr::run_full_matrix();
}
