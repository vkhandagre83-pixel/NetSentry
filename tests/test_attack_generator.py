from __future__ import annotations

from attack_generator.config_loader import load_generator_config, run_seed
from attack_generator.main import generate_run
from training.label_sequences import label_matrix, label_window


def test_run_seed_is_stable_across_processes() -> None:
    # Regression: `hash()` PYTHONHASHSEED ke saath badalta tha, jisse dataset
    # har process me alag banta tha. Ye values crc32-based hain, fix rehti hain.
    assert run_seed(1337, "port_scan", 0) == 2098
    assert run_seed(1337, "normal", 3) == 1896
    assert run_seed(1337, "c2_beaconing", 0) == 2135
    assert run_seed(1337, "port_scan", 1) != run_seed(1337, "port_scan", 0)


def test_port_scan_generates_packets_and_labels() -> None:
    config = load_generator_config()
    run = generate_run("port_scan", config, seed=7, t0=0.0)

    assert run.risk_class == "port_scanning"
    # intensity jitter hai, isliye exact count nahi — sirf minimum aur meta match
    assert run.packet_count >= 20
    assert run.packet_count == run.meta["ports"]
    assert run.events[0]["class"] == "port_scanning"

    labels = label_window(
        run.events, 5.0, horizon_seconds=60, effective_end=run.ended_at + 90, feature_window_seconds=30
    )
    assert labels["port_scanning"] == 1
    assert labels["dns_tunneling"] == 0


def test_normal_run_has_no_risk_events() -> None:
    config = load_generator_config()
    run = generate_run("normal", config, seed=11, t0=0.0)

    assert run.risk_class is None
    assert run.events == []
    assert run.packet_count > 50


def test_unknown_outcome_is_marked_not_negative() -> None:
    labels = label_window([], t=100.0, horizon_seconds=60, effective_end=120.0, feature_window_seconds=30)
    assert labels["data_exfiltration"] == -1  # horizon end se aage chala gaya


def test_label_matrix_shape() -> None:
    class Window:
        def __init__(self, labels):
            self.labels = labels

    windows = [
        Window({"port_scanning": 1, "c2_beaconing": 0}),
        Window({"port_scanning": 0, "c2_beaconing": -1}),
    ]
    matrix = label_matrix(windows, ["port_scanning", "c2_beaconing"])
    assert matrix["port_scanning"].tolist() == [1, 0]
    assert matrix["c2_beaconing"].tolist() == [0, -1]


def test_every_attack_scenario_builds() -> None:
    config = load_generator_config()
    for name in ("port_scan", "c2_beaconing", "dns_tunneling", "data_exfiltration", "lateral_movement", "credential_stuffing"):
        run = generate_run(name, config, seed=5, t0=0.0)
        assert run.packet_count >= 2, name
        assert run.risk_class, name
