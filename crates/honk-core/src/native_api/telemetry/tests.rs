use super::super::types::{TrafficBytes, TrafficConnections, TrafficRates};
use super::*;
use crate::control::resource_budget::{cgroup_directory, mount_path};
use std::path::PathBuf;

impl Telemetry {
    fn record(
        &self,
        traffic: &TrafficSummary,
        reading: MemoryReading,
        at: SystemTime,
        now: Instant,
    ) {
        self.record_traffic_sample(traffic, at, now);
        self.record_memory_sample(reading, at, now);
    }
}

fn traffic(at: SystemTime, rate: Option<u64>) -> TrafficSummary {
    TrafficSummary {
        scope: "visible",
        observed_by: "userspace",
        counter_since: Some(timestamp(SystemTime::UNIX_EPOCH)),
        sampled_at: Some(timestamp(at)),
        connections: TrafficConnections {
            tcp: None,
            udp: None,
            total: rate,
        },
        bytes: TrafficBytes {
            upload: None,
            download: None,
        },
        rates: rate.map(|value| TrafficRates {
            window_seconds: 1.0,
            upload_bytes_per_second: Some(value),
            download_bytes_per_second: Some(value * 2),
        }),
    }
}

#[test]
fn histories_preserve_gaps_nulls_and_newest_anchored_thinning() {
    let telemetry = Telemetry::new(true);
    telemetry.start_memory_history();
    let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
    let start = Instant::now();
    for (index, seconds) in [0, 1, 8, 5, 4, 9, 10].into_iter().enumerate() {
        let at = base + Duration::from_secs(seconds);
        let mut sample = traffic(at, (seconds != 5).then_some(index as u64 + 1));
        if seconds == 1 {
            let rates = sample.rates.as_mut().unwrap();
            rates.upload_bytes_per_second = None;
            rates.download_bytes_per_second = Some(u64::MAX - 1);
        } else if seconds == 8 {
            let rates = sample.rates.as_mut().unwrap();
            rates.upload_bytes_per_second = Some(u64::MAX);
            rates.download_bytes_per_second = None;
        }
        telemetry.record(
            &sample,
            MemoryReading::default(),
            at,
            start + Duration::from_secs(index as u64),
        );
    }
    let samples = telemetry.state.lock();
    let ring = samples.traffic.as_ref().unwrap();
    let observed = base + Duration::from_secs(10);
    let history = |at, seconds, points| {
        traffic_window(ring, at, start + Duration::from_secs(10), seconds, points)
    };
    let all = history(observed, 20, 600);
    assert_eq!(all["sampled_every_seconds"], 1);
    assert_eq!(
        all["samples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["sampled_at"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [0, 1, 4, 5, 8, 9, 10].map(|second| timestamp(base + Duration::from_secs(second)))
    );
    let thinned = history(observed, 20, 3);
    assert_eq!(thinned["sampled_every_seconds"], 3);
    assert_eq!(
        thinned["samples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["upload_bytes_per_second"].as_str())
            .collect::<Vec<_>>(),
        [Some("1"), None, Some("7")]
    );
    assert!(thinned["samples"][1]["connections"].is_null());
    assert_eq!(
        thinned["peak_upload_bytes_per_second"],
        u64::MAX.to_string()
    );
    assert_eq!(
        thinned["peak_download_bytes_per_second"],
        (u64::MAX - 1).to_string()
    );
    let newest = history(observed, 20, 1);
    assert_eq!(newest["samples"][0]["sampled_at"], timestamp(observed));
    let exclusive = history(observed, 2, 600);
    assert_eq!(
        exclusive["samples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["sampled_at"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [9, 10].map(|second| timestamp(base + Duration::from_secs(second)))
    );
    assert_eq!(exclusive["peak_upload_bytes_per_second"], "7");
    assert_eq!(exclusive["peak_download_bytes_per_second"], "14");
    let down_only = history(base + Duration::from_secs(1), 1, 1);
    assert!(down_only["peak_upload_bytes_per_second"].is_null());
    assert_eq!(
        down_only["peak_download_bytes_per_second"],
        (u64::MAX - 1).to_string()
    );
    for (at, count) in [
        (base + Duration::from_secs(5), 1),
        (base - Duration::from_secs(1), 0),
    ] {
        let empty_rates = history(at, 1, 600);
        assert_eq!(empty_rates["samples"].as_array().unwrap().len(), count);
        for key in [
            "peak_upload_bytes_per_second",
            "peak_download_bytes_per_second",
        ] {
            assert_eq!(empty_rates.get(key), Some(&serde_json::Value::Null));
        }
    }
}

#[test]
fn histories_bound_capacity_age_and_allocate_nothing_when_disabled() {
    let telemetry = Telemetry::new(true);
    telemetry.start_memory_history();
    let now = Instant::now();
    let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
    for index in 0..=3600 {
        let at = base + Duration::from_millis(index);
        telemetry.record(&traffic(at, Some(index)), MemoryReading::default(), at, now);
    }
    {
        let samples = telemetry.state.lock();
        assert_eq!(samples.traffic.as_ref().unwrap().len(), 3600);
        assert_eq!(samples.memory.as_ref().unwrap().len(), 600);
        assert_eq!(
            samples
                .traffic
                .as_ref()
                .unwrap()
                .front()
                .unwrap()
                .value
                .sampled_at,
            timestamp(base + Duration::from_millis(1))
        );
        let observed = base + Duration::from_millis(3600);
        let ring = samples.traffic.as_ref().unwrap();
        let memory = samples.memory.as_ref().unwrap();
        assert_eq!(
            memory.front().unwrap().at,
            base + Duration::from_millis(3001)
        );
        let aged = now + Duration::from_secs(600);
        assert!(window_samples(memory, observed, 600, aged, MEMORY_RETENTION).is_empty());
        assert_eq!(
            window_samples(ring, observed, 3600, aged, TRAFFIC_RETENTION).len(),
            3600
        );
        let expired = traffic_window(ring, observed, now + Duration::from_secs(3600), 3600, 600);
        assert_eq!(expired["samples"], json!([]));
        assert_eq!(ring.len(), 3600, "GET must not retire samples");
    }
    telemetry.record(
        &traffic(base, Some(0)),
        MemoryReading::default(),
        base,
        now + Duration::from_secs(3600),
    );
    {
        let samples = telemetry.state.lock();
        assert_eq!(samples.traffic.as_ref().unwrap().len(), 1);
        assert_eq!(samples.memory.as_ref().unwrap().len(), 1);
        assert_eq!(
            traffic_window(
                samples.traffic.as_ref().unwrap(),
                base,
                now + Duration::from_secs(3600),
                1,
                1
            )["peak_upload_bytes_per_second"],
            "0"
        );
    }
    let disabled = Telemetry::new(false);
    disabled.record(
        &traffic(base, Some(99)),
        MemoryReading {
            rss: Some(4096),
            cgroup: None,
            ebpf: None,
        },
        base,
        now,
    );
    assert!(!disabled.record_traffic());
    assert!(!disabled.record_memory());
    let samples = disabled.state.lock();
    assert!(samples.traffic.is_none());
    assert!(samples.memory.is_none());
    assert_eq!(samples.latest.rss, Some(4096));
    assert_eq!(samples.metrics, ["process.rss_bytes"]);
}

#[tokio::test(start_paused = true)]
async fn host_pulls_publish_real_elapsed_rates_and_history() {
    let state = super::super::tests::state().await;
    let tracker = state
        .stats
        .outbound_tracker("host", crate::stats::OutboundKind::Node);
    state.sample_traffic_now();
    assert!(state.sample.read().as_ref().unwrap().rates.is_none());
    for n in 1..=4 {
        tokio::time::advance(Duration::from_secs(60)).await;
        tracker
            .tx_bytes
            .store(n * 6000, std::sync::atomic::Ordering::Relaxed);
        state.sample_traffic_now();
        let sample = state.sample.read();
        let rates = sample.as_ref().unwrap().rates.as_ref().unwrap();
        assert_eq!(rates.window_seconds, 60.0);
        assert_eq!(rates.upload_bytes_per_second, Some(100));
    }
    let now = tokio::time::Instant::now().into_std();
    {
        let samples = state.observation.telemetry.state.lock();
        let history = traffic_window(
            samples.traffic.as_ref().unwrap(),
            SystemTime::now(),
            now,
            3600,
            3,
        );
        assert_eq!(history["sampled_every_seconds"], 120);
        assert_eq!(history["peak_upload_bytes_per_second"], "100");
        assert_eq!(history["samples"][2]["upload_bytes_per_second"], "100");
        let empty = traffic_window(
            samples.traffic.as_ref().unwrap(),
            SystemTime::UNIX_EPOCH,
            now,
            1,
            3,
        );
        assert_eq!(empty["sampled_every_seconds"], 60);
        assert_eq!(empty["samples"], json!([]));
    }
    tracker
        .tx_bytes
        .store(5, std::sync::atomic::Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(60)).await;
    state.sample_traffic_now();
    assert!(state.sample.read().as_ref().unwrap().rates.is_none());
    let samples = state.observation.telemetry.state.lock();
    let ring = samples.traffic.as_ref().unwrap();
    let reset = ring.back().unwrap();
    for observed in [reset.at, SystemTime::UNIX_EPOCH] {
        // Expire the preceding points on the monotonic clock to isolate the reset sample.
        let history = traffic_window(
            ring,
            observed,
            reset.recorded + TRAFFIC_RETENTION - Duration::from_secs(1),
            1,
            MAX_POINTS,
        );
        assert_eq!(history["sampled_every_seconds"], 60);
        if observed == reset.at {
            let [point] = history["samples"].as_array().unwrap().as_slice() else {
                panic!("missing reset sample: {history}");
            };
            assert!(point["upload_bytes_per_second"].is_null());
            assert_eq!(point["sampled_at"], timestamp(reset.at));
        } else {
            assert_eq!(history["samples"], json!([]));
        }
    }
}

#[test]
fn history_queries_reject_unknown_duplicate_and_excess_limits() {
    let id = RequestId("test".into());
    let query = |text: &str, retention| history_query(&text.parse().unwrap(), &id, retention);
    assert_eq!(query("/history", TRAFFIC_RETENTION).unwrap(), (3600, 600));
    assert_eq!(query("/history", MEMORY_RETENTION).unwrap(), (600, 600));
    assert_eq!(
        query(
            "/history?window_seconds=3600&max_points=2",
            TRAFFIC_RETENTION
        )
        .unwrap(),
        (3600, 2)
    );
    assert_eq!(
        query("/history?window_seconds=1", MEMORY_RETENTION).unwrap(),
        (1, 600)
    );
    assert_eq!(
        query("/history?window_seconds=601", MEMORY_RETENTION)
            .unwrap_err()
            .status,
        StatusCode::BAD_REQUEST
    );
    for query in [
        "max_points=0",
        "max_points=601",
        "window_seconds=3601",
        "window_seconds=-1",
        "window_seconds=1.5",
        "max_points=%2B1",
        "max_points=1&max_points=2",
        "unknown=1",
    ] {
        for retention in [TRAFFIC_RETENTION, MEMORY_RETENTION] {
            assert_eq!(
                history_query(
                    &format!("/history?{query}").parse().unwrap(),
                    &id,
                    retention
                )
                .unwrap_err()
                .status,
                StatusCode::BAD_REQUEST,
                "{query}"
            );
        }
    }
}

#[test]
fn cgroup_resolution_obeys_mount_roots_and_escaped_paths() {
    let mounts = "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n2 0 0:1 /slice /private\\040mount rw - cgroup2 cgroup rw\n";
    assert_eq!(
        cgroup_directory("0::/slice/job\n", mounts),
        Some((
            PathBuf::from("/private mount/job"),
            PathBuf::from("/private mount")
        ))
    );
    assert_eq!(
        cgroup_directory("0::/slice-other/job\n", mounts),
        Some((
            PathBuf::from("/sys/fs/cgroup/slice-other/job"),
            PathBuf::from("/sys/fs/cgroup")
        ))
    );
    assert_eq!(
        cgroup_directory("0::/\n", mounts),
        Some((
            PathBuf::from("/sys/fs/cgroup/"),
            PathBuf::from("/sys/fs/cgroup")
        ))
    );
    for member in [
        "0::/../escape\n",
        "0::relative\n",
        "0::/a\n0::/b\n",
        "1:memory:/slice/job\n",
    ] {
        assert_eq!(cgroup_directory(member, mounts), None);
    }
    assert_eq!(
        cgroup_directory(
            "0::/elsewhere\n",
            "1 0 0:1 /slice /cg rw - cgroup2 cgroup rw\n"
        ),
        None
    );
    assert_eq!(mount_path("/bad\\999path"), None);
    assert_eq!(rss("VmRSS:\t18446744073709551615 kB\n"), None);
    assert_eq!(
        cgroup_events("high 0\noom 3\noom_kill -1\n"),
        [Some(0), Some(3), None]
    );
    assert_eq!(
        cgroup_events("high 1\nhigh 2\noom 3 extra\n"),
        [None, None, None]
    );
}

fn memory_fixture(root: &Path) -> (PathBuf, PathBuf) {
    let proc_self = root.join("proc");
    let cgroup_root = root.join("cgroup mount");
    let cgroup = cgroup_root.join("worker");
    std::fs::create_dir(&proc_self).unwrap();
    std::fs::create_dir_all(&cgroup).unwrap();
    std::fs::write(proc_self.join("status"), "Name:\thost\nVmRSS:\t4097 kB\n").unwrap();
    std::fs::write(proc_self.join("cgroup"), "0::/service/worker\n").unwrap();
    std::fs::write(
        proc_self.join("mountinfo"),
        format!(
            "1 0 0:1 /service {} rw,nosuid - cgroup2 cgroup rw\n",
            cgroup_root.display().to_string().replace(' ', "\\040")
        ),
    )
    .unwrap();
    std::fs::write(cgroup.join("memory.current"), "8589934593\n").unwrap();
    std::fs::write(cgroup.join("memory.max"), "max\n").unwrap();
    std::fs::write(
        cgroup.join("memory.events"),
        "low 0\nhigh 2\nmax 0\noom 3\noom_kill 4\n",
    )
    .unwrap();
    std::fs::write(
        cgroup.join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )
    .unwrap();
    (proc_self, cgroup)
}

#[test]
fn one_blocking_job_per_memory_read() {
    use futures::FutureExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fixture = tempfile::tempdir().unwrap();
    let (proc_self, cgroup) = memory_fixture(fixture.path());
    std::fs::write(cgroup.join("memory.max"), "17179869184\n").unwrap();
    std::fs::create_dir(proc_self.join("fd")).unwrap();
    std::fs::create_dir(proc_self.join("fdinfo")).unwrap();
    std::os::unix::fs::symlink("anon_inode:bpf-map", proc_self.join("fd/3")).unwrap();
    std::fs::write(
        proc_self.join("fdinfo/3"),
        "map_type: 1\nmap_id: 17\nmemlock: 4096\n",
    )
    .unwrap();

    let workers = Arc::new(AtomicUsize::new(0));
    let requested = Arc::clone(&workers);
    let gate = Arc::new(Mutex::new(()));
    let start_gate = Arc::clone(&gate);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(4)
        .thread_name_fn(move || {
            requested.fetch_add(1, Ordering::Relaxed);
            "memory-test".into()
        })
        .on_thread_start(move || drop(start_gate.lock()))
        .build()
        .unwrap();
    let reading = runtime.block_on(async {
        let mut read = std::pin::pin!(read_memory(&proc_self));
        let count = {
            // No worker can finish and be reused during this poll.
            let _hold = gate.lock();
            assert!(read.as_mut().now_or_never().is_none());
            workers.load(Ordering::Relaxed)
        };
        assert_eq!(count, 1, "blocking workers requested by one memory read");
        read.await
    });
    assert_eq!(reading.rss, Some(4097 * 1024));
    let group = reading.cgroup.unwrap();
    assert_eq!(group.scope, "service");
    assert_eq!(group.current, Some(8589934593));
    assert_eq!(group.limit, Some(17179869184));
    assert!(group.limit_readable);
    assert_eq!(group.events, [Some(2), Some(3), Some(4)]);
    assert_eq!(reading.ebpf.map(|(bytes, _)| bytes), Some(4096));
}

#[tokio::test]
async fn memory_reads_real_files_and_preserves_unavailable_metrics() {
    let fixture = tempfile::tempdir().unwrap();
    let (proc_self, cgroup) = memory_fixture(fixture.path());
    std::fs::write(cgroup.parent().unwrap().join("memory.max"), "536870912\n").unwrap();
    let reading = read_memory(&proc_self).await;
    assert_eq!(reading.rss, Some(4097 * 1024));
    let group = reading.cgroup.as_ref().unwrap();
    assert_eq!(group.scope, "service");
    assert_eq!(group.current, Some(8589934593));
    assert_eq!(group.limit, None);
    assert!(group.limit_readable);
    assert_eq!(group.events, [Some(2), Some(3), Some(4)]);
    assert_eq!(
        reading.metrics().collect::<Vec<_>>(),
        [
            "process.rss_bytes",
            "cgroup.current_bytes",
            "cgroup.limit_bytes",
            "cgroup.events.high",
            "cgroup.events.oom",
            "cgroup.events.oom_kill"
        ]
    );
    assert_eq!(
        bounded_read(cgroup.join("memory.max"), 4).as_deref(),
        Some("max\n")
    );
    assert!(bounded_read(cgroup.join("memory.max"), 3).is_none());
    std::fs::write(cgroup.join("memory.max"), "17179869184\n").unwrap();
    assert_eq!(
        read_memory(&proc_self).await.cgroup.unwrap().limit,
        Some(17179869184)
    );
    std::fs::write(proc_self.join("status"), "Name:\thost\n").unwrap();
    std::fs::write(cgroup.join("memory.current"), "-1\n").unwrap();
    std::fs::write(cgroup.join("memory.max"), "overflow\n").unwrap();
    std::fs::remove_file(cgroup.join("memory.events")).unwrap();
    let unavailable = read_memory(&proc_self).await;
    assert_eq!(unavailable.rss, None);
    assert!(unavailable.cgroup.is_none());
    assert!(unavailable.metrics().next().is_none());
    std::fs::write(
        proc_self.join("status"),
        format!("VmRSS: 1 kB\n{}", "x".repeat(64 * 1024)),
    )
    .unwrap();
    assert_eq!(read_memory(&proc_self).await.rss, None);
    assert!(bounded_read(proc_self.join("missing"), 128).is_none());
    std::fs::write(cgroup.join("memory.current"), [0xff, 0xfe]).unwrap();
    assert!(bounded_read(cgroup.join("memory.current"), 128).is_none());
}

#[tokio::test]
async fn on_demand_snapshot_observes_linux_process_without_enabling_history() {
    let telemetry = Telemetry::new(false);
    telemetry.refresh_memory().await;
    let samples = telemetry.state.lock();
    assert!(samples.latest.rss.is_some_and(|rss| rss > 0));
    assert!(samples.metrics.contains(&"process.rss_bytes"));
    assert!(!samples.metrics.contains(&"kernel.ebpf_bytes"));
    assert!(samples.traffic.is_none());
    assert!(samples.memory.is_none());
}

#[tokio::test]
async fn configured_memory_without_a_sampler_is_on_demand_only() {
    let state = super::super::tests::state().await;
    assert!(state.settings.record_memory);
    let caps = super::super::types::capabilities(&state).await;
    assert_eq!(caps["resources"]["memory_history"]["available"], false);
    let id = RequestId("memory".into());
    let response = memory(&state, &"/api/v1/runtime/memory".parse().unwrap(), &id)
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let view: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        view["process"]["rss_bytes"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    let err = memory_history(
        &state,
        &"/api/v1/runtime/memory/history".parse().unwrap(),
        &id,
    )
    .await
    .unwrap_err();
    assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
}

#[test]
fn cgroup_scope_distinguishes_service_shared_and_unreadable() {
    let fixture = tempfile::tempdir().unwrap();
    let group = fixture.path();
    let own = format!("{}\n", std::process::id());
    assert_eq!(cgroup_scope(group), "unknown");
    std::fs::write(group.join("cgroup.procs"), "").unwrap();
    assert_eq!(cgroup_scope(group), "unknown");
    std::fs::write(group.join("cgroup.procs"), &own).unwrap();
    std::fs::write(group.join("memory.current"), "1\n").unwrap();
    assert_eq!(cgroup_scope(group), "service");
    std::fs::create_dir(group.join("child")).unwrap();
    assert_eq!(cgroup_scope(group), "shared");
    std::fs::remove_dir(group.join("child")).unwrap();
    std::fs::write(group.join("cgroup.procs"), format!("1\n{own}")).unwrap();
    assert_eq!(cgroup_scope(group), "shared");
    std::fs::write(
        group.join("cgroup.procs"),
        format!("{own}{}\n", "9".repeat(4096)),
    )
    .unwrap();
    assert_eq!(cgroup_scope(group), "shared");
}

#[tokio::test]
async fn ebpf_bytes_sum_memlock_of_own_bpf_fds_only() {
    use std::os::unix::fs::symlink;
    let fixture = tempfile::tempdir().unwrap();
    let proc_self = fixture.path();
    let (fd, fdinfo) = (proc_self.join("fd"), proc_self.join("fdinfo"));
    std::fs::create_dir(&fd).unwrap();
    std::fs::create_dir(&fdinfo).unwrap();
    assert_eq!(ebpf_bytes(proc_self), None);
    let entries = [
        (
            "3",
            "anon_inode:bpf-map",
            Some("pos:\t0\nmap_type:\t1\nmap_id:\t17\nmemlock:\t4096\n"),
        ),
        (
            "4",
            "anon_inode:bpf-prog",
            Some("prog_type:\t3\nprog_id:\t5\nmemlock:\t8192\n"),
        ),
        (
            "5",
            "socket:[77]",
            Some("map_type:\t1\nmemlock:\t1000000\n"),
        ),
        (
            "6",
            "anon_inode:bpf-map",
            Some("pos:\t0\nmemlock:\t1000000\n"),
        ),
        ("7", "anon_inode:bpf-map", None),
        // Duplicate handles of objects 3 and 4, and a program sharing a map's numeric id.
        (
            "8",
            "anon_inode:bpf-map",
            Some("pos:\t0\nmap_type:\t1\nmap_id:\t17\nmemlock:\t4096\n"),
        ),
        (
            "9",
            "anon_inode:bpf-prog",
            Some("prog_type:\t3\nprog_id:\t5\nmemlock:\t8192\n"),
        ),
        (
            "10",
            "anon_inode:bpf-prog",
            Some("prog_type:\t3\nprog_id:\t17\nmemlock:\t16384\n"),
        ),
    ];
    for (name, target, info) in entries {
        symlink(target, fd.join(name)).unwrap();
        if let Some(info) = info {
            std::fs::write(fdinfo.join(name), info).unwrap();
        }
    }
    assert_eq!(ebpf_bytes(proc_self), Some(4096 + 8192 + 16384));
    let reading = read_memory(proc_self).await;
    assert!(reading.cgroup.is_none());
    assert_eq!(reading.ebpf.map(|(bytes, _)| bytes), Some(28672));
    assert!(
        reading
            .metrics()
            .any(|metric| metric == "kernel.ebpf_bytes")
    );
    for name in ["3", "4", "8", "9", "10"] {
        std::fs::remove_file(fdinfo.join(name)).unwrap();
    }
    assert_eq!(ebpf_bytes(proc_self), None);
}
