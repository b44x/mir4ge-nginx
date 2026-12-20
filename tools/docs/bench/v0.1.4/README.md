# mir4ge v0.1.4 benchmark

Run from this directory on an arm64 or amd64 Docker host with Go installed.
The fixed target is a temporary NGINX inside the container. Docker may need
to fetch the release image by digest. No ports are exposed. The workload
uses loopback with Docker networking disabled. Only run this script where
Docker can mount the compiled Go program.

    ./run.sh
    PIN=1 ./run.sh

The second command requires Linux vCPUs 0–7. Allow about four minutes per
series. Each command creates a new run directory. Check for "all checks
passed" in run.log before using the 40 records in data.ndjson.

The included default.ndjson and pinned.ndjson capture both runs from
20 December 2026 on an Apple M4 with Docker Desktop, 10 ARM64 vCPUs,
Go 1.26.4 and NGINX 1.30.9. The original host launcher reported a shell
error after the first workload completed because it was edited to add
pinning while running. The container recorded all 40 rows and a final
success marker. The included launcher supports both CPU layouts.

The CSV in the downloadable archive contains the 72 performance rows.
For each workload, compute the median of each metric across each profile's
six rounds. Divide the full median throughput by the baseline median and
subtract one for the overall relative change. For round-level variation
compare full and bare within each round. Results depend on the host.

The 100 simulated scanners always hit both traps in order. The test backend
counts every call. Subtract the 1,000 checked visitor calls to obtain the
number of follow-ups. The two boundary checks run afterwards. The final
tarpit trial uses a different preset and a fresh NGINX process.

This is a fixed synthetic test. Do not copy its loopback-only IP trust
settings to an Internet-facing deployment.
