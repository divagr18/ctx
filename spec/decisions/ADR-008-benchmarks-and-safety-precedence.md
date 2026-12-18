# ADR-008: Benchmark Targets vs. Mandatory Security Checks

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** The draft RFC includes ambitious latency, RAM, and redaction targets (e.g., mint < 80 ms, lens < 45 ms, idle < 35 MB). Treating them as hard constraints could incentivize bypassing required security filters under load.
- **Decision:**
  1. All latency, memory, and throughput numbers in the RFC are benchmark targets measured under a documented protocol (Section 4), not excuses to degrade correctness or security.
  2. The service must **never** skip authorization, integrity verification, or mandatory redaction/masking filters to meet a latency target.
  3. If a benchmark target is missed, record the bottleneck and explicitly choose to optimize, narrow the workload, or revise the published target.
- **Consequences:** Security and durability invariants remain non-negotiable.
