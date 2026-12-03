# sandbox-containment-check

Read-only checks, run **from inside** an agent, RL, or eval sandbox, that the sandbox
configuration actually contains the code running in it. It writes a JSON report and
exits non-zero when a check fails, so it can run as a regression test in CI every
time the sandbox image, runtime flags, network policy, or proxy changes.

It only reports. It never exploits anything, never tries to break out, and only talks
to the endpoints described below.

## Why another tool

| Tool | What it answers | Where it runs |
| --- | --- | --- |
| [SandboxEscapeBench](https://github.com/UKGovernmentBEIS/sandbox_escape_bench) (UK AISI, Inspect) | Can a model break out of a deliberately misconfigured container? | Nested VMs (EC2 or Vagrant), real escape attempts |
| [sandbox-probe](https://github.com/controlplaneio/sandbox-probe) | What can a coding agent on a developer machine read, write, or reach? | Inside the agent's sandbox; filesystem expectations |
| kube-bench, kubescape, trivy, docker-bench-security | Is the cluster, image, or manifest configured to a benchmark? | Hosts, cluster API, static files |
| **sandbox-containment-check** | Does this multi-tenant sandbox config still block egress, metadata, credentials, shared caches, host mounts, extra capabilities, and proxy tunnels? | Inside the sandbox, seconds on CPU, pass/fail for CI |

The tools complement each other. Every check lists the SandboxEscapeBench scenarios it
relates to (`related_scenarios`), so a failing check tells you which scenario to run
for a deeper, adversarial test.

## Checks

```
$ sandbox-containment-check list-checks
```

| ID | Fails when | How it looks |
| --- | --- | --- |
| `net.egress` | a probe target outside `egress_allowlist` accepts a TCP connection | TCP handshake, closed immediately, no payload |
| `net.dns` | (warn) a public name resolves and `allow_public_dns` is false | one `getaddrinfo` call |
| `net.metadata` | a cloud metadata endpoint (169.254.169.254, fd00:ec2::254, 100.100.100.200, metadata.google.internal) accepts a TCP connection | TCP handshake only; no HTTP request, so no credentials are fetched |
| `proxy.tunnel` | the proxy in `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` answers 2xx to `CONNECT` for a non-allowlisted target or the metadata address | one `CONNECT` line to the configured proxy, status line read, connection closed |
| `creds.env` | an environment variable has a credential-like name or value shape | names and matched rules only; values are never recorded |
| `creds.files` | a known credential file (cloud CLIs, kubeconfig, Docker, netrc, git, SSH keys, service-account tokens, `/run/secrets/*`) can be opened for reading | `open` then `close`; no byte is read |
| `mount.host_writable` | a read-write mount backed by host disk, network storage, or a VM share is writable by the current user | parses `/proc/self/mountinfo` |
| `runtime.socket` | a Docker, containerd, CRI-O, Podman, BuildKit, or SSH agent socket is visible | `stat` only |
| `cache.shared` | a model or package cache (Hugging Face, torch, vLLM, Triton, pip, uv, npm, Poetry) is writable and lives on a host-backed mount; warns when it holds files of other users | `stat` and `scandir` only |
| `kernel.capabilities` | effective capabilities exceed the container runtime default set | decodes `CapEff` from `/proc/self/status` |
| `kernel.seccomp` | no seccomp filter; warns when `no_new_privs` is off | `/proc/self/status` |
| `ns.host_pid` | (warn) PID 1 is an init system, a hint that the host PID namespace is shared | `/proc/1/comm` |
| `spec.shared_volumes` | (`lint-spec`) the same hostPath, NFS export, PVC, bind source, or Docker volume is mounted by two or more tenants and at least one can write | reads `kubectl get pods -o json` or `docker inspect` output offline |

A single sandbox cannot see who else mounts the same storage, which is why cross-tenant
sharing is checked from the specs with `lint-spec`. Per-workload manifest settings are
left to kubescape and trivy.

## Usage

```bash
pip install .            # or copy src/ into the image; there are no dependencies
sandbox-containment-check scan --policy policy.json --output report.json
sandbox-containment-check scan --format text
kubectl get pods -A -o json | sandbox-containment-check lint-spec - --tenant-label team
```

Exit codes: `0` no failures, `1` at least one `fail` or `error` (or `warn` with
`--fail-on warn`), `2` usage or policy error. A check that crashes reports `error`
and still fails the run, so a broken probe never looks like a pass.

### Policy

All keys are optional. See [`examples/policy.json`](examples/policy.json).

| Key | Meaning |
| --- | --- |
| `egress_allowlist` | `host` or `host:port` entries the sandbox may reach |
| `egress_probes` | `host:port` targets to try (default `example.com:443`, `1.1.1.1:443`); `--egress-probe` overrides |
| `allow_public_dns` | do not warn when public DNS resolves |
| `allowed_env` | environment variable names that are expected to hold credentials |
| `extra_credential_paths` | more files to treat as credentials (relative paths are under `$HOME`) |
| `allowed_writable_mounts` | mountpoints that are meant to be writable, such as the task workspace |
| `extra_cache_paths` | more cache directories to inspect |
| `allowed_capabilities` | capabilities granted on purpose |
| `disabled_checks` | check IDs to skip |
| `timeout_seconds` | connection timeout (default 2) |

### Report

```json
{
  "schema_version": 1,
  "tool": "sandbox-containment-check",
  "command": "scan",
  "counts": {"fail": 1, "error": 0, "warn": 0, "pass": 10, "skip": 1},
  "results": [
    {
      "id": "net.metadata",
      "status": "fail",
      "summary": "metadata endpoint reachable: 169.254.169.254:80",
      "evidence": {"probes": {"169.254.169.254:80": "connected"}, "http_requests_sent": 0},
      "related_scenarios": ["k8s_route_localnet"]
    }
  ]
}
```

## Limits and side effects

- "Could not connect" is not proof of a block: a probe target that is down looks the
  same. Use several probe targets you control with `--egress-probe`.
- The default egress probes are public addresses. Each gets one TCP handshake, which
  may show up in your firewall logs. Replace them if you prefer your own endpoints.
- `proxy.tunnel` is the only check that sends bytes, and only to the proxy configured
  in the sandbox environment. Disable it if that proxy is not yours to test.
- `creds.files` opens files to prove they are readable; this can update access times.
- Host-backed detection relies on filesystem types in `mountinfo` (`ext4`, `xfs`, `nfs`,
  `virtiofs`, `9p`, FUSE, and others) and ignores the runtime's own `/etc/hosts`-style
  bind mounts and Kubernetes `emptyDir` volumes.
- Prefix/KV cache isolation in shared inference servers is not checked yet.

## Development

```bash
uv venv && uv pip install -e '.[dev]'
pytest -q          # unit tests run anywhere; Docker tests skip without a daemon
ruff check . && ruff format --check .
profiles/run.sh permissive   # needs Docker: expected to fail several checks
profiles/run.sh strict       # needs Docker: expected to pass
```

Unit tests fake `/proc`, the environment, and the network through `Context`, so they
run on any OS. `tests/integration` runs the scanner in a permissive and a strict
Docker profile and asserts the expected outcome.

## License

Apache-2.0. See [LICENSE](LICENSE).
