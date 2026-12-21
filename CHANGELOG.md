# Changelog

## Unreleased

- feat: new "Trigger kernel panic" attack crashes a Linux host through `/proc/sysrq-trigger`. "Force reboot after" sets how long after the panic the host reboots. The attack fails before the panic on hosts with `kernel.panic=0`, which wouldn't reboot on their own, unless "Allow host to stay down" is on. Works with the default, unprivileged Helm install (#329)

## v1.11.5

### Dependency updates

- dns-inject v0.2.13 → v0.2.15
- github.com/steadybit/discovery-kit/go/discovery_kit_api v1.8.0 → v1.9.0
- go.opentelemetry.io/proto/otlp v1.11.1 → v1.12.0
- golang.org/x/net v0.63.0 → v0.64.0
- google.golang.org/genproto/* v0.0.0-20261202194610-22e8acf14972 → v0.0.0-20261208174415-ec42e8b014cb (2 modules)
- k8s.io/api v0.37.3 → v0.37.4
- k8s.io/apimachinery v0.37.3 → v0.37.4
- k8s.io/streaming v0.37.3 → v0.37.4
- runc v1.6.0 → v1.6.1
- transparent-proxy v1.3.1 → v1.3.2

## v1.11.4

- chore(deps): bump github.com/getkin/kin-openapi to v0.154.0

## v1.11.3

_Not published: the release build failed the Snyk check on github.com/getkin/kin-openapi v0.153.0. These changes ship with v1.11.4._

- fix: fail the network attack when too many tc commands are generated, instead of succeeding without applying the fault
- fix: "Corrupt outgoing packets" and its "Packet corruption" parameter said "packages"
- fix: "Trigger shutdown host" is now "Trigger host shutdown"
- fix: sentence case, double quotes and wording fixes in all user-visible texts, following the [wording guide](https://github.com/steadybit/extension-kit/blob/main/docs/wording.md) (#322, #326, #327, #328)

## v1.11.2

- fix: ignore the downloaded runc and crun so the release build sees a clean git tree

## v1.11.1

- chore(deps): update action_kit_commons to v1.16.4
- chore(deps): update discovery_kit_sdk to v1.6.0
- chore: log the output of a failing stress-ng -V
- fix: targets no longer disappear while the extension runs its first discovery after a restart. Until that discovery has finished, the extension tells the agent that it is not ready yet instead of reporting no targets, and the agent keeps the targets it already had. Needs [agent 2.5.1](https://changelog.steadybit.com/#agent-2.5.1) or later.

## v1.11.0

- build(deps): bump github.com/elastic/go-sysinfo from 1.15.5 to 1.16.0
- build(deps): bump k8s.io/api from 0.37.2 to 0.37.3
- build(deps): bump k8s.io/apimachinery from 0.37.2 to 0.37.3
- chore(deps): bump action-kit commons to v1.16.2 and SDK to v1.4.2
- chore(deps): bump extension-kit to v1.13.1 and discovery-kit SDK to v1.5.1
- chore(deps): update action_kit_sdk to v1.4.3 and discovery_kit_sdk to v1.5.2
- chore(deps): update discovery_kit_sdk to v1.5.3
- chore: test that every action parameter label and description fits the 255 characters the platform shows, and shorten the `Exclude Ports` descriptions that did not
- feat: add exclude ports parameter to network attacks (#315)
- feat: new `Exclude Ports` (`excludePort`) parameter on the network attacks sharing the hostname/IP/port filters (delay, loss, corruption, bandwidth, blackhole, TCP reset in packet-level mode) — spare traffic to/from the given ports or port ranges (e.g. `22` or `8000-8100`) on every address. Excludes always take precedence over the include restrictions.
- fix: a network attack that needs too many tc rules (e.g. about 500 or more scattered single `Exclude Ports`) now fails at Prepare with a message to use port ranges or CIDRs. Before, it started without any effect and then failed at Stop with "Failed to revert network settings".
- fix: keep parameter tooltips within the 255 characters the platform shows (#317)
- fix: refuse a network attack over the tc rule limit at Prepare (#318)

## v1.10.2

- build(deps): bump github.com/steadybit/extension-kit
- chore(deps): update runc to v1.6.0
- chore: ignore CVE-2026-39821 for runc until a stable release bumps golang.org/x/net
- chore: remove invalid artifacthub.io/images annotation
- chore: stop passing the unused token to ghcr-cleanup (#310)
- feat: report the BIOS UUID of the host as host.bios.uuid (#309)

## v1.10.1

- build(deps): bump github.com/KimMachineGun/automemlimit
- build(deps): bump github.com/steadybit/extension-kit
- chore: update runc to v1.5.3 and dns-inject to v0.2.13
- ci: CLA check with a GitHub App token (#300)
- ci: restart test environments without the deployer token (#305)
- ci: stop passing unused secrets to the shared workflow (#304)

## v1.10.0

- **Behaviour change:** Reset TCP Connection in L7 mode with an empty Include Ports now intercepts every port instead of defaulting to 80,443. Resets still apply only to connections to the hostnames, but every outgoing TCP connection of the host passes through the proxy. Set Include Ports to `80,443` to keep the previous scope.
- **Behaviour change:** with an interception CA configured, Slow Outgoing HTTP(s) Dependency now decrypts HTTPS to delay each request instead of the whole connection. Every matched HTTPS connection is decrypted, delayed or not: a workload that doesn't trust the CA fails all its requests to the dependency, a dependency whose certificate the proxy can't verify (only public CAs, unless SSL_CERT_DIR / SSL_CERT_FILE is set) gets a 502, and a dependency requiring mutual TLS can't be reached
- **Behaviour change:** with an interception CA configured, Reset TCP/HTTP(s) Connection in L7 mode now decrypts HTTPS to reset each request instead of once per connection, so Percentage applies per request on keep-alive connections too. Every matched HTTPS connection is decrypted, reset or not: a workload that doesn't trust the CA fails all its requests to the dependency, unreset requests to a dependency whose certificate the proxy can't verify get a 502, and a dependency requiring mutual TLS can't be reached. The attack now shows the CA hint and Skip Dependency Certificate Verification, like the other dependency fault attacks
- feat: network attacks show their traffic filters in a "Traffic Filter" group, Fill Disk its method settings in a "Fill Behavior" group and Intercept Outgoing HTTP Request its optional response fields in a "Response Details" group, on platforms that support parameter groups
- feat: dependency fault attacks intercept every port when Dependency Ports is empty; only HTTP(S) connections to the dependency hostnames are faulted, all other traffic is forwarded untouched. On a host this includes the outgoing connections of system services such as the kubelet and the container runtime
- feat: dependency fault attacks report the intercepted ports in the execution log and the statistics widget
- feat: Dependency Ports has no default anymore, so new dependency fault attacks intercept every port. Existing experiments keep the ports they were saved with.
- feat: dependency fault attacks relabel Percentage as Fault Probability and the CIDR filters as IPs/CIDRs, show Skip Dependency Certificate Verification inline next to the other toggles instead of in Traffic Filter, and align their tooltips
- feat: the Helm chart accepts `extraVolumes` / `extraVolumeMounts`, so operators can mount a CA and point `SSL_CERT_DIR` at it for the transparent-proxy to verify dependencies
- feat: add 'Attack Localhost Traffic' to the proxy-based dependency attacks
- fix: Percentage in the dependency fault attacks applies per request wherever the proxy reads the requests: on cleartext HTTP, also on keep-alive connections, and, with an interception CA configured, on HTTPS for Intercept Outgoing HTTP Request and Slow Outgoing HTTP(s) Dependency; per connection otherwise. The Dependency Fault Statistics widget then shows the requests to the dependency and the share faulted. With the CA, every matched HTTPS connection is decrypted, so a workload that doesn't trust it fails all its requests to the dependency, and dependencies requiring mutual TLS can't be reached
- fix: with HTTPS decrypted, an experiment can turn on Skip Dependency Certificate Verification for a dependency whose certificate the proxy can't verify; it is unsafe, and the setting and the execution log say so. Otherwise the execution log warns when only public CAs verify the dependencies, when a custom CA path in SSL_CERT_DIR / SSL_CERT_FILE is missing or holds no certificate, and when forwarding to a dependency fails
- fix: with an interception CA configured, the dependency fault attacks' hint says that every matched HTTPS connection is decrypted whatever the Percentage, that workloads not trusting the CA fail, that unfaulted requests get a 502 if the dependency's certificate can't be verified, and that mutual TLS isn't supported
- fix: free the fill disk space when the extension is terminated
- fix: report attacks lost by an extension restart as errored
- refa: rename the fill memory Megabytes unit label to MiB
- chore(deps): bump transparent-proxy to v1.3.0-beta.1 and action_kit_commons to v1.15.0
- chore(deps): bump transparent-proxy to v1.3.0
- chore(deps): bump transparent-proxy to v1.3.1
- chore(deps): update dns-inject to v0.2.12, crun to 1.30.1, golang.org/x/net to v0.62.0

## v1.9.2

- chore(deps): update runc to v1.5.2

## v1.9.1

- chore(deps): bump dns-inject to v0.2.11 and transparent-proxy to v1.1.2 (CVE-2026-111943)

## v1.9.0

- chore(deps): bump action_kit_commons to v1.14.0 (#269)
- feat: block localhost traffic option for Block Traffic attack (#268)
- fix: bump action_kit_commons to v1.14.2 and tell NTP blocks of time travels apart (#270)

## v1.8.5

- chore(deps): bump dns-inject to v0.2.10 and transparent-proxy to v1.1.1
- chore(deps): bump golang.org/x/net to v0.61.0
- chore: add go stdlib CVEs to trivyignore for runc
- chore: ignore unfixed debian libexpat1 CVE-2026-77214

## v1.8.4

- build(deps): bump go.opentelemetry.io/proto/otlp from 1.11.0 to 1.11.1

## v1.8.3

- build(deps): bump github.com/beevik/ntp from 1.5.0 to 1.6.0
- build(deps): bump github.com/steadybit/action-kit/go/action_kit_test

## v1.8.2

- chore(chart): require extensionlib 1.6.0 so otel values take effect (#261)
- chore(deps): bump extensionlib to ^1.5.5
- chore: depend on extension-kit v1.12.1 (#262)
- feat: support otel (#212)
- fix(linuxpkg): require iptables/iproute by name, not by sbin path (#263)

## v1.8.1

- build(deps): bump golang.org/x/sync from 0.22.0 to 0.23.0
- chore: add CVE-2026-74860 to the ignores
- chore: remove fixed cves

## v1.8.0

- feat: new `Fault Dependency Traffic` action (transparent-proxy) — transparently proxy the
  host's outgoing traffic to a dependency and inject a fault (latency, connection reset, or
  an HTTP error status), selected by hostname/SNI or HTTP Host header.
- feat: `Intercept Outgoing HTTP Request` can now synthesize responses for **HTTPS**
  dependencies, not only cleartext HTTP, when an interception CA is configured via
  `tlsIntercept.existingSecret`. Off by default; HTTPS is left untouched without it. The
  statistics widget surfaces `tls_intercept_rejected` so an untrusted CA is visible rather
  than a silent no-op.
- chore: refresh the trivy ignore list (systemd, attr, util-linux, zlib; drop fixed CVEs)
- Update dependencies

## v1.7.5

- build(deps): bump github.com/steadybit/action-kit/go/action_kit_test
- build(deps): bump github.com/steadybit/discovery-kit/go/discovery_kit_test
- build(deps): bump github.com/stretchr/testify from 1.12.0 to 1.12.1
- build(deps): bump golang from 1.26-trixie to 1.27-trixie
- chore: bump runc to v1.5.1 and crun to 1.29.1 (#246)
- fix(linuxpkg): add missing iptables/fallocate rpm deps, drop unused ps (#247)
- fix: extract dns-inject straight to its arch-suffixed path (#248)

## v1.7.4

- Revert "fix: make the rpm installable on Enterprise Linux 9 (#240)" (#241)
- build(deps): bump github.com/stretchr/testify from 1.11.1 to 1.12.0
- chore(deps): bump dns-inject to v0.2.6
- chore(deps): bump steadybit kits and drop Go patch pin (#243)
- chore(deps): pin action_kit_commons to the released v1.11.0
- chore(deps): update dns-inject to 0.2.5
- chore: bump action_kit_commons to v1.10.5
- chore: drop the cgexec dependency from fill memory
- fix: make the rpm installable on Enterprise Linux 9 (#240)

## v1.7.5

- chore: the fill memory attack no longer needs `cgexec`. memfill (>= v1.5.0) now joins the target's memory cgroup and PID namespace itself, so `cgroup-tools` / `libcgroup-tools` is dropped from the package dependencies and the container image. That package has no Enterprise Linux 9 build and never supported cgroup v2, so this also unblocks installing on RHEL 9 / Rocky 9 / Alma 9.

## v1.7.4

- fix: show repeated tc batch errors only once in the action error details (action_kit_commons v1.10.5)

## v1.7.3

- chore(deps): update dns-inject
- feat: support filtering targets out of discovery
- fix: use gcp.zone instead of google.zone as availability zone fallback attribute (#239)

## v1.7.2

- chore(deps): update dependencies

## v1.7.1

- fix: network attacks now also affect protocols without ports (e.g. ICMP) when no port is specified. Previously an unset port implied the port range 1-65534, so only port-bearing protocols (TCP/UDP/SCTP) were blocked and ICMP traffic slipped through the blackhole attack.

## v1.7.0

- ci: skip build on .trivyignore.yml-only changes [skip ci]
- feat: keep the host alive during fill_mem (reserve, adaptive, oom_score_adj) (#234)
- fix: `fill-disk` and `fill-memory` no longer crash the extension during Prepare when a config parameter is missing or has an unexpected type; config values are now read via the tolerant `extutil` helpers.
- fix: network attacks no longer crash the extension during Prepare when the request omits `executionContext` (nil pointer dereference in `mapToExecutionContext`).
- fix: prevent stop-process crash when a matched process exits early (#235)
- fix: the `stop-process` attack no longer crashes the extension with a nil pointer dereference when a matched process exits before it is stopped (`ps.FindProcess` returns `nil, nil` for a vanished PID on Linux).

## v1.6.1

- build(deps): bump golang.org/x/sync from 0.21.0 to 0.22.0
- chore: update dns-inject to v0.2.3 (#232)
- refactor: register extension index via exthttp.RegisterRevisionedHandler (#231)

## v1.6.0

- feat: new `Exclude Hostnames` (`excludeHostname`) and `Exclude IPs/CIDRs` (`excludeIp`) parameters on all network attacks sharing the hostname/IP/port filters (delay, loss, corruption, bandwidth, blackhole, TCP reset) — affect all traffic except the given hosts or IPs/CIDRs. Excludes always take precedence over the include restrictions. The existing filter parameters are relabeled to `Include Hostnames`, `Include IPs/CIDRs` and `Include Ports` to make the distinction explicit.
- fix: update `action_kit_commons` to v1.10.2 — stopping a network attack no longer fails with `restore qdisc fq_codel on <iface>: netlink receive: no such file or directory` on stock multi-queue NICs (e.g. AWS ENA `ens5`), where the kernel attaches the default `mq 0:` tree anonymously. The qdisc snapshot restore now skips those kernel-default children (handle 0 is unaddressable via RTNETLINK; the kernel re-creates them identically anyway).
- Update Go to 1.26.5
- Update dependencies

## v1.5.10

- feat: opt-in qdisc snapshot/restore for network attacks. Set `STEADYBIT_EXTENSION_NETWORK_STRICT_ROOT_QDISC=false` to make Apply capture the root qdisc tree (qdiscs + filters) of every target interface and Revert replay it after the attack's `tc del`. Preserves cloud-tuned root qdiscs (e.g. GKE's `mq + fq` with `buckets=32768 horizon=2s`) that would otherwise revert to kernel defaults after `tc qdisc del root` and leave the host network degraded until reboot. Off by default; Linux only.
- The pre-attack qdisc snapshot lives in the action's per-execution state instead of an in-memory map in the extension process. An extension pod restart between Start and Stop no longer loses the snapshot, so Stop still restores the cloud-tuned root tree.
- Update dependencies

## v1.5.9

- chore(deps): runc 1.4.3 and dns-inject to v0.2.2
- feat: set oom_score_adj directly via extension-kit (drop root subprocess) (#216)
- fix: switch back to use strict root qdisc checks

## v1.5.8

- feat: opt-in qdisc snapshot/restore for network attacks. Set `STEADYBIT_EXTENSION_NETWORK_SNAPSHOT_RESTORE=true` (e.g. via `extraEnv`) to make Apply capture the root qdisc tree (qdiscs + filters) of the target interface and Revert replay it after the attack's `tc del`. Preserves cloud-tuned root qdiscs (e.g. GKE's `mq + fq` with `buckets=32768 horizon=2s`) that would otherwise revert to kernel defaults after `tc qdisc del root` and leave the host network degraded until reboot. Off by default; Linux only.
- Network attacks (delay, loss, corruption, bandwidth) now work on hosts where the kernel has already attached a default root qdisc to the target interface (e.g. `mq` on GKE COS / EKS / AKS / RHCOS). Previously the attack failed to start with `NLM_F_REPLACE needed to override`. The kernel default (`mq`, `noqueue`, `fq_codel`, `pfifo_fast`, `fq`) is restored automatically after the attack ends.
- If the target interface carries a user- or CNI-installed root qdisc (e.g. `htb`, `cake`) that cannot be restored afterwards, the attack now fails fast in the prepare step with a clear error instead of silently replacing it.
- Optional fallback: set `STEADYBIT_EXTENSION_NETWORK_STRICT_ROOT_QDISC=true` (e.g. via `extraEnv`) to make network attacks refuse any interface whose root qdisc is not `noqueue` — including the kernel default `mq` — instead of replacing it. Off by default.
- New `privileged` chart value (default `false`): runs the extension in privileged mode and switches the managed `SecurityContextConstraint` to allow it. Needed on hardened nodes (e.g. CIS/STIG) where the container root filesystem is mounted `nosuid`, which voids the binary's file capabilities and breaks fault injection (`nsenter: operation not permitted`).
- Stress CPU with "All cores" now uses every online CPU on hosts with more than 32 cores (previously capped at 32 due to a `Cpus_allowed` mask parsing bug).

## v1.5.7

- chore: update dns-inject v0.2.1
- chore: update to go 1.26.4
- feat: add weekly auto patch-release workflow


## v1.5.6

- DNS Error Injection: new `hostname` parameter to restrict injection to DNS queries with matching query names (exact, case-insensitive, IDN-aware); also exposes the new `hostname_filtered` metric in the live statistics widget
- DNS Error Injection: clarify labels and descriptions for the `port` and `cidr` parameters — they apply to the DNS server, not to the queried domain
- Bump bundled `dns-inject` to v0.2.0

## v1.5.5

- Support discovery group attribute via `STEADYBIT_EXTENSION_DISCOVERY_GROUP` env var (or `discovery.group` Helm value) — when set, the extension adds `steadybit.group=<value>` to every discovered target
- Update dependencies

## v1.5.4

- Bump bundled `nsmount` to v1.1.1 — lowers the GLIBC requirement from 2.30 to 2.28, restoring `.deb`/`.rpm` installation on RHEL 8 / Debian 10
- Bump bundled `memfill` to v1.3.1

## v1.5.3

- Fix Linux package: binary paths for `nsmount`, `memfill` and `dns-inject` were unset or pointed at the wrong directory, causing memfill and DNS error injection attacks to fail on `.deb`/`.rpm` installations
- Update dependencies

## v1.5.2

- Bump dns-inject to v0.1.4

## v1.5.1

- Bump Go to 1.26.3
- Update dependencies

## v1.5.0

- Bump Go to 1.26.2
- add tcp reset attack
- add dns error inject attack

## v1.4.11

- Support if-none-match for the extension list endpoint
- feat(chart): split image.name into image.registry + image.name
- Support global.priorityClassName
- Update dependencies

## v1.4.10

- Fill Disk: validate permissions of the target directory

## v1.4.9

- Update dependencies

## v1.4.8

- Update dependencies

## v1.4.7

- Update dependencies

## v1.4.6

- Update dependencies

## v1.4.5

- Update dependencies

## v1.4.4

- feat: Network Delay - add option "TCP Data Packets Only" (PSH heuristic). Uses iptables marks + tc fwmark to delay only TCP data packets; UDP is not delayed. Honors ports/hosts/CIDRs via iptables filtering.
- Update dependencies

## v1.4.3

- Add new CPU Frequency attack
- Update dependencies

## v1.4.2

 - Update dependencies

## v1.4.1

 - Add STEADYBIT_EXTENSTION_DIG_TIMEOUT
 - Treat dns answers case insensitive

## v1.4.0

 - run steadybit sidecar containers using crun
 - use stressng --iomix (instead of --io) to stress io

## v1.3.2

- If stress/diskfill/memfill exits unexpetedly report this as error and not as failure

## v1.3.1

- fix: ignore cgroups for memfill

## v1.3.0

- feat: add option to disable runc for running attacks

## v1.2.37

- fix: propagate environment to started runc processes

## v1.2.36

- fix: experiment execution when using the host.hostname of the k8s downward API

## v1.2.35

- possibility to set the host.hostname attribute in the discovery by the k8s downward api


## v1.2.34

- rename "Host" to "Linux Host" in discovery

## v1.2.33

- safe defaults for stress-attacks
- update depdendencies

## v1.2.32

- fix shutdown/reboot always failing on plain EC2 instances
- Rename "Shutdown Host" to "Trigger Shutdown Host"

## v1.2.31

- remove dependency to lsns
- update dependencies
- require iproute-tc and libcap instead of /usr/sbin/tc and /usr/sbin/capsh

## v1.2.30

- Updated dependencies
- fix: fill disk/stress io fails when file permissions disallow write

## v1.2.29

- fix: stress cpu attack uses all configured CPUs and not all available CPUs

## v1.2.28

- chore: update dependecies (CVE-2024-11187 & CVE-2024-12705)

## v1.2.27

- Rename some network actions to explicitly contain the term "outgoing"
- Use runc binary from the opencontainers/runc project

## v1.2.26

- fix: improve container id to be unique by adding the execution id

## v1.2.25

- Use uid instead of name for user statement in Dockerfile

## v1.2.24

- chore: update dependencies
- fix: network actions if runc debug is enabled

## v1.2.23

- chore: update dependencies

## v1.2.22

- fix: fail block traffic early on hosts with cilium
- fix: only create network excludes which are necessary for the given includes
- fix: aggregate excludes to ip ranges if there are too many
- fix: fail early when too many tc rules are generated for a network attack

## v1.2.21

- feat: change default value for "jitter" in "Network Delay" attack to false
- feat: add memfill attack

## v1.2.20

- fixed ip rule v6 support check
- chore: update dependencies

## v1.2.19

- chore: update dependencies

## v1.2.17

- fix: Don't use the priomap defaults for network attacks, this might lead to unexpected behavior when TOS is set in packets

## v1.2.16

- feat: remove the restriction on cgroup2 mounts using nsdelegate

## v1.2.15

- added fallback attributes for availability zone of AWS to show one of AWS, GCP or Azure

## v1.2.14

- fail actions early when cgroup2 nsdelegation is causing problems
- support cidrs filters for the network attacks

## v1.2.13

- Update dependencies (go 1.22)
- Added noop mode for diskfill attack to avoid errors when the disk is already full enough
- Better logging to host shutdown / reboot

## v1.2.12

- Update dependencies

## v1.2.11

- Update dependencies

## v1.2.10

- Added hint if kernel modules are missing for tc

## v1.2.9

- Update dependencies

## v1.2.8

- Automatically set the `GOMEMLIMIT` (90% of cgroup limit) and `GOMAXPROCS`
- Disallow running multiple tc configurations at the same time

## v1.2.7

- Update dependencies

## v1.2.6

- Update dependencies

## v1.2.5

- Update dependencies

## v1.2.4

- Update dependencies

## v1.2.3

- Update dependencies

## v1.2.2

- Update dependencies

## v1.2.1

- Fix: don't apply ipv6 rules if kernel module was disabled

## v1.2.0

> Update to the latest helm chart steadybit-extension-host-1.0.33 needed!

- add flush, read_write, read_write_and_flush mode to stress io
- fill disk attack
- fix stress memory and stress cpu constrained by the cgroup of the extension container

## v1.1.12

- Added `pprof` endpoints for debugging purposes
- Update dependencies

## v1.1.11

- Possibility to exclude attributes from discovery

## v1.1.10

- Only generate exclude ip/tc rules for network interfaces that are up

## v1.1.9

- avoid duplicate tc/ip rules

## v1.1.8

- update dependencies

## v1.1.6

- migration to new unified steadybit actionIds and targetTypes

## v1.1.5

- update dependencies

## v1.1.4

- update dependencies

## v1.1.3

 - fix: stop process attack sometimes didn't stop

## v1.1.2

 - discovery: put the ipv6 addresses in `host.ipv6` and not `host.ipv4`

## v1.1.1

 - turn the rpm dependency for kernel-extra-modules into a recommendation

## v1.1.0

 - prefix host labels with `host.`

## v1.0.2

 - add support for unix domain sockets
 - build linux packages

## v1.0.1

 - Bugfixes

## v1.0.0

 - Initial release
