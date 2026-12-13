# Live testbed VM — setup notes

The VM disk images are deliberately excluded from this repository (4 GB `fedora.qcow2`
plus ~640 MB of container-image tarballs). Reproduce them locally.

## Base VM

- QEMU/KVM, 4 vCPU, 4 GiB RAM, 17 GiB qcow2 disk
- `Fedora-Cloud-Base-Generic-42-1.1.x86_64.qcow2` from
  https://download.fedoraproject.org/pub/fedora/linux/releases/42/Cloud/x86_64/images/
- Cloud-init: SSH user `fedora`, password `research123` (testbed only), Docker enabled.
- Disk was grown with `qemu-img resize fedora.qcow2 +12G`; the guest filesystem
  auto-expanded to 16 GiB. The original 5 GiB image was too small to load both
  Falco and Tracee.

## Cluster

- kind v0.33.0, Kubernetes v1.37.0, single control-plane node.
- Kernel recorded in the paper: `6.14.0-63.fc42.x86_64`, cgroup v2, BTF present,
  `/sys/fs/bpf` mounted.

## Agent images

Falco 0.45.2 and Tracee were pulled on the host (the VM cannot reach Docker Hub)
and transferred with `podman save` / `scp` / `docker load` / `kind load docker-image`.
Tetragon v1.7.1 came from Quay. Pinned digests are recorded in
`experiments/results/live_testbed.json`.

## Manifests

See `../testbed/manifests/` for the Tetragon baseline, LSM-guard fix, Falco,
Tracee, attacker and PoC pods. The multi-agent manifest needed a `HOST_ROOT=/host`
environment variable and a `/host/proc` mount for Falco 0.45.2.

## Captured evidence

Raw agent logs and PoC output are in `../experiments/results/`
(`falco-live.log`, `tracee-live.log`, `tetragon-live.jsonl`, `suid-race-events.json`).
These are the source of Figures 6 and the live tables.
