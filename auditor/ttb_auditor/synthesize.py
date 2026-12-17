"""DTB-Harden v2: class-complete guard synthesizer.

Given a technique in the observed-but-not-detected gap set, synthesize one or
more Tetragon TracingPolicies that re-establish an event-time observation for
that technique's target. Path-based techniques receive write-specific
``file_permission`` LSM guards (mask == MAY_WRITE); syscall-based techniques
receive kprobes on the specific syscall. Policies are validated against a
small schema checker so that only well-formed templates are emitted.
"""
from __future__ import annotations

import json
from pathlib import Path

WRITE = "2"  # MAY_WRITE

# technique -> list of (policy_suffix, spec-dict)
GUARDS: dict[str, list[tuple[str, dict]]] = {
    "T01": [("release-agent", {"lsm": [("file_permission", [
        ("Postfix", ["/release_agent"]), ("mask", WRITE)])]})],
    "T04": [("debugfs-mount", {"kprobe": [("__x64_sys_mount", "type", "debugfs")]})],
    "T05": [("setns", {"kprobe": [("__x64_sys_setns", None, None)]})],
    "T09": [("setuid-capset", {"kprobe": [
        ("__x64_sys_setuid", None, None), ("__x64_sys_capset", None, None)]})],
    "T11": [("module-load", {"kprobe": [
        ("__x64_sys_init_module", None, None), ("__x64_sys_finit_module", None, None)]})],
    "T13": [("ptrace", {"kprobe": [("__x64_sys_ptrace", None, None)]})],
    "T14": [("memfd", {"kprobe": [("__x64_sys_memfd_create", None, None)]})],
    "T17": [("dev-mem", {"lsm": [("file_open", [("Prefix", ["/dev/mem"])])]})],
    "T18": [("authorized-keys", {"lsm": [("file_permission", [
        ("Postfix", ["/authorized_keys"]), ("mask", WRITE)])]})],
    "T20": [("cron-systemd", {"lsm": [("file_permission",
        [("Prefix", ["/etc/cron.d/", "/etc/crontab", "/var/spool/cron/", "/etc/systemd/system/"]),
         ("mask", WRITE)])]})],
    "T22": [("userfaultfd", {"kprobe": [("__x64_sys_userfaultfd", None, None)]})],
    "T24": [("proc-environ", {"lsm": [("file_open", [("Postfix", ["/environ"])])]})],
}

KNOWN_HOOKS = {"file_open", "file_permission"}
KNOWN_CALLS = {"__x64_sys_mount", "__x64_sys_setns", "__x64_sys_setuid", "__x64_sys_capset",
               "__x64_sys_init_module", "__x64_sys_finit_module", "__x64_sys_ptrace",
               "__x64_sys_memfd_create", "__x64_sys_userfaultfd"}
KNOWN_OPS = {"Equal", "NotEqual", "Prefix", "Postfix", "Mask"}


def schema_ok(pol: dict) -> list[str]:
    errs = []
    if pol.get("kind") != "TracingPolicy":
        errs.append("kind")
    if "metadata" not in pol or not pol["metadata"].get("name"):
        errs.append("metadata.name")
    spec = pol.get("spec", {})
    if set(spec) - {"lsmhooks", "kprobes"}:
        errs.append("spec keys")
    if "lsmhooks" in spec and "kprobes" in spec:
        errs.append("mixed hooks")
    for h in spec.get("lsmhooks", []):
        if h.get("hook") not in KNOWN_HOOKS:
            errs.append("lsm hook " + str(h.get("hook")))
        for sel in h.get("selectors", []):
            for m in sel.get("matchArgs", []):
                if m.get("operator") not in KNOWN_OPS:
                    errs.append("operator")
    for k in spec.get("kprobes", []):
        if k.get("call") not in KNOWN_CALLS:
            errs.append("call " + str(k.get("call")))
    return errs


def build_policy(name: str, body: dict) -> dict:
    spec: dict = {}
    if "lsm" in body:
        hooks = []
        for hook, cond in body["lsm"]:
            if hook == "file_permission":
                conds = [("Prefix", None), ("mask", None)]
                # cond is a list of (kind, value) pairs from GUARDS
                conds = [(k, v) for k, v in cond]
                prefix = next((v for k, v in conds if k == "Prefix" or k == "Postfix"), None)
                op = "Prefix" if any(k == "Prefix" for k, _ in conds) else "Postfix"
                mask = next((v for k, v in conds if k == "mask"), None)
                sel_args = [{"index": 0, "operator": op, "values": prefix if isinstance(prefix, list) else [prefix]}]
                if mask is not None:
                    sel_args.append({"index": 1, "operator": "Equal", "values": [mask]})
                hooks.append({
                    "hook": hook, "args": [{"index": 0, "type": "file"}, {"index": 1, "type": "int"}],
                    "selectors": [{"matchArgs": sel_args, "matchActions": [{"action": "Post"}]}]})
            else:
                # file_open with possible AND conditions (e.g. Prefix + Postfix)
                sel_args = []
                for k, v in cond:
                    if k in ("Prefix", "Postfix"):
                        sel_args.append({"index": 0, "operator": k, "values": v})
                hooks.append({"hook": hook, "args": [{"index": 0, "type": "file"}],
                              "selectors": [{"matchArgs": sel_args,
                                             "matchActions": [{"action": "Post"}]}]})
        spec["lsmhooks"] = hooks
    if "kprobe" in body:
        kps = []
        for call, arg_name, arg_val in body["kprobe"]:
            p: dict = {"call": call, "syscall": True}
            sel: dict = {"matchActions": [{"action": "Post"}]}
            if arg_name == "type":
                p["args"] = [{"index": 2, "type": "string"}]
                sel = {"matchArgs": [{"index": 2, "operator": "Equal", "values": [arg_val]}],
                       "matchActions": [{"action": "Post"}]}
            p["selectors"] = [sel]
            kps.append(p)
        spec["kprobes"] = kps
    return {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
            "metadata": {"name": name}, "spec": spec}


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    out = root / "testbed" / "policies" / "synth"
    out.mkdir(parents=True, exist_ok=True)
    summary = {"schema": "ttb-synthesis/1.0",
               "gap_techniques": sorted(GUARDS), "techniques": {}}
    total = valid = write_specific = kprobe_only = 0
    for tid, items in sorted(GUARDS.items()):
        recs = []
        for suffix, body in items:
            name = f"dtb-guard-{tid.lower()}-{suffix}"
            pol = build_policy(name, body)
            errs = schema_ok(pol)
            total += 1
            if not errs:
                valid += 1
                fp = out / (name + ".yaml")
                fp.write_text(json.dumps(pol, indent=2))
            is_write = "lsm" in body and any(h == "file_permission" for h, _ in body["lsm"])
            is_kp = "kprobe" in body
            write_specific += int(is_write)
            kprobe_only += int(is_kp and not is_write)
            recs.append({"policy": name, "schema_ok": not errs, "errors": errs,
                         "write_specific_lsm": is_write, "kprobe": is_kp,
                         "kind": "lsm" if "lsm" in body else "kprobe"})
        summary["techniques"][tid] = recs
        covered = any(r["schema_ok"] for r in recs)
        summary["techniques"][tid].append({"covered": covered})
    summary["totals"] = {"gap_techniques": len(GUARDS), "policies": total,
                         "valid": valid, "write_specific_lsm": write_specific,
                         "kprobe_only": kprobe_only,
                         "covered_techniques": sum(1 for t in summary["techniques"].values()
                                                   if t[-1]["covered"])}
    (root / "experiments" / "results" / "synthesis.json").write_text(json.dumps(summary, indent=1))
    print(summary["totals"])


if __name__ == "__main__":
    main()
