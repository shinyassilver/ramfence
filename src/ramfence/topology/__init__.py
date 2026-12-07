"""Unified hardware topology auto-detection (AMD Zen DF2-DF4, Intel MCHBAR, SMBIOS, Lockdown)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ramfence.topology.amd_df import AmdTopology, read_live_amd_topology
from ramfence.topology.intel_imc import IntelImcTopology, read_live_intel_topology
from ramfence.topology.smbios import DimmSlot, detect_lockdown_mode, read_live_dimm_slots


def read_cpu_info(cpuinfo_path: Path = Path("/proc/cpuinfo")) -> dict[str, Any]:
    """Parse CPU vendor, family, model, and model name from /proc/cpuinfo."""
    info: dict[str, Any] = {"vendor": "", "family": 0, "model": 0, "model_name": ""}
    try:
        for line in cpuinfo_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in line:
                if info["vendor"] and info["model_name"]:
                    break
                continue
            k, _, v = line.partition(":")
            kl, vs = k.strip().lower(), v.strip()
            if kl == "vendor_id":
                info["vendor"] = vs
            elif kl == "cpu family" and vs.isdigit():
                info["family"] = int(vs)
            elif kl == "model" and vs.isdigit():
                info["model"] = int(vs)
            elif kl == "model name":
                info["model_name"] = vs
    except OSError:
        pass
    return info


def infer_amd_df_rev(family: int, model: int) -> str:
    """Map AMD x86 CPU family/model to Data Fabric revision (DF2 / DF3 / DF4)."""
    if family == 0x17:
        return "DF2"  # Zen 1 / Zen+ / Zen 2
    if family == 0x19:
        # Vermeer (0x21), Cezanne (0x50), Milan (0x01), Chagall (0x08) = DF3
        # Genoa (0x11), Raphael (0x61), Phoenix (0x74) = DF4
        if model in (0x01, 0x08, 0x21, 0x30, 0x50):
            return "DF3"
        return "DF4"
    if family >= 0x1A:
        return "DF4"  # Zen 5
    return "DF3"


def load_topology_json(path: Path) -> AmdTopology | IntelImcTopology:
    data = json.loads(path.read_text(encoding="utf-8"))
    backend = data.get("backend", "amd_df")
    if backend == "intel_imc":
        return IntelImcTopology.from_dict(data)
    return AmdTopology.from_dict(data)


def detect_live_topology(*, force_unsafe_smn: bool = False) -> dict[str, Any]:
    """Inspect CPU, Lockdown, SMBIOS DIMM slots, and live IMC registers (graceful fallback)."""
    cpu = read_cpu_info()
    lockdown = detect_lockdown_mode()
    slots: list[DimmSlot] = read_live_dimm_slots()
    topo: AmdTopology | IntelImcTopology | None = None
    imc_error: str | None = None

    vendor = cpu["vendor"]
    try:
        if vendor == "AuthenticAMD":
            df_rev = infer_amd_df_rev(cpu["family"], cpu["model"])
            topo = read_live_amd_topology(
                df_rev=df_rev, cpu_model=cpu["model_name"], force_unsafe_smn=force_unsafe_smn,
            )
        elif vendor == "GenuineIntel":
            topo = read_live_intel_topology(cpu_model=cpu["model_name"])
        else:
            imc_error = f"no hardware IMC register backend for CPU vendor {vendor!r} (row masking & empirical XOR still work)"
    except Exception as exc:
        imc_error = str(exc)

    return {
        "cpu": cpu,
        "lockdown_mode": lockdown,
        "dimm_slots": [s.to_dict() for s in slots],
        "populated_dimms": sum(1 for s in slots if s.populated),
        "imc_available": topo is not None,
        "imc_error": imc_error,
        "topology": topo,
    }
