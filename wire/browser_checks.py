"""Compare what a browser reports about itself with what the wire showed for the same connection.

The collector (collector/collector.ts) runs in the page and posts a report: navigator.platform, the WebGL renderer, the
WebGPU adapter, whether a WebAssembly module ran. Pure functions only, so every rule has a unit test. `contradictions()`
returns the reasons the report, the User-Agent header and the SYN do not describe one machine.
"""
from __future__ import annotations

import re

SOFTWARE_GPU = re.compile(r"swiftshader|llvmpipe|softpipe|software rasterizer|microsoft basic render", re.I)


def platform_family(platform: str) -> str:
    """The OS family a navigator.platform string (or userAgentData.platform) names. iPhone and iPad run the macOS option order."""
    p = (platform or "").lower()
    if p.startswith("win"):
        return "windows"
    if p.startswith(("mac", "iphone", "ipad", "ios")):
        return "macos"
    if p.startswith(("linux", "android", "x11", "cros", "chrome os")):
        return "linux"
    return "unknown"


def report_platform(report: dict) -> str:
    """userAgentData.platform is what recent Chromium reports; navigator.platform is the fallback."""
    for key in ("uaDataPlatform", "platform"):
        fam = platform_family(str(report.get(key) or ""))
        if fam != "unknown":
            return fam
    return "unknown"


def renderer_is_software(report: dict) -> bool:
    gl = (report.get("webgl") or {}).get("renderer") or ""
    return bool(SOFTWARE_GPU.search(str(gl)))


def contradictions(report: dict, ua_family: str, wire_family: str) -> list[str]:
    """Reasons the page's own report disagrees with the header or the wire. An empty list means they agree or are unknown."""
    found: list[str] = []
    plat = report_platform(report)
    if plat != "unknown" and ua_family != "unknown" and plat != ua_family:
        found.append(f"platform_{plat}_ua_{ua_family}")
    if plat != "unknown" and wire_family != "unknown" and plat != wire_family:
        found.append(f"platform_{plat}_wire_{wire_family}")
    if renderer_is_software(report) and "linux" != plat:
        found.append("software_gpu_on_desktop")
    adapter = (report.get("webgpu") or {})
    if adapter.get("fallback") is True:
        found.append("webgpu_software_adapter")
    if (report.get("wasm") or {}).get("ok") is not True:
        found.append("wasm_did_not_run")
    return found
