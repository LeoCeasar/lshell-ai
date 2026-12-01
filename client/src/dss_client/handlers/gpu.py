"""Audited argv for read-only NVIDIA telemetry."""

from types import MappingProxyType


GPU_COMMANDS = MappingProxyType({
    "gpu.status": (
        "/usr/bin/nvidia-smi",
        "--query-gpu=index,uuid,name,temperature.gpu,utilization.gpu,memory.used,memory.total",
        "--format=csv,noheader,nounits",
    ),
})
