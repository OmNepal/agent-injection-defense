"""ci-agent-guard: a layered trust boundary for AI coding agents running in GitHub CI.

Layers: screen (flag suspicious input) -> harden (present input as data) -> policy + hook
(deterministically restrict tools, reads, and writes) -> egress (block secrets in the output).
"""
__version__ = "1.0.0"
