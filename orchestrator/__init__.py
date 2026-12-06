"""Orchestrator package for Trusted Tool Orchestrator (D1-D9).

Package-level exports are intentionally limited to the platform-independent
control-plane modules: D2 (registry), D3 (input_validator), D4 (policy_engine),
D7 (result_validator), D8 (trust), D9 (case_bridge) and the D1 WorkflowEngine.
These depend only on the standard library, `jsonschema` and the frozen D.0
contracts, so ``import orchestrator`` stays importable on any platform used for
contract/validation testing.

Windows-only submodules are NOT re-exported here (to avoid a hard ctypes/wintypes
import at package load on non-Windows contract-test hosts) and must be imported
explicitly by trusted, Windows-hosted integration code:
  * D5/D6: ``from orchestrator.executor import ToolExecutor, PinnedAdapter``
           ``from orchestrator.execution_control import ExecutionControl``
  * D2->D5 binding: ``from orchestrator.provider_install import ProviderInstallation``
  * D1 core: ``from orchestrator.core import Orchestrator``
(``orchestrator.core`` and ``orchestrator.provider_install`` transitively import
the Windows executor, hence are submodule-only like D5/D6.)
"""
from importlib import import_module as _import_module

# Preserve the public API without importing the whole workflow in a protected
# receipt worker that needs only D8/D9. Validators/dependencies are unchanged.
_MODULE_EXPORTS = {
    "registry": ("ToolRegistry", "RegistryError", "ToolUnknownError", "ToolDisabledError", "DuplicateToolError",
                 "ProviderMismatchError", "ProviderUnavailableError", "TargetUnsupportedError"),
    "input_validator": ("validate_tool_call", "ValidationError"),
    "result_validator": ("validate_tool_result", "normalize_ember_result", "ResultValidationError"),
    "case_bridge": ("CaseBridge", "CaseBridgeError", "StaleRevisionError", "DeniedToolResultCommitError",
                    "ReceiptIntegrityError", "TargetMismatchBridgeError", "ToolMappingError"),
    "policy_engine": ("PolicyEngine", "PolicyConfig", "PolicyError"),
    "trust": ("TrustedSigner", "MockSigner", "KeyProvider", "InMemoryKeyProvider", "DpapiKeyProvider",
              "ApprovalService", "AnalystAuthenticator", "LocalOsAuthenticator", "StaticAuthenticator", "TrustError",
              "AuthenticationError", "ApprovalExpiredError", "ApprovalMismatchError", "KeyCustodyError"),
    "workflow": ("WorkflowEngine",),
}
_EXPORTS = {name: module for module, names in _MODULE_EXPORTS.items() for name in names}


def __getattr__(name):
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(_import_module(f"{__name__}.{_EXPORTS[name]}"), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(__all__))

__all__ = [
    # D2 - Tool Registry
    "ToolRegistry",
    "RegistryError",
    "ToolUnknownError",
    "ToolDisabledError",
    "DuplicateToolError",
    "ProviderMismatchError",
    "ProviderUnavailableError",
    "TargetUnsupportedError",
    # D3 - Input Validator
    "validate_tool_call",
    "ValidationError",
    # D7 - Result Validator
    "validate_tool_result",
    "normalize_ember_result",
    "ResultValidationError",
    # D9 - Case Bridge
    "CaseBridge",
    "CaseBridgeError",
    "StaleRevisionError",
    "DeniedToolResultCommitError",
    "ReceiptIntegrityError",
    "TargetMismatchBridgeError",
    "ToolMappingError",
    # D4 - Policy Engine
    "PolicyEngine",
    "PolicyConfig",
    "PolicyError",
    # D8 - Trust & Approval
    "TrustedSigner",
    "MockSigner",
    "KeyProvider",
    "InMemoryKeyProvider",
    "DpapiKeyProvider",
    "ApprovalService",
    "AnalystAuthenticator",
    "LocalOsAuthenticator",
    "StaticAuthenticator",
    "TrustError",
    "AuthenticationError",
    "ApprovalExpiredError",
    "ApprovalMismatchError",
    "KeyCustodyError",
    # D1 - Workflow routing (core Orchestrator is a Windows-only submodule)
    "WorkflowEngine",
]
