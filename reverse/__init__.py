"""gravyard reverse — reverse engineering & binary analysis category.

Authorized use only: analyze binaries you built, CTF/lab samples, or
files you are authorized to investigate (SCOPE.md). Everything here is
STATIC analysis — files are parsed, never executed; dynamic detonation
belongs in disposable, network-isolated VMs.

Python is the orchestration layer (spec recommendation): stdlib parsers
for PE/ELF/AXML/DEX + optional heavy engines (capstone for disassembly,
angr for symbolic execution, Ghidra driven headlessly, YARA optional).

Per docs/ROADMAP.md:
- formats:      identify, pe, elf, sections, symbols, imports, compiler
- extraction:   strings, ioc, resources, debuginfo
- disassembly:  disassemble, functions, opcodes, angr, ghidra
- protection:   packer, entropy, anti-debug, anti-vm, unpack
- diffing:      diff, similarity
- android:      apk, manifest, dex, apkres, native, dangerous
- visualization: cfg, binary-graph
- reporting:    report (binary intelligence battery)
"""

from importlib import import_module

DESCRIPTION = "reverse engineering: PE/ELF/APK analysis, disassembly, packer/anti-* triage"

TOOL_MODULES = [
    # formats — binary fundamentals
    "reverse.formats.binary_identifier",
    "reverse.formats.pe_parser",
    "reverse.formats.elf_parser",
    "reverse.formats.section_analyzer",
    "reverse.formats.symbol_extractor",
    "reverse.formats.import_export",
    "reverse.formats.compiler_fingerprint",
    # extraction
    "reverse.extraction.string_extractor",
    "reverse.extraction.ioc_extractor",
    "reverse.extraction.resource_extractor",
    "reverse.extraction.debug_info",
    # disassembly & program analysis (capstone-driven)
    "reverse.disassembly.capstone_wrapper",
    "reverse.disassembly.function_detector",
    "reverse.disassembly.opcode_analyzer",
    "reverse.disassembly.angr_wrapper",
    "reverse.disassembly.ghidra_helper",
    # protection analysis
    "reverse.protection.packer_detector",
    "reverse.protection.entropy_analyzer",
    "reverse.protection.anti_debug_detector",
    "reverse.protection.anti_vm_detector",
    "reverse.protection.ctf_unpacker",
    # diffing
    "reverse.diffing.binary_diff",
    "reverse.diffing.similarity",
    # android
    "reverse.android.apk_analyzer",
    "reverse.android.manifest_analyzer",
    "reverse.android.dex_analyzer",
    "reverse.android.resource_extractor",
    "reverse.android.native_lib_analyzer",
    "reverse.android.dangerous_api",
    # visualization
    "reverse.visualization.cfg_generator",
    "reverse.visualization.binary_graph",
    # reporting
    "reverse.reporting.reverse_report",
]


def register(subparsers) -> None:
    for module_path in TOOL_MODULES:
        import_module(module_path).register(subparsers)
