import json
import re
from pathlib import Path

from binaryninja import (
    BackgroundTaskThread,
    BinaryView,
    OpenFileNameField,
    PluginCommand,
    Symbol,
    SymbolType,
    get_form_input,
    log_error,
    log_info,
    log_warn,
)

FAST_MODE = "fast"
EXISTING_TYPES_MODE = "existing_types"
FULL_TYPES_MODE = "full_types"


INCLUDE_RE = re.compile(r"^\s*#include[^\n]*\n", re.M)
DECLSPEC_ALIGN_RE = re.compile(r"__declspec\(align\((\d+)\)\)\s*")
STRUCT_START_RE = re.compile(
    r"^(?P<kind>struct|union)\s+(?P<name>[A-Za-z_]\w*)(?:\s*:\s*(?P<base>[A-Za-z_]\w*))?\s*\{$"
)
FORWARD_DECL_RE = re.compile(r"^(?:struct|union)\s+([A-Za-z_]\w*)\s*;$")
FIELD_RE = re.compile(
    r"^(?P<indent>\s*)(?:struct\s+)?(?P<type>[A-Za-z_]\w*)(?P<ws>\s+)(?P<rest>.*)$"
)
TYPEDEF_ALIAS_RE = re.compile(r"^typedef\b.*?\b(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*;\s*$")
FUNCTION_POINTER_TYPEDEF_RE = re.compile(
    r"^typedef\b.*\(\s*\*\s*(?P<name>[A-Za-z_]\w*)\s*\)\s*\([^;]*\)\s*;\s*$"
)

BUILTIN_TYPES = {
    "void",
    "bool",
    "char",
    "signed",
    "unsigned",
    "float",
    "double",
    "int8_t",
    "uint8_t",
    "int16_t",
    "uint16_t",
    "int32_t",
    "uint32_t",
    "int64_t",
    "uint64_t",
    "intptr_t",
    "uintptr_t",
    "size_t",
    "const",
    "volatile",
    "union",
    "struct",
    "Il2CppMethodPointer",
    "il2cpp_array_size_t",
    "il2cpp_array_lower_bound_t",
}


def get_addr(bv: BinaryView, addr: int) -> int:
    return bv.start + addr


def convert_header_for_binja_text(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = INCLUDE_RE.sub("", text)
    text = DECLSPEC_ALIGN_RE.sub("", text)

    lines = text.split("\n")
    declared_types = set()
    empty_types = set()
    typedef_aliases = set()

    for index, line in enumerate(lines):
        stripped = line.strip()

        typedef_match = FUNCTION_POINTER_TYPEDEF_RE.match(stripped)
        if typedef_match:
            typedef_aliases.add(typedef_match.group("name"))
            continue

        typedef_match = TYPEDEF_ALIAS_RE.match(stripped)
        if typedef_match:
            typedef_aliases.add(typedef_match.group("name"))
            continue

        start = STRUCT_START_RE.match(line)
        if start:
            declared_types.add(start.group("name"))
            if index + 1 < len(lines) and lines[index + 1].strip() == "};":
                empty_types.add(start.group("name"))
            continue

        forward = FORWARD_DECL_RE.match(stripped)
        if forward:
            declared_types.add(forward.group(1))

    converted_lines = []
    index = 0
    while index < len(lines):
        line = lines[index]
        start = STRUCT_START_RE.match(line)

        if start and index + 1 < len(lines) and lines[index + 1].strip() == "};":
            converted_lines.append(f"{start.group('kind')} {start.group('name')} {{")
            if start.group("base"):
                converted_lines.append(f"\t{start.group('base')} super;")
            else:
                converted_lines.append("\tuint8_t __bn_dummy;")
            converted_lines.append("};")
            index += 2
            continue

        if start and start.group("base"):
            converted_lines.append(f"{start.group('kind')} {start.group('name')} {{")
            converted_lines.append(f"\t{start.group('base')} super;")
            index += 1
            continue

        forward = FORWARD_DECL_RE.match(stripped)
        if forward:
            name = forward.group(1)
            if name == "typedef" or name in typedef_aliases:
                index += 1
                continue

        field = FIELD_RE.match(line)
        if field:
            type_name = field.group("type")
            rest = field.group("rest").lstrip()
            if type_name in empty_types and not rest.startswith("*"):
                line = f"{field.group('indent')}void *{rest}"

        converted_lines.append(line)
        index += 1

    missing_forward_decls = []
    missing_seen = set()
    for line in converted_lines:
        if line.lstrip().startswith("typedef "):
            continue
        field = FIELD_RE.match(line)
        if not field:
            continue
        type_name = field.group("type")
        if (
            type_name in BUILTIN_TYPES
            or type_name in declared_types
            or type_name in empty_types
            or type_name in typedef_aliases
        ):
            continue
        if type_name in missing_seen:
            continue
        missing_seen.add(type_name)
        missing_forward_decls.append(f"struct {type_name};")

    output_lines = []
    if missing_forward_decls:
        output_lines.extend(missing_forward_decls)
        output_lines.append("")
    output_lines.extend(converted_lines)

    return "\n".join(output_lines).rstrip() + "\n"


def ensure_binja_header(header_path: Path) -> Path:
    if header_path.name.endswith("_binja.h"):
        return header_path

    output_path = header_path.with_name(f"{header_path.stem}_binja.h")
    if not output_path.exists() or output_path.stat().st_mtime < header_path.stat().st_mtime:
        converted = convert_header_for_binja_text(
            header_path.read_text(encoding="utf-8", errors="replace")
        )
        output_path.write_text(converted, encoding="utf-8", newline="\n")
        log_info(f"Generated Binary Ninja header: {output_path}")
    return output_path


class Il2CppProcessTask(BackgroundTaskThread):
    def __init__(
        self,
        bv: BinaryView,
        script_path: str,
        header_path: str | None,
        method_mode: str = FAST_MODE,
    ):
        super().__init__("Il2Cpp start", True)
        self.bv = bv
        self.script_path = script_path
        self.header_path = header_path
        self.method_mode = method_mode
        self.has_types = False

    def apply_method_symbol(self, addr: int, name: str):
        func = self.bv.get_function_at(addr)
        if func is not None:
            if func.name != name:
                func.name = name
            return func

        symbol = self.bv.get_symbol_at(addr)
        if (
            symbol is None
            or symbol.type != SymbolType.FunctionSymbol
            or symbol.raw_name != name
        ):
            self.bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, addr, name))
        return None

    def process_header(self) -> None:
        self.progress = "Il2Cpp types (1/3)"
        header_file = ensure_binja_header(Path(self.header_path))
        result = self.bv.parse_types_from_string(
            header_file.read_text(encoding="utf-8", errors="replace"),
            import_dependencies=False,
        )

        names = list(result.types)
        length = len(names)
        for index, name in enumerate(names, 1):
            if self.cancelled:
                self.progress = "Il2Cpp cancelled, aborting"
                return
            if index % 500 == 0:
                percent = index / max(length, 1) * 100
                self.progress = f"Il2Cpp types: {percent:.2f}%"
            if self.bv.get_type_by_name(name):
                continue
            self.bv.define_user_type(name, result.types[name])

    def process_methods(self, data: dict) -> None:
        self.progress = "Il2Cpp methods (2/3)"
        script_methods = data["ScriptMethod"]
        length = len(script_methods)
        type_failures = []
        create_missing_functions = self.method_mode == FULL_TYPES_MODE
        apply_types = self.has_types and self.method_mode in {
            EXISTING_TYPES_MODE,
            FULL_TYPES_MODE,
        }
        created_functions = 0
        typed_functions = 0
        symbol_only = 0

        log_info(
            "Method import mode={} methods={} create_missing_functions={} apply_types={}".format(
                self.method_mode,
                length,
                create_missing_functions,
                apply_types,
            )
        )
        if self.method_mode == FULL_TYPES_MODE and length > 20000:
            log_warn(
                "Full IL2CPP type import is extremely slow on large binaries. "
                "Use the fast or existing-function type mode unless you really need all signatures."
            )

        self.bv.set_analysis_hold(True)
        try:
            for index, script_method in enumerate(script_methods, 1):
                if self.cancelled:
                    self.progress = "Il2Cpp cancelled, aborting"
                    return
                if index % 1000 == 0:
                    percent = index / max(length, 1) * 100
                    self.progress = (
                        f"Il2Cpp methods ({self.method_mode}): {percent:.2f}%"
                    )

                addr = get_addr(self.bv, script_method["Address"])
                name = script_method["Name"].replace("$", "_").replace(".", "_")
                signature = script_method["Signature"]

                func = self.apply_method_symbol(addr, name)
                if func is None and create_missing_functions:
                    func = self.bv.create_user_function(addr)
                    if func is None:
                        func = self.bv.add_function(addr)
                    if func is not None:
                        created_functions += 1
                        if func.name != name:
                            func.name = name
                elif func is None:
                    symbol_only += 1

                if not apply_types or func is None:
                    continue

                try:
                    func.set_user_type(signature)
                    typed_functions += 1
                except Exception as exc:
                    if len(type_failures) < 20:
                        type_failures.append((addr, signature, str(exc)))
        finally:
            self.bv.set_analysis_hold(False)

        for addr, signature, message in type_failures:
            log_warn(f"Failed to apply type at {hex(addr)}: {message} :: {signature}")
        log_info(
            "Method import summary: symbol_only={} created_functions={} typed_functions={}".format(
                symbol_only,
                created_functions,
                typed_functions,
            )
        )

    def process_strings(self, data: dict) -> None:
        self.progress = "Il2Cpp strings (3/3)"
        script_strings = data["ScriptString"]

        self.bv.set_analysis_hold(True)
        try:
            for index, script_string in enumerate(script_strings, 1):
                if self.cancelled:
                    self.progress = "Il2Cpp cancelled, aborting"
                    return

                addr = get_addr(self.bv, script_string["Address"])
                value = script_string["Value"]
                self.bv.define_user_symbol(
                    Symbol(SymbolType.DataSymbol, addr, f"StringLiteral_{index}")
                )
                self.bv.set_comment_at(addr, value)
        finally:
            self.bv.set_analysis_hold(False)

    def run(self) -> None:
        if self.header_path and Path(self.header_path).exists():
            try:
                self.process_header()
            except Exception as exc:
                log_warn(f"Failed to import header types: {exc}")
        elif self.header_path:
            log_warn("Header file not found")
        else:
            log_info("Fast mode selected: skipping header type import")

        self.has_types = self.bv.get_type_by_name("Il2CppClass") is not None

        data = json.loads(Path(self.script_path).read_bytes().decode("utf-8"))
        if "ScriptMethod" in data:
            self.process_methods(data)
        if "ScriptString" in data:
            self.process_strings(data)


def ask_script_path() -> str | None:
    script_dialog = OpenFileNameField("Select script.json", "json", "script.json")
    if not get_form_input([script_dialog], "script.json from Il2CppDumper"):
        log_error("File not selected, try again!")
        return None
    if not Path(script_dialog.result).exists():
        log_error("script.json not found, try again!")
        return None
    return script_dialog.result


def ask_typed_paths() -> tuple[str | None, str | None]:
    script_dialog = OpenFileNameField("Select script.json", "json", "script.json")
    header_dialog = OpenFileNameField(
        "Select il2cpp.h or il2cpp_binja.h",
        "h",
        "il2cpp_binja.h",
    )
    if not get_form_input([script_dialog, header_dialog], "script.json from Il2CppDumper"):
        log_error("File not selected, try again!")
        return None, None
    if not Path(script_dialog.result).exists():
        log_error("script.json not found, try again!")
        return None, None
    if not Path(header_dialog.result).exists():
        log_error("Header file not found, try again!")
        return None, None
    return script_dialog.result, header_dialog.result


def process_fast(bv: BinaryView) -> None:
    script_path = ask_script_path()
    if script_path is None:
        return
    task = Il2CppProcessTask(bv, script_path, None, FAST_MODE)
    task.start()


def process_existing_types(bv: BinaryView) -> None:
    script_path, header_path = ask_typed_paths()
    if script_path is None or header_path is None:
        return
    task = Il2CppProcessTask(bv, script_path, header_path, EXISTING_TYPES_MODE)
    task.start()


def process_full_types(bv: BinaryView) -> None:
    script_path, header_path = ask_typed_paths()
    if script_path is None or header_path is None:
        return
    task = Il2CppProcessTask(bv, script_path, header_path, FULL_TYPES_MODE)
    task.start()


PluginCommand.register(
    "Il2CppDumper",
    "Fast import: name IL2CPP methods and strings without applying all method signatures",
    process_fast,
)
PluginCommand.register(
    "Il2CppDumper Existing Func Types",
    "Import names and apply method signatures only to functions Binary Ninja already discovered",
    process_existing_types,
)
PluginCommand.register(
    "Il2CppDumper Full Types",
    "Create missing functions and apply all IL2CPP method signatures (very slow on large binaries)",
    process_full_types,
)
