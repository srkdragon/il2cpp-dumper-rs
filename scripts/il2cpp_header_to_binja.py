import argparse
import re
from pathlib import Path


INCLUDE_RE = re.compile(r"^\s*#include[^\n]*\n", re.M)
DECLSPEC_ALIGN_RE = re.compile(r"__declspec\(align\((\d+)\)\)\s*")
STRUCT_START_RE = re.compile(
    r"^(?P<kind>struct|union)\s+(?P<name>[A-Za-z_]\w*)(?:\s*:\s*(?P<base>[A-Za-z_]\w*))?\s*\{$"
)
FORWARD_DECL_RE = re.compile(r"^(?:struct|union)\s+([A-Za-z_]\w*)\s*;$")
FIELD_RE = re.compile(r"^(?P<indent>\s*)(?:struct\s+)?(?P<type>[A-Za-z_]\w*)(?P<ws>\s+)(?P<rest>.*)$")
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
        stripped = line.strip()
        start = STRUCT_START_RE.match(line)

        if start and index + 1 < len(lines) and lines[index + 1].strip() == "};":
            converted_lines.append(
                f"{start.group('kind')} {start.group('name')} {{"
            )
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


def convert_header_for_binja_file(input_path: Path, output_path: Path) -> None:
    converted = convert_header_for_binja_text(
        input_path.read_text(encoding="utf-8", errors="replace")
    )
    output_path.write_text(converted, encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert il2cpp.h into a Binary Ninja friendly header")
    parser.add_argument("input", nargs="?", default="il2cpp.h")
    parser.add_argument("output", nargs="?", default="il2cpp_binja.h")
    args = parser.parse_args()

    convert_header_for_binja_file(Path(args.input), Path(args.output))


if __name__ == "__main__":
    main()
