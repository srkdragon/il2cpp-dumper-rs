# -*- coding: utf-8 -*-
import json
import re

import idaapi
import ida_funcs
import ida_typeinf
import idc


processFields = [
    "ScriptMethod",
    "ScriptString",
    "ScriptMetadata",
    "ScriptMetadataMethod",
    "Addresses",
]

imageBase = idaapi.get_imagebase()

INCLUDE_RE = re.compile(r"^\s*#include[^\n]*\n", re.M)
DECLSPEC_ALIGN_RE = re.compile(r"__declspec\(align\((\d+)\)\)\s*")
SIGNATURE_RE = re.compile(r"^(?P<prefix>.*?\()(?P<params>.*)(?P<suffix>\)\s*;?)$", re.S)
NAMED_PARAM_RE = re.compile(r"^(.*\S)\s+([A-Za-z_]\w*)$")
FUNCTION_DECL_RE = re.compile(
    r"^(?P<ret>.+?)\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>.*)\)\s*;?$",
    re.S,
)

BUILTIN_RETURN_TYPES = {
    "void",
    "bool",
    "char",
    "signed char",
    "unsigned char",
    "short",
    "unsigned short",
    "int",
    "unsigned int",
    "long",
    "unsigned long",
    "long long",
    "unsigned long long",
    "float",
    "double",
    "long double",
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
    "il2cpp_array_size_t",
    "il2cpp_array_lower_bound_t",
}


def get_addr(addr):
    return imageBase + addr


def set_name(addr, name):
    ret = idc.set_name(addr, name, idc.SN_NOWARN | idc.SN_NOCHECK)
    if ret == 0:
        new_name = name + "_" + str(addr)
        idc.set_name(addr, new_name, idc.SN_NOWARN | idc.SN_NOCHECK)


def make_function(start, end):
    if start == idc.BADADDR or end == idc.BADADDR or end <= start:
        return
    next_func = ida_funcs.get_next_func(start)
    if next_func and next_func.start_ea < end:
        end = next_func.start_ea
    existing = ida_funcs.get_func(start)
    if existing and existing.start_ea == start:
        ida_funcs.del_func(start)
    ida_funcs.add_func(start, end)


def load_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def normalize_header_text(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = INCLUDE_RE.sub("", text)
    text = DECLSPEC_ALIGN_RE.sub("", text)
    return text


def split_decl_blocks(text):
    blocks = []
    start = 0
    depth = 0

    for index, char in enumerate(text):
        if char == "{":
            depth += 1
        elif char == "}":
            if depth > 0:
                depth -= 1
        elif char == ";" and depth == 0:
            block = text[start:index + 1].strip()
            if block:
                blocks.append(block)
            start = index + 1

    tail = text[start:].strip()
    if tail:
        blocks.append(tail)
    return blocks


def import_header_types(header_text, max_passes=3):
    pending = split_decl_blocks(normalize_header_text(header_text))
    total_blocks = len(pending)
    total_imported = 0

    for pass_index in range(1, max_passes + 1):
        if not pending:
            break

        next_pending = []
        imported_this_pass = 0

        for index, block in enumerate(pending, 1):
            errors = ida_typeinf.parse_decls(None, block + "\n", None, 0)
            if errors == 0:
                imported_this_pass += 1
                continue
            next_pending.append(block)

            if index % 5000 == 0:
                print(
                    "header import progress: pass",
                    pass_index,
                    index,
                    "/",
                    len(pending),
                )

        total_imported += imported_this_pass
        print(
            "header import pass",
            pass_index,
            "imported",
            imported_this_pass,
            "remaining",
            len(next_pending),
        )

        pending = next_pending
        if imported_this_pass == 0:
            break

    print(
        "header import summary:",
        total_imported,
        "/",
        total_blocks,
        "blocks imported,",
        len(pending),
        "failed",
    )
    for sample in pending[:20]:
        print("header import failed block:", sample.splitlines()[0][:180])


def normalize_function_signature(signature):
    signature = signature.strip()
    if not signature.endswith(";"):
        signature += ";"

    match = SIGNATURE_RE.match(signature)
    if not match:
        return signature

    params_text = match.group("params").strip()
    if not params_text:
        return signature

    params = [param.strip() for param in params_text.split(",")]
    normalized = []

    for index, param in enumerate(params):
        if not param or param == "void" or param == "...":
            normalized.append(param)
            continue
        if NAMED_PARAM_RE.match(param):
            normalized.append(param)
            continue
        normalized.append("{} arg{}".format(param, index))

    return "{}{}{}".format(match.group("prefix"), ", ".join(normalized), match.group("suffix"))


def rewrite_struct_return_signature(signature):
    match = FUNCTION_DECL_RE.match(signature.strip())
    if not match:
        return None

    return_type = match.group("ret").strip()
    if (
        not return_type
        or return_type in BUILTIN_RETURN_TYPES
        or "*" in return_type
        or "&" in return_type
        or "[" in return_type
        or return_type.startswith("void ")
    ):
        return None

    params = match.group("params").strip()
    new_params = ["{}* __return".format(return_type)]
    if params and params != "void":
        new_params.append(params)

    return "void {} ({});".format(match.group("name"), ", ".join(new_params))


def parse_function_tinfo(signature):
    normalized = normalize_function_signature(signature)
    tif = ida_typeinf.tinfo_t()
    ok = ida_typeinf.parse_decl(tif, None, normalized, 0)
    if ok:
        return tif, normalized

    rewritten = rewrite_struct_return_signature(normalized)
    if rewritten and rewritten != normalized:
        tif = ida_typeinf.tinfo_t()
        ok = ida_typeinf.parse_decl(tif, None, rewritten, 0)
        if ok:
            return tif, rewritten

    return None, normalized


def parse_data_tinfo(signature):
    decl = signature.strip().rstrip(";").strip()
    tif = ida_typeinf.tinfo_t()
    ok = ida_typeinf.parse_decl(tif, None, "{} __value;".format(decl), 0)
    if not ok:
        return None
    return tif


def apply_function_type(addr, signature):
    tif, normalized = parse_function_tinfo(signature)
    if tif is None:
        print("parse_decl failed:", hex(addr), normalized)
        return False
    if not ida_typeinf.apply_tinfo(addr, tif, ida_typeinf.TINFO_DEFINITE):
        print("apply_type failed:", hex(addr), normalized)
        return False
    return True


def apply_data_type(addr, signature):
    tif = parse_data_tinfo(signature)
    if tif is None:
        print("parse_decl failed:", hex(addr), signature)
        return False
    if not ida_typeinf.apply_tinfo(addr, tif, ida_typeinf.TINFO_DEFINITE):
        print("apply_type failed:", hex(addr), signature)
        return False
    return True


path = idaapi.ask_file(False, "*.json", "script.json from Il2cppdumper")
hpath = idaapi.ask_file(False, "*.h", "il2cpp.h from Il2cppdumper")

header_text = load_text(hpath)
import_header_types(header_text)

with open(path, "rb") as f:
    data = json.loads(f.read().decode("utf-8"))

if "Addresses" in data and "Addresses" in processFields:
    addresses = data["Addresses"]
    for index in range(len(addresses) - 1):
        start = get_addr(addresses[index])
        end = get_addr(addresses[index + 1])
        make_function(start, end)

if "ScriptMethod" in data and "ScriptMethod" in processFields:
    scriptMethods = data["ScriptMethod"]
    for index, scriptMethod in enumerate(scriptMethods, 1):
        addr = get_addr(scriptMethod["Address"])
        set_name(addr, scriptMethod["Name"])
        apply_function_type(addr, scriptMethod["Signature"])
        if index % 5000 == 0:
            print("method apply progress:", index, "/", len(scriptMethods))

if "ScriptString" in data and "ScriptString" in processFields:
    index = 1
    scriptStrings = data["ScriptString"]
    for scriptString in scriptStrings:
        addr = get_addr(scriptString["Address"])
        value = scriptString["Value"]
        name = "StringLiteral_" + str(index)
        idc.set_name(addr, name, idc.SN_NOWARN)
        idc.set_cmt(addr, value, 1)
        index += 1

if "ScriptMetadata" in data and "ScriptMetadata" in processFields:
    scriptMetadatas = data["ScriptMetadata"]
    for scriptMetadata in scriptMetadatas:
        addr = get_addr(scriptMetadata["Address"])
        name = scriptMetadata["Name"]
        set_name(addr, name)
        idc.set_cmt(addr, name, 1)
        if scriptMetadata["Signature"] is not None:
            apply_data_type(addr, scriptMetadata["Signature"])

if "ScriptMetadataMethod" in data and "ScriptMetadataMethod" in processFields:
    scriptMetadataMethods = data["ScriptMetadataMethod"]
    for scriptMetadataMethod in scriptMetadataMethods:
        addr = get_addr(scriptMetadataMethod["Address"])
        name = scriptMetadataMethod["Name"]
        methodAddr = get_addr(scriptMetadataMethod["MethodAddress"])
        set_name(addr, name)
        idc.set_cmt(addr, name, 1)
        idc.set_cmt(addr, "{:X}".format(methodAddr), 0)

print("Script finished!")
