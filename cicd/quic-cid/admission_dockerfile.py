"""Derive CI build recipes from the pinned product Dockerfile."""

import argparse
from pathlib import Path
import re

PRODUCT_MAKE = 'make VERSION="$VERSION"'
RECEIPTS = "/usr/share/loxilb/quic-cid-compiler"
BUILD_RECEIPTS = "/var/tmp/quic-cid-compiler"
WRAPPER = "/usr/local/bin/quic-cid-clang"
RECEIPT_FLAVOR = "QUIC_CID_RECEIPT_FLAVOR"
PRODUCT_OPS = {"ARG", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "LABEL", "RUN"}


def instructions(source):
    """Parse the pinned recipe's instructions, joining Docker continuations."""
    pending = []
    for number, line in enumerate(source.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            pending.append(line[:-1].rstrip())
            continue
        pending.append(line)
        words = " ".join(pending).split(maxsplit=1)
        pending.clear()
        opcode = words[0].upper()
        if opcode not in PRODUCT_OPS or len(words) != 2:
            raise ValueError(f"Dockerfile line {number}: invalid instruction {words[0]}")
        yield opcode, words[1].strip()
    if pending:
        raise ValueError("Dockerfile ends inside an instruction continuation")


def check_build_stage(recipe, quic_cid):
    parsed = list(instructions(recipe))
    stages = [index for index, (op, _) in enumerate(parsed) if op == "FROM"]
    if len(stages) != 2 or parsed[stages[0]][1].lower().split()[-2:] != ["as", "build"]:
        raise ValueError("expected the pinned build stage and final product stage")
    compiles = [(index, arg) for index, (op, arg) in enumerate(parsed) if op == "RUN" and PRODUCT_MAKE in arg]
    if len(compiles) != 1 or not stages[0] < compiles[0][0] < stages[1]:
        raise ValueError("expected product compilation in the build stage")
    env = [(index, arg) for index, (op, arg) in enumerate(parsed) if op == "ENV"]
    flavor = [(index, arg) for index, arg in env if arg.startswith(f"{RECEIPT_FLAVOR}=")]
    if (len(flavor) != 1 or flavor[0][1] != f"{RECEIPT_FLAVOR}={quic_cid}"
            or not stages[0] < flavor[0][0] < compiles[0][0]):
        raise ValueError("missing compiler receipt flavor in the build stage")
    flag = [(index, arg) for index, arg in env if arg.startswith("QUIC_CID=")]
    if quic_cid == 1 and flag:
        raise ValueError("the default recipe must leave QUIC_CID unset")
    if quic_cid == 0 and (len(flag) != 1 or flag[0][1] != "QUIC_CID=0"
                         or not stages[0] < flag[0][0] < compiles[0][0]):
        raise ValueError("compile-off must set QUIC_CID=0 before the product compilation")
    calls = re.findall(r'\bmake VERSION="\$VERSION"(?: CLANG=[^ ;]+)?', compiles[0][1])
    if calls != [f"{PRODUCT_MAKE} CLANG={WRAPPER}"] * 2:
        raise ValueError("both product Make invocations must pass CLANG on the command line")
    if not any(op == "COPY" and arg == f"--from=build {BUILD_RECEIPTS}/ {RECEIPTS}/"
               for op, arg in parsed[stages[1]:]):
        raise ValueError("final product stage does not export the compiler evidence")


def generate(product, quic_cid):
    if quic_cid not in (0, 1):
        raise ValueError("QUIC_CID must be 0 or 1")

    def replace_once(old, new):
        nonlocal product
        if product.count(old) != 1:
            raise ValueError(f"product Dockerfile changed, review the admission recipe: {old}")
        product = product.replace(old, new)

    # This RUN starts at an instruction boundary. The Install loxilb
    # comment later in the recipe is within the continued RUN.
    anchor = "RUN mkdir -p /opt/loxilb && "
    compile_off = "ENV QUIC_CID=0\n" if quic_cid == 0 else ""
    replace_once(anchor, f"COPY --chmod=0755 --from=quic_cid_harness capture-compiler.sh {WRAPPER}\n"
                         f"{compile_off}ENV {RECEIPT_FLAVOR}={quic_cid}\n"
                         f"ENV QUIC_CID_EVIDENCE={BUILD_RECEIPTS}\n\n{anchor}")
    resolve = f'QUIC_CID_REAL_CLANG="$({WRAPPER} --resolve-product-clang)" && export QUIC_CID_REAL_CLANG'
    replace_once("go get . && make clean && if ", f"go get . && make clean && {resolve} && if ")
    wrapped_make = f"{PRODUCT_MAKE} CLANG={WRAPPER}"
    replace_once(f"DOCKER_BUILDX_ARM64=true {PRODUCT_MAKE};", f"DOCKER_BUILDX_ARM64=true {wrapped_make};")
    replace_once(f"else {PRODUCT_MAKE} ;fi && ", f"else {wrapped_make} ;fi && ")
    artifact = "COPY --from=build /opt/loxilb /opt/loxilb\n"
    replace_once(artifact, f"{artifact}COPY --from=build {BUILD_RECEIPTS}/ {RECEIPTS}/\n")
    if quic_cid == 0:
        compile_end = f"else {wrapped_make} ;fi && "
        replace_once(compile_end, compile_end +
                     "go test -c -o /opt/loxilb/loxinet-quic.test ./pkg/loxinet && "
                     "make -C loxilb-ebpf/common quic-cid-test && "
                     "cp loxilb-ebpf/common/test_llb_quic_cid /opt/loxilb/test_llb_quic_cid && ")
        replace_once("libllvm14 ca-certificates &&", "libllvm14 ca-certificates strace &&")
    check_build_stage(product, quic_cid)
    return product


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("product", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("quic_cid", type=int, choices=(0, 1))
    args = parser.parse_args()
    args.output.write_text(generate(args.product.read_text(), args.quic_cid))
