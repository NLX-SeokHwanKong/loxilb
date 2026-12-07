"""Dry-run the CI recipe through the exact pinned recursive Makefiles.

QUIC_CID_EBPF_REPO can identify an existing local object store if the submodule
is uninitialized. The tests never fetch sources or start Docker. Extraction
requires tarfile.extractall(filter="data"), provided by Python 3.12+ and
some security-backported versions.
"""
import io
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from admission_dockerfile import PRODUCT_MAKE, RECEIPT_FLAVOR, WRAPPER, check_build_stage, generate, instructions
from test_review_fixes import HARNESS, ROOT
from test_verdict import synthetic_admission
from verdict import OBJECTS, EvidenceError, admission, compiler_evidence, sha


def git(*args, cwd=ROOT):
    return subprocess.check_output(["git", *args], cwd=cwd)


def write_tool(path, script):
    path.write_text(script)
    path.chmod(0o755)


def recipe_make(recipe):
    build, = [args for op, args in instructions(recipe) if op == "RUN" and PRODUCT_MAKE in args]
    return build.split("go get . && make clean && ", 1)[1].split(";fi && ", 1)[0] + ";fi"


def recipe_env(recipe):
    return dict(args.split("=", 1) for op, args in instructions(recipe)
                if op == "ENV" and args.startswith(("CLANG=", "QUIC_CID=", "QUIC_CID_EVIDENCE=", f"{RECEIPT_FLAVOR}=")))


def previous_recipe(fixed):
    prefix = f'QUIC_CID_REAL_CLANG="$({WRAPPER} --resolve-product-clang)" && export QUIC_CID_REAL_CLANG && '
    return (fixed.replace(prefix, "").replace(f" CLANG={WRAPPER}", "")
            .replace(f"ENV {RECEIPT_FLAVOR}=", f"ENV CLANG={WRAPPER}\nENV {RECEIPT_FLAVOR}=", 1))


class CompilerPropagation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not hasattr(tarfile, "data_filter"):
            raise RuntimeError('Python tarfile.extractall(filter="data") support is required')
        cls.product = git("show", "HEAD:Dockerfile").decode()
        cls.product_make = git("show", "HEAD:Makefile")
        cls.pin = git("rev-parse", "HEAD:loxilb-ebpf").decode().strip()
        repo = Path(os.getenv("QUIC_CID_EBPF_REPO", ROOT / "loxilb-ebpf"))
        cls.ebpf = git("archive", cls.pin, cwd=repo)
        cls.make = shutil.which("make")
        if not cls.make:
            raise RuntimeError("GNU Make is required for the propagation regression")

    def fixture(self, base, preferred):
        root = base / "product"
        tools = base / "tools"
        root.mkdir()
        tools.mkdir()
        (root / "Makefile").write_bytes(self.product_make)
        ebpf = root / "loxilb-ebpf"
        ebpf.mkdir()
        with tarfile.open(fileobj=io.BytesIO(self.ebpf)) as tree:
            tree.extractall(ebpf, filter="data")
        # A scratch placeholder skips unrelated libbpf recipes in the dry run.
        lib = ebpf / "libbpf/src/libbpf.a"
        lib.parent.mkdir(parents=True, exist_ok=True)
        lib.touch()

        # Model the pinned -f /usr/bin/clang-14 test only. Keep both driver
        # names on PATH to distinguish the pinned predicate from a PATH check.
        marker = tools / "clang-14-present"
        if preferred:
            marker.touch()
        write_tool(tools / "fixture-sh", f"""#!/bin/sh
if [ "$1" = -c ] && [ "$2" = 'if [ -f /usr/bin/clang-14 ];then echo clang-14; else echo clang; fi;' ]; then
    if [ -f {shlex.quote(str(marker))} ]; then echo clang-14; else echo clang; fi
else
    exec /bin/sh "$@"
fi
""")
        write_tool(tools / "make", """#!/bin/sh
case ${1:-} in
    VERSION=*)
        printf '%s\n' "${QUIC_CID_REAL_CLANG:-}" > "$QLB_MAKE_COMPILER"
        exec "$QLB_REAL_MAKE" -n "SHELL=$QLB_FIXTURE_SHELL" "$@"
        ;;
    *) exec "$QLB_REAL_MAKE" "SHELL=$QLB_FIXTURE_SHELL" "$@" ;;
esac
""")
        write_tool(tools / "docker", "#!/bin/sh\nexit 0\n")
        for driver in ("clang", "clang-14"):
            write_tool(tools / driver, f"""#!/bin/sh
if [ "$1" = --version ]; then echo "SIMULATED {driver} version"; exit 0; fi
while [ "$#" -gt 1 ]; do
    if [ "$1" = -o ]; then printf 'SIMULATED {driver} object\n' > "$2"; exit; fi
    shift
done
""")
        wrapper = tools / "quic-cid-clang"
        shutil.copy2(HARNESS / "capture-compiler.sh", wrapper)
        wrapper.chmod(0o755)
        env = {key: value for key, value in os.environ.items()
               if key not in ("MAKEFLAGS", "MAKEOVERRIDES", "MFLAGS", "GNUMAKEFLAGS", "CLANG", "QUIC_CID")}
        env.update(PATH=f"{tools}:{os.environ['PATH']}", QLB_REAL_MAKE=self.make,
                   QLB_FIXTURE_SHELL=str(tools / "fixture-sh"), QLB_MAKE_COMPILER=str(base / "compiler"),
                   arch="amd64", USE_DOCKER_BUILDX_ARM64="false", VERSION="")
        return root, tools, env

    def dry_run(self, root, tools, env, recipe, arch="amd64"):
        setting = {key: value.replace(WRAPPER, str(tools / "quic-cid-clang"))
                   for key, value in recipe_env(recipe).items()}
        if "QUIC_CID_EVIDENCE" in setting:
            setting["QUIC_CID_EVIDENCE"] = str(root.parent / "receipts")
        env = {**env, **setting, "arch": arch, "USE_DOCKER_BUILDX_ARM64": "true"}
        command = recipe_make(recipe).replace(WRAPPER, str(tools / "quic-cid-clang"))
        result = subprocess.run(["bash", "-ec", command], cwd=root, env=env, text=True, capture_output=True, check=True)
        self.assertRegex(result.stdout, r"cd loxilb-ebpf && \S*make")
        self.assertRegex(result.stdout, r"\S*make -C kernel")
        invocations = {}
        for line in result.stdout.replace("\\\n", " ").splitlines():
            match = re.search(r" -o (llb_(?:xdp_main|ebpf_main|ebpf_emain)\.o) ", line)
            if match and "-target bpf" in re.sub(r"\s+", " ", line):
                self.assertNotIn(match[1], invocations)
                invocations[match[1]] = shlex.split(line)
        self.assertEqual(set(invocations), set(OBJECTS))
        return invocations, Path(env["QLB_MAKE_COMPILER"]).read_text().strip(), env, result.stdout

    def test_product_make_propagates_and_preserves_compiler_for_each_object(self):
        rows = {}
        with tempfile.TemporaryDirectory() as tmp:
            for preferred in (True, False):
                driver = "clang-14" if preferred else "clang"
                base = Path(tmp) / driver
                base.mkdir()
                root, tools, env = self.fixture(base, preferred)
                for flavor in (1, 0):
                    recipe = generate(self.product, flavor)
                    for arch in ("amd64", "arm64"):
                        with self.subTest(driver=driver, flavor=flavor, arch=arch):
                            stock_env = env if flavor else {**env, "QUIC_CID": "0"}
                            stock, _, _, stock_trace = self.dry_run(root, tools, stock_env, self.product, arch)
                            legacy, selected, _, legacy_trace = self.dry_run(
                                root, tools, env, previous_recipe(recipe), arch)
                            self.assertEqual(legacy, stock)
                            self.assertEqual(selected, "")
                            fixed, compiler, child_env, trace = self.dry_run(root, tools, env, recipe, arch)
                            self.assertEqual(compiler, str(tools / driver))
                            evidence = Path(child_env["QUIC_CID_EVIDENCE"])
                            scratch = base / "simulated"
                            scratch.mkdir(exist_ok=True)
                            for obj in OBJECTS:
                                self.assertEqual(stock[obj][0], driver)
                                self.assertEqual(fixed[obj], [str(tools / "quic-cid-clang"), *stock[obj][1:]])
                                flags = [arg for arg in fixed[obj] if arg.startswith("-DHAVE_DP_QUIC_CID")]
                                self.assertEqual(flags, ["-DHAVE_DP_QUIC_CID=1"] if flavor else [])
                                # Execute only the extracted compiler command against the local
                                # stand-in, never a product build or the Make install recipes.
                                subprocess.run(fixed[obj], cwd=scratch,
                                               env={**child_env, "QUIC_CID_REAL_CLANG": compiler}, check=True)
                                version = (evidence / f"{obj}.version").read_text()
                                digest = sha(f"SIMULATED {driver} object\n".encode())
                                self.assertEqual(version, f"compiler={compiler}\nobject_sha256={digest}\n"
                                                 f"SIMULATED {driver} version\n")
                                rows.setdefault((flavor, obj), {})[driver] = Path(compiler).name
                            receipt = compiler_evidence(evidence, bool(flavor))
                            self.assertEqual(set(receipt), set(OBJECTS))
                            for obj in OBJECTS:
                                self.assertEqual(receipt[obj]["argv"], [compiler, *fixed[obj][1:]])
                            if report_dir := os.getenv("QUIC_CID_PROPAGATION_EVIDENCE"):
                                scenario = Path(report_dir, f"simulated-{driver}-{flavor}-{arch}")
                                shutil.copytree(evidence, scenario, dirs_exist_ok=True)
                                for kind, output in (("stock", stock_trace), ("old", legacy_trace), ("fixed", trace)):
                                    (scenario / f"{kind}.make.txt").write_text(output)
        print("SIMULATED dry runs and compiler stand-ins (both product shell branches)")
        print("QUIC_CID\tobject\told recipe\tcorrected recipe\tpreferred driver\tfallback driver\tCID macro")
        for (flavor, obj), drivers in rows.items():
            print(f"{flavor}\t{obj}\tplain driver\twrapper\t{drivers['clang-14']}\t{drivers['clang']}\t"
                  f"{'1' if flavor else 'absent'}")

    def test_admission_detects_opt_out_product_default_without_overriding_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, tools, env = self.fixture(base, preferred=True)
            common = root / "loxilb-ebpf/common/common.mk"
            original = common.read_text()
            self.assertEqual(original.count("QUIC_CID ?= 1"), 1)
            common.write_text(original.replace("QUIC_CID ?= 1", "QUIC_CID ?= 0"))
            recipe = generate(self.product, 1)
            forced = recipe.replace(f"ENV {RECEIPT_FLAVOR}=", f"ENV QUIC_CID=1\nENV {RECEIPT_FLAVOR}=", 1)
            evidence = base / "synthetic-admission"
            evidence.mkdir()
            synthetic_admission(evidence)
            for variant in (forced, recipe):
                commands, compiler, child_env, _ = self.dry_run(root, tools, env, variant)
                child_env.update(QUIC_CID_REAL_CLANG=compiler, QUIC_CID_EVIDENCE=str(evidence / "default-compiler"))
                for argv in commands.values():
                    subprocess.run(argv, cwd=root, env=child_env, check=True)
                if variant == forced:
                    self.assertEqual(set(compiler_evidence(evidence / "default-compiler", True)), set(OBJECTS))
                else:
                    for argv in commands.values():
                        self.assertNotIn("-DHAVE_DP_QUIC_CID=1", argv)
                    with self.assertRaisesRegex(EvidenceError, "incorrect effective CID compiler flag"):
                        admission(evidence)

    def test_environment_only_generated_recipe_is_rejected(self):
        for flavor in (1, 0):
            with self.subTest(flavor=flavor):
                with self.assertRaisesRegex(ValueError, "pass CLANG on the command line"):
                    check_build_stage(previous_recipe(generate(self.product, flavor)), flavor)


if __name__ == "__main__":
    unittest.main(verbosity=2)
