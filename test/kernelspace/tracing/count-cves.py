#!/usr/bin/env python3
import argparse
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Set, Tuple

SOFTWARES = ["apache", "lighttpd", "nginx", "memcached", "mongodb", "redis", "mysql", "postgres", "bind"]
MODE_HEADERS = {
    "strace": "== strace mode",
    "mono": "== mono mode",
    "seccomp": "== seccomp mode",
    "phasing": "== phasing mode",
}


def clean_tex(text: str) -> str:
    text = re.sub(r"%.*", "", text)
    text = text.replace("\\textbf{", "")
    text = text.replace("}", "}")
    text = text.replace("  \\\\", "")
    text = re.sub(r"\\mrow\{\d+\}\{([^}]*)\}", r"\1", text)
    text = re.sub(r"\\[a-zA-Z]+", "", text)
    text = text.replace("{", "").replace("}", "")
    text = text.replace("~", " ")
    return " ".join(text.split()).strip()


def expand_syscall_token(token: str) -> List[str]:
    token = token.strip()
    if not token:
        return []
    # LaTeX table shorthand like execve(at) means both execve and execveat.
    m = re.fullmatch(r"([A-Za-z0-9_]+)\(([^()]+)\)", token)
    if m:
        base, suffix = m.groups()
        return [base, f"{base}{suffix}"]
    return [token]


def parse_syscalls(field: str) -> List[str]:
    field = clean_tex(field)
    if not field:
        return []
    syscalls: List[str] = []
    for part in field.split(","):
        syscalls.extend(expand_syscall_token(part.strip()))
    # Preserve order, remove duplicates.
    seen = set()
    out = []
    for sc in syscalls:
        if sc not in seen:
            seen.add(sc)
            out.append(sc)
    return out


def parse_cve_field(field: str) -> List[str]:
    field = clean_tex(field)
    if not field:
        return []
    return [x.strip() for x in field.split(",") if x.strip()]


def parse_cve_table(table_path: Path) -> List[Tuple[List[str], List[str]]]:
    entries: List[Tuple[List[str], List[str]]] = []
    current_cves: List[str] = []
    current_syscalls: List[str] = []

    for raw_line in table_path.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("%") or "&" not in line or "\\" not in line:
            continue
        if "textbf{CVE}" in line or "toprule" in line or "bottomrule" in line or "midrule" in line:
            continue

        cols = [c.strip() for c in line.split("&")]
        if len(cols) < 2:
            continue

        cve_field = cols[0]
        syscall_field = cols[1]

        cves = parse_cve_field(cve_field)
        syscalls = parse_syscalls(syscall_field)

        # Handle continuation rows where the CVE cell is blank but the syscall
        # appears on the next line (e.g. CVE-2011-1082 / epoll_wait).
        if cves:
            current_cves = cves
        elif not current_cves:
            continue

        if syscalls:
            current_syscalls = syscalls
        elif not current_syscalls:
            continue

        entries.append((list(current_cves), list(current_syscalls)))

    return entries


def parse_count_script_output(output: str) -> Dict[str, Set[str]]:
    result = {"strace": set(), "mono": set(), "seccomp": set(), "phasing": set()}
    current_mode = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line == MODE_HEADERS["strace"]:
            current_mode = "strace"
            continue
        if line == MODE_HEADERS["mono"]:
            current_mode = "mono"
            continue
        if line == MODE_HEADERS["seccomp"]:
            current_mode = "seccomp"
            continue
        if line == MODE_HEADERS["phasing"]:
            current_mode = "phasing"
            continue
        if not current_mode:
            continue
        if (
            not line
            or line.startswith("Only outputting")
            or line.startswith("stopped in ")
        ):
            continue
        if line in SOFTWARES:
            result[current_mode].add(line)
    return result


def stopped_apps_for_syscall(script_path: Path, syscall: str, cwd: Path) -> Dict[str, Set[str]]:
    proc = subprocess.run(
        ["bash", str(script_path), syscall],
        cwd=str(cwd),
        check=True,
        text=True,
        capture_output=True,
    )
    return parse_count_script_output(proc.stdout)


def compute_counts(table_path: Path, script_path: Path, cwd: Path) -> List[dict]:
    entries = parse_cve_table(table_path)
    syscall_cache: Dict[str, Dict[str, Set[str]]] = {}
    results = []

    for cves, syscalls in entries:
        for sc in syscalls:
            if sc not in syscall_cache:
                syscall_cache[sc] = stopped_apps_for_syscall(script_path, sc, cwd)

        strace_apps = set(SOFTWARES)
        mono_apps = set(SOFTWARES)
        seccomp_apps = set(SOFTWARES)
        phasing_apps = set(SOFTWARES)
        for sc in syscalls:
            strace_apps &= syscall_cache[sc]["strace"]
            mono_apps &= syscall_cache[sc]["mono"]
            seccomp_apps &= syscall_cache[sc]["seccomp"]
            phasing_apps &= syscall_cache[sc]["phasing"]

        results.append(
            {
                "cves": cves,
                "syscalls": syscalls,
                "strace_count": len(strace_apps),
                "strace_apps": sorted(strace_apps),
                "mono_count": len(mono_apps),
                "mono_apps": sorted(mono_apps),
                "seccomp_count": len(seccomp_apps),
                "seccomp_apps": sorted(seccomp_apps),
                "phasing_count": len(phasing_apps),
                "phasing_apps": sorted(phasing_apps),
            }
        )
    return results


def print_results(results: List[dict]) -> None:
    for row in results:
        cve_label = ", ".join(row["cves"])
        syscall_label = ", ".join(row["syscalls"])
        print(f"{cve_label}\n  syscalls: {syscall_label}")
        print(f"  strace: {row['strace_count']} -> {', '.join(row['strace_apps']) if row['strace_apps'] else '-'}")
        print(
            f"  mono: {row['mono_count']} -> {', '.join(row['mono_apps']) if row['mono_apps'] else '-'}"
        )
        print(
            f"  seccomp: {row['seccomp_count']} -> {', '.join(row['seccomp_apps']) if row['seccomp_apps'] else '-'}"
        )
        print(
            f"  phasing: {row['phasing_count']} -> {', '.join(row['phasing_apps']) if row['phasing_apps'] else '-'}"
        )
        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Count, for each CVE in cve-table.tex, how many applications fully stop it. "
            "A CVE is considered stopped only when an application blocks all listed triggering syscalls."
        )
    )
    parser.add_argument(
        "--table",
        default="cve-table.tex",
        type=Path,
        help="Path to the LaTeX CVE table.",
    )
    parser.add_argument(
        "--counter",
        default="count-applications-multi",
        type=Path,
        help="Path to the count-applications-multi script.",
    )
    parser.add_argument(
        "--cwd",
        default=".",
        type=Path,
        help="Working directory where apache/, nginx/, etc. live.",
    )
    args = parser.parse_args()

    results = compute_counts(args.table, args.counter, args.cwd)
    print_results(results)


if __name__ == "__main__":
    main()
