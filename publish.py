#!/usr/bin/env python3
"""Encrypt and publish HomeNode VPS endpoint metadata into nodes/<NodeName>.json.

Reads secrets ONLY from ../output/<NodeName>/deploy-info.json (outside this Git repo)
and writes ONLY authenticated AES-256-CBC + HMAC-SHA256 ciphertext into nodes/<NodeName>.json.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent
PARENT_DIR = REPO_DIR.parent
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))

from core.config_gen import NodeSpec
from core.sync_crypto import (
    decrypt_endpoint_payload,
    generate_sync_key,
    render_sync_file_json,
)


def _detect_proxy() -> str:
    proxies = urllib.request.getproxies()
    return proxies.get("https") or proxies.get("http") or ""


def _load_or_init_spec(info_path: Path) -> NodeSpec:
    if not info_path.is_file():
        raise SystemExit("找不到本地部署元信息文件：{}".format(info_path))
    with open(str(info_path), "r", encoding="utf-8") as f:
        data = json.load(f)
    spec = NodeSpec.from_dict(data)
    changed = False
    if not spec.sync_key:
        spec.sync_key = generate_sync_key()
        changed = True
    if not spec.sync_url:
        res = subprocess.run(
            ["git", "-C", str(REPO_DIR), "remote", "get-url", "origin"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        remote = res.stdout.decode("utf-8", errors="replace").strip()
        if "github.com/" in remote:
            slug = remote.split("github.com/", 1)[1].rstrip("/")
            if slug.endswith(".git"):
                slug = slug[:-4]
            spec.sync_url = "https://raw.githubusercontent.com/{}/main/nodes/{}.json".format(
                slug, spec.name
            )
            changed = True
    if changed:
        with open(str(info_path), "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(spec.to_dict(), indent=2, ensure_ascii=False) + "\n")
    return spec


def _git_push(node_name: str) -> None:
    rel_file = "nodes/{}.json".format(node_name)
    subprocess.run(["git", "-C", str(REPO_DIR), "add", rel_file], check=True)
    diff = subprocess.run(["git", "-C", str(REPO_DIR), "diff", "--cached", "--quiet"])
    if diff.returncode != 0:
        subprocess.run(
            [
                "git",
                "-C",
                str(REPO_DIR),
                "commit",
                "-m",
                "Update encrypted endpoint for {}".format(node_name),
            ],
            check=True,
        )
    cmd = ["git", "-C", str(REPO_DIR)]
    proxy = _detect_proxy()
    if proxy:
        cmd.extend(["-c", "http.proxy={}".format(proxy), "-c", "https.proxy={}".format(proxy)])
    cmd.extend(["push", "-u", "origin", "main"])
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        raise SystemExit(
            "git push 失败：\n{}".format(res.stderr.decode("utf-8", errors="replace").strip())
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="加密发布或校验 nodes/<NodeName>.json")
    parser.add_argument("--node", required=True, help="节点名称，例如 PHHome01")
    parser.add_argument("--push", action="store_true", help="加密写入后自动 git commit 并 push 到 GitHub")
    parser.add_argument("--verify", action="store_true", help="仅验签并解密核对现有 nodes/<NodeName>.json")
    args = parser.parse_args()

    info_path = PARENT_DIR / "output" / args.node / "deploy-info.json"
    spec = _load_or_init_spec(info_path)
    target = REPO_DIR / "nodes" / "{}.json".format(spec.name)

    if args.verify:
        if not target.is_file():
            raise SystemExit("找不到加密文件：{}".format(target))
        env = json.loads(target.read_text(encoding="utf-8"))
        dec = decrypt_endpoint_payload(env, spec.sync_key)
        print("[OK] HMAC 验签与 AES-256 解密成功：")
        print(json.dumps(dec, indent=2, ensure_ascii=False))
        return

    ciphertext_json = render_sync_file_json(
        node_name=spec.name,
        vps_ip=spec.vps_ip,
        tunnel_port=spec.tunnel_port,
        reality_port=spec.reality_port,
        sync_key_hex=spec.sync_key,
    )

    # Hard safety guard: never allow plaintext IP or token inside ciphertext file
    for forbidden in (spec.vps_ip, spec.frp_token, spec.sync_key, spec.reality_private_key):
        if forbidden and forbidden in ciphertext_json:
            raise RuntimeError("Safety abort: detected plaintext secret in output!")

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(ciphertext_json, encoding="utf-8")
    print("[OK] 已生成加密端点文件：{}".format(target))
    if spec.sync_url:
        print("     远端拉取地址：{}".format(spec.sync_url))

    if args.push:
        _git_push(spec.name)
        print("[OK] 已推送至 GitHub！远端家庭主机将在 60 秒内自动同步最新服务器。")


if __name__ == "__main__":
    main()
