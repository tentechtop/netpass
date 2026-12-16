# netpass — Encrypted Endpoint Sync Registry

本仓库仅用于存放经过 **AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）** 认证加密后的节点路由密文（`nodes/<NodeName>.json`），供远端家庭主机定时拉取并自动切换公网中转服务器。

## 安全机制
- **仓库内不含任何明文敏感信息**：公网 IP、端口、隧道 Token、VLESS/REALITY 密钥与加密主密钥（`sync_key`）均仅保存在本地未追踪的 `deploy-info.json` 与受控家庭主机本地，绝不提交到本仓库。
- **防窃听 + 防篡改**：每次发布都会使用随机 16 字节 IV 与独立派生的 AES-256 加密密钥 / HMAC-SHA256 验签密钥；远端主机先做常量时间 HMAC 校验再解密，任何篡改都会被拒绝。

## 目录结构
- `nodes/<NodeName>.json`：各节点的密文端点文件（仅包含 `v`、`alg`、`iv`、`ct`、`mac`）。
- `publish.py`：本地加密发布与校验脚本。

## 常用命令
```powershell
# 从 ../output/PHHome01/deploy-info.json 生成密文并自动提交推送到 GitHub
python publish.py --node PHHome01 --push

# 本地使用 deploy-info.json 中的 sync_key 验签解密核对 nodes/PHHome01.json
python publish.py --node PHHome01 --verify
```
