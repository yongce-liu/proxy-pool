# proxy-pool

自动聚合公开免费节点，按实测出口生成 **Clash** 和 **v2rayN** 订阅。GitHub Actions 约每两小时重新筛选一次。

## 订阅地址

| 客户端 | 订阅链接（墙内优先用镜像） |
|---|---|
| **Clash / Mihomo / FlClash / Clash Verge** | `https://gh-proxy.com/raw.githubusercontent.com/yongce-liu/proxy-pool/main/clash.yaml` |
| **v2rayN / v2rayNG / Shadowrocket** | `https://gh-proxy.com/raw.githubusercontent.com/yongce-liu/proxy-pool/main/v2ray.txt` |

**日常订阅优先使用上面的镜像链接**，尤其是 GitHub 原始地址访问不稳定时。Clash 用户只需要复制 Clash 那一行。

原始地址（海外或已有代理时可用）：

```
https://raw.githubusercontent.com/yongce-liu/proxy-pool/main/clash.yaml
https://raw.githubusercontent.com/yongce-liu/proxy-pool/main/v2ray.txt
```

仓库地址：<https://github.com/yongce-liu/proxy-pool>。订阅地址固定，筛选通过的节点随更新滚动替换。

## Clash 国家和地区组

打开 **🚀 节点选择** 后直接选国家或地区。组名固定，节点名采用 `🇯🇵 日本 01` 这类短名称。每组有 1–3 个不同入口主机，优先选不同出口网段。Mihomo 的 `fallback` 按组内顺序选择健康节点。

上游出口标注用于挑选候选。正式组按真实代理请求观测到的出口国家归类。节点须在最近 24 小时内相隔至少一小时两次完成出口核对，并通过 Google 或维基百科的 HTTPS 请求。出口改变时撤下原地区记录，连续两次连接失败时暂停发布。一个节点通过复验即可开组。

分流顺序为内网 IP 直连、GEOIP CN 直连、其余使用所选策略组。

## 本地运行

项目使用 [uv](https://docs.astral.sh/uv/) 管理 Python 依赖。常规 GitHub Actions 更新使用同一条聚合命令。

```bash
uv sync --frozen
uv run --frozen python scripts/aggregate.py
```

使用独立目录生成即时预览。预览收录通过一轮双站检查的节点，每批最多检查 60 条候选，复核阶段上限约 60 秒。预览 YAML 包含标记，放在单独的目录和缓存中。

```bash
uv run --frozen python scripts/aggregate.py \
  --preview --output-dir .local-test/preview \
  --probe-state .local-test/preview/exit-probes-v2.json \
  --mihomo /path/to/mihomo
```

增量复核默认优先为土耳其和印尼各安排最多 4 个新候选，包含目录中可供测试的 HTTP 和 SOCKS5 类型。可用 `--prioritize` 指定其他优先地区。

在一小时后的另一个时段使用相同缓存复验。去掉 `--preview` 并指定其他输出目录，可以查看正式准入结果。`coverage.json` 中的 `profile_regions` 是生成配置的分组数，`qualified_regions` 是通过正式准入的地区数。实际可用性会随网络和时间变化。

手动或定时运行 `aggregate-nodes` 都会执行限额复核。历次检查和订阅产物随 Git 提交保存，历史记录采用配置指纹、出口地区和网段指纹。首次通过正式准入后，工作流用验证版替换原线上订阅。

## 上游源

- [onlyactions/proxy-scanner](https://github.com/onlyactions/proxy-scanner) 提供出口地区标注和分地区文件。
- [learnLi/free-nodes](https://github.com/learnLi/free-nodes) 的大陆筛选版和 [rtwo2/FastNodes](https://github.com/rtwo2/FastNodes) 在 `outputs` 分支上的 Xray 验证版补充候选。验证时按地区读取缺口文件。
- [VPN Gate](https://www.vpngate.net/en/) 的 OpenVPN 公开配置用于缺口地区。通过验证的 OpenVPN 节点可在支持该协议的 Mihomo 客户端使用。
- [ProxyScrape](https://proxyscrape.com/free-proxy-list) 为土耳其和印尼提供额外候选。每轮获取当前目录，并对照真实出口验证国别。一个地区只有存在符合正式准入的节点时才出现在订阅中。
- 继续读取 [zueston/proxy-hub](https://github.com/zueston/proxy-hub)、[shifeiquan520/shifeiquan3](https://github.com/shifeiquan520/shifeiquan3)、[snakem982/proxypool](https://github.com/snakem982/proxypool)、[0xRadikal/Free-v2ray-Configs](https://github.com/0xRadikal/Free-v2ray-Configs)、[nodesradar/nodesradar-en](https://github.com/nodesradar/nodesradar-en) 和 [735754647/Free-Nodes](https://github.com/735754647/Free-Nodes)。
- [Barabama/FreeNodes](https://github.com/Barabama/FreeNodes)、[anaer/Sub](https://github.com/anaer/Sub) 和 [MhdiTaheri/V2rayCollector](https://github.com/MhdiTaheri/V2rayCollector) 用于补充土耳其候选。

## 已发布订阅统计

<!--STATS-->
更新于 **2026-11-29 07:44:35 北京时间**，共 **1947** 个去重节点

| 上游源 | 节点数 |
|---|---|
| onlyactions | 1034 |
| zueston | 436 |
| shifeiquan | 137 |
| snakem982 | 40 |
| 0xRadikal | 111 |
| nodesradar | 35 |
| 735754647 | 134 |
| Barabama | 9 |
| anaer | 3 |
| MhdiTaheri | 8 |
<!--/STATS-->

## 声明

节点均来自互联网公开资源，仅供学习交流，请遵守当地法律法规。
