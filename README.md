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

上游出口标注用于挑选候选。正式组只采用中国大陆探测记录。每次验证先用 IPIP 和 Cloudflare 校准直连出口，再确认隔离的 Mihomo 使用同一出口。节点须在最近 24 小时内相隔至少 5 分钟两次完成出口核对，并通过 Google 或维基百科的 HTTPS 请求。最近一次通过还须在 5 秒内完成 Clash Party 默认的 Google 204 测速。出口改变或客户端测速失败时撤下节点，其他连接连续两次失败时暂停发布。一个节点通过复验即可开组。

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
  --probe-state .local-test/preview/exit-probes-cn.json \
  --mihomo /path/to/mihomo
```

增量复核默认优先为土耳其和印尼各安排最多 4 个新候选，包含目录中可供测试的 HTTP 和 SOCKS5 类型。可用 `--prioritize` 指定其他优先地区。

相隔至少 5 分钟后使用相同缓存复验。Linux Desktop 开启 TUN 时，可以用 `--probe-interface` 指定有 IPv4 默认路由的物理网卡，供隔离内核绑定出站，不要求切换系统代理。`coverage.json` 中的 `profile_regions` 是生成配置的分组数，`qualified_regions` 是通过正式准入的地区数。

手动或定时运行 `aggregate-nodes` 时，只有校准为中国大陆出口的 runner 才能提交新探测记录。其他 runner 用尚未过期的大陆记录重新生成订阅。可通过仓库变量 `MAINLAND_RUNNER_LABEL` 指定受信任的大陆 runner，通过 `MAINLAND_PROBE_INTERFACE` 指定用于验证的物理网卡。历次检查和订阅产物随 Git 保存，校准使用的公网地址不会进入记录。

## 上游源

- [onlyactions/proxy-scanner](https://github.com/onlyactions/proxy-scanner) 提供出口地区标注和分地区文件。
- [learnLi/free-nodes](https://github.com/learnLi/free-nodes) 的大陆筛选版和 [rtwo2/FastNodes](https://github.com/rtwo2/FastNodes) 在 `outputs` 分支上的 Xray 验证版补充候选。验证时按地区读取缺口文件。
- [VPN Gate](https://www.vpngate.net/en/) 的 OpenVPN 公开配置用于缺口地区。通过验证的 OpenVPN 节点可在支持该协议的 Mihomo 客户端使用。
- [ProxyScrape](https://proxyscrape.com/free-proxy-list) 为土耳其和印尼提供额外候选。每轮获取当前目录，并对照真实出口验证国别。一个地区只有存在符合正式准入的节点时才出现在订阅中。
- 继续读取 [zueston/proxy-hub](https://github.com/zueston/proxy-hub)、[shifeiquan520/shifeiquan3](https://github.com/shifeiquan520/shifeiquan3)、[snakem982/proxypool](https://github.com/snakem982/proxypool)、[0xRadikal/Free-v2ray-Configs](https://github.com/0xRadikal/Free-v2ray-Configs)、[nodesradar/nodesradar-en](https://github.com/nodesradar/nodesradar-en) 和 [735754647/Free-Nodes](https://github.com/735754647/Free-Nodes)。
- [Barabama/FreeNodes](https://github.com/Barabama/FreeNodes)、[anaer/Sub](https://github.com/anaer/Sub) 和 [MhdiTaheri/V2rayCollector](https://github.com/MhdiTaheri/V2rayCollector) 用于补充土耳其候选。

## 已发布订阅统计

<!--STATS-->
更新于 **2026-11-29 13:34:52 北京时间**，共 **46** 条节点、**26** 个已通过跨时段复验的国家和地区。

| 上游源 | 发布节点 |
|---|---|
| onlyactions | 39 |
| zueston | 5 |
| FastNodes | 1 |
| 735754647 | 1 |
<!--/STATS-->

## 声明

节点均来自互联网公开资源，仅供学习交流，请遵守当地法律法规。
