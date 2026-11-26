# TCPSession ambiguity="report" 离线分析示例

这个例子在进程内用 Scapy 造包、写入临时 PCAP，再通过现有的
`sniff(offline=..., session=TCPSession(...))` 离线入口读取。它不发包、不打开网卡；
Scapy 运行时也没有强制第三方依赖。

## 运行

```console
python3 -m pip install .
python3 examples/tcp_ambiguity_report.py
```

如果不安装，也可以在仓库根目录直接运行：

```console
PYTHONPATH=. python3 examples/tcp_ambiguity_report.py
```

离线回归位于 `test/scapy/layers/http.uts`，名称为
“TCPSession ambiguity report with gaps, conflicts, HTTP and finish”，可用下面的命令单独运行：

```console
PYTHONPATH=. python3 scapy/tools/UTscapy.py \
  -t test/scapy/layers/http.uts -k ambiguity -N
```

## 适用范围

当前 `ambiguity="report"` 先覆盖以下输入：

- 从 SYN 开始建立每个方向的序号；
- IPv4 TCP；
- TCP 序号不回绕；
- 没有 IP 分片；
- 每个方向同时未消费的序号跨度不超过 65536 字节；
- HTTP/1.1 的 `Content-Length` 请求和响应是主要核对对象。

IPv6 若序号不回绕也可能工作，但这一版没有把它列入承诺范围。其他应用协议仍可使用
连续、无争议字节的重组结果，但冲突后按 HTTP `Content-Length` 重新同步的逻辑不会替它们
推断消息边界。

不传 `ambiguity` 或传 `ambiguity=None` 时，`TCPSession` 继续使用原来的
`StringBuffer`（包括缺口补零）和原有处理路径。

## 序号坐标

诊断同时给出三种区间：

- `start` / `end`：SYN 之后应用数据的零基偏移，区间为 `[start, end)`；
- `relative_start` / `relative_end`：把该方向 SYN 的 TCP 序号视为 `0`，因此第一个应用
  数据字节是 `1`，区间为左闭右开；
- `sequence_start` / `sequence_end`：PCAP 中的绝对 TCP 序号。

例如应用字节区间 `[283,288)` 对应相对序号 `[284,289)`。

## 例子中的人工消息

例子构造了两个连接、四个方向，共 12 条 HTTP 消息：

| 方向 | 人工消息 | 正文 | 处理 |
|---|---|---:|---|
| A `10.0.0.1:12001 -> 10.0.0.2:80` | `A-C1 connected-first` | `ONE` | 与下一条相连，交付 |
| A C->S | `A-C2 connected-second` | `TWO-TWO` | 独立交付，不进入前一条正文 |
| A C->S | `A-C3 reordered-filled` | `0123456789` | 乱序、补洞、同值重传后只交付一次 |
| A C->S | `A-C4 conflict-held` | `CONFLICT-DATA` | 异值重叠，扣留并记录冲突 |
| A C->S | `A-C5 after-conflict-delivered` | `AFTER` | 按前一条干净的 `Content-Length` 越界后继续交付 |
| A C->S | `A-C6 trailing-gap-held` | `ENDGAP-BODY` | 正文缺口到结束未补，扣留并记录缺失 |
| A `10.0.0.2:80 -> ...` | `A-S1 delivered` | `RESP-ONE` | 交付 |
| A S->C | `A-S2 gap-held` | `RESP-GAP-BODY` | 正文缺口未补，扣留 |
| B `10.0.0.3:33001 -> 10.0.0.4:8080` | `B-C1 delivered` | `B-ONE` | 交付 |
| B C->S | `B-C2 conflict-held` | `B-CONFLICT-BODY` | 独立连接上的冲突诊断 |
| B `10.0.0.4:8080 -> ...` | `B-S1 delivered` | `B-RESP-OK` | 交付 |
| B S->C | `B-S2 gap-held` | `B-SERVER-GAP` | 独立方向上的缺口诊断 |

因此应有 7 条确定的 HTTP 消息：A C->S 4 条、A S->C 1 条、B C->S 1 条、B S->C 1 条。
结束时应有 2 条冲突和 3 条缺失诊断。例子还为 A 写了 FIN、为 B 写了 RST；这些标志只用于
确认结束边界，不会把缺口视为已经到齐。

## 对外 API

```python
session = TCPSession(ambiguity="report")
packets = sniff(offline="capture.pcap", session=session)
open_diagnostics = session.finish()

for diagnostic in session.diagnostics:
    print(diagnostic.summary())
    print(diagnostic.to_dict())
```

`session.diagnostics` 是 `TCPReassemblyDiagnostic` 列表。每个诊断包含：

- `kind`：`"conflict"` 或 `"missing"`；
- `state`：当前为 `"open"`；
- `connection`、`direction` 和四元组地址；
- `isn`、`start`、`end`、`relative_start`、`relative_end`、
  `sequence_start`、`sequence_end`；
- `sources`：冲突时为两个 `TCPReassemblySource`，分别给出帧号、冲突区间内的两份字节、
  该 TCP 段的起始序号和时间戳；帧号是 session 处理序号，在未使用过滤器时等于 PCAP 帧号；
- `to_dict()`：转换成普通字典，源内容仍以 `bytes` 保留。

`finish()` 返回尚未消除的诊断列表，并可重复调用；第一次调用后不会重复追加缺失诊断。

## 设计选择与影响

### 只把连续且无争议的前缀交给 HTTP

每个方向维护一个最大 65536 序号跨度的窗口，以及：

- 已见字节；
- 争议字节；
- 每个字节的首个来源帧；
- 来源帧的 TCP 序号和时间戳。

对外解析时，从会话消费位置取到第一个未见字节或第一个争议字节之前为止。缓冲区内部不会把
缺口零填后交给 HTTP。乱序段先进入窗口；缺段到达后，连续前缀自然延长并接回后续内容。

影响：

- 缺口后的 HTTP 消息不会被零字节污染，降低误报确定报文的概率；
- 缺口只阻挡该连续前缀中的消息，缺口前已经完整的 `Content-Length` 消息仍会交付；
- 未消费窗口有明确上界，交付或跳过的前缀会立即从数组中删除。

### HTTP 边界反向推进会话

HTTP 仍由 `HTTP.tcp_reassemble()` 解析。若它返回带 `Padding` 的消息，剩余字节就是下一条
消息；会话按 `len(safe_data) - len(padding)` 精确推进。没有 `Padding` 时使用 HTTP 元数据中的
`http_end`，否则消费本次传入的完整安全前缀。

对于 `Content-Length`，本实现还会在 HTTP 尚不能返回消息时，从干净的头部计算
`header_length + Content-Length`，得到当前消息应结束的绝对序号位置。HTTP 消费/定界位置和
TCP 会话消费位置因此使用同一个长度。

影响：

- 前一条消息交付后，补洞重传不会再次越过已消费位置，因此不会重复前一条；
- 后一条消息保留在剩余缓冲区中，不会变成前一条正文；
- 同一 TCP 段中的两条流水线 HTTP 消息会由离线 `sniff()` 分成两个结果包。

### 冲突只扣留所属消息；边界清楚时可继续后面的消息

重叠段只要与已见字节不同，就把精确不同的子区间标记为争议，并保留两份冲突字节及来源帧。
相同字节的重传不产生冲突。

如果冲突位于 HTTP 头部，导致无法信任 `Content-Length` 或消息边界，本版不猜测边界；该方向
冲突点之后的内容保留在窗口中，直到 `finish()` 输出诊断。

如果冲突位于消息正文，且干净头部已经给出 `Content-Length`，则等该消息范围全部捕获后：

1. 不交付这条含冲突的 HTTP 消息；
2. 保留冲突区间和两份来源诊断；
3. 按 `Content-Length` 精确跳过整条消息；
4. 清空该消息的 HTTP 解析元数据；
5. 从下一条消息边界继续解析无争议字节。

影响：

- 不会把两个互相矛盾的正文版本中的任何一个误报为确定结果；
- 冲突不会无条件放弃整条 TCP 连接：例子中 A 连接的冲突消息之后，`/a/after` 仍能交付；
- 若冲突破坏了头部或跨到消息边界，保守阻塞后续结果，以避免把后一条消息错拼到前一条；
- 其他方向和其他连接使用独立的方向键和窗口，不会串用缺口、冲突或 HTTP 会话字典。

### FIN、RST 和 EOF 不定齐数据

`finish()` 会结合当前 HTTP `Content-Length` 期望位置和 FIN 序号，枚举窗口内和期望范围内
仍然未见的区间。FIN/RST 只记录状态或作为范围上界参考，不会写入任何数据字节；文件结束也
不会触发“把剩余部分当作完整 HTTP 消息”。

### 缓存量

每个方向的核心窗口约为每序号 3 个状态字节（数据、已见、争议）加一个来源帧引用列表；在
65536 跨度下，结构窗口通常小于约 1 MiB，具体取决于 Python 指针大小。已交付或按
`Content-Length` 隔离跳过的前缀会被压缩删除。冲突诊断只复制争议子区间的两份内容，不保留
整条消息或已交付消息的历史载荷。长期连接上的 `session.diagnostics` 会随诊断事件增长，
调用方可以定期读取、序列化或归档后自行清理。

## 实际验证结果

在本实现的开发环境中，以下定向测试通过：

```text
UTScapy test/scapy/layers/http.uts -k ambiguity
PASSED=2 FAILED=0

UTScapy test/scapy/layers/http.uts -n 1-14
PASSED=14 FAILED=0

UTScapy test/scapy/layers/inet.uts -n 7-9,53
PASSED=4 FAILED=0
```

终端例子退出码为 0，输出核对到 7 条消息和 5 条未消除诊断。诊断摘要的关键部分为：

```text
open conflict 10.0.0.1:12001 -> 10.0.0.2:80 app-bytes=[283,288) ... source-frame=12 payload=b'NFLIC' source-frame=13 payload=b'OGMHB'
open conflict 10.0.0.3:33001 -> 10.0.0.4:8080 app-bytes=[138,142) ... source-frame=20 payload=b'-CON' source-frame=21 payload=b'4JVU'
open missing  10.0.0.1:12001 -> 10.0.0.2:80 app-bytes=[430,435) ...
open missing  10.0.0.2:80 -> 10.0.0.1:12001 app-bytes=[87,92) ...
open missing  10.0.0.4:8080 -> 10.0.0.3:33001 app-bytes=[87,92) ...
finish() returned 5 open diagnostics.
```

完整 `test/scapy/layers/http.uts` 还包含真实 HTTP 服务、TLS/SSPI 等环境相关用例；在缺少
`cryptography` 或禁止相关系统调用的精简容器中，这些用例可能失败，和本次离线 TCP/HTTP
重组改动无关。上面的 1-14 是该文件中离线 HTTP/TCPSession 解析相关的定向集合。
