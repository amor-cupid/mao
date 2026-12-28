# mao IPA 构建踩坑清单

2026-12-28 首次出 IPA（Codemagic Index 10，commit 53f0c89，23.95 MB）全过程实测记录。以后改代码前先看这份，避免重复烧 CI 分钟。本地是 Linux 无 Xcode，Swift 编译只能靠 Codemagic 日志，所以每条都写清报错原文和修法。

## CI 路线

- GitHub Actions macOS arm64 runner 排队严重：多次排队 15 分钟被取消（runner_name 为空），账号额度没问题，是机器池拥堵。macos-14 镜像已退役（秒取消），用 macos-15。
- Codemagic 个人免费档每月 250 分钟 Mac mini M2，手动触发不自动烧分钟；单次构建约 3-4 分钟。优先走 Codemagic，GitHub 作备用。
- Muse GitHub App 无 workflows 权限，.github/workflows/ 下文件推不上去，只能用户手动在网页改；codemagic.yaml 没这个限制。
- 仓库 amor-cupid/mao（旧名 maovpn 重定向），App 显示名 mao，bundle ID com.amorcupid.mao，扩展 com.amorcupid.mao.tunnel，不要改。

## Go 依赖与 gomobile bind

- `go get github.com/sagernet/sing-box@v1.12.7` 只加直接依赖，gomobile bind 带 withsingbox 标签需要完整传递依赖图，缺了报 `go: updates to go.mod needed; to update it: go mod tidy`。修法：CI 里 go get 后加 `GOFLAGS=-mod=mod go mod tidy`（tidy 无 -tags 参数，默认加载全部构建配置）。
- tidy 会删掉没人 import 的 x/mobile 依赖，bind 报 missing golang.org/x/mobile dependency。修法：用 `go get -tool golang.org/x/mobile/cmd/gobind@latest`（tool 指令 tidy 会保留），位置在 tidy 之前。不要用普通 `go get golang.org/x/mobile/bind`。
- gvisor 版本冲突：sing-box v1.12.7 钉的旧 gvisor 伪版本号排序高于 tsubasa 新版，MVS 选错导致 `udp.NewForwarder` 签名不合。go.mod 加 gvisor replace 强制 tsubasa 版本。
- http2legacy 标签必需：sing-box v1.12.7 的 transport/v2rayhttp 用 go:linkname 挂 `x/net/http2.(*Transport).connPool`，x/net v0.60 起在 Go 1.27 下默认排除旧版 http2 transport，链接扩展时报 `Undefined symbols: _golang.org/x/net/http2.(*Transport).connPool`。修法：gomobile bind 标签加 `http2legacy`。pin 旧 x/net 没用（yamabiko 要求 v0.60 且同样有排除条件）。
- bind 标签全集：`withsingbox with_quic with_utls with_gvisor with_clash_api http2legacy`。精简标签减体积和扩展内存（上限约 50 MB）。

## gobind 生成规则

- 类型别名不生成：core 里把 libbox 类型写成别名（type X = libbox.Y），gobind 只生成绑定包内声明的类型，别名被静默跳过，Swift 侧报 cannot find type。修法：在 core 内定义 libbox 的镜像接口/结构体，底部加适配层与真 libbox 类型互转。
- 字段名撞 ObjC 关键字：ProfileGroup.Default 生成 `@property default`（C 关键字），已改名 DefaultTag（JSON 名仍 default），生成的 Core.objc.h 语法错，bind 报 `expected member name or ';' after declaration specifiers`。加新导出类型/字段前先想 ObjC 关键字（default、class、description、hash、id、new、copy、init 等；type/protocol/final/local 实测可作属性名），本地跑 gobind -lang=objc 生成头文件检查。
- 本地验证手段：按 CI 步骤复现依赖图后 `gobind -lang=objc` 生成 Core.objc.h，逐个核对协议、类型、签名；go vet、go test、GOOS=ios GOARCH=arm64 交叉编译。Swift 编译本地验不了。

## Swift 侧签名（对照真实实现，不要凭记忆）

- gomobile 的 (value, error) 返回在 Swift 里是 `ret0_` 出参 + throws，不是返回值。openTun、findConnectionOwner、uid 都是这个形状，ret0_ 里写入占位值。
- (string, error) 返回不是 throws：Go (string, error) 生成 _Nonnull NSString* + NSError**，Swift 导入为带显式 error 参数形式（如 getDNSServerAddress(&error) -> String、packageName(byUid:error:)），写 try? 报 missing argument for parameter #1。throws 桥接只适用于 BOOL 返回（error-only 方法）或 _Nullable 返回。全部 Core* 自由函数同理已写 &error 形式。TunOptions 全部 getter 里只有 GetDNSServerAddress 带 error，其余无 error 直接调用。
- getInterfaces 可选性：头文件 _Nullable 返回 + NSError**，Swift 导入为 `throws -> 非可选`（nil 即错误），写可选返回报 different optionality。无 error 的 _Nullable 返回（localDNSTransport、readWIFIState、systemCertificates、getSystemProxyStatus）保持可选。
- Swift 导入自动改名 5 个（方法名含参数类型名词会被删）：sendNotification 改 send(_:)、usePlatformAutoDetectInterfaceControl 改 usePlatformAutoDetectControl()、autoDetectInterfaceControl 改 autoDetectControl(_:)、packageNameByUid 改 packageName(byUid:error:)、uidByPackageName 改 uid(byPackageName:ret0_:)。
- 其余 17 个原名不变：openTun、writeLog、clearDNSCache、startDefaultInterfaceMonitor、closeDefaultInterfaceMonitor、getInterfaces、localDNSTransport、useProcFS、findConnectionOwner、readWIFIState、systemCertificates、underNetworkExtension、includeAllNetworks、serviceReload、postServiceClose、getSystemProxyStatus、setSystemProxyEnabled。PacketFlow 的 writePacket/changeSettings 原名不变。
- 官方 sing-box-for-apple 用带 Swift 名标注的新版 Libbox，所以能写原名；我们的 gomobile 镜像头文件没有标注，编译器才改名。照官方写会报错，要对照无标注的真实实现（如 Hiddify ExtensionPlatformInterface）。
- 日志只贴尾部 50 行时，不要把尾部没报当成全部扫过——autoDetectInterfaceControl 就是这样漏的。扫同类问题要枚举全部方法逐个核对。

## 架构与真机

- 单扩展双互斥引擎：tsubasa 模式与 sing-box 模式（Hy2/AnyTLS/VLESS Reality），单合并 Go 运行时是内存前提，两个独立 Go framework 大概率超 50 MB 上限。切协议重启隧道。
- 密钥派生约需 64 MiB，在 App 进程派生后 priming 到扩展（yamabiko 做法），扩展真机内存约 32-35 MB。
- openTun fd 桥：libbox 给的地址/路由/排除路由/DNS/MTU 应用到系统隧道，再把 packetFlow 的 socket fd 交回 libbox gVisor 栈，参考 sing-box-for-apple。
- 配置生成与密钥派生在 App 进程；sing-box 配置用真 sing-box 二进制 check 验证后再交付。
- 编译能过不等于真机能用：三协议连通、分流效果、扩展内存都要用户真机测，不要提前声称可用。
- UI 开关点了没反应（2026-12-28 真机）：只有 tsubasa 节点时 profileText 为空（regenerateProfile 无 sing-box 节点直接 return），模式 Picker 和 Fake-IP/CN 直连 Toggle 的 mutateProfile 解析空串失败静默 no-op，控件弹回；配置页也一片空白。修法：profile 永远有 starter 底稿（ensureProfile），mutate 直接持久化不走 BuildProfile 编译校验（底稿无节点编译不过，校验留给保存/启动），regenerate 保留 mode/DNS 且只在 sing-box 节点变化时重建。教训：控件绑定的状态文档不能是空的，写入失败不能静默。
- 策略组选不了（2026-12-28 真机）：导入配置后节点页策略组只是纯文本成员列表，无点选入口；profile 里的节点也不进节点列表，用户只看到 tsubasa 节点。修法：策略组点开详情页，selector 成员可点选并保存为 profile 的 default（重连生效，已连接时经 clash API PUT /proxies/<组> 实时切换），urltest 只展示自动测速；配置节点单独成段显示（tag 按 Go uniqueTag 规则去重），点选同步 Proxy 组 default 且把 selected 切到 sing-box 节点，否则 start() 仍走 tsubasa 隧道、profile 不生效。测速走 clash API GET /proxies/<tag>/delay，需 sing-box 已连接。
- Stash 式 UI 重排（2026-12-28）：底部四栏 首页/策略组/工具/设置，旧六栏功能全部迁入（节点管理进策略组页、规则进工具/设置、配置进设置、日志进工具），不要在重排时丢入口；覆写/改写/MitM/脚本先做可点占位+开关持久化，功能按 README 路线清单分阶段补。Swift 编译仍只能靠 Codemagic，SF Symbol 名选 iOS 16 已有的（如 gauge，不要用新系统才有的变体名）。
- MainActor 隔离（2026-12-28 Codemagic）：TunnelModel 是 @MainActor 类，View 的 body 经 View 协议自动主 actor 隔离、读 model 属性没事，但文件级自由函数默认 nonisolated，读 model.delays/testingTags 报 `main actor-isolated property ... can not be referenced from a nonisolated context`。修法：给读 model 的自由函数加 @MainActor（delayLabel），或改传值。扫同类：grep 自由函数签名里带 TunnelModel 的只有 delayLabel 一处，其余 formatBytes/modeName/groupIcon 不碰 model。
- 测速全超时（2026-12-28 真机）：选中 tsubasa 节点连接时点测速，App 直接打 127.0.0.1:9090 clash API，但该 API 只在 sing-box 引擎运行时存在于扩展进程，连接失败被一律记成 -1 超时，节点明明可用。修法：测速经 sendProviderMessage 发 op=delay 到扩展内执行（扩展里打自己的 9090），App 侧先判 selected 是 sing-box 节点、扩展回 engine:tsubasa 时明确提示切节点，不再假超时。教训：API 不可达和节点超时是两回事，错误状态不能合并。另：SwiftUI Text 里插值 Int 端口会按本地化加千分位（8,443），端口一律 String(port) 再插值。
- sing-box 节点全连不上（2026-12-28 真机，只有 tsubasa 能连）：三处叠加。① 生成配置 dns-local 带 detour:"direct"，sing-box v1.12 启动 FATAL `detour to an empty direct outbound makes no sense`，但 `sing-box check` 能过——check 过不等于能启动，交付前要用真二进制 run 一遍（tun 换 mixed 入站模拟）。direct 模式 dns-remote detour 同坑。② CN 规则集远程下载，initial download 失败也是 FATAL start；修法 geosite-cn/geoip-cn 两份 .srs（共 97KB）embed 进 Go core，扩展启动前 WriteRuleSets 写到工作目录，配置用 local 相对路径。③ auto_detect_interface=true 但默认接口监控是 no-op、getInterfaces 返回空，出站拨号无接口；按 sing-box-for-apple 实现 NWPathMonitor 阻塞等首个 path 并 updateDefaultInterface，getInterfaces 返回真实列表。另：启动错误必须回传可见——app group 共享容器写 tunnel.log/last-error.txt，App 连接后轮询状态、失败把扩展错误显示在首页（参考 ProjectClash/Clash-Client 的 app group + 启动日志做法；其内核是 mihomo，架构可学、代码不照搬）。
- 功能大补齐（2026-12-28）：Clash YAML 导入走 gopkg.in/yaml.v3（core/clash.go，CI tidy 因有 import 会保留）；转换出的配置要用真 sing-box run 验证（remote rule-set 首次下载失败仍是 FATAL，离线验证时先去掉）。新导出函数 ConvertClashYAML/ApplyOverrides/ApplyRewrite/GenerateCA 均为 (string,error) 形状，Swift 侧 &error 显式形式，gobind 头文件已核对。占位页被用户否决：每个入口必须真功能，没做好的不放入口（路由追踪/iPerf/应用图标因此没放入口）。
- 注释里不能有 `*/`（2026-12-28 Codemagic Bind）：导出函数的 doc 注释会被 gobind 原样抄进 Core.objc.h 的 /* */ 块注释，注释里写 DOMAIN*/IP-CIDR 会提前关掉注释，后面的 IP-CIDR 被当代码，报 unknown type name IP（Core.objc.h:401）。导出函数/类型注释里避免星号紧跟斜杠，写 DOMAIN, IP-CIDR 这种逗号分隔。
- NWPath 歧义（2026-12-28 Codemagic）：文件同时 import Network 与 NetworkExtension 时，NWPath 有两个候选（Network.NWPath 与 NE 已弃用的 NWPath 类），报 `NWPath is ambiguous for type lookup`，连带 path.status 的 .unsatisfied 推不出。修法：写全限定 Network.NWPath；同文件 NWPathMonitor 一并限定 Network.NWPathMonitor 防同类。App 侧 Features.swift 只 import Network 不冲突。
- packet flow has no socket fd（2026-12-28 真机，选 hy2 节点连接红字 `start inbound/tun[tun-in]: configure tun interface: packet flow has no socket fd`）：openTun 里 settings 已应用成功，但 `packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32` 取不到 fd。KVC 返回的是装箱 NSNumber，直接 cast Int32 在真机落空。修法两层：① KVC 值按 NSNumber 读 int32Value；② 兜底学 sing-box-for-apple 的 getTunnelFileDescriptor——扫 0...1024 号 fd，getpeername 找 peer 为 com.apple.net.utun_control 内核控制（AF_SYSTEM=32、ss_sysaddr=2、CTLIOCGINFO=0xc0644e03 数值写死，Swift 里这些常量导入不可靠）的那个。官方 openTun0 本来就是 KVC 失败再扫 fd，我们之前只抄了第一层。日志记 tun fd 来源，下次一眼分清走的哪条路。
- ctl_info/sockaddr_ctl 不导入 Swift（2026-12-28 Codemagic）：utun fd 扫描用的 Darwin sys/kern_control.h 结构体 Swift 里 cannot find in scope；sing-box-for-apple 的 getTunnelFileDescriptor 来自其 Libbox，源码里不拼结构体。修法：在 SingBoxPlatform.swift 本地定义 CtlInfo（ctl_id UInt32 + ctl_name 96 个 CChar 元组，100 字节）与 SockaddrCtl（sc_len/sc_family UInt8、ss_sysaddr UInt16、sc_id/sc_unit UInt32、sc_reserved 5 个 UInt32，32 字节），布局必须与内核一致。
- 连接不到一分钟自动断（2026-12-28 真机，hy2）：扩展 jetsam 嫌疑三处叠加修。① sing-box log level info 每连接/DNS 一行经 WriteLog 进扩展，appendLog 每行原子重写整个 500 行日志文件；改 warn + 日志上限 200 行 + 文件 flush 节流 1 秒。② Go 内存上限 available-4 把 ~50MB 预算几乎全给 Go 堆，native+gVisor 叠加超限；改 min(available-14,32)、GCPercent 50、command server 日志缓冲 3000→500、cache_file store_fakeip 关。③ NWPathMonitor 每次回调都 updateDefaultInterface 使 libbox 重绑出站；按接口名去重。另加每 15 秒内存日志 + stopTunnel 记录 reason，断开后工具页日志能分清 jetsam 还是用户停。
- Clash YAML 一等格式（2026-12-28 用户要求）：编辑器/配置列表/导入导出/iCloud 同步全是 YAML 原文（导入保留注释与锚点），JSON profile 只做内部转换；UI 改模式/组默认会从内部 JSON 重新生成 YAML（锚点/注释此时丢失，已知限制）。全字段映射：dns（fake-ip-filter/nameserver-policy/fallback）、sniffer、tun、log-level、mixed-port、external-controller/secret；proxies 支持 type: tsubasa（选中切 tsubasa 内核，sing-box 配置里剔除）；proxy-providers 拉取合并进 use 组并按 interval 定时更新；锚点/合并键 yaml.v3 原生支持（测试覆盖）；PROCESS-NAME/UID 解析保留映射 process_name/user_id，但 iOS 隧道拿不到来源应用、不生效，导入时明示。
- DNS 全字段 + 规则/代理/配置列表 + 测速 (2026-12-28 用户 Stash 截图要求): DNS 页字段全部真映射 sing-box——nameserver-policy 之前忽略服务器值一律 dns-local (bug), 现在按值建 server; fallback/default-nameserver (bootstrap domain_resolver)/proxy-server-nameserver (route default_domain_resolver)/direct-nameserver/hosts (hosts server predefined, sing-box v1.12.7 option/dns.go 核对)/fallback-filter domain/fake-ip-filter-mode whitelist/enhanced-mode/skip-cert-verify (tls insecure)/user-agent (DoH headers) 都进编译; fallback-filter geoip/ipcidr sing-box 不能双路竞速, 用 CN 分流近似并在 UI 明示; dns listen iOS 无 dns 入站 (protocol/dns 是出站), 只写回 YAML。nameserver 纯 IP 是 UDP (Clash 语义), 默认模板用 https DoH 条目防泄露。规则重复 (GEOSITE cn 两次截图): UI 硬编码内置行 + 配置规则叠加, 且 YAML 生成无条件追加 CN 两行; 修法三层去重——转换器 exact duplicate 折叠、编译/YAML 内置只补缺失半边、UI 内置行只在规则未覆盖时显示。协议补全 Stash 类型表: DIRECT/HTTP/SOCKS5/Shadowsocks/Trojan/AnyTLS/Hysteria/Hysteria2/VLESS/VMess (含 base64 JSON 链接)/TUIC/tsubasa 真接入 sing-box; Snell/TrustTunnel sing-box v1.12 无 outbound, 节点保留 YAML、编译排除、UI 明示, 不假装能连。代理链 dialer-proxy 编译为 detour (DIRECT 不写 detour 键, 同 dns-local FATAL 坑), interface-name 编译 bind_interface, 备注/延迟测试 URL 存 node_meta 并写回 YAML 自定义字段。扫码用 AVFoundation, project.yml 必须加 NSCameraUsageDescription 否则闪退。测速 Cloudflare __down/__up/meta 真测, 延迟中位数/抖动标准差, 曲线 Swift Charts (iOS 16)。
- 网络设置 (2026-12-28 Stash 截图): mixed-port 与局域网访问之前各加一个 mixed-in 入站, 同 tag 冲突会启动失败——合并为一个入站, external 只改 listen 地址。Happy Eyeballs 在 sing-box v1.12 没有 route.default_domain_strategy 字段 (check 直接 unknown field), 真字段是 default_domain_resolver {server, strategy: prefer_ipv4} + default_fallback_delay 300ms。拒绝 AAAA 用 DNS 规则 {query_type:[AAAA], action:reject}, 真二进制 check 过。切换打断走 clash API DELETE /connections; 延迟测试方法 GET 经代理 (clash delay) / TCP 直连节点 (扩展内 NWConnection 计时); 并发数控制测全部的分批大小。
- 配置列表 (2026-12-28): 多配置勾选/更新时间/复制, URL/二维码/文件/粘贴导入, 订阅链接创建后存 sourceURL 一键更新, 空配置, 文本编辑 + 可视化编辑器 (模式/兜底/节点/规则/DNS 结构化入口), 导出 YAML。订阅纯链接列表 (非 YAML) 合并节点进当前配置。
- 不支持的协议不做入口 (2026-12-28 用户定): Snell/TrustTunnel 已全删——类型表/表单/链接解析/Clash 转换/YAML 写回/明示文案/测试/README 全部移除, 导入含这两类按不支持跳过, 不保留占位。
- 扩展内存专项 (2026-12-28 用户要求防闪退): 规则集 base64 懒解码、只写 config 引用的、已有同尺寸不重写、不再包级 map 常驻; Go GCPercent 25、内存上限 min(available-16,28); command server 日志 500→100、扩展日志 200→100 行+单行截 512+flush 5 秒、内存 watch 30 秒且只在低水位/变化大时记、stop 记 min-available 峰值; sing-box config 紧凑 JSON+log timestamp 关+cache_file store_rdrc 关; 首页 LazyVStack、仪表盘轮询 2→5 秒。真机峰值以工具页日志 min-available 为准, 本地测不了 jetsam。
- 机场地区分流 (2026-12-28): group filter/exclude-filter/include-all 必须存进 ProfileGroup 并在 MergeProviderNodes 按节点名正则过滤, 之前只在导入时对本地节点用一次、provider 节点全进组; 纯 proxy-providers 无 proxies 的配置要放行 (机场-only), selector use-only 组 DefaultTag 防 members[0] 越界。代理页加机场入口自动建 Proxy+HK/TW/JP/SG/US 地区组。
- Swift 语法括号/guard (2026-12-28 Codemagic TunnelModel.swift:18/528/536): NodeItem 多一个 } 报 extraneous; testDelay 把 var 赋值和 if 塞进 guard 条件报 expected else。修法删多余括号, guard 只放绑定/布尔条件, 赋值与分支移出 guard。推送前扫全部 Swift 文件括号平衡。
- 同名函数重复声明 (2026-12-28 Codemagic TunnelModel closeAllConnections 441/1283): 切换打断新加扩展消息版与旧连接列表 App 直打 127.0.0.1:9090 版重名, invalid redeclaration。保留扩展消息版 (9090 只在扩展内 sing-box 运行时存在, App 直打不可靠, 同测速坑), 删旧版; sendProviderMessage 用回调形式, await 形式报 unnecessary effect marker 警告。推送前扫同文件同签名函数, 不同类型同名 (kindName/run/save/hasNext 等) 不算。
