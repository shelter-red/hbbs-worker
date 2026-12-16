# RustDesk serverless server（Cloudflare Worker 版）

<!-- dash-content-start -->

这是用 [Durable Object](https://developers.cloudflare.com/durable-objects/) 实现的 RustDesk HBBS/HBBR WebSocket 服务。

在 Cloudflare 上把 `HBBS_RELAY_URL` 设为 WebSocket 源 `wss://your-domain`。升级时保留已有的 `HBBS_SIGN_SK`。**两端**原生客户端都要开启「使用 WebSocket」，ID 服务器和中继服务器填同一个裸域名，API 服务器填 `https://your-domain`。API 这一项只用来选择 TLS；本 Worker 不实现可选的账户 API。

RustDesk 1.5.5 在打开 `/ws/relay` 之前，会先核对服务端下发的中继地址是否与本机配置一致，所以不要在地址后追加路径或会话 ID。首个二进制 `RequestRelay` 帧里带一张短期票据，两端连到同一个中继 Durable Object，按票据和角色配对。只缓冲配对前最早的握手帧。注册和中继连接都支持休眠。

安装依赖后，用 Node 22.18+ 运行 `npm test` 做本地签名 WebSocket 集成测试。`TEST_RELAY_ORIGIN=https://your-domain npm test` 会对一个显式指定、已启用签名的部署跑同样的检查，使用随机临时测试身份。

## 可选：WebRTC P2P（原生客户端，RustDesk 1.5.5+）

开启 WebSocket 后，传统路径只能走中继。在控制端设置里打开「启用 WebRTC P2P 连接」，客户端会先尝试直连，失败再回退到中继。Worker 只在两端之间转发提议、应答和 trickle ICE 候选，不终结媒体通道。这一功能需要 `HBBS_SIGN_SK`：被控端会签名自己的身份，控制端用服务端的签名来验证。协商过程中两端会交换各自的网络地址。

如果某台设备在控制端保存过「强制中继」，客户端会对这台设备完全跳过 WebRTC，手机端也没有开关可以改；删掉该设备的保存记录后重新连接即可。控制端配置了代理时同样不会启用 WebRTC。

打开 https://rustdesk.com/web/ ，在网络设置里填你的 Worker 地址，即可通过网页控制桌面。

## 可选：端到端加密验证（原生客户端）

不做这一步，原生客户端每次连接都会提示「无法验证端到端加密」。要得到已验证的会话，需要给 Worker 一对自己的 Ed25519 密钥：

1. **生成密钥对**（需要 Node.js）。在仓库目录里先 `pnpm install` 再运行，或在任意空目录里先 `npm install tweetnacl`：

```bash
   node -e "const n=require('tweetnacl');const k=n.sign.keyPair();console.log('PUBLIC (client Key field):');console.log(Buffer.from(k.publicKey).toString('base64'));console.log('SECRET (worker secret HBBS_SIGN_SK):');console.log(Buffer.from(k.secretKey).toString('base64'))"
```

   会输出一把 **公钥**（44 个字符）和一把 **私钥**（88 个字符），两者必须配对使用。

2. **把私钥存到 Worker 上：** Cloudflare 控制台 → Compute (Workers & Pages) → 你的 Worker → Settings → Variables and Secrets → Add。类型选 `Secret`，名称填 `HBBS_SIGN_SK`，值填私钥，保存并部署。
3. **把公钥填到每个控制端：** 设置 → 网络 → ID/中继服务器 → **Key**（在 ID 服务器、中继服务器、API 服务器旁边）。粘贴时不要带空格或换行，确认后重启 RustDesk。现有公钥可从 `https://your-domain/server-key.pub` 取得，信任前请与服务端管理员核对。这里不要粘贴 GitHub 部署公钥或任何私钥。

没有设置 `HBBS_SIGN_SK` 时行为不变。以后要更换密钥对，就用新的一对重做这三步；客户端里旧的公钥会不再匹配。私钥必须保密：持有它的人可以向信任对应公钥的客户端冒充你的服务器。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/lichon/hbbs-worker)

<!-- dash-content-end -->

## 开始使用

先安装依赖：

```bash
npm install
# 或
yarn install
# 或
pnpm install
# 或
bun install
```

然后启动开发服务器（用你选定的包管理器）：

```bash
npm run dev
```

## 部署到生产

| 命令                | 作用                       |
| :------------------ | :------------------------- |
| `npm run deploy`    | 把应用部署到 Cloudflare    |
| `npm wrangler tail` | 实时查看所有 Worker 的日志 |
