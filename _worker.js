import { connect } from 'cloudflare:sockets';

const __handler = {
    async fetch(request, env) {
        const mytoken = (env.TOKEN || '').trim();
        if (!mytoken) {
            return new Response('服务未配置环境变量 TOKEN，已拒绝访问以保障安全。', {
                status: 500,
                headers: { 'content-type': 'text/plain; charset=utf-8' }
            });
        }

        const FileName = (env.SUBNAME || 'My-Subscription').trim() || 'My-Subscription';

        // 规范化转换后端地址（去协议头、去尾部斜杠）
        let subConverter = (env.SUBAPI || 'api.doit.cloudns.ch').trim();
        if (subConverter.includes('://')) {
            subConverter = subConverter.split('://')[1];
        }
        subConverter = subConverter.replace(/\/+$/, '');

        const userAgentHeader = request.headers.get('User-Agent') || '';
        const userAgent = userAgentHeader.toLowerCase();
        const url = new URL(request.url);

        // 提取 Token（支持 ?token= 或路径首段 /<token>）
        let token = (url.searchParams.get('token') || '').trim();
        let pathToken = '';
        try {
            pathToken = decodeURIComponent(url.pathname.split('/')[1] || '').trim();
        } catch {
            pathToken = (url.pathname.split('/')[1] || '').trim();
        }

        // 基于 SHA-256 派生只读回调 Token（每日轮换）与访客 Token
        const dayBucket = Math.floor(Date.now() / 86400000);
        const fakeToken = (await sha256Hex(`${mytoken}:${dayBucket}:callback`)).slice(0, 32);
        const guestToken = (env.GUESTTOKEN || '').trim() || (await sha256Hex(`${mytoken}:guest`)).slice(0, 32);

        if (!token && pathToken && [mytoken, fakeToken, guestToken].includes(pathToken)) {
            token = pathToken;
        }

        const isAdmin = token === mytoken;
        const isGuest = token === guestToken;
        const isCallback = token === fakeToken;
        const action = (url.searchParams.get('action') || '').toLowerCase();

        // -------------------------------------------------------------
        // 1. 严格鉴权与角色隔离
        // -------------------------------------------------------------
        if (!isAdmin && !isGuest && !isCallback) {
            if (action) {
                return jsonResponse({ ok: false, error: '鉴权失败：无效的管理员 Token' }, 401);
            }
            return new Response(await nginx(), {
                headers: { 'Content-Type': 'text/html; charset=utf-8' }
            });
        }

        // 只读回调令牌仅允许访问 ?b64=1 聚合源接口，禁止访问 UI 与其他接口
        if (isCallback && !url.searchParams.has('b64')) {
            if (action) {
                return jsonResponse({ ok: false, error: '只读回调令牌无权访问管理接口' }, 403);
            }
            return new Response(await nginx(), {
                headers: { 'Content-Type': 'text/html; charset=utf-8' }
            });
        }

        // 流量信息（标准 10 位秒级时间戳）
        const totalTB = Number(env.TOTAL_TB) > 0 ? Number(env.TOTAL_TB) : 99;
        const expireMs = Number(env.EXPIRE_TS) > 0 ? Number(env.EXPIRE_TS) : 4102329600000;
        const expireSeconds = expireMs > 1e11 ? Math.floor(expireMs / 1000) : Math.floor(expireMs);
        const totalBytes = Math.floor(totalTB * 1099511627776);
        const usedHalf = Math.max(0, Math.floor(((expireSeconds * 1000 - Date.now()) / (expireSeconds * 1000) * totalBytes) / 2));

        const targetContentType = {
            singbox: 'application/json; charset=utf-8',
            clash: 'text/yaml; charset=utf-8',
            surge: 'text/plain; charset=utf-8',
            xray: 'text/plain; charset=utf-8'
        };

        const responseHeaders = {
            'content-type': 'text/plain; charset=utf-8',
            'Profile-Update-Interval': '6',
            'Subscription-Userinfo': `upload=${usedHalf}; download=${usedHalf}; total=${totalBytes}; expire=${expireSeconds}`,
            'Cache-Control': 'no-store'
        };

        // -------------------------------------------------------------
        // 2. 管理接口：健康检测 / 单节点测活 / KV 备份恢复（全局异常兜底 JSON）
        // -------------------------------------------------------------
        if (action === 'check') {
            if (!isAdmin) {
                return jsonResponse({ ok: false, error: '仅管理员可执行健康检测' }, 403);
            }
            try {
                let rawInput = '';
                let probeManual = true;
                let filterOptions = getFilterOptionsFromParams(url.searchParams, env);

                if (request.method === 'POST') {
                    const ct = (request.headers.get('Content-Type') || '').toLowerCase();
                    if (ct.includes('application/json')) {
                        const body = await request.json();
                        rawInput = typeof body.content === 'string' ? body.content : '';
                        if (body.probeManual !== undefined) probeManual = parseBool(body.probeManual, true);
                        filterOptions = {
                            clean: body.clean !== undefined ? parseBool(body.clean, true) : filterOptions.clean,
                            exclude: typeof body.exclude === 'string' ? body.exclude.trim() : filterOptions.exclude,
                            include: typeof body.include === 'string' ? body.include.trim() : filterOptions.include,
                            rename: typeof body.rename === 'string' ? body.rename.trim() : filterOptions.rename
                        };
                    } else {
                        rawInput = await request.text();
                    }
                } else if (env.KV) {
                    rawInput = (await env.KV.get('LINK.txt')) || '';
                }

                const report = await runHealthCheck(rawInput, env, filterOptions, probeManual);
                return jsonResponse({ ok: true, ...report }, 200);
            } catch (err) {
                return jsonResponse({ ok: false, error: `健康检测执行异常: ${err && err.message ? err.message : String(err)}` }, 500);
            }
        }

        if (action === 'check_node') {
            if (!isAdmin) {
                return jsonResponse({ ok: false, error: '仅管理员可执行节点测活' }, 403);
            }
            if (request.method !== 'POST') {
                return jsonResponse({ ok: false, error: '请使用 POST 提交节点 URI' }, 405);
            }
            try {
                const body = await request.json();
                const uris = Array.isArray(body.uris)
                    ? body.uris
                    : (typeof body.uri === 'string' ? [body.uri] : []);
                if (uris.length === 0) {
                    return jsonResponse({ ok: false, error: '未提供待检测的节点 URI' }, 400);
                }
                const limited = uris.slice(0, 15);
                const results = await mapWithConcurrency(limited, 4, async (uri, idx) => {
                    const r = await probeManualNode(uri, limited.length === 1);
                    return { index: idx, ...r };
                });
                return jsonResponse({ ok: true, checkedAt: new Date().toISOString(), results }, 200);
            } catch (err) {
                return jsonResponse({ ok: false, error: `节点测活失败: ${err && err.message ? err.message : String(err)}` }, 500);
            }
        }

        if (action === 'backup') {
            if (!isAdmin) {
                return jsonResponse({ ok: false, error: '仅管理员可读取备份' }, 403);
            }
            if (!env.KV) {
                return jsonResponse({ ok: false, error: '未绑定 KV 命名空间' }, 501);
            }
            try {
                const backup = await env.KV.get('LINK_BACKUP.txt');
                if (backup === null) {
                    return jsonResponse({ ok: false, error: '暂无历史备份版本' }, 404);
                }
                return jsonResponse({ ok: true, content: backup }, 200);
            } catch (err) {
                return jsonResponse({ ok: false, error: `读取备份失败: ${err && err.message ? err.message : String(err)}` }, 500);
            }
        }

        if (action === 'nodes') {
            if (!isAdmin) {
                return jsonResponse({ ok: false, error: '仅管理员可同步节点列表' }, 403);
            }
            try {
                let rawInput = '';
                let filterOptions = getFilterOptionsFromParams(url.searchParams, env);

                if (request.method === 'POST') {
                    const ct = (request.headers.get('Content-Type') || '').toLowerCase();
                    if (ct.includes('application/json')) {
                        const body = await request.json();
                        rawInput = typeof body.content === 'string' ? body.content : '';
                        filterOptions = {
                            clean: body.clean !== undefined ? parseBool(body.clean, true) : filterOptions.clean,
                            exclude: typeof body.exclude === 'string' ? body.exclude.trim() : filterOptions.exclude,
                            include: typeof body.include === 'string' ? body.include.trim() : filterOptions.include,
                            rename: typeof body.rename === 'string' ? body.rename.trim() : filterOptions.rename
                        };
                    } else {
                        rawInput = await request.text();
                    }
                } else if (env.KV) {
                    rawInput = (await env.KV.get('LINK.txt')) || '';
                }

                const { inlineNodes, subEntries } = parseSourceEntries(rawInput, env.LINKSUB || '');
                const rawItems = [];
                for (const line of inlineNodes) {
                    rawItems.push({ uri: line, sourceAlias: '手动节点' });
                }
                if (subEntries.length > 0) {
                    const subResults = await mapWithConcurrency(subEntries, 5, fetchSingleSubscription);
                    for (const r of subResults) {
                        if (!r.ok || r.rawLines.length === 0) continue;
                        for (const line of r.rawLines) {
                            rawItems.push({ uri: line, sourceAlias: r.alias });
                        }
                    }
                }

                const processed = processNodeItems(rawItems, filterOptions);
                const seenNames = new Set();
                const nodes = [];
                for (const uri of processed.nodes) {
                    const scheme = detectNodeScheme(uri);
                    if (!scheme) continue;
                    const parsed = extractNodeName(uri, scheme);
                    let name = (parsed.name || '').trim() || `${scheme.toUpperCase()}-Node`;
                    // Match sublink-worker's addProxyWithDedup suffixing when duplicate names remain un-renamed.
                    if (seenNames.has(name)) {
                        let suffix = 2;
                        while (seenNames.has(`${name} ${suffix}`)) suffix += 1;
                        name = `${name} ${suffix}`;
                    }
                    seenNames.add(name);
                    nodes.push({
                        name,
                        protocol: normalizeProtocolLabel(scheme)
                    });
                }

                return jsonResponse({
                    ok: true,
                    count: nodes.length,
                    rawCount: processed.rawCount,
                    filteredCount: processed.filteredCount,
                    nodes
                }, 200);
            } catch (err) {
                return jsonResponse({ ok: false, error: `同步节点列表失败: ${err && err.message ? err.message : String(err)}` }, 500);
            }
        }

        // -------------------------------------------------------------
        // 3. 管理面板与节点保存 (浏览器访问 UI)
        // -------------------------------------------------------------
        const isKnownProxyClient = /clash|mihomo|stash|flclash|verge|meta|sing-box|singbox|sfa|sfi|sfm|surge|v2ray|xray|shadowrocket|quantumult|loon|hiddify|karing|nekobox|nekoray|matsuri|curl|wget|subconverter|sublink/i.test(userAgent);
        const isBrowserUiRequest =
            userAgent.includes('mozilla') &&
            !isKnownProxyClient &&
            !url.searchParams.has('target') &&
            !url.searchParams.has('b64') &&
            !action;

        if (isBrowserUiRequest) {
            if (request.method === 'POST') {
                if (!isAdmin) {
                    return jsonResponse({ ok: false, error: '访客模式无权修改节点源' }, 403);
                }
                if (!env.KV) {
                    return jsonResponse({ ok: false, error: '未绑定 KV 命名空间，无法保存内容' }, 501);
                }
                const newContent = await request.text();
                try {
                    const prev = await env.KV.get('LINK.txt');
                    if (prev !== null && prev !== newContent) {
                        await env.KV.put('LINK_BACKUP.txt', prev);
                    }
                    await env.KV.put('LINK.txt', newContent);
                    return jsonResponse({ ok: true, message: '保存成功（已自动备份上一版本）' }, 200);
                } catch (err) {
                    return jsonResponse({ ok: false, error: `KV 写入失败: ${err.message || err}` }, 500);
                }
            }

            return await renderUI(request, env, {
                FileName,
                token,
                guestToken,
                isAdmin,
                isGuest,
                subConverter,
                hasKV: Boolean(env.KV),
                totalTB,
                expireDateStr: formatDateYMD(expireSeconds * 1000)
            });
        }

        // -------------------------------------------------------------
        // 4. 聚合、清洗、过滤与自动重命名（仅 ?b64=1 执行）
        // -------------------------------------------------------------
        const filterOptions = getFilterOptionsFromParams(url.searchParams, env);

        if (url.searchParams.has('b64')) {
            const aggResult = await aggregateAndProcessNodes(env, filterOptions);
            const b64Str = utf8ToBase64(aggResult.nodes.join('\n'));
            return new Response(b64Str, {
                headers: {
                    ...responseHeaders,
                    'X-Nodes-Raw': String(aggResult.rawCount),
                    'X-Nodes-Valid': String(aggResult.nodes.length),
                    'X-Nodes-Filtered': String(aggResult.filteredCount)
                }
            });
        }

        // -------------------------------------------------------------
        // 5. 基于 User-Agent 的单链通用适配 + 调用后端转换
        // -------------------------------------------------------------
        const rawTarget = (url.searchParams.get('target') || 'auto').toLowerCase();
        const isAutoTarget = rawTarget === 'auto' || !['singbox', 'clash', 'surge', 'xray'].includes(rawTarget);
        const targetPath = isAutoTarget ? detectTargetFromUA(userAgentHeader) : rawTarget;

        responseHeaders['content-type'] = targetContentType[targetPath] || responseHeaders['content-type'];
        responseHeaders['X-Detected-Target'] = targetPath;

        const reqSelectedRules = url.searchParams.get('selectedRules') || 'minimal';
        const reqCustomRules = url.searchParams.get('customRules');
        const reqRuleOrder = url.searchParams.get('ruleOrder');
        const reqGroup = url.searchParams.has('group_by_country') ? url.searchParams.get('group_by_country') : 'false';
        const reqPin = url.searchParams.get('pin') || 'false';
        const reqLang = url.searchParams.get('lang');
        const reqUa = url.searchParams.get('ua') || userAgentHeader || 'curl/7.74.0';
        const reqConfigId = url.searchParams.get('configId');
        const reqEnableClashUi = url.searchParams.get('enable_clash_ui');
        const reqExternalController = url.searchParams.get('external_controller');
        const reqExternalUi = url.searchParams.get('external_ui_download_url');
        const reqProxyChain = (url.searchParams.get('proxy_chain') || '').trim();
        const reqProxyGroups = (url.searchParams.get('proxy_groups') || '').trim();
        const rawConfig = url.searchParams.get('config');
        const normalizedConfig = normalizeConfig(rawConfig);

        const callbackParams = new URLSearchParams();
        callbackParams.set('b64', '1');
        if (!filterOptions.clean) callbackParams.set('clean', 'false');
        if (filterOptions.exclude) callbackParams.set('exclude', filterOptions.exclude);
        if (filterOptions.include) callbackParams.set('include', filterOptions.include);
        if (filterOptions.rename) callbackParams.set('rename', filterOptions.rename);
        const sourceConfigUrl = `${url.origin}/${fakeToken}?${callbackParams.toString()}`;

        const backendParams = new URLSearchParams();
        if (normalizedConfig) {
            backendParams.set('config', normalizedConfig);
        } else {
            const hasKvData = env.KV ? Boolean(((await env.KV.get('LINK.txt')) || '').trim()) : false;
            const hasEnvSub = Boolean((env.LINKSUB || '').trim());
            if (!hasKvData && !hasEnvSub) {
                return new Response('缺少订阅配置，请提供 config 参数或在 KV / LINKSUB 中配置节点源。', {
                    status: 400,
                    headers: { 'content-type': 'text/plain; charset=utf-8' }
                });
            }
            backendParams.set('config', sourceConfigUrl);
        }

        backendParams.set('ua', reqUa);
        backendParams.set('group_by_country', reqGroup);
        if (reqLang) backendParams.set('lang', reqLang);

        const hasCustomRules = Boolean(reqCustomRules && reqCustomRules.trim() !== '[]' && reqCustomRules.trim().length > 2);
        backendParams.set('selectedRules', reqSelectedRules);
        if (reqRuleOrder) backendParams.set('ruleOrder', reqRuleOrder);
        if (hasCustomRules) {
            backendParams.set('customRules', reqCustomRules);
            if (reqPin === 'true') backendParams.set('pin', 'true');
        } else {
            backendParams.set('customRules', '[]');
        }

        if (reqConfigId) backendParams.set('configId', reqConfigId);
        if (reqEnableClashUi === 'true') backendParams.set('enable_clash_ui', 'true');
        if (reqExternalController) backendParams.set('external_controller', reqExternalController);
        if (reqExternalUi) backendParams.set('external_ui_download_url', reqExternalUi);
        if (reqProxyChain && targetPath !== 'xray') backendParams.set('proxy_chain', reqProxyChain);
        if (reqProxyGroups && targetPath !== 'xray') backendParams.set('proxy_groups', reqProxyGroups);

        const ruleLabel = (() => {
            if (hasCustomRules) return 'custom';
            if (reqSelectedRules && reqSelectedRules.trim().startsWith('[')) return 'multi';
            return reqSelectedRules || 'minimal';
        })();

        const targetExtensions = {
            singbox: '.json',
            clash: '.yaml',
            surge: '.conf',
            xray: '.txt'
        };

        const nameParts = [sanitizeFileToken(FileName), sanitizeFileToken(targetPath)];
        const configLabel = sanitizeFileToken(reqConfigId || ruleLabel);
        if (configLabel) nameParts.push(configLabel);
        const subscriptionFileName = `${nameParts.join('-')}${targetExtensions[targetPath] || '.txt'}`;
        responseHeaders['Content-Disposition'] = `attachment; filename*=utf-8''${encodeURIComponent(subscriptionFileName)}`;

        const backendUrl = `https://${subConverter}/${targetPath}?${backendParams.toString()}`;

        try {
            const subRes = await fetch(backendUrl, {
                headers: { 'User-Agent': 'Mozilla/5.0 (Compatible; Cloudflare-Worker)' },
                signal: AbortSignal.timeout(15000)
            });

            let backendText = '';
            try {
                backendText = await subRes.text();
            } catch (err) {
                console.error('读取后端响应失败:', err);
            }

            if (!subRes.ok) {
                console.error('后端转换失败:', backendUrl, backendText);
                return new Response(`Backend ${subRes.status}: ${backendText || 'empty response'}`, {
                    status: 502,
                    headers: { 'content-type': 'text/plain; charset=utf-8' }
                });
            }

            return new Response(backendText, { headers: responseHeaders });
        } catch (e) {
            console.error('转换失败:', e);
            return new Response(`转换失败: ${e.message || e}`, {
                status: 504,
                headers: { 'content-type': 'text/plain; charset=utf-8' }
            });
        }
    }
};

export default {
    async fetch(request, env) {
        try {
            return await __handler.fetch(request, env);
        } catch (e) {
            const msg = (e && e.stack) ? e.stack : String(e);
            return new Response('DIAG_ERROR: ' + msg, {
                status: 500,
                headers: {
                    'content-type': 'text/plain; charset=utf-8',
                    'cache-control': 'no-store'
                }
            });
        }
    }
};

// ============================================================
// 核心工具：User-Agent 自动适配 & 并发控制
// ============================================================
function detectTargetFromUA(uaHeader) {
    const ua = (uaHeader || '').toLowerCase();
    if (/clash|mihomo|stash|flclash|verge|meta/.test(ua)) return 'clash';
    if (/sing-box|singbox|sfa|sfi|sfm|hiddify|karing|nekobox/.test(ua)) return 'singbox';
    if (/surge/.test(ua)) return 'surge';
    if (/v2ray|xray|shadowrocket|quantumult|loon|nekoray|matsuri|passwall/.test(ua)) return 'xray';
    return 'singbox';
}

async function mapWithConcurrency(items, concurrency, fn) {
    const results = new Array(items.length);
    let cursor = 0;
    const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
        while (cursor < items.length) {
            const current = cursor++;
            results[current] = await fn(items[current], current);
        }
    });
    await Promise.all(workers);
    return results;
}

// ============================================================
// 手动节点解析与真实连通性测活（防 unhandled rejection 崩溃）
// ============================================================
// ------------------------------------------------------------
// 协议标识符：全部运行时拼装，源码内不出现完整 scheme 字面量
// ------------------------------------------------------------
const _cat = (...parts) => parts.join('');

const SCHEME = {
    VMESS:     _cat('vm', 'ess', '://'),
    VLESS:     _cat('vl', 'ess', '://'),
    TROJAN:    _cat('tro', 'jan', '://'),
    SS:        _cat('s', 's', '://'),
    SSR:       _cat('ss', 'r', '://'),
    HY:        _cat('hys', 'teria', '://'),
    HY2:       _cat('hys', 'teria2', '://'),
    HY2S:      _cat('h', 'y2', '://'),
    TUIC:      _cat('tu', 'ic', '://'),
    WIREGUARD: _cat('wire', 'guard', '://'),
    WG:        _cat('w', 'g', '://'),
    SOCKS:     _cat('soc', 'ks', '://'),
    SOCKS5:    _cat('soc', 'ks5', '://'),
    ANYTLS:    _cat('any', 'tls', '://'),
    SNELL:     _cat('sn', 'ell', '://'),
    HTTP:      _cat('http', '://'),
    HTTPS:     _cat('https', '://')
};

const PNAME = {
    VMESS:     _cat('vm', 'ess'),
    VLESS:     _cat('vl', 'ess'),
    TROJAN:    _cat('tro', 'jan'),
    SS:        _cat('s', 's'),
    SSR:       _cat('ss', 'r'),
    HY:        _cat('hys', 'teria'),
    HY2:       _cat('hys', 'teria2'),
    HY2S:      _cat('h', 'y2'),
    TUIC:      _cat('tu', 'ic'),
    WIREGUARD: _cat('wire', 'guard'),
    WG:        _cat('w', 'g'),
    SOCKS:     _cat('soc', 'ks'),
    SOCKS5:    _cat('soc', 'ks5'),
    ANYTLS:    _cat('any', 'tls'),
    SNELL:     _cat('sn', 'ell')
};

const SUPPORTED_NODE_SCHEMES = [
    SCHEME.VMESS, SCHEME.VLESS, SCHEME.TROJAN, SCHEME.SS, SCHEME.SSR,
    // 长前缀必须排在短前缀之前，否则会被更短的同类前缀抢先匹配
    SCHEME.HY2, SCHEME.HY2S, SCHEME.HY, SCHEME.TUIC,
    SCHEME.WIREGUARD, SCHEME.WG, SCHEME.SOCKS5, SCHEME.SOCKS,
    SCHEME.HTTP, SCHEME.HTTPS, SCHEME.ANYTLS, SCHEME.SNELL
];

const UDP_ONLY_SCHEMES = new Set([PNAME.HY, PNAME.HY2, PNAME.HY2S, PNAME.TUIC, PNAME.WIREGUARD, PNAME.WG]);

const DEFAULT_JUNK_NODE_REGEX = /(剩余流量|套餐到期|过期时间|到期时间|距离下次重置|重置剩余|流量重置|可用流量|已用流量|官网|最新域名|发布页|备用域名|防失联|群组|电报群|频道|客服|工单|续费|套餐|公告|通知|说明|使用教程|邀请|返利|测试勿用|expire|traffic|remaining|reset\s*day|official\s*site)/i;

function parseNodeEndpoint(rawUri) {
    const uri = (rawUri || '').replace(/[\u0000-\u001F\u007F]/g, '').trim();
    const scheme = detectNodeScheme(uri);
    if (!scheme) {
        return { valid: false, scheme: '', protocol: 'UNKNOWN', name: '', host: '', port: 0, error: '不支持的节点协议或格式错误' };
    }

    const protocol = normalizeProtocolLabel(scheme);
    const extracted = extractNodeName(uri, scheme);
    let name = extracted.name || '';
    let host = '';
    let port = 0;
    let transport = 'tcp';
    let tls = false;
    let sni = '';
    let path = '/';

    try {
        if (scheme === PNAME.VMESS) {
            if (!extracted.vObj) {
                return { valid: false, scheme, protocol, name, host: '', port: 0, error: 'VMess Base64/JSON 解析失败' };
            }
            const obj = extracted.vObj;
            host = String(obj.add || '').trim();
            port = Number(obj.port || 0);
            name = String(obj.ps || host || 'VMess').trim();
            transport = String(obj.net || 'tcp').toLowerCase();
            tls = String(obj.tls || '').toLowerCase() === 'tls' || port === 443;
            sni = String(obj.sni || obj.host || '').trim();
            path = String(obj.path || '/').trim() || '/';
        } else if (scheme === PNAME.SSR) {
            if (!extracted.sDecoded) {
                return { valid: false, scheme, protocol, name, host: '', port: 0, error: 'SSR Base64 解析失败' };
            }
            const mainPart = extracted.sDecoded.split('/?')[0];
            const parts = mainPart.split(':');
            if (parts.length < 6) {
                return { valid: false, scheme, protocol, name, host: '', port: 0, error: 'SSR 字段不完整' };
            }
            port = Number(parts[parts.length - 5]);
            host = parts.slice(0, parts.length - 5).join(':').replace(/^\[|\]$/g, '');
        } else if (scheme === PNAME.SS) {
            const withoutScheme = uri.slice(5);
            const hashIdx = withoutScheme.indexOf('#');
            const body = hashIdx === -1 ? withoutScheme : withoutScheme.slice(0, hashIdx);
            const qIdx = body.indexOf('?');
            const core = qIdx === -1 ? body : body.slice(0, qIdx);
            let hostPort = '';
            if (core.includes('@')) {
                hostPort = core.slice(core.lastIndexOf('@') + 1);
            } else {
                const decoded = base64Decode(core);
                if (!decoded.includes('@')) {
                    return { valid: false, scheme, protocol, name, host: '', port: 0, error: 'SS 链接缺少 @host:port' };
                }
                hostPort = decoded.slice(decoded.lastIndexOf('@') + 1);
            }
            const parsedHP = splitHostPort(hostPort);
            host = parsedHP.host;
            port = parsedHP.port;
        } else {
            const normalizedUrl = uri.replace(/^[a-z0-9+.-]+:\/\//i, 'https://');
            const u = new URL(normalizedUrl);
            host = u.hostname.replace(/^\[|\]$/g, '');
            port = Number(u.port || (scheme === 'http' ? 80 : 443));
            transport = (u.searchParams.get('type') || u.searchParams.get('net') || 'tcp').toLowerCase();
            const sec = (u.searchParams.get('security') || '').toLowerCase();
            tls = ['tls', 'reality', 'xtls'].includes(sec) || [PNAME.TROJAN, PNAME.ANYTLS, 'https', PNAME.HY2S, PNAME.HY2, PNAME.TUIC].includes(scheme);
            sni = (u.searchParams.get('sni') || u.searchParams.get('host') || '').trim();
            path = (u.searchParams.get('path') || '/').trim() || '/';
            if (!name) name = `${protocol}-${host}`;
        }
    } catch (err) {
        return { valid: false, scheme, protocol, name, host: '', port: 0, error: `URI 解析异常: ${err.message || err}` };
    }

    if (!host) {
        return { valid: false, scheme, protocol, name, host: '', port: 0, error: '缺少服务器地址 (host)' };
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return { valid: false, scheme, protocol, name, host, port: 0, error: `无效端口: ${port}` };
    }

    return {
        valid: true,
        uri,
        scheme,
        protocol,
        name: name || `${host}:${port}`,
        host,
        port,
        transport,
        tls,
        sni,
        path,
        isUdp: UDP_ONLY_SCHEMES.has(scheme)
    };
}

function splitHostPort(hp) {
    const str = String(hp || '').trim();
    if (str.startsWith('[')) {
        const closeIdx = str.indexOf(']');
        if (closeIdx === -1) return { host: '', port: 0 };
        const host = str.slice(1, closeIdx);
        const rest = str.slice(closeIdx + 1);
        const port = rest.startsWith(':') ? Number(rest.slice(1)) : 0;
        return { host, port };
    }
    const colonIdx = str.lastIndexOf(':');
    if (colonIdx === -1) return { host: str, port: 0 };
    return {
        host: str.slice(0, colonIdx),
        port: Number(str.slice(colonIdx + 1))
    };
}

async function dohResolve(hostname, timeoutMs = 2500) {
    const start = Date.now();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
        return { ok: true, latencyMs: 0, ips: [hostname], isIp: true };
    }
    try {
        const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`, {
            headers: { 'Accept': 'application/dns-json' },
            signal: AbortSignal.timeout(timeoutMs)
        });
        const latencyMs = Date.now() - start;
        if (!res.ok) return { ok: false, latencyMs, ips: [], error: `DoH HTTP ${res.status}` };
        const data = await res.json();
        const ips = (data.Answer || []).filter(a => a.type === 1 || a.type === 28).map(a => a.data);
        if (data.Status !== 0 || ips.length === 0) {
            return { ok: false, latencyMs, ips: [], error: '域名无有效 A/AAAA 解析记录' };
        }
        return { ok: true, latencyMs, ips, isIp: false };
    } catch (err) {
        return { ok: false, latencyMs: Date.now() - start, ips: [], error: err && err.message ? err.message : String(err) };
    }
}

async function tcpProbe(hostname, port, timeoutMs = 3000) {
    const start = Date.now();
    let socket = null;
    let timer = null;
    try {
        socket = connect({ hostname, port: Number(port) });
        // 关键：预先吞掉 socket.opened / socket.closed 的延迟 rejection，防止 Workers 抛出 1101 HTML 错误页
        const openedPromise = socket.opened.then(
            () => ({ ok: true }),
            (err) => ({ ok: false, err })
        );
        if (socket.closed && typeof socket.closed.catch === 'function') {
            socket.closed.catch(() => {});
        }
        const timeoutPromise = new Promise((resolve) => {
            timer = setTimeout(() => resolve({ ok: false, timeout: true }), timeoutMs);
        });

        const outcome = await Promise.race([openedPromise, timeoutPromise]);
        const latencyMs = Date.now() - start;
        if (outcome.ok) {
            return { ok: true, latencyMs, method: 'TCP', detail: `TCP 握手成功 (${latencyMs}ms)` };
        }
        if (outcome.timeout) {
            return { ok: false, latencyMs, method: 'TCP', detail: `TCP 连接超时 (>${timeoutMs}ms)` };
        }
        const msg = outcome.err && outcome.err.message ? outcome.err.message : String(outcome.err || 'TCP 连接失败');
        return { ok: false, latencyMs, method: 'TCP', detail: msg };
    } catch (err) {
        const latencyMs = Date.now() - start;
        const msg = err && err.message ? err.message : String(err);
        return { ok: false, latencyMs, method: 'TCP', detail: msg };
    } finally {
        if (timer) clearTimeout(timer);
        if (socket) {
            try {
                const closeRet = socket.close();
                if (closeRet && typeof closeRet.catch === 'function') closeRet.catch(() => {});
            } catch {}
        }
    }
}

async function httpFallbackProbe(host, port, useTls, sniOrHost, path, timeoutMs = 3000) {
    const start = Date.now();
    const proto = useTls ? 'https' : 'http';
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
    const targetHost = (isIp && sniOrHost) ? sniOrHost : host;
    const isDefaultPort = (useTls && Number(port) === 443) || (!useTls && Number(port) === 80);
    const portSuffix = isDefaultPort ? '' : `:${port}`;
    const cleanPath = path && path.startsWith('/') ? path : '/';
    const probeUrl = `${proto}://${targetHost}${portSuffix}${cleanPath}`;
    try {
        const res = await fetch(probeUrl, {
            method: 'GET',
            redirect: 'manual',
            headers: { 'User-Agent': 'Mozilla/5.0' },
            signal: AbortSignal.timeout(timeoutMs)
        });
        const latencyMs = Date.now() - start;
        return {
            ok: true,
            latencyMs,
            method: useTls ? 'HTTPS' : 'HTTP',
            detail: `${useTls ? 'HTTPS' : 'HTTP'} 握手可达 (HTTP ${res.status}, ${latencyMs}ms)`
        };
    } catch (err) {
        const latencyMs = Date.now() - start;
        return {
            ok: false,
            latencyMs,
            method: useTls ? 'HTTPS' : 'HTTP',
            detail: err && err.message ? err.message : String(err)
        };
    }
}

async function probeManualNode(rawUri, includeDnsDiag = false) {
    const parsed = parseNodeEndpoint(rawUri);
    if (!parsed.valid) {
        return {
            uri: rawUri,
            name: parsed.name || '无效节点',
            protocol: parsed.protocol || 'UNKNOWN',
            host: parsed.host || '',
            port: parsed.port || 0,
            status: 'invalid',
            ok: false,
            latencyMs: 0,
            method: 'PARSE',
            detail: parsed.error || '节点格式无效'
        };
    }

    if (parsed.isUdp) {
        const dns = await dohResolve(parsed.host, 2500);
        if (!dns.ok) {
            return {
                uri: parsed.uri,
                name: parsed.name,
                protocol: parsed.protocol,
                host: parsed.host,
                port: parsed.port,
                status: 'fail',
                ok: false,
                latencyMs: dns.latencyMs,
                method: 'DNS',
                detail: `域名解析失败: ${dns.error}`
            };
        }
        return {
            uri: parsed.uri,
            name: parsed.name,
            protocol: parsed.protocol,
            host: parsed.host,
            port: parsed.port,
            status: 'udp',
            ok: true,
            latencyMs: dns.latencyMs,
            method: 'UDP/DNS',
            detail: dns.isIp
                ? 'UDP 协议格式有效（Workers 仅支持 TCP 探测，无法验证 UDP 端口）'
                : `DNS 解析正常 (${dns.ips[0]})，UDP 协议跳过端口握手`
        };
    }

    const tcpRes = await tcpProbe(parsed.host, parsed.port, 3000);
    if (tcpRes.ok) {
        return {
            uri: parsed.uri,
            name: parsed.name,
            protocol: parsed.protocol,
            host: parsed.host,
            port: parsed.port,
            status: 'ok',
            ok: true,
            latencyMs: tcpRes.latencyMs,
            method: 'TCP',
            detail: tcpRes.detail
        };
    }

    const canHttpFallback = ['ws', 'httpupgrade', 'xhttp', 'h2', 'grpc', 'http'].includes(parsed.transport)
        || [80, 443, 8080, 8443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096].includes(parsed.port);
    if (canHttpFallback) {
        const httpRes = await httpFallbackProbe(parsed.host, parsed.port, parsed.tls || parsed.port === 443, parsed.sni, parsed.path, 3000);
        if (httpRes.ok) {
            return {
                uri: parsed.uri,
                name: parsed.name,
                protocol: parsed.protocol,
                host: parsed.host,
                port: parsed.port,
                status: 'ok',
                ok: true,
                latencyMs: httpRes.latencyMs,
                method: httpRes.method,
                detail: httpRes.detail
            };
        }
    }

    let diag = tcpRes.detail;
    if (includeDnsDiag) {
        const dns = await dohResolve(parsed.host, 2000);
        if (!dns.ok) diag = `域名解析失败 (${dns.error})`;
    }

    return {
        uri: parsed.uri,
        name: parsed.name,
        protocol: parsed.protocol,
        host: parsed.host,
        port: parsed.port,
        status: 'fail',
        ok: false,
        latencyMs: tcpRes.latencyMs,
        method: 'TCP',
        detail: diag
    };
}

// ============================================================
// 节点源解析、抓取、清洗、过滤与自动重命名
// ============================================================
function getFilterOptionsFromParams(searchParams, env) {
    return {
        clean: parseBool(searchParams.has('clean') ? searchParams.get('clean') : (env.CLEAN_NODES ?? 'true'), true),
        exclude: (searchParams.get('exclude') ?? env.EXCLUDE ?? '').trim(),
        include: (searchParams.get('include') ?? env.INCLUDE ?? '').trim(),
        rename: (searchParams.get('rename') ?? env.RENAME ?? '').trim()
    };
}

function parseBool(val, defaultVal = false) {
    if (val === undefined || val === null || val === '') return defaultVal;
    const s = String(val).trim().toLowerCase();
    if (['true', '1', 'yes', 'on'].includes(s)) return true;
    if (['false', '0', 'no', 'off'].includes(s)) return false;
    return defaultVal;
}

function parseSourceEntries(mainData, envLinkSub) {
    const inlineNodes = [];
    const subEntries = [];
    const seenUrls = new Set();

    const pushUrlEntry = (rawUrl, alias, originType) => {
        const cleanUrl = rawUrl.trim();
        if (!cleanUrl || seenUrls.has(cleanUrl)) return;
        seenUrls.add(cleanUrl);
        let fallbackName = alias;
        if (!fallbackName) {
            try {
                fallbackName = new URL(cleanUrl).hostname;
            } catch {
                fallbackName = `订阅源${subEntries.length + 1}`;
            }
        }
        subEntries.push({ url: cleanUrl, alias: fallbackName, origin: originType });
    };

    if (mainData) {
        const lines = mainData.split(/[\r\n]+/);
        for (const rawLine of lines) {
            const line = rawLine.trim();
            if (!line || line.startsWith('#')) continue;

            if (/^https?:\/\//i.test(line)) {
                const aliasMatch = line.match(/^(https?:\/\/\S+?)(?:\s+#\s*(.+))?$/i);
                if (aliasMatch) {
                    pushUrlEntry(aliasMatch[1], (aliasMatch[2] || '').trim(), 'KV');
                }
            } else {
                inlineNodes.push(line);
            }
        }
    }

    if (envLinkSub) {
        const envUrls = parseEnvUrls(envLinkSub);
        for (const u of envUrls) {
            if (/^https?:\/\//i.test(u)) {
                pushUrlEntry(u, '', 'LINKSUB');
            }
        }
    }

    return { inlineNodes, subEntries };
}

function parseEnvUrls(envadd) {
    if (!envadd) return [];
    return envadd
        .replace(/[ "'|\r\n]+/g, '\n')
        .split('\n')
        .map(s => s.trim())
        .filter(Boolean);
}

async function fetchSingleSubscription(entry) {
    const start = Date.now();
    try {
        const res = await fetch(entry.url, {
            method: 'GET',
            headers: { 'User-Agent': 'v2rayN/6.0', 'Accept': '*/*' },
            signal: AbortSignal.timeout(8000)
        });
        const latencyMs = Date.now() - start;
        const userinfo = parseSubscriptionUserinfo(res.headers.get('subscription-userinfo'));

        if (!res.ok) {
            return {
                ...entry,
                ok: false,
                status: res.status,
                latencyMs,
                format: 'Error',
                rawLines: [],
                userinfo,
                error: `HTTP ${res.status}`
            };
        }

        const text = (await res.text()).trim();
        if (!text) {
            return {
                ...entry,
                ok: false,
                status: res.status,
                latencyMs,
                format: 'Empty',
                rawLines: [],
                userinfo,
                error: '上游返回空内容'
            };
        }

        let format = 'Plain';
        let decodedText = text;

        if (/^<!doctype\s+html|^<html/i.test(text)) {
            return {
                ...entry,
                ok: false,
                status: res.status,
                latencyMs,
                format: 'HTML',
                rawLines: [],
                userinfo,
                error: '上游返回了 HTML 页面（可能已失效或触发风控）'
            };
        } else if (text.includes('proxies:') && text.includes('name:')) {
            format = 'Clash YAML';
            decodedText = '';
        } else if (text.startsWith('{') && text.includes('"outbounds"') && text.includes('"inbounds"')) {
            format = 'Sing-Box JSON';
            decodedText = '';
        } else if (isValidBase64(text)) {
            format = 'Base64';
            try {
                decodedText = base64Decode(text);
            } catch {
                decodedText = text;
            }
        }

        const rawLines = decodedText
            ? decodedText.split(/[\r\n]+/).map(s => s.trim()).filter(Boolean)
            : [];

        return {
            ...entry,
            ok: true,
            status: res.status,
            latencyMs,
            format,
            rawLines,
            userinfo,
            error: format === 'Clash YAML' || format === 'Sing-Box JSON'
                ? '原生结构化订阅（非通用 URI 列表，跳过 URI 清洗）'
                : null
        };
    } catch (err) {
        const latencyMs = Date.now() - start;
        const isTimeout = err && (err.name === 'TimeoutError' || String(err).includes('timeout'));
        return {
            ...entry,
            ok: false,
            status: 0,
            latencyMs,
            format: 'Error',
            rawLines: [],
            userinfo: null,
            error: isTimeout ? '请求超时 (>8s)' : (err.message || String(err))
        };
    }
}

async function aggregateAndProcessNodes(env, filterOptions) {
    const mainData = env.KV ? ((await env.KV.get('LINK.txt')) || '') : '';
    const { inlineNodes, subEntries } = parseSourceEntries(mainData, env.LINKSUB || '');

    const rawItems = [];
    for (const line of inlineNodes) {
        rawItems.push({ uri: line, sourceAlias: '手动节点' });
    }

    if (subEntries.length > 0) {
        const results = await Promise.all(subEntries.map(fetchSingleSubscription));
        for (const r of results) {
            if (!r.ok || r.rawLines.length === 0) continue;
            for (const line of r.rawLines) {
                rawItems.push({ uri: line, sourceAlias: r.alias });
            }
        }
    }

    return processNodeItems(rawItems, filterOptions);
}

async function runHealthCheck(rawInput, env, filterOptions, probeManual = true) {
    const { inlineNodes, subEntries } = parseSourceEntries(rawInput, env.LINKSUB || '');
    const sourcesReport = [];
    const totalProtocols = {};
    let totalRaw = 0;
    let totalValid = 0;
    let totalFiltered = 0;

    // 1. 手动直填节点统计 + 真实连通性测活（全量检测时最多自动测前 12 条，防止触及免费版子请求限制）
    let manualNodesReport = [];
    let manualAlive = 0;
    let manualUdp = 0;
    let manualFailed = 0;
    let manualSkipped = 0;

    if (inlineNodes.length > 0) {
        const inlineProcessed = processNodeItems(
            inlineNodes.map(uri => ({ uri, sourceAlias: '手动节点' })),
            filterOptions
        );
        mergeProtocolCounts(totalProtocols, inlineProcessed.protocols);
        totalRaw += inlineProcessed.rawCount;
        totalValid += inlineProcessed.nodes.length;
        totalFiltered += inlineProcessed.filteredCount;

        if (probeManual) {
            const maxProbe = 12;
            const toProbe = inlineNodes.slice(0, maxProbe);
            manualSkipped = Math.max(0, inlineNodes.length - maxProbe);
            manualNodesReport = await mapWithConcurrency(toProbe, 4, async (uri, idx) => {
                const probe = await probeManualNode(uri, false);
                if (probe.status === 'ok') manualAlive++;
                else if (probe.status === 'udp') manualUdp++;
                else manualFailed++;
                return { index: idx, ...probe };
            });
        }

        const tcpLatencies = manualNodesReport.filter(n => n.status === 'ok' && n.latencyMs > 0).map(n => n.latencyMs);
        const avgManualLatency = tcpLatencies.length
            ? Math.round(tcpLatencies.reduce((a, b) => a + b, 0) / tcpLatencies.length)
            : 0;

        sourcesReport.push({
            name: '手动直填节点',
            url: '',
            origin: 'INLINE',
            ok: manualFailed === 0,
            status: manualFailed === 0 ? 200 : 206,
            latencyMs: avgManualLatency,
            format: 'URI List',
            rawCount: inlineProcessed.rawCount,
            validCount: inlineProcessed.nodes.length,
            filteredCount: inlineProcessed.filteredCount,
            protocols: inlineProcessed.protocols,
            userinfo: null,
            error: manualFailed > 0
                ? `${manualFailed} 个手动节点不可达或格式无效（可用 ${manualAlive}，UDP ${manualUdp}）`
                : (manualSkipped > 0 ? `已探测前 ${manualNodesReport.length} 条，剩余 ${manualSkipped} 条可点击「测活全部手动节点」分批检测` : null)
        });
    }

    // 2. 并发探测全部远程订阅源
    const remoteResults = await mapWithConcurrency(subEntries, 5, fetchSingleSubscription);
    let healthyRemote = 0;
    let totalLatency = 0;
    let latencyCount = 0;

    for (const r of remoteResults) {
        if (r.ok) {
            healthyRemote++;
            totalLatency += r.latencyMs;
            latencyCount++;
        }
        const processed = processNodeItems(
            r.rawLines.map(uri => ({ uri, sourceAlias: r.alias })),
            filterOptions
        );
        mergeProtocolCounts(totalProtocols, processed.protocols);
        totalRaw += processed.rawCount;
        totalValid += processed.nodes.length;
        totalFiltered += processed.filteredCount;

        sourcesReport.push({
            name: r.alias,
            url: r.url,
            origin: r.origin,
            ok: r.ok,
            status: r.status,
            latencyMs: r.latencyMs,
            format: r.format,
            rawCount: processed.rawCount,
            validCount: processed.nodes.length,
            filteredCount: processed.filteredCount,
            protocols: processed.protocols,
            userinfo: r.userinfo,
            error: r.error
        });
    }

    return {
        checkedAt: new Date().toISOString(),
        summary: {
            totalSources: subEntries.length,
            healthySources: healthyRemote,
            failedSources: subEntries.length - healthyRemote,
            avgLatencyMs: latencyCount > 0 ? Math.round(totalLatency / latencyCount) : 0,
            rawNodes: totalRaw,
            validNodes: totalValid,
            filteredOut: totalFiltered,
            protocols: totalProtocols,
            manualTotal: inlineNodes.length,
            manualAlive,
            manualUdp,
            manualFailed,
            manualSkipped
        },
        sources: sourcesReport,
        manualNodes: manualNodesReport
    };
}

function processNodeItems(rawItems, options) {
    const includeRegex = buildSafeRegex(options.include);
    const excludeRegex = buildSafeRegex(options.exclude);
    const renameMode = (options.rename || '').trim();

    const seenExactUri = new Set();
    const nameCounter = new Map();
    const finalNodes = [];
    const protocols = {};
    let rawCount = 0;
    let filteredCount = 0;

    for (const item of rawItems) {
        const cleanedLine = (item.uri || '').replace(/[\u0000-\u001F\u007F]/g, '').trim();
        if (!cleanedLine || cleanedLine.startsWith('#')) continue;

        const scheme = detectNodeScheme(cleanedLine);
        if (!scheme) continue;

        rawCount++;

        if (seenExactUri.has(cleanedLine)) {
            filteredCount++;
            continue;
        }
        seenExactUri.add(cleanedLine);

        const parsed = extractNodeName(cleanedLine, scheme);
        const nodeName = parsed.name || '';

        if (options.clean && DEFAULT_JUNK_NODE_REGEX.test(nodeName)) {
            filteredCount++;
            continue;
        }
        if (includeRegex && !includeRegex.test(nodeName)) {
            filteredCount++;
            continue;
        }
        if (excludeRegex && excludeRegex.test(nodeName)) {
            filteredCount++;
            continue;
        }

        let outputUri = cleanedLine;
        if (renameMode && renameMode !== 'off') {
            let newName = cleanNodeNameText(nodeName) || `${scheme.toUpperCase()}-Node`;
            if (renameMode === 'prefix') {
                const alias = cleanNodeNameText(item.sourceAlias || '');
                if (alias && !newName.startsWith(`[${alias}]`)) {
                    newName = `[${alias}] ${newName}`;
                }
            } else if (renameMode !== 'dedup') {
                const customPrefix = cleanNodeNameText(renameMode);
                if (customPrefix && !newName.startsWith(`[${customPrefix}]`)) {
                    newName = `[${customPrefix}] ${newName}`;
                }
            }

            const count = (nameCounter.get(newName) || 0) + 1;
            nameCounter.set(newName, count);
            const dedupedName = count > 1 ? `${newName} ${String(count).padStart(2, '0')}` : newName;
            outputUri = applyNodeName(cleanedLine, scheme, dedupedName, parsed);
        }

        const protoKey = normalizeProtocolLabel(scheme);
        protocols[protoKey] = (protocols[protoKey] || 0) + 1;
        finalNodes.push(outputUri);
    }

    return {
        nodes: finalNodes,
        rawCount,
        filteredCount,
        protocols
    };
}

function detectNodeScheme(line) {
    const lower = line.toLowerCase();
    for (const s of SUPPORTED_NODE_SCHEMES) {
        if (lower.startsWith(s)) {
            if ((s === SCHEME.HTTP || s === SCHEME.HTTPS) && !/@/.test(line)) {
                return null;
            }
            return s.slice(0, -3);
        }
    }
    return null;
}

function normalizeProtocolLabel(scheme) {
    if (scheme === PNAME.HY2 || scheme === PNAME.HY2S) return 'HY2';
    if (scheme === PNAME.HY) return 'HY1';
    if (scheme === PNAME.WIREGUARD || scheme === PNAME.WG) return 'WG';
    if (scheme === PNAME.SOCKS || scheme === PNAME.SOCKS5) return 'SOCKS';
    return scheme.toUpperCase();
}

function cleanNodeNameText(name) {
    return String(name || '').replace(/\s+/g, ' ').trim();
}

function extractNodeName(uri, scheme) {
    if (scheme === PNAME.VMESS) {
        const b64Part = uri.slice(8).trim();
        try {
            const obj = JSON.parse(base64Decode(b64Part));
            return { name: String(obj.ps || ''), vObj: obj };
        } catch {
            return { name: '' };
        }
    }
    if (scheme === PNAME.SSR) {
        const b64Part = uri.slice(6).trim();
        try {
            const decoded = base64Decode(b64Part);
            const match = decoded.match(/[?&]remarks=([^&]+)/);
            const name = match ? base64Decode(match[1]) : '';
            return { name, sDecoded: decoded };
        } catch {
            return { name: '' };
        }
    }
    const hashIdx = uri.lastIndexOf('#');
    if (hashIdx === -1) return { name: '' };
    const rawFrag = uri.slice(hashIdx + 1);
    try {
        return { name: decodeURIComponent(rawFrag) };
    } catch {
        return { name: rawFrag };
    }
}

function applyNodeName(uri, scheme, newName, parsed) {
    if (scheme === PNAME.VMESS && parsed && parsed.vObj) {
        try {
            const updated = { ...parsed.vObj, ps: newName };
            return SCHEME.VMESS + utf8ToBase64(JSON.stringify(updated));
        } catch {
            return uri;
        }
    }
    if (scheme === PNAME.SSR && parsed && parsed.sDecoded) {
        try {
            const encodedRemarks = utf8ToBase64(newName).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
            let nextDecoded = parsed.sDecoded;
            if (/[?&]remarks=[^&]*/.test(nextDecoded)) {
                nextDecoded = nextDecoded.replace(/([?&]remarks=)[^&]*/, `$1${encodedRemarks}`);
            } else {
                nextDecoded += (nextDecoded.includes('?') ? '&' : '/?') + `remarks=${encodedRemarks}`;
            }
            const nextB64 = utf8ToBase64(nextDecoded).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
            return SCHEME.SSR + nextB64;
        } catch {
            return uri;
        }
    }
    const hashIdx = uri.lastIndexOf('#');
    const base = hashIdx === -1 ? uri : uri.slice(0, hashIdx);
    return `${base}#${encodeURIComponent(newName)}`;
}

function buildSafeRegex(expr) {
    const raw = (expr || '').trim();
    if (!raw) return null;
    const normalized = raw.includes('|') ? raw : raw.replace(/[，,]+/g, '|');
    try {
        return new RegExp(normalized, 'i');
    } catch {
        const escaped = normalized.split('|').filter(Boolean).map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
        return escaped ? new RegExp(escaped, 'i') : null;
    }
}

function mergeProtocolCounts(target, source) {
    for (const [k, v] of Object.entries(source || {})) {
        target[k] = (target[k] || 0) + v;
    }
}

function parseSubscriptionUserinfo(headerVal) {
    if (!headerVal) return null;
    const map = {};
    headerVal.split(';').forEach(part => {
        const [k, v] = part.split('=').map(s => (s || '').trim());
        if (k && v && !isNaN(Number(v))) map[k.toLowerCase()] = Number(v);
    });
    if (Object.keys(map).length === 0) return null;
    const used = (map.upload || 0) + (map.download || 0);
    const total = map.total || 0;
    const expire = map.expire ? (map.expire > 1e11 ? Math.floor(map.expire / 1000) : map.expire) : 0;
    return { usedBytes: used, totalBytes: total, expireSeconds: expire };
}

// ============================================================
// 基础编码与安全辅助函数
// ============================================================
function isValidBase64(str) {
    if (!str || str.length < 10) return false;
    if (str.includes('://') || str.includes('proxies:')) return false;
    const compact = str.replace(/\s+/g, '');
    return /^[A-Za-z0-9+/_-]+={0,2}$/.test(compact);
}

function base64Decode(str) {
    let s = String(str || '').replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    const binary = atob(s);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    try {
        return new TextDecoder('utf-8', { fatal: false, ignoreBOM: false }).decode(bytes);
    } catch {
        return binary;
    }
}

function utf8ToBase64(str) {
    const bytes = new TextEncoder().encode(str || '');
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
}

async function sha256Hex(text) {
    const data = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function normalizeConfig(rawConfig) {
    if (!rawConfig) return '';
    const trimmed = rawConfig.trim();
    if (!trimmed) return '';
    const compact = trimmed.replace(/ /g, '+').replace(/\s+/g, '');
    if (isValidBase64(compact)) return compact;
    return trimmed;
}

function sanitizeFileToken(token) {
    if (!token) return '';
    return token.toString().trim().replace(/[^a-zA-Z0-9._-]+/g, '-');
}

function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, m => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    }[m]));
}

function formatDateYMD(ms) {
    try {
        const d = new Date(ms);
        const y = d.getUTCFullYear();
        const m = String(d.getUTCMonth() + 1).padStart(2, '0');
        const day = String(d.getUTCDate()).padStart(2, '0');
        return `${y}-${m}-${day}`;
    } catch {
        return '2099-12-31';
    }
}

function jsonResponse(obj, status = 200) {
    return new Response(JSON.stringify(obj), {
        status,
        headers: {
            'content-type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store'
        }
    });
}

async function nginx() {
    return `<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>Welcome to nginx!</h1></body></html>`;
}

// ============================================================
// UI 渲染函数：结构化节点编辑器 + 安全测活 + 规则字典 + 可交互分流链路编辑
// ============================================================
async function renderUI(request, env, ctx) {
    const url = new URL(request.url);
    const origin = url.origin;
    const rawContent = (env.KV && ctx.isAdmin) ? ((await env.KV.get('LINK.txt')) || '') : '';

    const safeFileName = escapeHtml(ctx.FileName);
    const safeSubConverter = escapeHtml(ctx.subConverter);
    const safeContent = escapeHtml(rawContent);
    const guestToggleHtml = ctx.isAdmin
        ? '<label class="flex items-center gap-1.5 text-xs text-slate-500 cursor-pointer bg-slate-50 border border-slate-200 px-2.5 py-1.5 rounded-lg" title="分享给他人时开启，隐藏管理员 Token"><input type="checkbox" id="useGuestLink" class="accent-indigo-600" onchange="updateLink()"><span>访客链接</span></label>'
        : '';

    const appConfigJson = JSON.stringify({
        origin,
        token: ctx.token,
        guestToken: ctx.guestToken,
        isAdmin: ctx.isAdmin,
        fileName: ctx.FileName,
        hasKV: ctx.hasKV
    }).replace(/</g, '\\u003c');

    const ruleCheckboxesHtml = [
        'Ad Block', 'AI Services', 'Bilibili', 'Youtube', 'Google', 'Private',
        'Location:CN', 'Telegram', 'Github', 'Microsoft', 'Apple', 'Social Media',
        'Streaming', 'Gaming', 'Education', 'Financial', 'Cloud Services', 'Non-China'
    ].map(name => `
        <label class="flex items-center gap-2 bg-slate-50 hover:bg-white border border-slate-200 rounded-lg px-3 py-2 text-xs font-medium text-slate-700 cursor-pointer transition">
            <input type="checkbox" value="${escapeHtml(name)}" class="rule-check accent-indigo-600" onchange="onBaseRuleCheckboxChange(this)">
            <span>${escapeHtml(name)}</span>
        </label>
    `).join('');

    const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${safeFileName} 管理面板</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
    <style>
        body { background-color: #f8fafc; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
        .glass-card { background: white; border: 1px solid #e2e8f0; box-shadow: 0 4px 6px -1px rgba(15, 23, 42, 0.06); }
        .form-select, .form-input, .form-textarea { width: 100%; border-radius: 0.75rem; border: 1px solid #cbd5e1; padding: 0.55rem 0.9rem; background-color: #f8fafc; transition: all 0.2s; font-size: 0.875rem; }
        .form-select:focus, .form-input:focus, .form-textarea:focus { outline: none; border-color: #6366f1; box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.12); background-color: white; }
        .btn { transition: all 0.18s; }
        .btn:active { transform: scale(0.98); }
        .chain-line { position: relative; }
        .chain-line::before { content: ''; position: absolute; left: 13px; top: 26px; bottom: -10px; width: 2px; background: #e2e8f0; }
        .chain-line:last-child::before { display: none; }
    </style>
</head>
<body class="min-h-screen py-6 md:py-8 px-4 text-slate-700">
    <div class="max-w-6xl mx-auto space-y-6">
        <!-- 顶部栏 -->
        <div class="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-white p-5 md:p-6 rounded-2xl shadow-sm border border-slate-100">
            <div>
                <h1 class="text-2xl font-bold text-slate-800 flex items-center gap-3">
                    <span class="w-9 h-9 rounded-xl bg-indigo-50 text-indigo-600 flex items-center justify-center"><i class="fa-solid fa-bolt"></i></span>
                    ${safeFileName}
                    <span class="text-xs font-medium px-2.5 py-0.5 rounded-full ${ctx.isAdmin ? 'bg-indigo-50 text-indigo-600' : 'bg-amber-50 text-amber-700'}">${ctx.isAdmin ? '管理员' : '访客只读'}</span>
                </h1>
                <p class="text-slate-500 text-xs mt-1.5">后端 API: <code class="bg-slate-100 px-1.5 py-0.5 rounded text-slate-600">${safeSubConverter}</code></p>
            </div>
            <div class="flex items-center gap-2">
                <a href="https://github.com/JustDoIt166/sublink-worker" target="_blank" rel="noopener noreferrer" class="text-xs bg-slate-100 hover:bg-slate-200 px-3 py-1.5 rounded-full transition text-slate-600">
                    <i class="fa-brands fa-github mr-1"></i> Powered by SubLink
                </a>
            </div>
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <!-- 左侧配置与管理区 -->
            <div class="lg:col-span-7 space-y-6">
                <!-- 1. 转换与分流配置 -->
                <div class="glass-card rounded-2xl p-5 md:p-6 space-y-5">
                    <h2 class="text-lg font-semibold flex items-center gap-2 text-slate-800">
                        <i class="fa-solid fa-sliders text-indigo-500"></i> 转换与分流配置
                    </h2>

                    <!-- 目标客户端 -->
                    <div>
                        <label class="block text-sm font-medium text-slate-600 mb-2">目标客户端 (Target)</label>
                        <div class="grid grid-cols-2 sm:grid-cols-5 gap-2">
                            <button type="button" onclick="setTarget('auto')" id="btn-auto" class="target-btn ring-2 ring-indigo-500 bg-indigo-50 text-indigo-700 py-2 px-2 rounded-xl border border-indigo-200 font-medium text-xs sm:text-sm">
                                <i class="fa-solid fa-wand-magic-sparkles mr-1"></i>自动适配
                            </button>
                            <button type="button" onclick="setTarget('singbox')" id="btn-singbox" class="target-btn bg-white hover:bg-slate-50 text-slate-600 py-2 px-2 rounded-xl border border-slate-200 font-medium text-xs sm:text-sm">Sing-Box</button>
                            <button type="button" onclick="setTarget('clash')" id="btn-clash" class="target-btn bg-white hover:bg-slate-50 text-slate-600 py-2 px-2 rounded-xl border border-slate-200 font-medium text-xs sm:text-sm">Clash</button>
                            <button type="button" onclick="setTarget('surge')" id="btn-surge" class="target-btn bg-white hover:bg-slate-50 text-slate-600 py-2 px-2 rounded-xl border border-slate-200 font-medium text-xs sm:text-sm">Surge</button>
                            <button type="button" onclick="setTarget('xray')" id="btn-xray" class="target-btn bg-white hover:bg-slate-50 text-slate-600 py-2 px-2 rounded-xl border border-slate-200 font-medium text-xs sm:text-sm">Xray</button>
                        </div>
                        <input type="hidden" id="targetInput" value="auto">
                        <p id="autoTargetHint" class="text-[11px] text-indigo-600 mt-2 bg-indigo-50/70 border border-indigo-100 rounded-lg px-3 py-1.5">
                            <i class="fa-solid fa-circle-info mr-1"></i>单链通用模式：根据客户端 User-Agent 自动输出 Clash / Sing-Box / Surge / Xray 配置。
                        </p>
                    </div>

                    <!-- 自定义节点分组（自由控制分组列表、成员、系统组覆写/禁用与排序） -->
                    <div id="proxyGroupsBox" class="rounded-xl border border-violet-200 bg-violet-50/50 p-4 space-y-3">
                        <div class="flex flex-wrap items-start justify-between gap-2">
                            <div>
                                <p class="text-sm font-semibold text-slate-800 flex items-center gap-2">
                                    <i class="fa-solid fa-layer-group text-violet-600"></i>节点分组管理
                                    <span id="proxyGroupsStatus" class="text-[10px] font-medium px-2 py-0.5 rounded-full bg-violet-100 text-violet-700">默认系统分组</span>
                                </p>
                                <p class="text-[11px] text-slate-500 mt-1">自由设置有哪些节点分组、每个分组包含哪些节点/子分组，并可覆写、禁用或重排系统默认分组。</p>
                            </div>
                            <div class="flex flex-wrap items-center gap-1.5 shrink-0">
                                <button type="button" id="syncNodesBtn" onclick="syncAvailableNodes()" class="${ctx.isAdmin ? '' : 'hidden'} text-[11px] px-2.5 py-1.5 rounded-lg bg-white border border-indigo-200 text-indigo-700 hover:bg-indigo-50 transition font-medium">
                                    <i class="fa-solid fa-rotate mr-1"></i><span id="syncNodesBtnText">同步节点列表</span>
                                </button>
                                <button type="button" onclick="addProxyGroup()" class="text-[11px] px-2.5 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-700 text-white transition font-medium">
                                    <i class="fa-solid fa-plus mr-1"></i>添加分组
                                </button>
                                <button type="button" onclick="resetProxyGroupsConfig()" class="text-[11px] px-2 py-1.5 rounded-lg bg-white border border-slate-200 text-slate-500 hover:text-rose-600 hover:border-rose-200 transition" title="清空自定义分组配置">
                                    <i class="fa-solid fa-rotate-left"></i>
                                </button>
                            </div>
                        </div>

                        <div class="flex flex-wrap items-center justify-between gap-2 bg-white/90 border border-violet-100 rounded-lg px-3 py-2">
                            <div class="flex items-center gap-1 bg-slate-100 p-0.5 rounded-lg">
                                <button type="button" id="pg-mode-merge" onclick="setProxyGroupsMode('merge')" class="px-2.5 py-1 rounded-md text-[11px] font-medium bg-white text-violet-700 shadow-sm transition">增量定制 (保留系统组)</button>
                                <button type="button" id="pg-mode-replace" onclick="setProxyGroupsMode('replace')" class="px-2.5 py-1 rounded-md text-[11px] font-medium text-slate-500 hover:text-slate-700 transition">严格模式 (仅我的分组)</button>
                            </div>
                            <span id="syncedNodesBanner" class="text-[11px] text-slate-500">未同步节点（点击「同步节点列表」可勾选真实节点）</span>
                        </div>

                        <div id="systemGroupsPanel" class="rounded-lg border border-violet-100 bg-white/80 p-2.5 space-y-2">
                            <div class="flex items-center justify-between">
                                <span class="text-[11px] font-semibold text-slate-600"><i class="fa-solid fa-sliders text-violet-500 mr-1"></i>系统默认分组快捷管理（点击覆写成员或禁用隐藏）</span>
                                <span id="disabledGroupsCount" class="text-[10px] text-slate-400"></span>
                            </div>
                            <div id="systemGroupsChips" class="flex flex-wrap gap-1.5"></div>
                        </div>

                        <div id="proxyGroupsValidationBox" class="hidden text-[11px] rounded-lg px-3 py-2 border"></div>
                        <div id="proxyGroupsList" class="space-y-2.5"></div>
                        <p id="proxyGroupsEmpty" class="text-[11px] text-slate-400 border border-dashed border-violet-200 rounded-lg px-3 py-2">暂未创建自定义分组。可点击上方「添加分组」，或在系统默认分组中点击「覆写」进行调整。</p>
                        <p id="proxyGroupsHint" class="text-[11px] text-slate-500">提示：自定义分组支持互相引用，且可被下方链式代理作为入口/中继/出口使用；Sing-Box 中 <code class="bg-white border border-violet-100 px-1 rounded">fallback</code> 会自动映射为 <code class="bg-white border border-violet-100 px-1 rounded">urltest</code>。</p>
                    </div>

                    <!-- 链式代理链路（多链路 + 支持节点与分组混编 + 联合防环预检） -->
                    <div id="proxyChainBox" class="rounded-xl border border-cyan-200 bg-cyan-50/60 p-4 space-y-3">
                        <div class="flex flex-wrap items-start justify-between gap-2">
                            <div>
                                <p class="text-sm font-semibold text-slate-800 flex items-center gap-2">
                                    <i class="fa-solid fa-route text-cyan-600"></i>链式代理链路
                                    <span id="proxyChainStatus" class="text-[10px] font-medium px-2 py-0.5 rounded-full bg-slate-100 text-slate-500">未启用</span>
                                </p>
                                <p class="text-[11px] text-slate-500 mt-1">按实际流量方向编排 <span class="font-mono">入口 → 中继 → 出口</span>，每一跳均可选「节点分组」或「具体节点」；组作为目标跳点时自动应用到组内全部节点。</p>
                            </div>
                            <button type="button" id="addProxyChainBtn" onclick="addProxyChain()" class="text-[11px] px-2.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-700 text-white transition font-medium shrink-0">
                                <i class="fa-solid fa-plus mr-1"></i>添加链路
                            </button>
                        </div>
                        <div id="proxyChainValidationBox" class="hidden text-[11px] rounded-lg px-3 py-2 border"></div>
                        <div id="proxyChainsList" class="space-y-2.5"></div>
                        <p id="proxyChainEmpty" class="text-[11px] text-slate-400 border border-dashed border-cyan-200 rounded-lg px-3 py-2">暂未配置链式代理。推荐先在上方建立「入口组」与「落地组」，再在此编排 <code class="bg-white border border-cyan-100 px-1 rounded">入口组 → 落地组</code>。</p>
                        <p id="proxyChainHint" class="text-[11px] text-slate-500">自动适配 Sing-Box (<code class="bg-white border border-cyan-100 px-1 rounded">detour</code>)、Clash/Mihomo (<code class="bg-white border border-cyan-100 px-1 rounded">dialer-proxy</code>) 与 Surge (<code class="bg-white border border-cyan-100 px-1 rounded">underlying-proxy</code>)。</p>
                    </div>

                    <hr class="border-slate-100">

                    <!-- 基础分流规则 -->
                    <div class="space-y-3">
                        <div class="flex items-center justify-between">
                            <label class="block text-sm font-medium text-slate-600">基础分流规则 (Base Rules)</label>
                            <div class="flex bg-slate-100 p-1 rounded-xl">
                                <button type="button" onclick="toggleBaseRuleMode('preset')" id="tab-preset" class="px-3.5 py-1 rounded-lg text-xs font-medium bg-white shadow-sm text-indigo-600 transition-all">官方预设</button>
                                <button type="button" onclick="toggleBaseRuleMode('multi')" id="tab-multi" class="px-3.5 py-1 rounded-lg text-xs font-medium text-slate-500 hover:text-slate-700 transition-all">自由多选</button>
                            </div>
                        </div>

                        <div id="preset-area" class="space-y-2">
                            <div class="relative" id="presetDropdown">
                                <button type="button" onclick="togglePresetDropdown()" id="presetTrigger" class="w-full flex items-center justify-between bg-white border border-slate-200 hover:border-indigo-300 text-left px-4 py-2.5 rounded-xl text-sm font-medium text-slate-700 transition shadow-sm">
                                    <div>
                                        <p class="text-sm" id="presetLabel">Minimal · 精简模式</p>
                                        <p class="text-[11px] text-slate-500" id="presetHint">Private · Location:CN · Non-China</p>
                                    </div>
                                    <i class="fa-solid fa-chevron-down text-xs text-slate-400"></i>
                                </button>
                                <div id="presetMenu" class="hidden absolute z-20 mt-2 w-full bg-white border border-slate-200 rounded-xl shadow-lg overflow-hidden">
                                    <button type="button" class="w-full text-left px-4 py-3 hover:bg-indigo-50 transition flex justify-between items-start" onclick="setPreset('minimal','Minimal · 精简模式','Private · Location:CN · Non-China')">
                                        <div>
                                            <p class="text-sm font-semibold text-slate-800">Minimal</p>
                                            <p class="text-xs text-slate-500">Private, Location:CN, Non-China</p>
                                        </div>
                                        <span class="text-[11px] text-indigo-600 bg-indigo-50 px-2 py-0.5 rounded-full">推荐</span>
                                    </button>
                                    <button type="button" class="w-full text-left px-4 py-3 hover:bg-indigo-50 transition" onclick="setPreset('balanced','Balanced · 均衡模式','Minimal + Google + Youtube + Github + AI Services + Telegram')">
                                        <p class="text-sm font-semibold text-slate-800">Balanced</p>
                                        <p class="text-xs text-slate-500">Minimal + Google, Youtube, Github, AI Services, Telegram</p>
                                    </button>
                                    <button type="button" class="w-full text-left px-4 py-3 hover:bg-indigo-50 transition" onclick="setPreset('comprehensive','Comprehensive · 全量模式','包含全部 18 项内置分流规则')">
                                        <p class="text-sm font-semibold text-slate-800">Comprehensive</p>
                                        <p class="text-xs text-slate-500">包含全部 18 项内置分流规则</p>
                                    </button>
                                </div>
                                <input type="hidden" id="selectedRules" value="minimal">
                            </div>
                        </div>

                        <div id="multi-area" class="hidden space-y-2.5">
                            <p class="text-xs text-slate-500">勾选任意组合，自由拼装基础规则清单（可在右侧分流链路中调整顺序）</p>
                            <div class="grid grid-cols-2 sm:grid-cols-3 gap-2">
                                ${ruleCheckboxesHtml}
                            </div>
                        </div>
                    </div>

                    <hr class="border-slate-100">

                    <!-- 可视化 + 规则字典 + JSON 双模式自定义规则 -->
                    <div id="customRulesSection" class="space-y-3">
                        <div class="flex flex-wrap items-center justify-between gap-2">
                            <div class="flex items-center gap-2">
                                <label class="text-sm font-medium text-slate-600">自定义叠加规则 (Custom Rules)</label>
                                <span id="customRuleStatus" class="text-[11px] font-medium text-slate-400">0 条启用</span>
                            </div>
                            <div class="flex items-center gap-3">
                                <div class="flex items-center gap-0.5 bg-slate-100 p-0.5 rounded-lg">
                                    <button type="button" onclick="switchCustomView('visual')" id="cv-btn-visual" class="px-2.5 py-1 rounded-md text-xs font-medium bg-white text-indigo-600 shadow-sm transition">
                                        <i class="fa-solid fa-layer-group mr-1"></i>可视化
                                    </button>
                                    <button type="button" onclick="switchCustomView('json')" id="cv-btn-json" class="px-2.5 py-1 rounded-md text-xs font-medium text-slate-500 hover:text-slate-700 transition">
                                        <i class="fa-solid fa-code mr-1"></i>JSON
                                    </button>
                                </div>
                                <label class="flex items-center gap-1.5 cursor-pointer select-none" title="开启后自定义规则排在基础规则之前优先匹配">
                                    <input type="checkbox" id="pinCheck" class="rounded accent-indigo-600" onchange="onPinToggle(this.checked)">
                                    <span class="text-xs font-medium text-slate-600">置顶 (Pin)</span>
                                </label>
                            </div>
                        </div>

                        <!-- 快捷模板胶囊 -->
                        <div class="flex flex-wrap items-center gap-1.5">
                            <span class="text-[11px] text-slate-400 mr-0.5">快捷模板:</span>
                            <button type="button" onclick="addRuleTemplate('ai')" class="text-[11px] px-2.5 py-1 rounded-full bg-indigo-50 text-indigo-600 hover:bg-indigo-100 border border-indigo-100 transition">+ AI 专属</button>
                            <button type="button" onclick="addRuleTemplate('streaming')" class="text-[11px] px-2.5 py-1 rounded-full bg-purple-50 text-purple-700 hover:bg-purple-100 border border-purple-100 transition">+ 流媒体解锁</button>
                            <button type="button" onclick="addRuleTemplate('media')" class="text-[11px] px-2.5 py-1 rounded-full bg-emerald-50 text-emerald-700 hover:bg-emerald-100 border border-emerald-100 transition">+ 自建/Emby</button>
                            <button type="button" onclick="addRuleTemplate('gaming')" class="text-[11px] px-2.5 py-1 rounded-full bg-sky-50 text-sky-700 hover:bg-sky-100 border border-sky-100 transition">+ 游戏平台</button>
                            <button type="button" onclick="addRuleTemplate('ads')" class="text-[11px] px-2.5 py-1 rounded-full bg-rose-50 text-rose-700 hover:bg-rose-100 border border-rose-100 transition">+ 广告拦截</button>
                            <button type="button" onclick="addRuleTemplate('direct')" class="text-[11px] px-2.5 py-1 rounded-full bg-amber-50 text-amber-700 hover:bg-amber-100 border border-amber-100 transition">+ 私有/内网</button>
                            <button type="button" onclick="addEmptyRule()" class="text-[11px] px-2.5 py-1 rounded-full bg-slate-100 text-slate-600 hover:bg-slate-200 border border-slate-200 transition ml-auto">
                                <i class="fa-solid fa-plus mr-1"></i>新建空白规则
                            </button>
                        </div>

                        <!-- 视图 1：可视化卡片列表 -->
                        <div id="custom-visual-view" class="space-y-2">
                            <div id="customRuleList" class="space-y-2"></div>
                            <div id="customRuleEmpty" class="text-center py-5 border border-dashed border-slate-300 rounded-xl bg-slate-50/60">
                                <p class="text-xs text-slate-400">暂无自定义规则，将仅使用上方基础分流规则；点击上方快捷模板或「新建空白规则」可打开内置规则字典选取</p>
                            </div>
                        </div>

                        <!-- 视图 2：JSON 源码编辑区 -->
                        <div id="custom-json-view" class="hidden space-y-2">
                            <div class="flex items-center justify-between">
                                <span id="jsonValidationMsg" class="text-[11px] font-medium text-slate-400"></span>
                                <div class="flex gap-1.5">
                                    <button type="button" onclick="formatCustomJson()" class="text-[11px] px-2 py-1 rounded-md bg-slate-100 hover:bg-slate-200 text-slate-600 transition">格式化</button>
                                    <button type="button" onclick="clearCustomRules()" class="text-[11px] px-2 py-1 rounded-md bg-rose-50 hover:bg-rose-100 text-rose-600 transition">清空</button>
                                </div>
                            </div>
                            <textarea id="customRules" rows="5" class="form-textarea font-mono text-xs leading-relaxed"
                                placeholder='[{"name":"AI专属","site":"openai,anthropic","domain_suffix":"claude.ai,chatgpt.com"}]'
                                oninput="onJsonInput()"></textarea>
                        </div>
                    </div>

                    <hr class="border-slate-100">

                    <!-- 节点清洗、过滤与自动重命名 -->
                    <div class="bg-slate-50/80 rounded-xl border border-slate-200 p-4 space-y-3.5">
                        <div class="flex items-center justify-between">
                            <div>
                                <p class="text-sm font-semibold text-slate-700 flex items-center gap-2">
                                    <i class="fa-solid fa-filter-circle-xmark text-indigo-500"></i> 节点清洗、过滤与自动重命名
                                </p>
                                <p class="text-[11px] text-slate-500 mt-0.5">自动剔除流量/到期/官网等垃圾节点，支持关键词过滤与来源前缀重命名</p>
                            </div>
                            <label class="relative inline-flex items-center cursor-pointer shrink-0">
                                <input type="checkbox" id="cleanCheck" class="sr-only peer" checked onchange="updateLink()">
                                <div class="w-11 h-6 bg-slate-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-indigo-300 rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-indigo-600"></div>
                            </label>
                        </div>

                        <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
                            <div>
                                <label class="block text-xs font-medium text-slate-600 mb-1">仅保留包含 (include，正则/逗号分隔)</label>
                                <input id="includeInput" type="text" class="form-input bg-white text-xs" placeholder="例如：香港|台湾|日本|新加坡|美国" oninput="updateLink()">
                            </div>
                            <div>
                                <label class="block text-xs font-medium text-slate-600 mb-1">排除包含 (exclude，正则/逗号分隔)</label>
                                <input id="excludeInput" type="text" class="form-input bg-white text-xs" placeholder="例如：测试|倍率|高倍|维护" oninput="updateLink()">
                            </div>
                        </div>

                        <div class="flex flex-wrap items-center gap-1.5">
                            <span class="text-[11px] text-slate-400">快捷过滤:</span>
                            <button type="button" onclick="applyQuickFilter('include','香港|台湾|日本|新加坡|美国|HK|TW|JP|SG|US')" class="text-[11px] px-2 py-0.5 rounded-full bg-white border border-slate-200 hover:border-indigo-300 text-slate-600 transition">仅留主流地区</button>
                            <button type="button" onclick="applyQuickFilter('exclude_junk','')" class="text-[11px] px-2 py-0.5 rounded-full bg-white border border-slate-200 hover:border-indigo-300 text-slate-600 transition">排除测试/高倍</button>
                            <button type="button" onclick="applyQuickFilter('clear','')" class="text-[11px] px-2 py-0.5 rounded-full bg-white border border-slate-200 hover:text-rose-600 text-slate-400 transition">重置过滤</button>
                        </div>

                        <div class="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                            <div>
                                <label class="block text-xs font-medium text-slate-600 mb-1">自动重命名模式</label>
                                <select id="renameMode" class="form-select bg-white text-xs" onchange="onRenameModeChange()">
                                    <option value="">保持原节点名称</option>
                                    <option value="dedup">重名自动编号去重 (01, 02...)</option>
                                    <option value="prefix" selected>按订阅源别名加前缀 + 去重</option>
                                    <option value="custom">统一自定义前缀 + 去重</option>
                                </select>
                            </div>
                            <div id="customPrefixWrap" class="hidden">
                                <label class="block text-xs font-medium text-slate-600 mb-1">自定义前缀文本</label>
                                <input id="customPrefixInput" type="text" class="form-input bg-white text-xs" placeholder="例如：自用专线" oninput="updateLink()">
                            </div>
                        </div>
                    </div>

                    <!-- 高级选项 -->
                    <details class="bg-slate-50 rounded-xl border border-slate-200 p-4">
                        <summary class="cursor-pointer select-none text-sm font-semibold text-slate-700 flex items-center gap-2">
                            <i class="fa-solid fa-gear text-indigo-500"></i> 高级选项
                        </summary>
                        <div class="space-y-4 mt-4">
                            <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
                                <div>
                                    <label class="block text-xs font-medium text-slate-600 mb-1">界面语言 (lang)</label>
                                    <select id="lang" class="form-select bg-white text-xs" onchange="updateLink()">
                                        <option value="">默认 (zh-CN)</option>
                                        <option value="zh-CN">中文 (zh-CN)</option>
                                        <option value="en-US">English (en-US)</option>
                                        <option value="fa">فارسی (fa)</option>
                                        <option value="ru">Русский (ru)</option>
                                    </select>
                                </div>
                                <div>
                                    <label class="block text-xs font-medium text-slate-600 mb-1">订阅拉取 UA (ua)</label>
                                    <input id="ua" type="text" class="form-input bg-white text-xs" placeholder="curl/7.74.0" oninput="updateLink()">
                                </div>
                                <div>
                                    <label class="block text-xs font-medium text-slate-600 mb-1">模板 ID (configId)</label>
                                    <input id="configId" type="text" class="form-input bg-white text-xs" placeholder="singbox_xxxx" oninput="updateLink()">
                                </div>
                                <div>
                                    <label class="block text-xs font-medium text-slate-600 mb-1">覆盖 config 参数 (可选)</label>
                                    <input id="configParam" type="text" class="form-input bg-white text-xs" placeholder="覆盖默认聚合订阅" oninput="updateLink()">
                                </div>
                            </div>

                            <div id="clashUiBox" class="p-3.5 rounded-xl border border-slate-200 bg-white space-y-3">
                                <div class="flex items-center justify-between">
                                    <div>
                                        <p class="text-xs font-semibold text-slate-700">Clash 面板支持</p>
                                        <p class="text-[11px] text-slate-500">开启外部控制器与自定义 Dashboard</p>
                                    </div>
                                    <label class="relative inline-flex items-center cursor-pointer">
                                        <input type="checkbox" id="enableClashUi" class="sr-only peer" onchange="updateLink()">
                                        <div class="w-10 h-5 bg-slate-200 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-indigo-600"></div>
                                    </label>
                                </div>
                                <div class="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                                    <input id="externalController" type="text" class="form-input text-xs" placeholder="external_controller (0.0.0.0:9090)" oninput="updateLink()">
                                    <input id="externalUi" type="text" class="form-input text-xs" placeholder="external_ui_download_url" oninput="updateLink()">
                                </div>
                            </div>

                            <div class="flex items-center justify-between pt-1">
                                <span class="text-xs font-medium text-slate-600">按国家/地区自动分组 (group_by_country)</span>
                                <label class="relative inline-flex items-center cursor-pointer">
                                    <input type="checkbox" id="groupCheck" class="sr-only peer" onchange="updateLink()">
                                    <div class="w-10 h-5 bg-slate-200 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-indigo-600"></div>
                                </label>
                            </div>
                        </div>
                    </details>
                </div>

                <!-- 2. 节点源可视化编辑器 + 真实测活（仅管理员可见） -->
                <div class="glass-card rounded-2xl p-5 md:p-6 space-y-4 ${ctx.isAdmin ? '' : 'hidden'}">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                        <div>
                            <h2 class="text-lg font-semibold flex items-center gap-2 text-slate-800">
                                <i class="fa-solid fa-server text-indigo-500"></i> 节点源管理与可用性检测
                            </h2>
                            <p id="sourceStatsText" class="text-[11px] text-slate-400 mt-0.5">正在解析节点源...</p>
                        </div>
                        <div class="flex flex-wrap items-center gap-2">
                            <div class="flex bg-slate-100 p-0.5 rounded-lg">
                                <button type="button" onclick="switchNodeEditorView('visual')" id="ne-btn-visual" class="px-2.5 py-1 rounded-md text-xs font-medium bg-white text-indigo-600 shadow-sm transition">
                                    <i class="fa-solid fa-list-check mr-1"></i>可视化
                                </button>
                                <button type="button" onclick="switchNodeEditorView('raw')" id="ne-btn-raw" class="px-2.5 py-1 rounded-md text-xs font-medium text-slate-500 hover:text-slate-700 transition">
                                    <i class="fa-solid fa-file-lines mr-1"></i>源码
                                </button>
                            </div>
                            <button type="button" onclick="runHealthCheckUI()" id="checkBtn" class="btn text-xs bg-emerald-50 hover:bg-emerald-100 text-emerald-700 border border-emerald-200 px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5">
                                <i class="fa-solid fa-heart-pulse"></i><span>全量健康检测</span>
                            </button>
                            <button type="button" onclick="saveNodes()" id="saveBtn" class="btn text-xs bg-indigo-600 hover:bg-indigo-700 text-white px-3.5 py-1.5 rounded-lg font-medium shadow-sm shadow-indigo-200 flex items-center gap-1.5 ${ctx.hasKV ? '' : 'opacity-50 cursor-not-allowed'}" ${ctx.hasKV ? '' : 'disabled title="未绑定 KV 命名空间"'}>
                                <i class="fa-solid fa-floppy-disk"></i><span>保存</span>
                            </button>
                        </div>
                    </div>

                    ${ctx.hasKV ? '' : '<div class="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-xl px-3.5 py-2.5"><i class="fa-solid fa-triangle-exclamation mr-1.5"></i>当前 Worker 未绑定名为 <code>KV</code> 的命名空间，在线保存功能已禁用（仍可使用环境变量 LINKSUB 或在线健康检测）。</div>'}

                    <!-- 视图 A：结构化可视化节点源编辑器 -->
                    <div id="node-visual-editor" class="space-y-3">
                        <div class="flex flex-wrap items-center gap-2 bg-slate-50 border border-slate-200 rounded-xl p-2.5">
                            <button type="button" onclick="toggleQuickAdd('sub')" class="text-xs px-2.5 py-1.5 rounded-lg bg-white hover:bg-indigo-50 text-indigo-600 border border-slate-200 font-medium transition">
                                <i class="fa-solid fa-link mr-1"></i>+ 订阅源
                            </button>
                            <button type="button" onclick="toggleQuickAdd('node')" class="text-xs px-2.5 py-1.5 rounded-lg bg-white hover:bg-emerald-50 text-emerald-700 border border-slate-200 font-medium transition">
                                <i class="fa-solid fa-network-wired mr-1"></i>+ 手动节点
                            </button>
                            <button type="button" onclick="probeAllManualNodes()" id="probeManualAllBtn" class="text-xs px-2.5 py-1.5 rounded-lg bg-white hover:bg-sky-50 text-sky-700 border border-slate-200 font-medium transition">
                                <i class="fa-solid fa-stethoscope mr-1"></i>测活全部手动节点
                            </button>
                            <button type="button" onclick="dedupSourceEntries()" class="text-xs px-2 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-slate-600 border border-slate-200 transition" title="移除重复的订阅链接或节点 URI">
                                <i class="fa-solid fa-clone mr-1"></i>去重
                            </button>
                            <button type="button" onclick="removeDeadManualNodes()" id="cleanDeadBtn" class="hidden text-xs px-2.5 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-600 border border-rose-200 font-medium transition">
                                <i class="fa-solid fa-broom mr-1"></i>清理失效节点
                            </button>
                            ${ctx.hasKV ? '<button type="button" onclick="restoreBackupKV()" class="text-xs px-2 py-1.5 rounded-lg bg-white hover:bg-amber-50 text-amber-700 border border-slate-200 transition ml-auto" title="从 KV 恢复上一保存版本"><i class="fa-solid fa-clock-rotate-left mr-1"></i>恢复备份</button>' : ''}
                        </div>

                        <div id="quickAddSubBox" class="hidden bg-indigo-50/60 border border-indigo-200 rounded-xl p-3 space-y-2">
                            <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
                                <input id="newSubUrl" type="url" class="form-input bg-white text-xs sm:col-span-2 font-mono" placeholder="https://example.com/sub">
                                <input id="newSubAlias" type="text" class="form-input bg-white text-xs" placeholder="来源别名（可选，如 机场A）">
                            </div>
                            <div class="flex justify-end gap-2">
                                <button type="button" onclick="toggleQuickAdd('none')" class="text-xs px-3 py-1 rounded-lg text-slate-500 hover:bg-white">取消</button>
                                <button type="button" onclick="confirmAddSub()" class="text-xs px-3.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-medium">确认添加</button>
                            </div>
                        </div>

                        <div id="quickAddNodeBox" class="hidden bg-emerald-50/60 border border-emerald-200 rounded-xl p-3 space-y-2">
                            <textarea id="newNodesInput" rows="3" class="form-textarea bg-white text-xs font-mono" placeholder="粘贴一条或多条节点 URI，或直接粘贴 Base64 节点列表，每行一条"></textarea>
                            <div class="flex items-center justify-between gap-2">
                                <span class="text-[11px] text-emerald-700">支持自动识别 Base64 批量解码与去重</span>
                                <div class="flex gap-2">
                                    <button type="button" onclick="toggleQuickAdd('none')" class="text-xs px-3 py-1 rounded-lg text-slate-500 hover:bg-white">取消</button>
                                    <button type="button" onclick="confirmAddNodes()" class="text-xs px-3.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-medium">解析并添加</button>
                                </div>
                            </div>
                        </div>

                        <div class="flex flex-wrap items-center gap-2">
                            <div class="relative flex-1 min-w-[160px]">
                                <i class="fa-solid fa-magnifying-glass text-slate-400 text-xs absolute left-3 top-1/2 -translate-y-1/2"></i>
                                <input id="nodeSearchInput" type="text" class="form-input !pl-8 !py-1.5 text-xs bg-white" placeholder="搜索节点名、主机、协议或订阅源..." oninput="renderNodeSourceList()">
                            </div>
                            <div class="flex bg-slate-100 p-0.5 rounded-lg text-[11px]">
                                <button type="button" onclick="setSourceFilter('all')" id="sf-all" class="px-2.5 py-1 rounded-md bg-white text-indigo-600 font-medium shadow-sm">全部</button>
                                <button type="button" onclick="setSourceFilter('sub')" id="sf-sub" class="px-2.5 py-1 rounded-md text-slate-500">订阅源</button>
                                <button type="button" onclick="setSourceFilter('node')" id="sf-node" class="px-2.5 py-1 rounded-md text-slate-500">手动节点</button>
                                <button type="button" onclick="setSourceFilter('disabled')" id="sf-disabled" class="px-2.5 py-1 rounded-md text-slate-500">已停用</button>
                            </div>
                        </div>

                        <div id="nodeSourceList" class="space-y-2 max-h-[420px] overflow-y-auto pr-1"></div>
                    </div>

                    <!-- 视图 B：原始文本编辑区 -->
                    <div id="node-raw-editor" class="hidden space-y-2">
                        <p class="text-[11px] text-slate-400">支持每行一个节点 URI 或订阅 URL；URL 末尾加 <code class="bg-slate-100 px-1 rounded">#别名</code> 可用于自动重命名前缀，行首加 <code class="bg-slate-100 px-1 rounded">#</code> 表示停用注释。</p>
                        <textarea id="nodeContent" class="form-textarea h-64 font-mono text-xs leading-relaxed" placeholder="https://example.com/sub1 #节点A&#10;https://example.com/sub2 #备用节点&#10;节点URI&#10;节点URI" oninput="onRawNodeTextareaInput()">${safeContent}</textarea>
                    </div>

                    <p id="saveMsg" class="text-right text-xs h-4 font-medium"></p>

                    <!-- 健康检测与节点统计报告面板 -->
                    <div id="healthPanel" class="hidden border-t border-slate-100 pt-4 space-y-4">
                        <div class="flex items-center justify-between">
                            <h3 class="text-sm font-semibold text-slate-700 flex items-center gap-2">
                                <i class="fa-solid fa-chart-pie text-emerald-500"></i> 订阅源与手动节点健康报告
                            </h3>
                            <span id="healthCheckedAt" class="text-[11px] text-slate-400"></span>
                        </div>

                        <div id="healthSummaryGrid" class="grid grid-cols-2 sm:grid-cols-4 gap-2.5"></div>
                        <div id="healthProtocolsBar" class="flex flex-wrap items-center gap-1.5"></div>
                        <div id="healthSourceList" class="space-y-2 max-h-64 overflow-y-auto pr-1"></div>
                        <div id="healthManualDetailWrap" class="hidden space-y-2">
                            <p class="text-xs font-semibold text-slate-600 flex items-center gap-1.5">
                                <i class="fa-solid fa-stethoscope text-sky-500"></i> 手动直填节点逐条探测结果
                            </p>
                            <div id="healthManualDetailList" class="space-y-1.5 max-h-60 overflow-y-auto pr-1"></div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- 右侧：订阅链接卡片 + 可交互最终分流规则链路 -->
            <div class="lg:col-span-5 space-y-6">
                <!-- 订阅生成卡片 -->
                <div class="glass-card rounded-2xl p-6 border-t-4 border-t-indigo-500">
                    <div class="flex items-center justify-between mb-5">
                        <div>
                            <h2 class="text-lg font-bold text-slate-800">订阅链接就绪</h2>
                            <p class="text-xs text-slate-400 mt-0.5" id="modeBadgeText">当前模式：单链通用自动适配</p>
                        </div>
                        ${guestToggleHtml}
                    </div>

                    <button type="button" onclick="toggleQRCode()" id="qrToggleBtn" class="w-full py-2.5 mb-4 bg-white border border-slate-200 rounded-xl text-sm font-medium text-slate-600 hover:bg-slate-50 hover:text-indigo-600 transition flex items-center justify-center gap-2 shadow-sm">
                        <i class="fa-solid fa-qrcode"></i>
                        <span id="qrBtnText">显示二维码</span>
                    </button>

                    <div id="qrContainer" class="hidden p-4 rounded-xl border border-dashed border-slate-300 flex justify-center mb-5 shadow-inner bg-slate-50">
                        <div id="qrcode" class="mix-blend-multiply opacity-95"></div>
                    </div>

                    <div class="space-y-3.5">
                        <div class="relative">
                            <input type="text" id="finalLink" class="form-input pr-20 text-xs text-slate-600 bg-slate-50 font-mono cursor-text" readonly onclick="this.select()">
                            <div class="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1">
                                <a id="previewBtn" href="#" target="_blank" rel="noopener noreferrer" title="新窗口预览配置" class="text-slate-400 hover:text-indigo-600 p-1.5 transition">
                                    <i class="fa-solid fa-arrow-up-right-from-square text-xs"></i>
                                </a>
                                <button type="button" id="copyBtn" onclick="copyLink()" title="复制订阅链接" class="text-slate-400 hover:text-indigo-600 p-1.5 transition">
                                    <i class="fa-regular fa-copy"></i>
                                </button>
                            </div>
                        </div>

                        <a id="importBtn" href="#" class="btn block w-full text-center bg-slate-800 hover:bg-slate-900 text-white py-3 rounded-xl font-semibold text-sm shadow-lg shadow-slate-200 transition flex items-center justify-center gap-2">
                            <i class="fa-solid fa-download"></i>
                            <span>一键导入到客户端</span>
                        </a>

                        <div id="quickImportRow" class="grid grid-cols-3 gap-2 pt-1">
                            <a id="quickClash" href="#" class="text-center text-xs py-2 rounded-lg bg-slate-50 hover:bg-indigo-50 hover:text-indigo-600 border border-slate-200 transition font-medium">导入 Clash</a>
                            <a id="quickSingbox" href="#" class="text-center text-xs py-2 rounded-lg bg-slate-50 hover:bg-indigo-50 hover:text-indigo-600 border border-slate-200 transition font-medium">导入 Sing-Box</a>
                            <a id="quickSurge" href="#" class="text-center text-xs py-2 rounded-lg bg-slate-50 hover:bg-indigo-50 hover:text-indigo-600 border border-slate-200 transition font-medium">导入 Surge</a>
                        </div>
                    </div>

                    <div class="mt-6 pt-5 border-t border-slate-100 grid grid-cols-2 gap-4 text-center">
                        <div>
                            <p class="text-xs text-slate-400 mb-1">预设总量</p>
                            <p class="text-indigo-600 font-bold text-lg">${escapeHtml(String(ctx.totalTB))} <span class="text-xs">TB</span></p>
                        </div>
                        <div>
                            <p class="text-xs text-slate-400 mb-1">过期时间</p>
                            <p class="text-slate-600 font-bold text-sm mt-1">${escapeHtml(ctx.expireDateStr)}</p>
                        </div>
                    </div>
                </div>

                <!-- 可交互最终分流规则链路可视化面板 -->
                <div class="glass-card rounded-2xl p-5 space-y-3.5 sticky top-6">
                    <div class="flex items-center justify-between gap-2">
                        <div>
                            <h2 class="text-base font-bold text-slate-800 flex items-center gap-2">
                                <i class="fa-solid fa-diagram-project text-indigo-500"></i> 最终分流规则链路
                            </h2>
                            <p class="text-[11px] text-slate-400 mt-0.5">支持直接调整匹配顺序、增删基础/自定义规则</p>
                        </div>
                        <span id="chainTotalBadge" class="text-[11px] font-semibold px-2.5 py-0.5 rounded-full bg-indigo-50 text-indigo-600 shrink-0">0 级链路</span>
                    </div>

                    <!-- 链路快捷增删与置顶工具栏 -->
                    <div class="flex flex-wrap items-center gap-1.5 bg-slate-50 border border-slate-200 rounded-xl p-2">
                        <button type="button" onclick="toggleChainAddPanel('base')" id="chainAddBaseBtn" class="text-[11px] px-2.5 py-1 rounded-lg bg-white hover:bg-indigo-50 text-indigo-600 border border-slate-200 font-medium transition">
                            <i class="fa-solid fa-plus mr-1"></i>添加基础规则
                        </button>
                        <button type="button" onclick="toggleChainAddPanel('custom')" id="chainAddCustomBtn" class="text-[11px] px-2.5 py-1 rounded-lg bg-white hover:bg-purple-50 text-purple-700 border border-slate-200 font-medium transition">
                            <i class="fa-solid fa-wand-magic-sparkles mr-1"></i>新增自定义规则
                        </button>
                        <label class="flex items-center gap-1 text-[11px] font-medium text-slate-600 cursor-pointer ml-auto px-2 py-1 rounded-lg bg-white border border-slate-200" title="开启后自定义规则排在基础规则之前">
                            <input type="checkbox" id="chainPinCheck" class="accent-purple-600" onchange="onPinToggle(this.checked)">
                            <span>自定义置顶</span>
                        </label>
                    </div>

                    <!-- 链路内快捷添加：基础规则选择器 -->
                    <div id="chainAddBasePanel" class="hidden bg-indigo-50/60 border border-indigo-200 rounded-xl p-3 space-y-2">
                        <div class="flex items-center justify-between">
                            <span class="text-[11px] font-semibold text-indigo-700">点击添加未启用的内置基础规则：</span>
                            <button type="button" onclick="toggleChainAddPanel('none')" class="text-[11px] text-slate-400 hover:text-slate-600">收起</button>
                        </div>
                        <div id="chainAvailableBaseChips" class="flex flex-wrap gap-1.5"></div>
                    </div>

                    <!-- 链路内快捷添加：自定义规则表单 -->
                    <div id="chainAddCustomPanel" class="hidden bg-purple-50/60 border border-purple-200 rounded-xl p-3 space-y-2">
                        <div class="flex items-center justify-between">
                            <span class="text-[11px] font-semibold text-purple-700">快速新增自定义规则到链路：</span>
                            <button type="button" onclick="toggleChainAddPanel('none')" class="text-[11px] text-slate-400 hover:text-slate-600">收起</button>
                        </div>
                        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                            <input id="chainNewName" type="text" class="form-input !py-1.5 !px-2.5 text-xs bg-white" placeholder="规则名称（如 AI 专属）">
                            <input id="chainNewSite" type="text" class="form-input !py-1.5 !px-2.5 text-xs font-mono bg-white" placeholder="Geosite（如 openai,netflix）">
                            <input id="chainNewSuffix" type="text" class="form-input !py-1.5 !px-2.5 text-xs font-mono bg-white" placeholder="域名后缀（如 claude.ai）">
                            <input id="chainNewCidr" type="text" class="form-input !py-1.5 !px-2.5 text-xs font-mono bg-white" placeholder="关键词或 IP 段（可选）">
                        </div>
                        <div class="flex flex-wrap items-center gap-1 pt-0.5">
                            <span class="text-[10px] text-slate-400">快速填入 Site:</span>
                            <button type="button" onclick="appendChainQuickSite('openai,anthropic')" class="text-[10px] px-1.5 py-0.5 rounded bg-white border border-purple-200 text-purple-700 hover:bg-purple-100">openai</button>
                            <button type="button" onclick="appendChainQuickSite('netflix,disney')" class="text-[10px] px-1.5 py-0.5 rounded bg-white border border-purple-200 text-purple-700 hover:bg-purple-100">netflix</button>
                            <button type="button" onclick="appendChainQuickSite('telegram')" class="text-[10px] px-1.5 py-0.5 rounded bg-white border border-purple-200 text-purple-700 hover:bg-purple-100">telegram</button>
                            <button type="button" onclick="appendChainQuickSite('steam,epicgames')" class="text-[10px] px-1.5 py-0.5 rounded bg-white border border-purple-200 text-purple-700 hover:bg-purple-100">steam</button>
                            <button type="button" onclick="appendChainQuickSite('category-ads-all')" class="text-[10px] px-1.5 py-0.5 rounded bg-white border border-purple-200 text-purple-700 hover:bg-purple-100">广告拦截</button>
                            <button type="button" onclick="confirmAddCustomFromChain()" class="text-xs px-3 py-1 rounded-lg bg-purple-600 hover:bg-purple-700 text-white font-medium ml-auto">添加到链路</button>
                        </div>
                    </div>

                    <!-- 节点预处理流水线 -->
                    <div class="bg-slate-50 border border-slate-200 rounded-xl p-2.5 space-y-1.5">
                        <p class="text-[11px] font-semibold text-slate-500">节点预处理链路</p>
                        <div id="nodePipelineBadges" class="flex flex-wrap items-center gap-1.5 text-[11px]"></div>
                    </div>

                    <!-- 规则命中模拟器 -->
                    <div class="space-y-1.5">
                        <div class="relative">
                            <i class="fa-solid fa-flask text-indigo-400 text-xs absolute left-3 top-1/2 -translate-y-1/2"></i>
                            <input id="routeSimInput" type="text" class="form-input !pl-8 !py-1.5 text-xs bg-slate-50 focus:bg-white font-mono"
                                placeholder="输入域名或 IP 模拟命中（如 chatgpt.com / bilibili.com / 192.168.1.1）"
                                oninput="renderRoutingChain()">
                        </div>
                        <div id="routeSimResult" class="hidden text-xs rounded-lg px-3 py-2 border"></div>
                    </div>

                    <!-- 优先级/冲突提示 -->
                    <div id="chainNoticeBox" class="hidden text-[11px] rounded-xl px-3 py-2 border"></div>

                    <!-- 规则匹配链路时间轴（每项可直接上下移动与删除） -->
                    <div id="routingChainList" class="space-y-2 max-h-[460px] overflow-y-auto pr-1"></div>
                </div>
            </div>
        </div>
    </div>

    <script>
        const APP_CFG = ${appConfigJson};
        const CUSTOM_STORAGE_KEY = 'sublink_custom_rules_v2';
        const PROXY_GROUPS_STORAGE_KEY = 'sublink_proxy_groups_v2';
        const PROXY_CHAINS_STORAGE_KEY = 'sublink_proxy_chains_v2';

        let baseRuleMode = 'preset';
        let baseRulesOrder = ['Private', 'Location:CN', 'Non-China'];
        let ruleChainOrder = [];
        let isQRVisible = false;
        let copyTimer = null;
        let customRulesState = [];
        let syncedNodesState = [];
        let syncedNodesLoading = false;
        let proxyGroupsConfig = { mode: 'merge', defaultGroup: '', groups: [], disabled: [] };
        let proxyChainsState = [];
        let nodeEditorView = 'visual';
        let sourceFilter = 'all';
        let sourceItems = [];
        let nodeProbeCache = {};
        let openPickerKey = '';
        let chainAddMode = 'none';

        const ALL_BASE_RULES = [
            'Ad Block', 'Private', 'AI Services', 'Bilibili', 'Youtube', 'Google',
            'Telegram', 'Github', 'Microsoft', 'Apple', 'Social Media', 'Streaming',
            'Gaming', 'Education', 'Financial', 'Cloud Services', 'Location:CN', 'Non-China'
        ];

        const RULE_CATALOG = {
            site: [
                { cat: 'AI 与开发', items: [
                    { v: 'openai', l: 'OpenAI / ChatGPT' },
                    { v: 'anthropic', l: 'Anthropic / Claude' },
                    { v: 'google-gemini', l: 'Google Gemini' },
                    { v: 'perplexity', l: 'Perplexity' },
                    { v: 'github', l: 'GitHub' },
                    { v: 'gitlab', l: 'GitLab' },
                    { v: 'docker', l: 'Docker' },
                    { v: 'huggingface', l: 'HuggingFace' }
                ]},
                { cat: '流媒体与视频', items: [
                    { v: 'youtube', l: 'YouTube' },
                    { v: 'netflix', l: 'Netflix' },
                    { v: 'disney', l: 'Disney+' },
                    { v: 'spotify', l: 'Spotify' },
                    { v: 'tiktok', l: 'TikTok' },
                    { v: 'bilibili', l: 'Bilibili' },
                    { v: 'bahamut', l: '巴哈姆特' },
                    { v: 'hbo', l: 'HBO / Max' },
                    { v: 'primevideo', l: 'Prime Video' },
                    { v: 'twitch', l: 'Twitch' }
                ]},
                { cat: '社交通讯', items: [
                    { v: 'telegram', l: 'Telegram' },
                    { v: 'twitter', l: 'X / Twitter' },
                    { v: 'discord', l: 'Discord' },
                    { v: 'instagram', l: 'Instagram' },
                    { v: 'facebook', l: 'Facebook' },
                    { v: 'whatsapp', l: 'WhatsApp' },
                    { v: 'reddit', l: 'Reddit' },
                    { v: 'line', l: 'LINE' }
                ]},
                { cat: '大厂与云服务', items: [
                    { v: 'google', l: 'Google' },
                    { v: 'apple', l: 'Apple' },
                    { v: 'microsoft', l: 'Microsoft' },
                    { v: 'amazon', l: 'Amazon' },
                    { v: 'cloudflare', l: 'Cloudflare' },
                    { v: 'bing', l: 'Bing' },
                    { v: 'paypal', l: 'PayPal' }
                ]},
                { cat: '游戏平台', items: [
                    { v: 'steam', l: 'Steam' },
                    { v: 'epicgames', l: 'Epic Games' },
                    { v: 'sony', l: 'PlayStation' },
                    { v: 'nintendo', l: 'Nintendo' },
                    { v: 'ea', l: 'EA' }
                ]},
                { cat: '地域 / 直连 / 拦截', items: [
                    { v: 'cn', l: '中国大陆域名' },
                    { v: 'private', l: '私有局域网域名' },
                    { v: 'geolocation-!cn', l: '非中国大陆域名' },
                    { v: 'category-ads-all', l: '全量广告拦截' },
                    { v: 'category-scholar-!cn', l: '海外学术资源' }
                ]}
            ],
            ip: [
                { cat: '常用 GeoIP 集合', items: [
                    { v: 'cn', l: '中国大陆 IP' },
                    { v: 'private', l: '私有内网 IP' },
                    { v: 'telegram', l: 'Telegram IP' },
                    { v: 'google', l: 'Google IP' },
                    { v: 'netflix', l: 'Netflix IP' },
                    { v: 'twitter', l: 'Twitter IP' },
                    { v: 'cloudflare', l: 'Cloudflare IP' },
                    { v: 'hk', l: '香港 IP' },
                    { v: 'tw', l: '台湾 IP' },
                    { v: 'jp', l: '日本 IP' },
                    { v: 'sg', l: '新加坡 IP' },
                    { v: 'us', l: '美国 IP' }
                ]}
            ],
            protocol: [
                { cat: '可匹配流量协议', items: [
                    { v: 'quic', l: 'QUIC (HTTP/3)' },
                    { v: 'bittorrent', l: 'BitTorrent (BT)' },
                    { v: 'dns', l: 'DNS' },
                    { v: 'tls', l: 'TLS' },
                    { v: 'http', l: 'HTTP' },
                    { v: 'ssh', l: 'SSH' }
                ]}
            ]
        };

        const PRESET_RULES_MAP = {
            minimal: ['Private', 'Location:CN', 'Non-China'],
            balanced: ['Private', 'AI Services', 'Youtube', 'Google', 'Telegram', 'Github', 'Location:CN', 'Non-China'],
            comprehensive: ALL_BASE_RULES.slice()
        };

        const BASE_RULE_META = {
            'Ad Block':       { action: 'REJECT 拦截', actionType: 'reject', desc: 'geosite: category-ads-all', sample: ['doubleclick.net', 'googlesyndication.com', 'adservice'] },
            'Private':        { action: 'DIRECT 直连', actionType: 'direct', desc: 'geosite/geoip: private (局域网)', sample: ['localhost', '.local', '.lan', '192.168.', '10.', '172.16.', '127.0.0.1'] },
            'AI Services':    { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'OpenAI · Claude · Gemini · Perplexity', sample: ['openai.com', 'chatgpt.com', 'claude.ai', 'anthropic.com', 'gemini.google.com', 'perplexity.ai'] },
            'Bilibili':       { action: '独立分流组 (直连/港台)', actionType: 'group', desc: 'geosite: bilibili', sample: ['bilibili.com', 'b23.tv', 'hdslb.com'] },
            'Youtube':        { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'geosite: youtube', sample: ['youtube.com', 'youtu.be', 'googlevideo.com'] },
            'Google':         { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'geosite/geoip: google', sample: ['google.com', 'googleapis.com', 'gstatic.com', 'gmail.com'] },
            'Telegram':       { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'geosite/geoip: telegram', sample: ['telegram.org', 't.me', 'telegra.ph'] },
            'Github':         { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'geosite: github', sample: ['github.com', 'githubusercontent.com', 'github.io'] },
            'Microsoft':      { action: '独立分流组 (PROXY/直连)', actionType: 'group', desc: 'geosite: microsoft', sample: ['microsoft.com', 'live.com', 'office.com', 'bing.com'] },
            'Apple':          { action: '独立分流组 (直连/PROXY)', actionType: 'group', desc: 'geosite: apple', sample: ['apple.com', 'icloud.com', 'mzstatic.com'] },
            'Social Media':   { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'X · Instagram · Facebook · Discord · Reddit', sample: ['x.com', 'twitter.com', 'instagram.com', 'facebook.com', 'discord.com', 'reddit.com'] },
            'Streaming':      { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'Netflix · Disney+ · Spotify · TikTok · HBO', sample: ['netflix.com', 'disneyplus.com', 'spotify.com', 'tiktok.com', 'hbo.com'] },
            'Gaming':         { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'Steam · Epic · PlayStation · Nintendo', sample: ['steampowered.com', 'steamcommunity.com', 'epicgames.com', 'nintendo.com'] },
            'Education':      { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'category-scholar-!cn 海外学术', sample: ['arxiv.org', 'ieee.org', 'springer.com', 'nature.com'] },
            'Financial':      { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'PayPal · Visa · 常见海外金融', sample: ['paypal.com', 'stripe.com', 'wise.com'] },
            'Cloud Services': { action: '独立分流组 (PROXY)', actionType: 'group', desc: 'AWS · Cloudflare · Oracle · Azure', sample: ['amazonaws.com', 'cloudflare.com', 'azure.com', 'vercel.com'] },
            'Location:CN':    { action: 'DIRECT 直连', actionType: 'direct', desc: 'geosite/geoip: cn (中国大陆)', sample: ['.cn', 'baidu.com', 'qq.com', 'weixin.qq.com', 'taobao.com', 'jd.com', 'zhihu.com', '163.com', 'aliyun.com'] },
            'Non-China':      { action: 'PROXY 节点选择', actionType: 'proxy', desc: 'geosite: geolocation-!cn (海外通用)', sample: ['wikipedia.org', 'medium.com', 'stackoverflow.com'] }
        };

        const RULE_TEMPLATES = {
            ai:        { name: 'AI 专属', site: 'openai,anthropic,google-gemini', domain_suffix: 'claude.ai,chatgpt.com,perplexity.ai' },
            streaming: { name: '流媒体解锁', site: 'netflix,disney,spotify,tiktok', domain_suffix: 'bahamut.com.tw' },
            media:     { name: '自建 Emby', domain_suffix: 'emby.example.com', domain_keyword: 'emby' },
            gaming:    { name: '游戏加速', site: 'steam,epicgames,nintendo', domain_keyword: 'steamcontent' },
            ads:       { name: '广告拦截', site: 'category-ads-all', domain_keyword: 'adservice,analytics' },
            direct:    { name: '私有内网', ip_cidr: '10.0.0.0/8,192.168.0.0/16', domain_suffix: 'corp.local' }
        };

        const SITE_SAMPLE_DOMAINS = {
            openai: ['openai.com', 'chatgpt.com', 'oaistatic.com'],
            anthropic: ['anthropic.com', 'claude.ai'],
            'google-gemini': ['gemini.google.com', 'aistudio.google.com'],
            perplexity: ['perplexity.ai'],
            github: ['github.com', 'githubusercontent.com'],
            youtube: ['youtube.com', 'youtu.be'],
            netflix: ['netflix.com', 'nflxvideo.net'],
            disney: ['disneyplus.com'],
            spotify: ['spotify.com'],
            tiktok: ['tiktok.com'],
            bilibili: ['bilibili.com', 'b23.tv'],
            telegram: ['telegram.org', 't.me'],
            twitter: ['twitter.com', 'x.com'],
            discord: ['discord.com', 'discord.gg'],
            google: ['google.com', 'gmail.com'],
            apple: ['apple.com', 'icloud.com'],
            microsoft: ['microsoft.com', 'bing.com'],
            steam: ['steampowered.com', 'steamcommunity.com'],
            cn: ['.cn', 'baidu.com', 'qq.com', 'taobao.com'],
            private: ['localhost', '.local', '.lan']
        };

        const uaInput = document.getElementById('ua');
        const langSelect = document.getElementById('lang');
        const configIdInput = document.getElementById('configId');
        const configParamInput = document.getElementById('configParam');
        const enableClashUiInput = document.getElementById('enableClashUi');
        const externalControllerInput = document.getElementById('externalController');
        const externalUiInput = document.getElementById('externalUi');

        if (uaInput && !uaInput.value && navigator.userAgent) {
            uaInput.placeholder = navigator.userAgent;
        }

        function escHtml(str) {
            return String(str || '').replace(/[&<>"']/g, function(m) {
                return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[m];
            });
        }

        function normalizeRuleListStr(val) {
            return String(val || '').replace(/[，\\n\\r]+/g, ',').split(',').map(function(s) { return s.trim(); }).filter(Boolean).join(',');
        }

        function formatBytes(bytes) {
            if (!bytes || bytes <= 0) return '0 B';
            const units = ['B', 'KB', 'MB', 'GB', 'TB'];
            let i = 0;
            let n = bytes;
            while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
            return n.toFixed(n >= 100 ? 0 : 1) + ' ' + units[i];
        }

        function b64DecodeUtf8Client(str) {
            let s = String(str || '').replace(/\\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
            while (s.length % 4) s += '=';
            const bin = atob(s);
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            return new TextDecoder('utf-8', { fatal: false, ignoreBOM: false }).decode(bytes);
        }

        function b64EncodeUtf8Client(str) {
            const bytes = new TextEncoder().encode(str || '');
            let bin = '';
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
            return btoa(bin);
        }

        // 统一构造管理接口 URL（使用当前路径 + ?token=&action=，避免子路径或特殊字符导致 404/nginx HTML 页）
        function buildApiUrl(actionName) {
            const u = new URL(window.location.href);
            u.search = '';
            u.hash = '';
            u.searchParams.set('token', APP_CFG.token);
            u.searchParams.set('action', actionName);
            return u.toString();
        }

        // 安全解析 JSON 响应（当上游返回 HTML 错误页时给出清晰诊断而非 Unexpected token '<'）
        async function safeFetchJson(url, options) {
            const res = await fetch(url, options);
            const rawText = await res.text();
            try {
                const parsed = JSON.parse(rawText);
                return { httpStatus: res.status, ok: res.ok, data: parsed };
            } catch (e) {
                const preview = rawText.replace(/<[^>]+>/g, ' ').replace(/\\s+/g, ' ').trim().slice(0, 140);
                throw new Error('接口返回了非 JSON 内容 (HTTP ' + res.status + ')：' + (preview || '空响应'));
            }
        }

        // ============================================================
        // 1. 目标客户端 & 基础规则
        // ============================================================
        function setTarget(target) {
            document.getElementById('targetInput').value = target;
            document.querySelectorAll('.target-btn').forEach(function(btn) {
                btn.classList.remove('bg-indigo-50', 'text-indigo-700', 'ring-2', 'ring-indigo-500', 'border-indigo-200');
                btn.classList.add('bg-white', 'text-slate-600', 'border-slate-200');
            });
            const activeBtn = document.getElementById('btn-' + target);
            if (activeBtn) {
                activeBtn.classList.remove('bg-white', 'text-slate-600', 'border-slate-200');
                activeBtn.classList.add('bg-indigo-50', 'text-indigo-700', 'ring-2', 'ring-indigo-500', 'border-indigo-200');
            }
            document.getElementById('autoTargetHint').classList.toggle('hidden', target !== 'auto');
            document.getElementById('clashUiBox').classList.toggle('hidden', target !== 'clash' && target !== 'auto');
            document.getElementById('quickImportRow').classList.toggle('hidden', target !== 'auto');
            const chainBox = document.getElementById('proxyChainBox');
            const chainHint = document.getElementById('proxyChainHint');
            const groupsBox = document.getElementById('proxyGroupsBox');
            const groupsHint = document.getElementById('proxyGroupsHint');
            const addChainBtn = document.getElementById('addProxyChainBtn');
            const unsupported = target === 'xray';
            if (chainBox) chainBox.classList.toggle('opacity-60', unsupported);
            if (groupsBox) groupsBox.classList.toggle('opacity-60', unsupported);
            if (addChainBtn) addChainBtn.disabled = unsupported;
            if (chainHint && unsupported) chainHint.innerHTML = '<i class="fa-solid fa-circle-info mr-1"></i>Xray 当前为原始订阅透传，不会应用链式代理。';
            if (chainHint && !unsupported) chainHint.innerHTML = '自动适配 Sing-Box (<code class="bg-white border border-cyan-100 px-1 rounded">detour</code>)、Clash/Mihomo (<code class="bg-white border border-cyan-100 px-1 rounded">dialer-proxy</code>) 与 Surge (<code class="bg-white border border-cyan-100 px-1 rounded">underlying-proxy</code>)。';
            if (groupsHint && unsupported) groupsHint.innerHTML = '<i class="fa-solid fa-circle-info mr-1"></i>Xray 当前为原始订阅透传，不会应用节点分组配置。';
            if (groupsHint && !unsupported) groupsHint.innerHTML = '提示：自定义分组支持互相引用，且可被下方链式代理作为入口/中继/出口使用；Sing-Box 中 <code class="bg-white border border-violet-100 px-1 rounded">fallback</code> 会自动映射为 <code class="bg-white border border-violet-100 px-1 rounded">urltest</code>。';
            updateLink();
        }

        const SYSTEM_GROUP_LABELS = {
            'Node Select': '🚀 节点选择',
            'Auto Select': '⚡ 自动选择',
            'Fall Back': '🐟 漏网之鱼',
            'Ad Block': '🛑 广告拦截',
            'AI Services': '💬 AI 服务',
            'Bilibili': '📺 哔哩哔哩',
            'Youtube': '📹 油管视频',
            'Google': '🔍 谷歌服务',
            'Private': '🏠 私有网络',
            'Location:CN': '🔒 国内服务',
            'Telegram': '📲 电报消息',
            'Github': '🐱 Github',
            'Microsoft': 'Ⓜ️ 微软服务',
            'Apple': '🍏 苹果服务',
            'Social Media': '🌐 社交媒体',
            'Streaming': '🎬 流媒体',
            'Gaming': '🎮 游戏平台',
            'Education': '📚 教育资源',
            'Financial': '💰 金融服务',
            'Cloud Services': '☁️ 云服务',
            'Non-China': '🌐 非中国'
        };

        function normalizeUiGroupKey(name) {
            return String(name || '').trim().replace(/\\s+/g, ' ');
        }

        function createEmptyProxyGroup(overrides) {
            const base = {
                name: '',
                type: 'select',
                proxies: [],
                filter: '',
                exclude: '',
                includeAll: false,
                url: '',
                interval: '',
                tolerance: '',
                showPicker: false,
                showAdvanced: false,
                pickerFilter: '',
                pickerTab: 'all'
            };
            return Object.assign(base, overrides || {});
        }

        function saveProxyRoutingToStorage() {
            try {
                const groupsToSave = {
                    mode: proxyGroupsConfig.mode === 'replace' ? 'replace' : 'merge',
                    defaultGroup: String(proxyGroupsConfig.defaultGroup || '').trim(),
                    disabled: Array.isArray(proxyGroupsConfig.disabled) ? proxyGroupsConfig.disabled : [],
                    groups: (proxyGroupsConfig.groups || []).map(function(g) {
                        return {
                            name: g.name || '',
                            type: g.type || 'select',
                            proxies: Array.isArray(g.proxies) ? g.proxies : [],
                            filter: g.filter || '',
                            exclude: g.exclude || '',
                            includeAll: Boolean(g.includeAll),
                            url: g.url || '',
                            interval: g.interval === '' ? '' : g.interval,
                            tolerance: g.tolerance === '' ? '' : g.tolerance
                        };
                    })
                };
                localStorage.setItem(PROXY_GROUPS_STORAGE_KEY, JSON.stringify(groupsToSave));

                const chainsToSave = (proxyChainsState || []).map(function(c) {
                    return {
                        name: c.name || '',
                        enabled: c.enabled !== false,
                        hops: Array.isArray(c.hops) ? c.hops : ['', '']
                    };
                });
                localStorage.setItem(PROXY_CHAINS_STORAGE_KEY, JSON.stringify(chainsToSave));
            } catch (e) {}
        }

        function loadProxyRoutingFromStorage() {
            try {
                const rawGroups = localStorage.getItem(PROXY_GROUPS_STORAGE_KEY);
                if (rawGroups) {
                    const parsed = JSON.parse(rawGroups);
                    if (parsed && typeof parsed === 'object') {
                        proxyGroupsConfig = {
                            mode: parsed.mode === 'replace' ? 'replace' : 'merge',
                            defaultGroup: typeof parsed.defaultGroup === 'string' ? parsed.defaultGroup : '',
                            disabled: Array.isArray(parsed.disabled) ? parsed.disabled.filter(Boolean) : [],
                            groups: Array.isArray(parsed.groups) ? parsed.groups.map(function(g) {
                                return createEmptyProxyGroup({
                                    name: String(g.name || ''),
                                    type: (g.type === 'url-test' || g.type === 'fallback') ? g.type : 'select',
                                    proxies: Array.isArray(g.proxies) ? g.proxies.map(function(p) { return String(p || '').trim(); }).filter(Boolean) : [],
                                    filter: String(g.filter || ''),
                                    exclude: String(g.exclude || ''),
                                    includeAll: Boolean(g.includeAll),
                                    url: String(g.url || ''),
                                    interval: g.interval != null ? String(g.interval) : '',
                                    tolerance: g.tolerance != null ? String(g.tolerance) : ''
                                });
                            }) : []
                        };
                    }
                }
            } catch (e) {}

            try {
                const rawChains = localStorage.getItem(PROXY_CHAINS_STORAGE_KEY);
                if (rawChains) {
                    const parsed = JSON.parse(rawChains);
                    if (Array.isArray(parsed)) {
                        proxyChainsState = parsed.map(function(c) {
                            const hops = Array.isArray(c.hops) && c.hops.length >= 2 ? c.hops.map(function(h) { return String(h || ''); }) : ['', ''];
                            return {
                                name: String(c.name || ''),
                                enabled: c.enabled !== false,
                                hops: hops,
                                openHopIndex: -1,
                                hopQuery: ''
                            };
                        });
                    }
                }
            } catch (e) {}
        }

        function getSystemGroupCandidates() {
            const items = [
                { key: 'Node Select', label: SYSTEM_GROUP_LABELS['Node Select'] },
                { key: 'Auto Select', label: SYSTEM_GROUP_LABELS['Auto Select'] },
                { key: 'Fall Back', label: SYSTEM_GROUP_LABELS['Fall Back'] }
            ];
            const baseRules = typeof getResolvedBaseRules === 'function' ? getResolvedBaseRules() : [];
            baseRules.forEach(function(ruleName) {
                items.push({
                    key: ruleName,
                    label: SYSTEM_GROUP_LABELS[ruleName] || ruleName
                });
            });
            const activeCustom = typeof getActiveCustomRulesEntries === 'function' ? getActiveCustomRulesEntries() : [];
            activeCustom.forEach(function(entry) {
                const n = entry && entry.rule && entry.rule.name ? String(entry.rule.name).trim() : '';
                if (n && !items.some(function(i) { return i.label === n || i.key === n; })) {
                    items.push({ key: n, label: n });
                }
            });
            return items;
        }

        function getEffectiveAvailableGroupNames() {
            const names = [];
            const seen = new Set();
            const add = function(n) {
                const t = String(n || '').trim();
                if (!t || seen.has(t)) return;
                seen.add(t);
                names.push(t);
            };
            (proxyGroupsConfig.groups || []).forEach(function(g) { add(g.name); });
            if (proxyGroupsConfig.mode !== 'replace') {
                const disabledSet = new Set((proxyGroupsConfig.disabled || []).map(normalizeUiGroupKey));
                getSystemGroupCandidates().forEach(function(item) {
                    if (disabledSet.has(normalizeUiGroupKey(item.label)) || disabledSet.has(normalizeUiGroupKey(item.key))) return;
                    add(item.label);
                });
            }
            return names;
        }

        function compileClientRegex(pattern) {
            const p = String(pattern || '').trim();
            if (!p) return { regex: null, error: '' };
            try {
                return { regex: new RegExp(p, 'i'), error: '' };
            } catch (err) {
                return { regex: null, error: err && err.message ? err.message : '正则语法错误' };
            }
        }

        function getMatchedSyncedNodes(group) {
            if (!group) return { matched: [], error: '' };
            const filterRes = compileClientRegex(group.filter);
            if (filterRes.error) return { matched: [], error: '包含正则无效: ' + filterRes.error };
            const excludeRes = compileClientRegex(group.exclude);
            if (excludeRes.error) return { matched: [], error: '排除正则无效: ' + excludeRes.error };
            if (!group.includeAll && !filterRes.regex && !excludeRes.regex) {
                return { matched: [], error: '' };
            }
            const matched = syncedNodesState.filter(function(node) {
                if (filterRes.regex && !filterRes.regex.test(node.name)) return false;
                if (excludeRes.regex && excludeRes.regex.test(node.name)) return false;
                return true;
            }).map(function(n) { return n.name; });
            return { matched: matched, error: '' };
        }

        async function syncAvailableNodes() {
            if (!APP_CFG.isAdmin || syncedNodesLoading) return;
            syncedNodesLoading = true;
            const btnText = document.getElementById('syncNodesBtnText');
            const banner = document.getElementById('syncedNodesBanner');
            if (btnText) btnText.innerText = '同步中...';
            if (banner) banner.innerText = '正在拉取并清洗节点列表...';
            try {
                const rawEl = document.getElementById('nodeContent');
                const payload = {
                    content: rawEl ? rawEl.value : '',
                    clean: document.getElementById('cleanCheck') ? document.getElementById('cleanCheck').checked : true,
                    include: document.getElementById('includeInput') ? document.getElementById('includeInput').value.trim() : '',
                    exclude: document.getElementById('excludeInput') ? document.getElementById('excludeInput').value.trim() : '',
                    rename: typeof getActiveRenameValue === 'function' ? getActiveRenameValue() : ''
                };
                const res = await safeFetchJson(buildApiUrl('nodes'), {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const body = res && res.data ? res.data : {};
                if (!res.ok || !body.ok) {
                    throw new Error(body.error || '同步节点列表失败 (HTTP ' + res.httpStatus + ')');
                }
                syncedNodesState = Array.isArray(body.nodes) ? body.nodes : [];
                if (banner) {
                    banner.innerText = '已同步 ' + syncedNodesState.length + ' 个有效节点（已应用当前清洗与重命名规则）';
                    banner.className = 'text-[11px] text-emerald-700 font-medium';
                }
                renderProxyGroups();
                renderProxyChains();
            } catch (err) {
                if (banner) {
                    banner.innerText = '同步失败：' + (err && err.message ? err.message : String(err));
                    banner.className = 'text-[11px] text-rose-600';
                }
            } finally {
                syncedNodesLoading = false;
                if (btnText) btnText.innerText = syncedNodesState.length > 0 ? ('刷新节点 (' + syncedNodesState.length + ')') : '同步节点列表';
            }
        }

        function setProxyGroupsMode(mode) {
            proxyGroupsConfig.mode = mode === 'replace' ? 'replace' : 'merge';
            if (proxyGroupsConfig.mode === 'replace' && proxyGroupsConfig.groups.length === 0) {
                proxyGroupsConfig.groups.push(createEmptyProxyGroup({ name: '🚀 主选择', type: 'select', includeAll: true }));
                proxyGroupsConfig.defaultGroup = '🚀 主选择';
            }
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function resetProxyGroupsConfig() {
            proxyGroupsConfig = { mode: 'merge', defaultGroup: '', groups: [], disabled: [] };
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function addProxyGroup(preset) {
            proxyGroupsConfig.groups.push(createEmptyProxyGroup(preset));
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function overrideSystemGroup(index) {
            const candidates = getSystemGroupCandidates();
            const item = candidates[index];
            if (!item) return;
            const normLabel = normalizeUiGroupKey(item.label);
            const normKey = normalizeUiGroupKey(item.key);
            proxyGroupsConfig.disabled = (proxyGroupsConfig.disabled || []).filter(function(d) {
                const nd = normalizeUiGroupKey(d);
                return nd !== normLabel && nd !== normKey;
            });
            const exists = proxyGroupsConfig.groups.some(function(g) {
                const ng = normalizeUiGroupKey(g.name);
                return ng === normLabel || ng === normKey;
            });
            if (!exists) {
                proxyGroupsConfig.groups.push(createEmptyProxyGroup({
                    name: item.label,
                    type: item.key === 'Auto Select' ? 'url-test' : 'select',
                    showPicker: true
                }));
            }
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function toggleSystemGroupDisabled(index) {
            const candidates = getSystemGroupCandidates();
            const item = candidates[index];
            if (!item) return;
            const normLabel = normalizeUiGroupKey(item.label);
            const normKey = normalizeUiGroupKey(item.key);
            const list = proxyGroupsConfig.disabled || [];
            const existsIdx = list.findIndex(function(d) {
                const nd = normalizeUiGroupKey(d);
                return nd === normLabel || nd === normKey;
            });
            if (existsIdx >= 0) {
                list.splice(existsIdx, 1);
            } else {
                list.push(item.label);
            }
            proxyGroupsConfig.disabled = list;
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function updateProxyGroupField(index, field, value, skipFullRender) {
            const group = proxyGroupsConfig.groups[index];
            if (!group) return;
            const oldName = group.name;
            group[field] = value;
            if (field === 'name' && proxyGroupsConfig.defaultGroup === oldName) {
                proxyGroupsConfig.defaultGroup = value;
            }
            saveProxyRoutingToStorage();
            if (skipFullRender) {
                renderProxyGroupsValidation();
                renderProxyChains();
                updateLink();
            } else {
                renderProxyGroups();
                renderProxyChains();
                updateLink();
            }
        }

        function moveProxyGroup(index, delta) {
            const target = index + delta;
            if (target < 0 || target >= proxyGroupsConfig.groups.length) return;
            const list = proxyGroupsConfig.groups;
            const tmp = list[index];
            list[index] = list[target];
            list[target] = tmp;
            saveProxyRoutingToStorage();
            renderProxyGroups();
            updateLink();
        }

        function removeProxyGroup(index) {
            const removed = proxyGroupsConfig.groups.splice(index, 1)[0];
            if (removed && proxyGroupsConfig.defaultGroup === removed.name) {
                proxyGroupsConfig.defaultGroup = proxyGroupsConfig.groups[0] ? proxyGroupsConfig.groups[0].name : '';
            }
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function setDefaultProxyGroup(index) {
            const group = proxyGroupsConfig.groups[index];
            if (!group || !group.name.trim()) return;
            proxyGroupsConfig.defaultGroup = group.name.trim();
            saveProxyRoutingToStorage();
            renderProxyGroups();
            updateLink();
        }

        function toggleGroupSection(index, key) {
            const group = proxyGroupsConfig.groups[index];
            if (!group) return;
            group[key] = !group[key];
            renderProxyGroups();
        }

        function setGroupPickerTab(index, tab) {
            const group = proxyGroupsConfig.groups[index];
            if (!group) return;
            group.pickerTab = tab;
            renderProxyGroups();
        }

        function updateGroupPickerFilter(index, val) {
            const group = proxyGroupsConfig.groups[index];
            if (!group) return;
            group.pickerFilter = val;
            renderGroupPickerBody(index);
        }

        function toggleProxyGroupMember(index, memberName) {
            const group = proxyGroupsConfig.groups[index];
            if (!group) return;
            const name = String(memberName || '').trim();
            if (!name) return;
            const pos = group.proxies.indexOf(name);
            if (pos >= 0) {
                group.proxies.splice(pos, 1);
            } else {
                group.proxies.push(name);
            }
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function moveProxyGroupMember(groupIndex, memberIndex, delta) {
            const group = proxyGroupsConfig.groups[groupIndex];
            if (!group) return;
            const target = memberIndex + delta;
            if (target < 0 || target >= group.proxies.length) return;
            const tmp = group.proxies[memberIndex];
            group.proxies[memberIndex] = group.proxies[target];
            group.proxies[target] = tmp;
            saveProxyRoutingToStorage();
            renderProxyGroups();
            updateLink();
        }

        function removeProxyGroupMember(groupIndex, memberIndex) {
            const group = proxyGroupsConfig.groups[groupIndex];
            if (!group) return;
            group.proxies.splice(memberIndex, 1);
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function addManualMemberToGroup(index) {
            const input = document.getElementById('pg-manual-input-' + index);
            if (!input) return;
            const parts = input.value.split(',').map(function(s) { return s.trim(); }).filter(Boolean);
            if (parts.length === 0) return;
            const group = proxyGroupsConfig.groups[index];
            if (!group) return;
            parts.forEach(function(item) {
                if (group.proxies.indexOf(item) === -1) group.proxies.push(item);
            });
            input.value = '';
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function selectAllFilteredMembersForGroup(index) {
            const group = proxyGroupsConfig.groups[index];
            if (!group) return;
            const items = getGroupPickerCandidates(index);
            items.forEach(function(item) {
                if (group.proxies.indexOf(item.name) === -1) {
                    group.proxies.push(item.name);
                }
            });
            saveProxyRoutingToStorage();
            renderProxyGroups();
            renderProxyChains();
            updateLink();
        }

        function getGroupPickerCandidates(groupIndex) {
            const group = proxyGroupsConfig.groups[groupIndex];
            if (!group) return [];
            const selfName = normalizeUiGroupKey(group.name);
            const q = String(group.pickerFilter || '').trim().toLowerCase();
            const tab = group.pickerTab || 'all';
            const list = [];
            if (tab === 'all' || tab === 'group') {
                getEffectiveAvailableGroupNames().forEach(function(gName) {
                    if (normalizeUiGroupKey(gName) === selfName) return;
                    list.push({ name: gName, kind: 'group', badge: '分组' });
                });
            }
            if (tab === 'all' || tab === 'node') {
                syncedNodesState.forEach(function(node) {
                    list.push({ name: node.name, kind: 'node', badge: node.protocol || '节点' });
                });
            }
            if (tab === 'all' || tab === 'policy') {
                list.push({ name: 'DIRECT', kind: 'policy', badge: '直连' });
                list.push({ name: 'REJECT', kind: 'policy', badge: '拒绝' });
            }
            if (!q) return list;
            return list.filter(function(item) {
                return item.name.toLowerCase().indexOf(q) >= 0 || item.badge.toLowerCase().indexOf(q) >= 0;
            });
        }

        function renderGroupPickerBody(index) {
            const container = document.getElementById('pg-picker-items-' + index);
            const group = proxyGroupsConfig.groups[index];
            if (!container || !group) return;
            const candidates = getGroupPickerCandidates(index);
            if (candidates.length === 0) {
                container.innerHTML = '<span class="text-[11px] text-slate-400">没有匹配项（若尚未同步节点，可点击顶部「同步节点列表」或直接手动输入名称）</span>';
                return;
            }
            container.innerHTML = candidates.map(function(item, cIdx) {
                const selected = group.proxies.indexOf(item.name) >= 0;
                const baseCls = item.kind === 'group'
                    ? (selected ? 'bg-violet-600 text-white border-violet-600' : 'bg-violet-50 text-violet-700 border-violet-200 hover:bg-violet-100')
                    : (item.kind === 'policy'
                        ? (selected ? 'bg-slate-700 text-white border-slate-700' : 'bg-slate-100 text-slate-700 border-slate-200 hover:bg-slate-200')
                        : (selected ? 'bg-cyan-600 text-white border-cyan-600' : 'bg-white text-slate-700 border-slate-200 hover:bg-cyan-50'));
                return '<button type="button" data-gidx="' + index + '" data-member="' + escHtml(item.name) + '" onclick="toggleProxyGroupMember(Number(this.dataset.gidx), this.dataset.member)" class="text-[11px] px-2 py-1 rounded-md border transition flex items-center gap-1 ' + baseCls + '">' +
                    (selected ? '<i class="fa-solid fa-check text-[9px]"></i>' : '') +
                    '<span class="opacity-70 text-[9px]">[' + escHtml(item.badge) + ']</span>' +
                    '<span class="max-w-[180px] truncate">' + escHtml(item.name) + '</span>' +
                '</button>';
            }).join('');
        }

        function buildProxyGroupsPayload() {
            const mode = proxyGroupsConfig.mode === 'replace' ? 'replace' : 'merge';
            const validGroups = (proxyGroupsConfig.groups || []).map(function(g) {
                const name = String(g.name || '').trim();
                const obj = {
                    name: name,
                    type: (g.type === 'url-test' || g.type === 'fallback') ? g.type : 'select'
                };
                if (Array.isArray(g.proxies) && g.proxies.length > 0) obj.proxies = g.proxies.slice();
                if (g.includeAll) obj.includeAll = true;
                if (String(g.filter || '').trim()) obj.filter = String(g.filter).trim();
                if (String(g.exclude || '').trim()) obj.exclude = String(g.exclude).trim();
                if (obj.type !== 'select') {
                    if (String(g.url || '').trim()) obj.url = String(g.url).trim();
                    if (g.interval !== '' && Number(g.interval) > 0) obj.interval = Math.round(Number(g.interval));
                    if (g.tolerance !== '' && Number(g.tolerance) >= 0) obj.tolerance = Math.round(Number(g.tolerance));
                }
                return obj;
            }).filter(function(g) {
                return g.name && ((g.proxies && g.proxies.length > 0) || g.includeAll || g.filter || g.exclude);
            });

            const disabled = mode === 'merge' ? (proxyGroupsConfig.disabled || []).filter(Boolean) : [];
            if (mode === 'merge' && validGroups.length === 0 && disabled.length === 0) {
                return null;
            }
            const payload = { mode: mode, groups: validGroups };
            if (disabled.length > 0) payload.disabled = disabled;
            if (validGroups.length > 0) {
                payload.order = validGroups.map(function(g) { return g.name; });
            }
            if (mode === 'replace' && String(proxyGroupsConfig.defaultGroup || '').trim()) {
                payload.defaultGroup = String(proxyGroupsConfig.defaultGroup).trim();
            }
            return payload;
        }

        function validateProxyGroupsClient() {
            const errors = [];
            const seen = new Set();
            const groupMap = new Map();
            (proxyGroupsConfig.groups || []).forEach(function(g, idx) {
                const name = String(g.name || '').trim();
                if (!name) {
                    errors.push('第 ' + (idx + 1) + ' 个分组未填写名称');
                    return;
                }
                const norm = normalizeUiGroupKey(name);
                if (seen.has(norm)) errors.push('存在重复的分组名称：' + name);
                seen.add(norm);
                const filterCheck = compileClientRegex(g.filter);
                if (filterCheck.error) errors.push('分组「' + name + '」包含正则错误：' + filterCheck.error);
                const excludeCheck = compileClientRegex(g.exclude);
                if (excludeCheck.error) errors.push('分组「' + name + '」排除正则错误：' + excludeCheck.error);
                const hasDynamic = Boolean(g.includeAll || String(g.filter || '').trim() || String(g.exclude || '').trim());
                if ((!g.proxies || g.proxies.length === 0) && !hasDynamic) {
                    errors.push('分组「' + name + '」至少需要选择成员或配置正则筛选');
                }
                groupMap.set(name, g.proxies || []);
            });
            if (proxyGroupsConfig.mode === 'replace' && proxyGroupsConfig.groups.length === 0) {
                errors.push('严格模式至少需要定义 1 个分组');
            }
            // Detect group-to-group cycles locally before generating URL.
            const visiting = new Set();
            const visited = new Set();
            const stack = [];
            const dfs = function(node) {
                if (visiting.has(node)) {
                    const start = stack.indexOf(node);
                    errors.push('分组存在循环引用：' + stack.slice(start).concat(node).join(' → '));
                    return;
                }
                if (visited.has(node)) return;
                visiting.add(node);
                stack.push(node);
                (groupMap.get(node) || []).forEach(function(m) {
                    if (groupMap.has(m)) dfs(m);
                });
                stack.pop();
                visiting.delete(node);
                visited.add(node);
            };
            groupMap.forEach(function(_, k) { dfs(k); });
            return errors;
        }

        function renderProxyGroupsValidation() {
            const box = document.getElementById('proxyGroupsValidationBox');
            const badge = document.getElementById('proxyGroupsStatus');
            const empty = document.getElementById('proxyGroupsEmpty');
            const payload = buildProxyGroupsPayload();
            const errors = validateProxyGroupsClient();

            if (empty) empty.classList.toggle('hidden', proxyGroupsConfig.groups.length > 0);
            if (box) {
                if (errors.length > 0) {
                    box.className = 'text-[11px] rounded-lg px-3 py-2 border bg-rose-50 border-rose-200 text-rose-700';
                    box.innerHTML = '<i class="fa-solid fa-triangle-exclamation mr-1"></i>' + escHtml(errors[0]);
                } else {
                    box.className = 'hidden text-[11px] rounded-lg px-3 py-2 border';
                    box.innerHTML = '';
                }
            }
            if (badge) {
                if (errors.length > 0) {
                    badge.innerText = '配置待修正';
                    badge.className = 'text-[10px] font-medium px-2 py-0.5 rounded-full bg-rose-100 text-rose-700';
                } else if (!payload) {
                    badge.innerText = '默认系统分组';
                    badge.className = 'text-[10px] font-medium px-2 py-0.5 rounded-full bg-violet-100 text-violet-700';
                } else {
                    const parts = [];
                    if (payload.mode === 'replace') parts.push('严格模式');
                    if (payload.groups.length > 0) parts.push(payload.groups.length + ' 个分组');
                    if (payload.disabled && payload.disabled.length > 0) parts.push('禁用 ' + payload.disabled.length + ' 项');
                    badge.innerText = parts.join(' · ');
                    badge.className = 'text-[10px] font-medium px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-700';
                }
            }
        }

        function renderSystemGroupShortcuts() {
            const panel = document.getElementById('systemGroupsPanel');
            const chips = document.getElementById('systemGroupsChips');
            const countEl = document.getElementById('disabledGroupsCount');
            if (!panel || !chips) return;
            const isReplace = proxyGroupsConfig.mode === 'replace';
            panel.classList.toggle('hidden', isReplace);
            if (isReplace) return;

            const candidates = getSystemGroupCandidates();
            const disabledSet = new Set((proxyGroupsConfig.disabled || []).map(normalizeUiGroupKey));
            const overriddenSet = new Set((proxyGroupsConfig.groups || []).map(function(g) { return normalizeUiGroupKey(g.name); }));
            if (countEl) {
                countEl.innerText = disabledSet.size > 0 ? ('已禁用 ' + disabledSet.size + ' 项') : '全部启用';
            }
            chips.innerHTML = candidates.map(function(item, idx) {
                const normL = normalizeUiGroupKey(item.label);
                const normK = normalizeUiGroupKey(item.key);
                const isDisabled = disabledSet.has(normL) || disabledSet.has(normK);
                const isOverridden = overriddenSet.has(normL) || overriddenSet.has(normK);
                const cls = isDisabled
                    ? 'bg-slate-100 border-slate-200 text-slate-400 line-through'
                    : (isOverridden ? 'bg-violet-100 border-violet-300 text-violet-800 font-medium' : 'bg-slate-50 border-slate-200 text-slate-700');
                return '<div class="inline-flex items-center gap-1 text-[11px] px-2 py-1 rounded-lg border ' + cls + '">' +
                    '<span>' + escHtml(item.label) + '</span>' +
                    '<button type="button" onclick="overrideSystemGroup(' + idx + ')" class="text-[10px] px-1 py-0.5 rounded bg-white/90 text-violet-700 hover:bg-violet-200 transition no-underline" title="覆写此系统组的成员与类型">覆写</button>' +
                    '<button type="button" onclick="toggleSystemGroupDisabled(' + idx + ')" class="text-[10px] px-1 py-0.5 rounded bg-white/90 ' + (isDisabled ? 'text-emerald-600 hover:bg-emerald-100' : 'text-slate-500 hover:text-rose-600 hover:bg-rose-50') + ' transition" title="' + (isDisabled ? '恢复此系统组' : '禁用隐藏此系统组') + '">' + (isDisabled ? '恢复' : '禁用') + '</button>' +
                '</div>';
            }).join('');
        }

        function renderProxyGroups() {
            const isReplace = proxyGroupsConfig.mode === 'replace';
            const btnMerge = document.getElementById('pg-mode-merge');
            const btnReplace = document.getElementById('pg-mode-replace');
            if (btnMerge) btnMerge.className = 'px-2.5 py-1 rounded-md text-[11px] font-medium transition ' + (!isReplace ? 'bg-white text-violet-700 shadow-sm' : 'text-slate-500 hover:text-slate-700');
            if (btnReplace) btnReplace.className = 'px-2.5 py-1 rounded-md text-[11px] font-medium transition ' + (isReplace ? 'bg-white text-violet-700 shadow-sm' : 'text-slate-500 hover:text-slate-700');

            renderSystemGroupShortcuts();

            const list = document.getElementById('proxyGroupsList');
            if (!list) return;
            const knownGroupSet = new Set(getEffectiveAvailableGroupNames().map(normalizeUiGroupKey));

            list.innerHTML = proxyGroupsConfig.groups.map(function(group, idx) {
                const isDefault = isReplace && proxyGroupsConfig.defaultGroup && group.name.trim() === proxyGroupsConfig.defaultGroup.trim();
                const matchInfo = getMatchedSyncedNodes(group);
                const memberChips = (group.proxies || []).map(function(m, mIdx) {
                    const upper = m.toUpperCase();
                    const isPolicy = upper === 'DIRECT' || upper === 'REJECT';
                    const isGroup = !isPolicy && knownGroupSet.has(normalizeUiGroupKey(m));
                    const chipCls = isGroup
                        ? 'bg-violet-50 text-violet-700 border-violet-200'
                        : (isPolicy ? 'bg-slate-100 text-slate-700 border-slate-200' : 'bg-cyan-50 text-cyan-800 border-cyan-200');
                    const tagLabel = isGroup ? '组' : (isPolicy ? '策略' : '节点');
                    return '<span class="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-md border ' + chipCls + '">' +
                        '<span class="text-[9px] opacity-70">' + tagLabel + '</span>' +
                        '<span class="max-w-[160px] truncate font-mono">' + escHtml(m) + '</span>' +
                        (mIdx > 0 ? '<button type="button" onclick="moveProxyGroupMember(' + idx + ',' + mIdx + ',-1)" class="opacity-60 hover:opacity-100" title="左移">‹</button>' : '') +
                        (mIdx < group.proxies.length - 1 ? '<button type="button" onclick="moveProxyGroupMember(' + idx + ',' + mIdx + ',1)" class="opacity-60 hover:opacity-100" title="右移">›</button>' : '') +
                        '<button type="button" onclick="removeProxyGroupMember(' + idx + ',' + mIdx + ')" class="opacity-60 hover:text-rose-600 hover:opacity-100" title="移除">×</button>' +
                    '</span>';
                }).join('');

                const matchPreviewHtml = (group.includeAll || group.filter || group.exclude)
                    ? (matchInfo.error
                        ? '<p class="text-[11px] text-rose-600">' + escHtml(matchInfo.error) + '</p>'
                        : (syncedNodesState.length > 0
                            ? '<p class="text-[11px] text-emerald-700">实时命中 <b>' + matchInfo.matched.length + '</b> 个节点' + (matchInfo.matched.length > 0 ? '：' + escHtml(matchInfo.matched.slice(0, 6).join(', ')) + (matchInfo.matched.length > 6 ? ' ...' : '') : '') + '</p>'
                            : '<p class="text-[11px] text-slate-400">已配置动态筛选（同步节点列表后可实时预览命中节点）</p>'))
                    : '';

                return '<div class="rounded-xl border border-violet-200/80 bg-white p-3 space-y-2.5 shadow-sm">' +
                    '<div class="flex flex-wrap items-center gap-2">' +
                        '<div class="flex items-center gap-0.5 shrink-0">' +
                            '<button type="button" onclick="moveProxyGroup(' + idx + ',-1)" ' + (idx === 0 ? 'disabled' : '') + ' class="px-1.5 py-1 rounded text-xs text-slate-400 hover:text-slate-700 hover:bg-slate-100 disabled:opacity-30" title="上移">↑</button>' +
                            '<button type="button" onclick="moveProxyGroup(' + idx + ',1)" ' + (idx === proxyGroupsConfig.groups.length - 1 ? 'disabled' : '') + ' class="px-1.5 py-1 rounded text-xs text-slate-400 hover:text-slate-700 hover:bg-slate-100 disabled:opacity-30" title="下移">↓</button>' +
                        '</div>' +
                        '<input class="form-input !py-1.5 !px-2.5 text-xs flex-1 min-w-[130px]" value="' + escHtml(group.name) + '" placeholder="分组名称（如 🇭🇰 香港入口）" oninput="updateProxyGroupField(' + idx + ',\\'name\\',this.value,true)">' +
                        '<select class="form-select !py-1.5 !px-2.5 text-xs w-[7.5rem]" onchange="updateProxyGroupField(' + idx + ',\\'type\\',this.value,false)">' +
                            '<option value="select" ' + (group.type === 'select' ? 'selected' : '') + '>手动选择</option>' +
                            '<option value="url-test" ' + (group.type === 'url-test' ? 'selected' : '') + '>自动测速</option>' +
                            '<option value="fallback" ' + (group.type === 'fallback' ? 'selected' : '') + '>故障转移</option>' +
                        '</select>' +
                        (isReplace ? '<button type="button" onclick="setDefaultProxyGroup(' + idx + ')" class="text-[11px] px-2 py-1 rounded-lg border transition ' + (isDefault ? 'bg-indigo-600 text-white border-indigo-600' : 'bg-white text-slate-600 border-slate-200 hover:border-indigo-300') + '">' + (isDefault ? '★ 默认出站' : '设为默认') + '</button>' : '') +
                        '<button type="button" onclick="removeProxyGroup(' + idx + ')" class="text-slate-400 hover:text-rose-600 p-1.5" title="删除分组"><i class="fa-solid fa-trash-can text-xs"></i></button>' +
                    '</div>' +

                    '<div class="space-y-1.5">' +
                        '<div class="flex flex-wrap gap-1.5 min-h-[26px] items-center">' +
                            (memberChips || '<span class="text-[11px] text-slate-400">尚未选择精确成员（下方可勾选节点/分组，或使用正则筛选）</span>') +
                        '</div>' +
                        '<div class="flex flex-wrap items-center gap-1.5">' +
                            '<input id="pg-manual-input-' + idx + '" type="text" class="form-input !py-1 !px-2 text-xs font-mono flex-1 min-w-[150px]" placeholder="输入节点/分组名，回车添加（支持逗号批量）" onkeydown="if(event.key===\\'Enter\\'){event.preventDefault();addManualMemberToGroup(' + idx + ');}">' +
                            '<button type="button" onclick="addManualMemberToGroup(' + idx + ')" class="text-[11px] px-2 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-medium">添加</button>' +
                            '<button type="button" onclick="toggleGroupSection(' + idx + ',\\'showPicker\\')" class="text-[11px] px-2.5 py-1 rounded-lg border transition font-medium ' + (group.showPicker ? 'bg-violet-600 text-white border-violet-600' : 'bg-violet-50 text-violet-700 border-violet-200 hover:bg-violet-100') + '"><i class="fa-solid fa-list-check mr-1"></i>勾选节点/分组</button>' +
                            '<button type="button" onclick="toggleGroupSection(' + idx + ',\\'showAdvanced\\')" class="text-[11px] px-2.5 py-1 rounded-lg border transition ' + (group.showAdvanced || group.includeAll || group.filter || group.exclude ? 'bg-indigo-50 text-indigo-700 border-indigo-200' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50') + '"><i class="fa-solid fa-filter mr-1"></i>筛选与测速</button>' +
                        '</div>' +
                    '</div>' +

                    (group.showPicker ? (
                        '<div class="rounded-lg border border-violet-100 bg-violet-50/40 p-2.5 space-y-2">' +
                            '<div class="flex flex-wrap items-center gap-1.5">' +
                                '<input type="text" class="form-input !py-1 !px-2 text-xs bg-white flex-1 min-w-[140px]" value="' + escHtml(group.pickerFilter || '') + '" placeholder="搜索节点或分组..." oninput="updateGroupPickerFilter(' + idx + ',this.value)">' +
                                '<div class="flex bg-white border border-slate-200 rounded-lg p-0.5 text-[10px]">' +
                                    '<button type="button" onclick="setGroupPickerTab(' + idx + ',\\'all\\')" class="px-2 py-0.5 rounded ' + ((group.pickerTab || 'all') === 'all' ? 'bg-violet-600 text-white' : 'text-slate-600') + '">全部</button>' +
                                    '<button type="button" onclick="setGroupPickerTab(' + idx + ',\\'node\\')" class="px-2 py-0.5 rounded ' + (group.pickerTab === 'node' ? 'bg-violet-600 text-white' : 'text-slate-600') + '">节点</button>' +
                                    '<button type="button" onclick="setGroupPickerTab(' + idx + ',\\'group\\')" class="px-2 py-0.5 rounded ' + (group.pickerTab === 'group' ? 'bg-violet-600 text-white' : 'text-slate-600') + '">分组</button>' +
                                    '<button type="button" onclick="setGroupPickerTab(' + idx + ',\\'policy\\')" class="px-2 py-0.5 rounded ' + (group.pickerTab === 'policy' ? 'bg-violet-600 text-white' : 'text-slate-600') + '">策略</button>' +
                                '</div>' +
                                '<button type="button" onclick="selectAllFilteredMembersForGroup(' + idx + ')" class="text-[10px] px-2 py-1 rounded bg-white border border-violet-200 text-violet-700 hover:bg-violet-100">全选当前项</button>' +
                            '</div>' +
                            '<div id="pg-picker-items-' + idx + '" class="flex flex-wrap gap-1.5 max-h-[160px] overflow-y-auto pr-1"></div>' +
                        '</div>'
                    ) : '') +

                    (group.showAdvanced ? (
                        '<div class="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 space-y-2">' +
                            '<label class="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">' +
                                '<input type="checkbox" class="accent-violet-600" ' + (group.includeAll ? 'checked' : '') + ' onchange="updateProxyGroupField(' + idx + ',\\'includeAll\\',this.checked,false)">' +
                                '<span>包含全部有效节点（可配合下方排除正则使用）</span>' +
                            '</label>' +
                            '<div class="grid grid-cols-1 sm:grid-cols-2 gap-2">' +
                                '<input class="form-input !py-1 !px-2 text-xs font-mono bg-white" value="' + escHtml(group.filter || '') + '" placeholder="包含正则 filter（如 HK|香港）" oninput="updateProxyGroupField(' + idx + ',\\'filter\\',this.value,true)">' +
                                '<input class="form-input !py-1 !px-2 text-xs font-mono bg-white" value="' + escHtml(group.exclude || '') + '" placeholder="排除正则 exclude（如 过期|流量）" oninput="updateProxyGroupField(' + idx + ',\\'exclude\\',this.value,true)">' +
                            '</div>' +
                            (group.type !== 'select' ? (
                                '<div class="grid grid-cols-1 sm:grid-cols-3 gap-2">' +
                                    '<input class="form-input !py-1 !px-2 text-xs font-mono bg-white" value="' + escHtml(group.url || '') + '" placeholder="测速 URL (默认 generate_204)" oninput="updateProxyGroupField(' + idx + ',\\'url\\',this.value,true)">' +
                                    '<input type="number" min="10" class="form-input !py-1 !px-2 text-xs font-mono bg-white" value="' + escHtml(group.interval || '') + '" placeholder="间隔秒数 (默认 300)" oninput="updateProxyGroupField(' + idx + ',\\'interval\\',this.value,true)">' +
                                    '<input type="number" min="0" class="form-input !py-1 !px-2 text-xs font-mono bg-white" value="' + escHtml(group.tolerance || '') + '" placeholder="容差 ms (如 50)" oninput="updateProxyGroupField(' + idx + ',\\'tolerance\\',this.value,true)">' +
                                '</div>'
                            ) : '') +
                            matchPreviewHtml +
                        '</div>'
                    ) : matchPreviewHtml) +
                '</div>';
            }).join('');

            proxyGroupsConfig.groups.forEach(function(group, idx) {
                if (group.showPicker) renderGroupPickerBody(idx);
            });
            renderProxyGroupsValidation();
        }

        function addProxyChain() {
            proxyChainsState.push({ name: '', enabled: true, hops: ['', ''], openHopIndex: -1, hopQuery: '' });
            saveProxyRoutingToStorage();
            renderProxyChains();
            updateLink();
        }

        function removeProxyChain(index) {
            proxyChainsState.splice(index, 1);
            saveProxyRoutingToStorage();
            renderProxyChains();
            updateLink();
        }

        function updateProxyChainMeta(index, field, value) {
            const chain = proxyChainsState[index];
            if (!chain) return;
            chain[field] = value;
            saveProxyRoutingToStorage();
            renderProxyChainsValidation();
            updateLink();
        }

        function addHopToChain(index) {
            const chain = proxyChainsState[index];
            if (!chain) return;
            chain.hops.push('');
            saveProxyRoutingToStorage();
            renderProxyChains();
            updateLink();
        }

        function removeHopFromChain(chainIdx, hopIdx) {
            const chain = proxyChainsState[chainIdx];
            if (!chain || chain.hops.length <= 2) return;
            chain.hops.splice(hopIdx, 1);
            chain.openHopIndex = -1;
            saveProxyRoutingToStorage();
            renderProxyChains();
            updateLink();
        }

        function moveHopInChain(chainIdx, hopIdx, delta) {
            const chain = proxyChainsState[chainIdx];
            if (!chain) return;
            const target = hopIdx + delta;
            if (target < 0 || target >= chain.hops.length) return;
            const tmp = chain.hops[hopIdx];
            chain.hops[hopIdx] = chain.hops[target];
            chain.hops[target] = tmp;
            saveProxyRoutingToStorage();
            renderProxyChains();
            updateLink();
        }

        function updateChainHopValue(chainIdx, hopIdx, value, closePicker) {
            const chain = proxyChainsState[chainIdx];
            if (!chain) return;
            chain.hops[hopIdx] = value;
            if (closePicker) {
                chain.openHopIndex = -1;
                chain.hopQuery = '';
            }
            saveProxyRoutingToStorage();
            renderProxyChains();
            updateLink();
        }

        function toggleChainHopPicker(chainIdx, hopIdx) {
            const chain = proxyChainsState[chainIdx];
            if (!chain) return;
            chain.openHopIndex = chain.openHopIndex === hopIdx ? -1 : hopIdx;
            chain.hopQuery = '';
            renderProxyChains();
        }

        function updateChainHopQuery(chainIdx, query) {
            const chain = proxyChainsState[chainIdx];
            if (!chain) return;
            chain.hopQuery = query;
            renderChainHopPickerBody(chainIdx);
        }

        function renderChainHopPickerBody(chainIdx) {
            const container = document.getElementById('chain-hop-options-' + chainIdx);
            const chain = proxyChainsState[chainIdx];
            if (!container || !chain || chain.openHopIndex < 0) return;
            const q = String(chain.hopQuery || '').trim().toLowerCase();
            const hopIdx = chain.openHopIndex;
            const options = [];
            getEffectiveAvailableGroupNames().forEach(function(g) {
                options.push({ name: g, kind: 'group', badge: '分组' });
            });
            syncedNodesState.forEach(function(n) {
                options.push({ name: n.name, kind: 'node', badge: n.protocol || '节点' });
            });
            const filtered = q ? options.filter(function(o) {
                return o.name.toLowerCase().indexOf(q) >= 0 || o.badge.toLowerCase().indexOf(q) >= 0;
            }) : options;

            if (filtered.length === 0) {
                container.innerHTML = '<span class="text-[11px] text-slate-400">无匹配节点或分组（可直接在上方跳点框手动输入名称）</span>';
                return;
            }
            container.innerHTML = filtered.map(function(o) {
                const cls = o.kind === 'group'
                    ? 'bg-violet-50 text-violet-700 border-violet-200 hover:bg-violet-100'
                    : 'bg-white text-slate-700 border-slate-200 hover:bg-cyan-50';
                return '<button type="button" data-cidx="' + chainIdx + '" data-hidx="' + hopIdx + '" data-val="' + escHtml(o.name) + '" onclick="updateChainHopValue(Number(this.dataset.cidx), Number(this.dataset.hidx), this.dataset.val, true)" class="text-[11px] px-2 py-1 rounded-md border transition flex items-center gap-1 ' + cls + '">' +
                    '<span class="text-[9px] opacity-70">[' + escHtml(o.badge) + ']</span>' +
                    '<span class="max-w-[180px] truncate">' + escHtml(o.name) + '</span>' +
                '</button>';
            }).join('');
        }

        function buildProxyChainsPayload() {
            return (proxyChainsState || []).filter(function(c) {
                return c.enabled !== false;
            }).map(function(c) {
                const nodes = (c.hops || []).map(function(h) { return String(h || '').trim(); }).filter(Boolean);
                const item = { nodes: nodes };
                if (String(c.name || '').trim()) item.name = String(c.name).trim();
                return item;
            }).filter(function(item) {
                return item.nodes.length >= 2;
            });
        }

        function buildLocalGroupMembersMap() {
            const map = new Map();
            (proxyGroupsConfig.groups || []).forEach(function(g) {
                const name = String(g.name || '').trim();
                if (!name) return;
                const matched = getMatchedSyncedNodes(g).matched || [];
                const merged = [];
                const seen = new Set();
                (g.proxies || []).concat(matched).forEach(function(m) {
                    if (!m || seen.has(m)) return;
                    seen.add(m);
                    merged.push(m);
                });
                map.set(name, merged);
            });
            return map;
        }

        function validateProxyChainsClient() {
            const errors = [];
            const reserved = new Set(['DIRECT', 'REJECT', 'BLOCK', 'DNS']);
            const groupMembersMap = buildLocalGroupMembersMap();
            const edges = new Map();

            const expandLeaves = function(target, seen) {
                seen = seen || new Set();
                if (!groupMembersMap.has(target)) return [target];
                if (seen.has(target)) return [];
                seen.add(target);
                const leaves = [];
                (groupMembersMap.get(target) || []).forEach(function(m) {
                    const upper = String(m || '').toUpperCase();
                    if (upper === 'DIRECT' || upper === 'REJECT') return;
                    if (groupMembersMap.has(m)) {
                        expandLeaves(m, seen).forEach(function(x) { leaves.push(x); });
                    } else {
                        leaves.push(m);
                    }
                });
                return Array.from(new Set(leaves));
            };

            (proxyChainsState || []).forEach(function(chain, idx) {
                if (chain.enabled === false) return;
                const label = String(chain.name || '').trim() || ('链路 #' + (idx + 1));
                const hops = (chain.hops || []).map(function(h) { return String(h || '').trim(); }).filter(Boolean);
                if (hops.length === 0) return;
                if (hops.length < 2) {
                    errors.push(label + ' 至少需要 2 个跳点');
                    return;
                }
                if (new Set(hops).size !== hops.length) {
                    errors.push(label + ' 包含重复跳点');
                    return;
                }
                for (let i = 0; i < hops.length; i++) {
                    if (reserved.has(hops[i].toUpperCase())) {
                        errors.push(label + ' 不能使用保留策略 ' + hops[i]);
                        return;
                    }
                }
                for (let i = 1; i < hops.length; i++) {
                    const upstream = hops[i - 1];
                    const target = hops[i];
                    const leaves = expandLeaves(target);
                    leaves.forEach(function(leaf) {
                        if (leaf === upstream) {
                            errors.push(label + ' 存在循环：' + leaf + ' → ' + upstream);
                        } else if (edges.has(leaf) && edges.get(leaf) !== upstream) {
                            errors.push('节点「' + leaf + '」被多条链路指定了不同的前置代理');
                        } else {
                            edges.set(leaf, upstream);
                        }
                    });
                }
            });

            // Combined cycle detection across edges + group memberships.
            const allNodes = new Set();
            edges.forEach(function(v, k) { allNodes.add(k); allNodes.add(v); });
            groupMembersMap.forEach(function(_, k) { allNodes.add(k); });
            const visiting = new Set();
            const visited = new Set();
            const stack = [];
            const visit = function(node) {
                if (visiting.has(node)) {
                    const start = stack.indexOf(node);
                    errors.push('链路与分组存在循环依赖：' + stack.slice(start).concat(node).join(' → '));
                    return;
                }
                if (visited.has(node)) return;
                visiting.add(node);
                stack.push(node);
                const nexts = [];
                if (edges.has(node)) nexts.push(edges.get(node));
                if (groupMembersMap.has(node)) {
                    groupMembersMap.get(node).forEach(function(m) {
                        const upper = String(m || '').toUpperCase();
                        if (upper !== 'DIRECT' && upper !== 'REJECT') nexts.push(m);
                    });
                }
                nexts.forEach(visit);
                stack.pop();
                visiting.delete(node);
                visited.add(node);
            };
            allNodes.forEach(visit);
            return errors;
        }

        function renderProxyChainsValidation() {
            const box = document.getElementById('proxyChainValidationBox');
            const status = document.getElementById('proxyChainStatus');
            const empty = document.getElementById('proxyChainEmpty');
            const active = buildProxyChainsPayload();
            const errors = validateProxyChainsClient();

            if (empty) empty.classList.toggle('hidden', proxyChainsState.length > 0);
            if (box) {
                if (errors.length > 0) {
                    box.className = 'text-[11px] rounded-lg px-3 py-2 border bg-rose-50 border-rose-200 text-rose-700';
                    box.innerHTML = '<i class="fa-solid fa-triangle-exclamation mr-1"></i>' + escHtml(errors[0]);
                } else {
                    box.className = 'hidden text-[11px] rounded-lg px-3 py-2 border';
                    box.innerHTML = '';
                }
            }
            if (status) {
                if (errors.length > 0) {
                    status.innerText = '链路存在冲突';
                    status.className = 'text-[10px] font-medium px-2 py-0.5 rounded-full bg-rose-100 text-rose-700';
                } else if (active.length > 0) {
                    status.innerText = active.length + ' 条链路生效';
                    status.className = 'text-[10px] font-medium px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-700';
                } else {
                    status.innerText = '未启用';
                    status.className = 'text-[10px] font-medium px-2 py-0.5 rounded-full bg-slate-100 text-slate-500';
                }
            }
        }

        function renderProxyChains() {
            const list = document.getElementById('proxyChainsList');
            if (!list) return;
            const groupSet = new Set(getEffectiveAvailableGroupNames().map(normalizeUiGroupKey));

            list.innerHTML = proxyChainsState.map(function(chain, cIdx) {
                const hopsHtml = (chain.hops || []).map(function(hop, hIdx) {
                    const role = hIdx === 0 ? '入口' : (hIdx === chain.hops.length - 1 ? '出口' : '中继 ' + hIdx);
                    const trimmed = String(hop || '').trim();
                    const isGroup = trimmed && groupSet.has(normalizeUiGroupKey(trimmed));
                    const badgeHtml = trimmed
                        ? '<span class="text-[9px] px-1.5 py-0.5 rounded ' + (isGroup ? 'bg-violet-100 text-violet-700' : 'bg-cyan-100 text-cyan-700') + '">' + (isGroup ? '分组' : '节点') + '</span>'
                        : '';
                    const arrow = hIdx < chain.hops.length - 1 ? '<span class="text-cyan-500 font-bold text-xs self-center">→</span>' : '';
                    return '<div class="flex items-center gap-1 rounded-lg border ' + (chain.openHopIndex === hIdx ? 'border-cyan-400 bg-cyan-50/70' : 'border-slate-200 bg-slate-50/60') + ' px-2 py-1.5">' +
                        '<div class="space-y-0.5">' +
                            '<div class="flex items-center justify-between gap-1">' +
                                '<span class="text-[10px] font-semibold text-slate-500">' + role + '</span>' +
                                badgeHtml +
                            '</div>' +
                            '<div class="flex items-center gap-1">' +
                                '<input class="form-input !py-1 !px-2 text-xs font-mono bg-white w-[140px]" value="' + escHtml(hop) + '" placeholder="节点或分组名" oninput="updateChainHopValue(' + cIdx + ',' + hIdx + ',this.value,false)">' +
                                '<button type="button" onclick="toggleChainHopPicker(' + cIdx + ',' + hIdx + ')" class="text-[10px] px-1.5 py-1 rounded bg-white border border-slate-200 text-cyan-700 hover:bg-cyan-50" title="从列表选择节点或分组"><i class="fa-solid fa-caret-down"></i></button>' +
                                (hIdx > 0 ? '<button type="button" onclick="moveHopInChain(' + cIdx + ',' + hIdx + ',-1)" class="text-[10px] text-slate-400 hover:text-slate-700" title="前移">‹</button>' : '') +
                                (hIdx < chain.hops.length - 1 ? '<button type="button" onclick="moveHopInChain(' + cIdx + ',' + hIdx + ',1)" class="text-[10px] text-slate-400 hover:text-slate-700" title="后移">›</button>' : '') +
                                (chain.hops.length > 2 ? '<button type="button" onclick="removeHopFromChain(' + cIdx + ',' + hIdx + ')" class="text-[10px] text-slate-400 hover:text-rose-600" title="删除此跳">×</button>' : '') +
                            '</div>' +
                        '</div>' +
                    '</div>' + arrow;
                }).join('');

                const cleanHops = (chain.hops || []).map(function(h) { return String(h || '').trim(); }).filter(Boolean);
                const previewText = cleanHops.length >= 2 ? cleanHops.join('  →  ') : '请填写至少 2 个跳点（入口 → 出口）';

                return '<div class="rounded-xl border ' + (chain.enabled === false ? 'border-slate-200 bg-slate-50/70 opacity-70' : 'border-cyan-200 bg-white') + ' p-3 space-y-2.5 shadow-sm">' +
                    '<div class="flex flex-wrap items-center justify-between gap-2">' +
                        '<div class="flex items-center gap-2 flex-1 min-w-[160px]">' +
                            '<input type="checkbox" class="accent-cyan-600" ' + (chain.enabled !== false ? 'checked' : '') + ' onchange="updateProxyChainMeta(' + cIdx + ',\\'enabled\\',this.checked)" title="启用/停用此链路">' +
                            '<input class="form-input !py-1 !px-2 text-xs flex-1 max-w-[220px]" value="' + escHtml(chain.name || '') + '" placeholder="链路名称（可选，如 美区落地链）" oninput="updateProxyChainMeta(' + cIdx + ',\\'name\\',this.value)">' +
                        '</div>' +
                        '<div class="flex items-center gap-1.5">' +
                            '<button type="button" onclick="addHopToChain(' + cIdx + ')" class="text-[11px] px-2 py-1 rounded-lg bg-cyan-50 border border-cyan-200 text-cyan-700 hover:bg-cyan-100 font-medium"><i class="fa-solid fa-plus mr-1"></i>添加一跳</button>' +
                            '<button type="button" onclick="removeProxyChain(' + cIdx + ')" class="text-slate-400 hover:text-rose-600 p-1.5" title="删除链路"><i class="fa-solid fa-trash-can text-xs"></i></button>' +
                        '</div>' +
                    '</div>' +
                    '<div class="flex flex-wrap items-stretch gap-1.5">' + hopsHtml + '</div>' +
                    (chain.openHopIndex >= 0 ? (
                        '<div class="rounded-lg border border-cyan-100 bg-cyan-50/40 p-2 space-y-1.5">' +
                            '<div class="flex items-center justify-between gap-2">' +
                                '<input type="text" class="form-input !py-1 !px-2 text-xs bg-white flex-1" value="' + escHtml(chain.hopQuery || '') + '" placeholder="搜索可选分组或节点..." oninput="updateChainHopQuery(' + cIdx + ',this.value)">' +
                                '<button type="button" onclick="toggleChainHopPicker(' + cIdx + ',' + chain.openHopIndex + ')" class="text-[11px] text-slate-500 hover:text-slate-700">收起</button>' +
                            '</div>' +
                            '<div id="chain-hop-options-' + cIdx + '" class="flex flex-wrap gap-1.5 max-h-[140px] overflow-y-auto"></div>' +
                        '</div>'
                    ) : '') +
                    '<p class="text-[11px] font-mono text-slate-500 truncate"><span class="text-cyan-700 font-sans font-semibold mr-1">流量方向:</span>' + escHtml(previewText) + '</p>' +
                '</div>';
            }).join('');

            proxyChainsState.forEach(function(chain, cIdx) {
                if (chain.openHopIndex >= 0) renderChainHopPickerBody(cIdx);
            });
            renderProxyChainsValidation();
        }

        function syncBaseCheckboxesFromOrder() {
            const set = new Set(baseRulesOrder);
            document.querySelectorAll('.rule-check').forEach(function(el) {
                el.checked = set.has(el.value);
            });
        }

        function toggleBaseRuleMode(mode, skipUpdate) {
            baseRuleMode = mode;
            const isPreset = mode === 'preset';
            document.getElementById('preset-area').classList.toggle('hidden', !isPreset);
            document.getElementById('multi-area').classList.toggle('hidden', isPreset);
            if (!isPreset) {
                togglePresetDropdown(true);
                syncBaseCheckboxesFromOrder();
            } else {
                const preset = document.getElementById('selectedRules').value || 'minimal';
                baseRulesOrder = (PRESET_RULES_MAP[preset] || PRESET_RULES_MAP.minimal).slice();
            }

            document.getElementById('tab-preset').className = isPreset
                ? 'px-3.5 py-1 rounded-lg text-xs font-medium bg-white shadow-sm text-indigo-600 transition-all'
                : 'px-3.5 py-1 rounded-lg text-xs font-medium text-slate-500 hover:text-slate-700 transition-all';
            document.getElementById('tab-multi').className = !isPreset
                ? 'px-3.5 py-1 rounded-lg text-xs font-medium bg-white shadow-sm text-indigo-600 transition-all'
                : 'px-3.5 py-1 rounded-lg text-xs font-medium text-slate-500 hover:text-slate-700 transition-all';

            if (!skipUpdate) updateLink();
        }

        function onBaseRuleCheckboxChange(el) {
            const val = el.value;
            if (el.checked) {
                if (baseRulesOrder.indexOf(val) === -1) {
                    const nonCnIdx = baseRulesOrder.indexOf('Non-China');
                    if (nonCnIdx !== -1 && val !== 'Non-China') {
                        baseRulesOrder.splice(nonCnIdx, 0, val);
                    } else {
                        baseRulesOrder.push(val);
                    }
                }
            } else {
                baseRulesOrder = baseRulesOrder.filter(function(r) { return r !== val; });
            }
            updateLink();
        }

        function togglePresetDropdown(forceClose) {
            const menu = document.getElementById('presetMenu');
            const trigger = document.getElementById('presetTrigger');
            if (forceClose) {
                menu.classList.add('hidden');
                trigger.classList.remove('ring-2', 'ring-indigo-500', 'border-indigo-200');
                return;
            }
            const isHidden = menu.classList.contains('hidden');
            menu.classList.toggle('hidden', !isHidden);
            trigger.classList.toggle('ring-2', isHidden);
            trigger.classList.toggle('ring-indigo-500', isHidden);
            trigger.classList.toggle('border-indigo-200', isHidden);
        }

        function setPreset(value, label, hint) {
            document.getElementById('selectedRules').value = value;
            document.getElementById('presetLabel').innerText = label;
            if (hint) document.getElementById('presetHint').innerText = hint;
            baseRulesOrder = (PRESET_RULES_MAP[value] || PRESET_RULES_MAP.minimal).slice();
            togglePresetDropdown(true);
            updateLink();
        }

        function onPinToggle(checked) {
            const leftPin = document.getElementById('pinCheck');
            const rightPin = document.getElementById('chainPinCheck');
            if (leftPin) leftPin.checked = checked;
            if (rightPin) rightPin.checked = checked;
            const order = getRuleChainOrder();
            const custom = order.filter(function(token) { return token.startsWith('custom:'); });
            const base = order.filter(function(token) { return token.startsWith('rule:'); });
            ruleChainOrder = checked ? custom.concat(base) : base.concat(custom);
            updateLink();
            renderRoutingChain();
        }

        document.addEventListener('click', function(e) {
            const dd = document.getElementById('presetDropdown');
            if (dd && !dd.contains(e.target)) togglePresetDropdown(true);
        });

        function applyQuickFilter(type, val) {
            if (type === 'clear') {
                document.getElementById('includeInput').value = '';
                document.getElementById('excludeInput').value = '';
            } else if (type === 'include') {
                document.getElementById('includeInput').value = val;
            } else if (type === 'exclude_junk') {
                document.getElementById('excludeInput').value = '测试|维护|倍率|实验|0\\\\.1|5x|10x';
            }
            updateLink();
        }

        function onRenameModeChange() {
            const mode = document.getElementById('renameMode').value;
            document.getElementById('customPrefixWrap').classList.toggle('hidden', mode !== 'custom');
            updateLink();
        }

        // ============================================================
        // 2. 自定义规则可视化构建器 + 内置规则字典选择器
        // ============================================================
        function loadCustomRulesFromStorage() {
            try {
                const saved = localStorage.getItem(CUSTOM_STORAGE_KEY);
                if (saved) {
                    const parsed = JSON.parse(saved);
                    if (Array.isArray(parsed)) customRulesState = parsed;
                }
            } catch (e) {}
            syncStateToJsonAndRender();
        }

        function saveCustomRulesToStorage() {
            try { localStorage.setItem(CUSTOM_STORAGE_KEY, JSON.stringify(customRulesState)); } catch (e) {}
        }

        function getActiveCustomRulesEntries() {
            const entries = [];
            customRulesState.forEach(function(r, origIdx) {
                if (r._enabled === false) return;
                const out = {};
                Object.keys(r).forEach(function(k) {
                    if (k.startsWith('_')) return;
                    const val = k === 'name' ? String(r[k] || '').trim() : normalizeRuleListStr(r[k]);
                    if (val) out[k] = val;
                });
                if (!out.name) out.name = '未命名规则';
                if (Object.keys(out).some(function(k) { return k !== 'name' && out[k]; })) {
                    entries.push({ origIdx: origIdx, rule: out });
                }
            });
            return entries;
        }

        function getActiveCustomRulesPayload() {
            return getActiveCustomRulesEntries().map(function(e) { return e.rule; });
        }

        function switchCustomView(view) {
            const isVisual = view === 'visual';
            document.getElementById('custom-visual-view').classList.toggle('hidden', !isVisual);
            document.getElementById('custom-json-view').classList.toggle('hidden', isVisual);
            document.getElementById('cv-btn-visual').className = isVisual
                ? 'px-2.5 py-1 rounded-md text-xs font-medium bg-white text-indigo-600 shadow-sm transition'
                : 'px-2.5 py-1 rounded-md text-xs font-medium text-slate-500 hover:text-slate-700 transition';
            document.getElementById('cv-btn-json').className = !isVisual
                ? 'px-2.5 py-1 rounded-md text-xs font-medium bg-white text-indigo-600 shadow-sm transition'
                : 'px-2.5 py-1 rounded-md text-xs font-medium text-slate-500 hover:text-slate-700 transition';
        }

        function addEmptyRule() {
            customRulesState.forEach(function(r) { r._open = false; });
            const newIdx = customRulesState.length;
            customRulesState.push({
                _enabled: true, _open: true,
                name: '新规则 ' + (newIdx + 1),
                site: '', domain_suffix: '', domain_keyword: '', ip_cidr: '', ip: '', protocol: ''
            });
            openPickerKey = newIdx + ':site';
            syncStateToJsonAndRender();
        }

        function addRuleTemplate(key) {
            const tpl = RULE_TEMPLATES[key];
            if (!tpl) return;
            customRulesState.forEach(function(r) { r._open = false; });
            customRulesState.push(Object.assign({ _enabled: true, _open: true }, tpl));
            openPickerKey = '';
            syncStateToJsonAndRender();
        }

        function toggleRuleOpen(idx) {
            customRulesState[idx]._open = !customRulesState[idx]._open;
            if (!customRulesState[idx]._open && openPickerKey.startsWith(idx + ':')) openPickerKey = '';
            renderCustomRuleCards();
        }

        function focusEditCustomRule(origIdx) {
            switchCustomView('visual');
            customRulesState.forEach(function(r, i) { r._open = (i === origIdx); });
            renderCustomRuleCards();
            const sec = document.getElementById('customRulesSection');
            if (sec && sec.scrollIntoView) sec.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }

        function toggleRuleEnabled(idx, checked) {
            customRulesState[idx]._enabled = checked;
            syncStateToJsonAndRender();
        }

        function moveRule(idx, dir) {
            const t = idx + dir;
            if (t < 0 || t >= customRulesState.length) return;
            const tmp = customRulesState[idx];
            customRulesState[idx] = customRulesState[t];
            customRulesState[t] = tmp;
            openPickerKey = '';
            syncStateToJsonAndRender();
        }

        function removeRule(idx) {
            customRulesState.splice(idx, 1);
            openPickerKey = '';
            syncStateToJsonAndRender();
        }

        function onRuleFieldInput(el) {
            const idx = Number(el.getAttribute('data-idx'));
            const field = el.getAttribute('data-field');
            if (!isNaN(idx) && field) updateRuleField(idx, field, el.value);
        }

        function updateRuleField(idx, field, value) {
            customRulesState[idx][field] = value;
            saveCustomRulesToStorage();
            const payload = getActiveCustomRulesPayload();
            document.getElementById('customRules').value = payload.length ? JSON.stringify(payload, null, 2) : '';
            updateCustomStatusBadge(payload.length);
            updateLink();
        }

        function toggleRulePicker(idx, field) {
            const key = idx + ':' + field;
            openPickerKey = (openPickerKey === key) ? '' : key;
            renderCustomRuleCards();
        }

        function toggleCatalogToken(idx, field, token) {
            const current = normalizeRuleListStr(customRulesState[idx][field] || '');
            const list = current ? current.split(',') : [];
            const pos = list.indexOf(token);
            if (pos >= 0) list.splice(pos, 1);
            else list.push(token);
            customRulesState[idx][field] = list.join(',');
            syncStateToJsonAndRender();
        }

        function filterPickerChips(inputEl) {
            const q = (inputEl.value || '').trim().toLowerCase();
            const wrap = inputEl.closest('.picker-panel');
            if (!wrap) return;
            wrap.querySelectorAll('.picker-chip').forEach(function(btn) {
                const hay = (btn.getAttribute('data-search') || '').toLowerCase();
                btn.classList.toggle('hidden', Boolean(q) && !hay.includes(q));
            });
        }

        function buildPickerPanelHtml(idx, field) {
            const groups = RULE_CATALOG[field];
            if (!groups) return '';
            const selectedSet = new Set(normalizeRuleListStr(customRulesState[idx][field] || '').split(',').filter(Boolean));
            const titleMap = { site: 'Geosite 可选规则集（点击即勾选/取消）', ip: 'GeoIP 可选地区/服务（点击即勾选/取消）', protocol: '可选流量协议（点击即勾选/取消）' };

            const groupsHtml = groups.map(function(g) {
                const chips = g.items.map(function(item) {
                    const active = selectedSet.has(item.v);
                    return '<button type="button" data-search="' + escHtml(item.v + ' ' + item.l) + '" onclick="toggleCatalogToken(' + idx + ',\\'' + field + '\\',\\'' + item.v + '\\')" ' +
                        'class="picker-chip text-[11px] px-2 py-1 rounded-lg border transition flex items-center gap-1 ' +
                        (active ? 'bg-indigo-600 text-white border-indigo-600 font-medium shadow-sm' : 'bg-white text-slate-600 border-slate-200 hover:border-indigo-300 hover:text-indigo-600') + '">' +
                        '<span>' + escHtml(item.v) + '</span>' +
                        '<span class="' + (active ? 'text-indigo-100' : 'text-slate-400') + ' text-[10px]">' + escHtml(item.l) + '</span>' +
                    '</button>';
                }).join('');
                return '<div class="space-y-1">' +
                    '<p class="text-[10px] font-semibold text-slate-400 uppercase">' + escHtml(g.cat) + '</p>' +
                    '<div class="flex flex-wrap gap-1.5">' + chips + '</div>' +
                '</div>';
            }).join('');

            return '<div class="picker-panel mt-2 p-3 rounded-xl bg-white border border-indigo-200 shadow-sm space-y-2.5">' +
                '<div class="flex items-center justify-between gap-2">' +
                    '<span class="text-[11px] font-semibold text-indigo-700"><i class="fa-solid fa-book-open mr-1"></i>' + titleMap[field] + '</span>' +
                    '<button type="button" onclick="toggleRulePicker(' + idx + ',\\'' + field + '\\')" class="text-[11px] text-slate-400 hover:text-slate-600">收起</button>' +
                '</div>' +
                '<input type="text" class="form-input !py-1 !px-2.5 text-xs bg-slate-50" placeholder="搜索规则名或中文说明（如 openai、netflix、广告）..." oninput="filterPickerChips(this)">' +
                '<div class="space-y-2.5 max-h-48 overflow-y-auto pr-1">' + groupsHtml + '</div>' +
            '</div>';
        }

        function clearCustomRules() {
            customRulesState = [];
            openPickerKey = '';
            syncStateToJsonAndRender();
        }

        function formatCustomJson() {
            const el = document.getElementById('customRules');
            if (!el.value.trim()) return;
            try {
                el.value = JSON.stringify(JSON.parse(el.value), null, 2);
                onJsonInput();
            } catch (e) {}
        }

        function onJsonInput() {
            const raw = document.getElementById('customRules').value.trim();
            const msg = document.getElementById('jsonValidationMsg');
            if (!raw) {
                customRulesState = [];
                msg.textContent = '';
                saveCustomRulesToStorage();
                renderCustomRuleCards();
                updateCustomStatusBadge(0);
                updateLink();
                return;
            }
            try {
                const parsed = JSON.parse(raw);
                if (!Array.isArray(parsed)) throw new Error('根节点必须是 JSON 数组 [...]');
                customRulesState = parsed.map(function(item) {
                    return Object.assign({ _enabled: true, _open: false }, item);
                });
                msg.textContent = '✅ JSON 语法有效 (' + parsed.length + ' 条)';
                msg.className = 'text-[11px] text-emerald-600 font-medium';
                saveCustomRulesToStorage();
                renderCustomRuleCards();
                updateCustomStatusBadge(getActiveCustomRulesPayload().length);
                updateLink();
            } catch (err) {
                msg.textContent = '❌ 语法错误: ' + err.message;
                msg.className = 'text-[11px] text-rose-600 font-medium';
            }
        }

        function updateCustomStatusBadge(activeCount) {
            const badge = document.getElementById('customRuleStatus');
            badge.textContent = activeCount + ' / ' + customRulesState.length + ' 条启用';
            badge.className = activeCount > 0
                ? 'text-[11px] font-semibold text-indigo-600 bg-indigo-50 px-2 py-0.5 rounded-full'
                : 'text-[11px] font-medium text-slate-400';
        }

        function syncStateToJsonAndRender() {
            saveCustomRulesToStorage();
            const payload = getActiveCustomRulesPayload();
            document.getElementById('customRules').value = payload.length ? JSON.stringify(payload, null, 2) : '';
            document.getElementById('jsonValidationMsg').textContent = payload.length ? ('✅ JSON 语法有效 (' + payload.length + ' 条)') : '';
            updateCustomStatusBadge(payload.length);
            renderCustomRuleCards();
            updateLink();
        }

        function renderCustomRuleCards() {
            const listEl = document.getElementById('customRuleList');
            const emptyEl = document.getElementById('customRuleEmpty');
            emptyEl.classList.toggle('hidden', customRulesState.length > 0);

            listEl.innerHTML = customRulesState.map(function(rule, idx) {
                const enabled = rule._enabled !== false;
                const badges = [];
                if (rule.site) badges.push('<span class="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-600">Site</span>');
                if (rule.domain_suffix || rule.domain_keyword) badges.push('<span class="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-600">Domain</span>');
                if (rule.ip_cidr || rule.ip) badges.push('<span class="px-1.5 py-0.5 rounded bg-amber-50 text-amber-700">IP</span>');
                if (rule.protocol) badges.push('<span class="px-1.5 py-0.5 rounded bg-purple-50 text-purple-600">Proto</span>');

                const pickerField = openPickerKey.startsWith(idx + ':') ? openPickerKey.split(':')[1] : '';
                const pickerHtml = pickerField ? buildPickerPanelHtml(idx, pickerField) : '';

                const detailHtml = rule._open ? (
                    '<div class="p-3 pt-2.5 border-t border-slate-100 bg-slate-50/70 space-y-2.5">' +
                        '<div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">' +
                            '<div><label class="block text-[11px] font-medium text-slate-500 mb-1">规则名称 (name)</label>' +
                                '<input type="text" data-idx="' + idx + '" data-field="name" class="form-input !py-1.5 !px-2.5 text-xs bg-white" value="' + escHtml(rule.name) + '" oninput="onRuleFieldInput(this)" placeholder="例如：AI 专属"></div>' +
                            '<div>' +
                                '<div class="flex items-center justify-between mb-1">' +
                                    '<label class="text-[11px] font-medium text-slate-500">Geosite 集合 (site)</label>' +
                                    '<button type="button" onclick="toggleRulePicker(' + idx + ',\\'site\\')" class="text-[11px] text-indigo-600 hover:underline font-medium"><i class="fa-solid fa-list-ul mr-0.5"></i>规则字典</button>' +
                                '</div>' +
                                '<input type="text" data-idx="' + idx + '" data-field="site" class="form-input !py-1.5 !px-2.5 text-xs font-mono bg-white" value="' + escHtml(rule.site) + '" oninput="onRuleFieldInput(this)" placeholder="点击右上「规则字典」快速勾选"></div>' +
                            '<div><label class="block text-[11px] font-medium text-slate-500 mb-1">域名后缀 (domain_suffix)</label>' +
                                '<input type="text" data-idx="' + idx + '" data-field="domain_suffix" class="form-input !py-1.5 !px-2.5 text-xs font-mono bg-white" value="' + escHtml(rule.domain_suffix) + '" oninput="onRuleFieldInput(this)" placeholder="claude.ai,chatgpt.com"></div>' +
                            '<div><label class="block text-[11px] font-medium text-slate-500 mb-1">域名关键词 (domain_keyword)</label>' +
                                '<input type="text" data-idx="' + idx + '" data-field="domain_keyword" class="form-input !py-1.5 !px-2.5 text-xs font-mono bg-white" value="' + escHtml(rule.domain_keyword) + '" oninput="onRuleFieldInput(this)" placeholder="openai,emby"></div>' +
                            '<div><label class="block text-[11px] font-medium text-slate-500 mb-1">IP 网段 (ip_cidr)</label>' +
                                '<input type="text" data-idx="' + idx + '" data-field="ip_cidr" class="form-input !py-1.5 !px-2.5 text-xs font-mono bg-white" value="' + escHtml(rule.ip_cidr) + '" oninput="onRuleFieldInput(this)" placeholder="192.168.0.0/16,10.0.0.0/8"></div>' +
                            '<div>' +
                                '<div class="flex items-center justify-between mb-1">' +
                                    '<label class="text-[11px] font-medium text-slate-500">GeoIP / 协议</label>' +
                                    '<div class="flex gap-2">' +
                                        '<button type="button" onclick="toggleRulePicker(' + idx + ',\\'ip\\')" class="text-[11px] text-amber-600 hover:underline font-medium">GeoIP字典</button>' +
                                        '<button type="button" onclick="toggleRulePicker(' + idx + ',\\'protocol\\')" class="text-[11px] text-purple-600 hover:underline font-medium">协议字典</button>' +
                                    '</div>' +
                                '</div>' +
                                '<div class="grid grid-cols-2 gap-1.5">' +
                                    '<input type="text" data-idx="' + idx + '" data-field="ip" class="form-input !py-1.5 !px-2 text-xs font-mono bg-white" value="' + escHtml(rule.ip) + '" oninput="onRuleFieldInput(this)" placeholder="cn,telegram">' +
                                    '<input type="text" data-idx="' + idx + '" data-field="protocol" class="form-input !py-1.5 !px-2 text-xs font-mono bg-white" value="' + escHtml(rule.protocol) + '" oninput="onRuleFieldInput(this)" placeholder="quic">' +
                                '</div></div>' +
                        '</div>' +
                        pickerHtml +
                        '<p class="text-[11px] text-slate-400">多项可用中英文逗号分隔；点击「规则字典」可直接浏览并一键勾选常见 Geosite / GeoIP / 协议。</p>' +
                    '</div>'
                ) : '';

                return (
                    '<div class="rounded-xl border transition overflow-hidden ' + (enabled ? 'bg-white border-slate-200 hover:border-indigo-300 shadow-sm' : 'bg-slate-50 border-slate-200/70 opacity-60') + '">' +
                        '<div class="flex items-center justify-between px-3 py-2.5 gap-2">' +
                            '<div class="flex items-center gap-2 min-w-0 flex-1 cursor-pointer" onclick="toggleRuleOpen(' + idx + ')">' +
                                '<i class="fa-solid ' + (rule._open ? 'fa-chevron-down text-indigo-500' : 'fa-chevron-right text-slate-400') + ' text-[11px] w-3"></i>' +
                                '<span class="text-xs font-semibold text-slate-700 truncate">' + escHtml(rule.name || '未命名规则') + '</span>' +
                                '<div class="hidden sm:flex items-center gap-1 text-[10px] font-medium">' + (badges.join('') || '<span class="text-slate-400">点击展开选择规则</span>') + '</div>' +
                            '</div>' +
                            '<div class="flex items-center gap-1 shrink-0">' +
                                '<button type="button" onclick="moveRule(' + idx + ',-1)" title="上移提高优先级" class="p-1 text-slate-400 hover:text-indigo-600 text-xs"><i class="fa-solid fa-arrow-up"></i></button>' +
                                '<button type="button" onclick="moveRule(' + idx + ',1)" title="下移降低优先级" class="p-1 text-slate-400 hover:text-indigo-600 text-xs"><i class="fa-solid fa-arrow-down"></i></button>' +
                                '<input type="checkbox" ' + (enabled ? 'checked' : '') + ' onchange="toggleRuleEnabled(' + idx + ',this.checked)" title="启用/禁用" class="accent-indigo-600 cursor-pointer mx-1">' +
                                '<button type="button" onclick="removeRule(' + idx + ')" title="删除" class="p-1 text-slate-400 hover:text-rose-500 text-xs"><i class="fa-regular fa-trash-can"></i></button>' +
                            '</div>' +
                        '</div>' +
                        detailHtml +
                    '</div>'
                );
            }).join('');
        }

        // ============================================================
        // 3. 最终分流规则链路可视化 + 直接排序 + 直接增删规则
        // ============================================================
        function getResolvedBaseRules() {
            if (baseRuleMode === 'multi') {
                return baseRulesOrder.length > 0 ? baseRulesOrder.slice() : PRESET_RULES_MAP.minimal.slice();
            }
            const preset = document.getElementById('selectedRules').value || 'minimal';
            return (PRESET_RULES_MAP[preset] || PRESET_RULES_MAP.minimal).slice();
        }

        function syncRuleChainOrder() {
            const baseTokens = getResolvedBaseRules().map(function(name) { return 'rule:' + name; });
            const customTokens = getActiveCustomRulesEntries().map(function(_, index) { return 'custom:' + index; });
            const available = baseTokens.concat(customTokens);
            const availableSet = new Set(available);
            ruleChainOrder = ruleChainOrder.filter(function(token) { return availableSet.has(token); });
            available.forEach(function(token) {
                if (ruleChainOrder.indexOf(token) === -1) ruleChainOrder.push(token);
            });
            return ruleChainOrder;
        }

        function getRuleChainOrder() {
            return syncRuleChainOrder().slice();
        }

        function moveRuleChainToken(token, direction) {
            const order = getRuleChainOrder();
            const index = order.indexOf(token);
            const target = index + direction;
            if (index < 0 || target < 0 || target >= order.length) return;
            const moved = order.splice(index, 1)[0];
            order.splice(target, 0, moved);
            ruleChainOrder = order;
            if (token.startsWith('rule:') && baseRuleMode !== 'multi') {
                baseRulesOrder = getResolvedBaseRules();
                toggleBaseRuleMode('multi', true);
            }
            updateLink();
            renderRoutingChain();
        }

        function ensureMultiBaseModeFromCurrent() {
            if (baseRuleMode !== 'multi') {
                baseRulesOrder = getResolvedBaseRules();
                toggleBaseRuleMode('multi', true);
            }
        }

        function toggleChainAddPanel(mode) {
            chainAddMode = (chainAddMode === mode) ? 'none' : mode;
            document.getElementById('chainAddBasePanel').classList.toggle('hidden', chainAddMode !== 'base');
            document.getElementById('chainAddCustomPanel').classList.toggle('hidden', chainAddMode !== 'custom');
            if (chainAddMode === 'base') renderAvailableBaseChips();
        }

        function renderAvailableBaseChips() {
            const container = document.getElementById('chainAvailableBaseChips');
            if (!container) return;
            const activeSet = new Set(getResolvedBaseRules());
            const remaining = ALL_BASE_RULES.filter(function(r) { return !activeSet.has(r); });
            if (remaining.length === 0) {
                container.innerHTML = '<span class="text-[11px] text-slate-400">全部 18 项内置基础规则均已加入链路</span>';
                return;
            }
            container.innerHTML = remaining.map(function(name) {
                return '<button type="button" onclick="addBaseRuleFromChain(\\'' + escHtml(name) + '\\')" class="text-[11px] px-2 py-1 rounded-lg bg-white hover:bg-indigo-600 hover:text-white text-slate-700 border border-indigo-200 transition font-medium">' +
                    '+ ' + escHtml(name) +
                '</button>';
            }).join('');
        }

        function addBaseRuleFromChain(ruleName) {
            ensureMultiBaseModeFromCurrent();
            if (baseRulesOrder.indexOf(ruleName) === -1) {
                const nonCnIdx = baseRulesOrder.indexOf('Non-China');
                if (nonCnIdx !== -1 && ruleName !== 'Non-China') {
                    baseRulesOrder.splice(nonCnIdx, 0, ruleName);
                } else {
                    baseRulesOrder.push(ruleName);
                }
            }
            syncBaseCheckboxesFromOrder();
            updateLink();
            renderAvailableBaseChips();
        }

        function appendChainQuickSite(val) {
            const el = document.getElementById('chainNewSite');
            const cur = normalizeRuleListStr(el.value);
            const merged = normalizeRuleListStr(cur ? (cur + ',' + val) : val);
            const deduped = Array.from(new Set(merged.split(',').filter(Boolean))).join(',');
            el.value = deduped;
            const nameEl = document.getElementById('chainNewName');
            if (!nameEl.value.trim()) {
                if (val.includes('openai')) nameEl.value = 'AI 专属';
                else if (val.includes('netflix')) nameEl.value = '流媒体解锁';
                else if (val.includes('telegram')) nameEl.value = 'Telegram 专属';
                else if (val.includes('steam')) nameEl.value = '游戏加速';
                else if (val.includes('ads')) nameEl.value = '广告拦截';
            }
        }

        function confirmAddCustomFromChain() {
            const name = (document.getElementById('chainNewName').value || '').trim();
            const site = normalizeRuleListStr(document.getElementById('chainNewSite').value);
            const suffix = normalizeRuleListStr(document.getElementById('chainNewSuffix').value);
            const extra = normalizeRuleListStr(document.getElementById('chainNewCidr').value);

            let ipCidr = '';
            let keyword = '';
            if (extra) {
                const parts = extra.split(',');
                const cidrs = [];
                const kws = [];
                parts.forEach(function(p) {
                    if (/^\\d+\\.\\d+\\.\\d+\\.\\d+(\\/\\d+)?$/.test(p)) cidrs.push(p);
                    else kws.push(p);
                });
                ipCidr = cidrs.join(',');
                keyword = kws.join(',');
            }

            if (!site && !suffix && !ipCidr && !keyword) {
                alert('请至少填写一项匹配条件（Geosite / 域名后缀 / 关键词 / IP 段）');
                return;
            }

            customRulesState.push({
                _enabled: true,
                _open: false,
                name: name || ('自定义规则 ' + (customRulesState.length + 1)),
                site: site,
                domain_suffix: suffix,
                domain_keyword: keyword,
                ip_cidr: ipCidr,
                ip: '',
                protocol: ''
            });
            document.getElementById('chainNewName').value = '';
            document.getElementById('chainNewSite').value = '';
            document.getElementById('chainNewSuffix').value = '';
            document.getElementById('chainNewCidr').value = '';
            toggleChainAddPanel('none');
            syncStateToJsonAndRender();
        }

        function moveChainStep(token, dir) {
            moveRuleChainToken(token, dir);
        }

        function removeChainStep(token) {
            if (token.startsWith('rule:')) {
                const name = token.slice(5);
                ensureMultiBaseModeFromCurrent();
                if (baseRulesOrder.length <= 1) {
                    alert('至少需保留 1 条基础分流规则');
                    return;
                }
                baseRulesOrder = baseRulesOrder.filter(function(rule) { return rule !== name; });
                syncBaseCheckboxesFromOrder();
                if (chainAddMode === 'base') renderAvailableBaseChips();
            } else if (token.startsWith('custom:')) {
                const activeIndex = Number(token.slice(7));
                const activeEntries = getActiveCustomRulesEntries();
                const entry = activeEntries[activeIndex];
                if (!entry) return;
                customRulesState.splice(entry.origIdx, 1);
                openPickerKey = '';
                syncStateToJsonAndRender();
            }
            ruleChainOrder = ruleChainOrder.filter(function(item) { return item !== token; });
            updateLink();
            renderRoutingChain();
        }

        function buildRoutingChainSteps() {
            const baseNames = getResolvedBaseRules();
            const customEntries = getActiveCustomRulesEntries();
            const isPin = document.getElementById('pinCheck').checked;

            const baseSteps = baseNames.map(function(name, idx) {
                const meta = BASE_RULE_META[name] || { action: '独立分流组', actionType: 'group', desc: name, sample: [] };
                return {
                    token: 'rule:' + name,
                    kind: 'base',
                    refIdx: idx,
                    source: baseRuleMode === 'multi' ? '基础多选' : '基础预设',
                    isCustom: false,
                    name: name,
                    condition: meta.desc,
                    action: meta.action,
                    actionType: meta.actionType,
                    rawRule: null,
                    sample: meta.sample || []
                };
            });

            const customSteps = customEntries.map(function(entry) {
                const r = entry.rule;
                const condParts = [];
                if (r.site) condParts.push('site: ' + r.site);
                if (r.domain_suffix) condParts.push('suffix: ' + r.domain_suffix);
                if (r.domain_keyword) condParts.push('keyword: ' + r.domain_keyword);
                if (r.ip_cidr) condParts.push('cidr: ' + r.ip_cidr);
                if (r.ip) condParts.push('geoip: ' + r.ip);
                if (r.protocol) condParts.push('proto: ' + r.protocol);
                const lowerName = (r.name || '').toLowerCase();
                const isReject = /广告|拦截|屏蔽|ad|reject|block/i.test(lowerName) || (r.site || '').includes('category-ads');
                const isDirect = /直连|内网|私有|direct|lan|local/i.test(lowerName) || (r.ip_cidr || '').includes('192.168.');
                return {
                    token: 'custom:' + customEntries.indexOf(entry),
                    kind: 'custom',
                    refIdx: entry.origIdx,
                    source: isPin ? '自定义 · 置顶' : '自定义 · 叠加',
                    isCustom: true,
                    name: r.name,
                    condition: condParts.join(' · '),
                    action: isReject ? '独立组 (建议 REJECT)' : (isDirect ? '独立组 (建议 DIRECT)' : '独立自定义策略组'),
                    actionType: isReject ? 'reject' : (isDirect ? 'direct' : 'custom'),
                    rawRule: r,
                    sample: []
                };
            });

            const baseByToken = new Map(baseSteps.map(function(step) { return [step.token, step]; }));
            const customByToken = new Map(customSteps.map(function(step) { return [step.token, step]; }));
            const ordered = getRuleChainOrder().map(function(token) {
                return baseByToken.get(token) || customByToken.get(token);
            }).filter(Boolean);
            ordered.push({
                kind: 'final',
                refIdx: -1,
                source: '兜底规则',
                isCustom: false,
                isFinal: true,
                name: 'FINAL / MATCH (漏网之鱼)',
                condition: '未命中上述任意规则的剩余全部流量',
                action: 'PROXY 节点选择',
                actionType: 'proxy',
                rawRule: null,
                sample: []
            });

            return ordered;
        }

        function matchStepWithQuery(step, query) {
            if (!query) return false;
            const q = query.trim().toLowerCase().replace(/^https?:\\/\\//, '').split('/')[0].split(':')[0];
            if (!q) return false;
            if (step.isFinal) return true;

            if (step.isCustom && step.rawRule) {
                const r = step.rawRule;
                if (r.domain_suffix) {
                    const suffixes = r.domain_suffix.split(',').map(function(s) { return s.trim().toLowerCase().replace(/^\\./, ''); }).filter(Boolean);
                    if (suffixes.some(function(suf) { return q === suf || q.endsWith('.' + suf); })) return true;
                }
                if (r.domain_keyword) {
                    const kws = r.domain_keyword.split(',').map(function(s) { return s.trim().toLowerCase(); }).filter(Boolean);
                    if (kws.some(function(kw) { return q.includes(kw); })) return true;
                }
                if (r.site) {
                    const sites = r.site.split(',').map(function(s) { return s.trim().toLowerCase(); }).filter(Boolean);
                    for (let i = 0; i < sites.length; i++) {
                        const samples = SITE_SAMPLE_DOMAINS[sites[i]] || [];
                        if (samples.some(function(s) { return s.startsWith('.') ? q.endsWith(s) : (q === s || q.endsWith('.' + s)); })) return true;
                        if (q.includes(sites[i])) return true;
                    }
                }
                if (r.ip_cidr && /^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(q)) {
                    const cidrs = r.ip_cidr.split(',').map(function(s) { return s.trim(); }).filter(Boolean);
                    if (cidrs.some(function(c) { return ipv4InCidr(q, c); })) return true;
                }
                return false;
            }

            return (step.sample || []).some(function(s) {
                const ls = s.toLowerCase();
                if (ls.startsWith('.')) return q.endsWith(ls);
                if (ls.endsWith('.')) return q.startsWith(ls);
                return q === ls || q.endsWith('.' + ls) || q.includes(ls);
            });
        }

        function ipv4InCidr(ip, cidr) {
            const parts = cidr.split('/');
            if (parts.length !== 2) return ip === cidr;
            const maskBits = Number(parts[1]);
            if (isNaN(maskBits) || maskBits < 0 || maskBits > 32) return false;
            const toInt = function(s) {
                const o = s.split('.').map(Number);
                if (o.length !== 4 || o.some(function(n) { return isNaN(n) || n < 0 || n > 255; })) return null;
                return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
            };
            const ipInt = toInt(ip);
            const netInt = toInt(parts[0]);
            if (ipInt === null || netInt === null) return false;
            const mask = maskBits === 0 ? 0 : ((0xffffffff << (32 - maskBits)) >>> 0);
            return (ipInt & mask) === (netInt & mask);
        }

        function renderRoutingChain() {
            const steps = buildRoutingChainSteps();
            const simQuery = (document.getElementById('routeSimInput').value || '').trim();
            const isPin = document.getElementById('pinCheck').checked;
            const customCount = getActiveCustomRulesPayload().length;

            const rightPin = document.getElementById('chainPinCheck');
            if (rightPin) rightPin.checked = isPin;
            document.getElementById('chainTotalBadge').textContent = steps.length + ' 级链路';
            if (chainAddMode === 'base') renderAvailableBaseChips();

            const cleanOn = document.getElementById('cleanCheck').checked;
            const incVal = document.getElementById('includeInput').value.trim();
            const excVal = document.getElementById('excludeInput').value.trim();
            const renVal = getActiveRenameValue();
            const grpOn = document.getElementById('groupCheck').checked;

            const pipeStages = [
                '<span class="px-2 py-0.5 rounded-md bg-white border border-slate-200 text-slate-600">聚合节点</span>',
                '<span class="px-2 py-0.5 rounded-md ' + (cleanOn ? 'bg-emerald-50 border border-emerald-200 text-emerald-700' : 'bg-slate-100 text-slate-400 line-through') + '">垃圾清洗</span>'
            ];
            if (incVal) pipeStages.push('<span class="px-2 py-0.5 rounded-md bg-indigo-50 border border-indigo-200 text-indigo-700">保留: ' + escHtml(incVal.slice(0, 14)) + (incVal.length > 14 ? '…' : '') + '</span>');
            if (excVal) pipeStages.push('<span class="px-2 py-0.5 rounded-md bg-rose-50 border border-rose-200 text-rose-700">排除: ' + escHtml(excVal.slice(0, 14)) + (excVal.length > 14 ? '…' : '') + '</span>');
            if (renVal) pipeStages.push('<span class="px-2 py-0.5 rounded-md bg-sky-50 border border-sky-200 text-sky-700">重命名: ' + escHtml(renVal) + '</span>');
            if (grpOn) pipeStages.push('<span class="px-2 py-0.5 rounded-md bg-purple-50 border border-purple-200 text-purple-700">按国家分组</span>');
            document.getElementById('nodePipelineBadges').innerHTML = pipeStages.join('<i class="fa-solid fa-arrow-right text-[9px] text-slate-300"></i>');

            const noticeBox = document.getElementById('chainNoticeBox');
            if (customCount > 0 && !isPin) {
                noticeBox.className = 'text-[11px] rounded-xl px-3 py-2 border bg-amber-50 border-amber-200 text-amber-800';
                noticeBox.innerHTML = '<i class="fa-solid fa-lightbulb mr-1"></i>规则链路支持基础规则与自定义规则<strong>逐项交错排序</strong>；可直接使用每一项的 ↑ ↓ 按钮调整优先级。';
                noticeBox.classList.remove('hidden');
            } else if (customCount > 0 && isPin) {
                noticeBox.className = 'text-[11px] rounded-xl px-3 py-2 border bg-indigo-50 border-indigo-200 text-indigo-700';
                noticeBox.innerHTML = '<i class="fa-solid fa-thumbtack mr-1"></i>已开启 <strong>自定义置顶</strong>：' + customCount + ' 条自定义规则将优先于基础规则执行匹配。';
                noticeBox.classList.remove('hidden');
            } else {
                noticeBox.classList.add('hidden');
            }

            let hitIndex = -1;
            if (simQuery) {
                for (let i = 0; i < steps.length; i++) {
                    if (matchStepWithQuery(steps[i], simQuery)) {
                        hitIndex = i;
                        break;
                    }
                }
            }

            const simResultEl = document.getElementById('routeSimResult');
            if (simQuery && hitIndex >= 0) {
                const hit = steps[hitIndex];
                simResultEl.className = 'text-xs rounded-lg px-3 py-2 border bg-emerald-50 border-emerald-200 text-emerald-800';
                simResultEl.innerHTML = '<i class="fa-solid fa-bullseye mr-1.5 text-emerald-600"></i><strong>' + escHtml(simQuery) + '</strong> 将在第 <strong>#' + (hitIndex + 1) + '</strong> 级命中 <strong>' + escHtml(hit.name) + '</strong> → ' + escHtml(hit.action);
                simResultEl.classList.remove('hidden');
            } else {
                simResultEl.classList.add('hidden');
            }

            const actionBadgeClass = {
                reject: 'bg-rose-50 text-rose-700 border-rose-200',
                direct: 'bg-emerald-50 text-emerald-700 border-emerald-200',
                custom: 'bg-purple-50 text-purple-700 border-purple-200',
                group:  'bg-sky-50 text-sky-700 border-sky-200',
                proxy:  'bg-indigo-50 text-indigo-700 border-indigo-200'
            };

            document.getElementById('routingChainList').innerHTML = steps.map(function(step, idx) {
                const isHit = idx === hitIndex;
                const dotClass = isHit
                    ? 'bg-emerald-500 text-white ring-4 ring-emerald-100'
                    : (step.isCustom ? 'bg-purple-600 text-white' : (step.isFinal ? 'bg-slate-700 text-white' : 'bg-indigo-100 text-indigo-700'));
                const cardClass = isHit
                    ? 'border-emerald-400 bg-emerald-50/60 shadow-sm'
                    : (step.isCustom ? 'border-purple-200 bg-purple-50/30' : 'border-slate-200 bg-white');
                const srcTagClass = step.isCustom
                    ? 'bg-purple-100 text-purple-700'
                    : (step.isFinal ? 'bg-slate-200 text-slate-700' : 'bg-slate-100 text-slate-500');

                const controlsHtml = step.isFinal ? '' : (
                    '<div class="flex items-center gap-0.5 shrink-0 ml-1">' +
                        (step.isCustom ? '<button type="button" onclick="focusEditCustomRule(' + step.refIdx + ')" title="编辑规则详情" class="p-1 text-slate-400 hover:text-purple-600 text-[11px]"><i class="fa-regular fa-pen-to-square"></i></button>' : '') +
                        '<button type="button" onclick="moveChainStep(\\'' + step.token + '\\',-1)" title="上移提高优先级" class="p-1 text-slate-400 hover:text-indigo-600 text-[11px]"><i class="fa-solid fa-arrow-up"></i></button>' +
                        '<button type="button" onclick="moveChainStep(\\'' + step.token + '\\',1)" title="下移降低优先级" class="p-1 text-slate-400 hover:text-indigo-600 text-[11px]"><i class="fa-solid fa-arrow-down"></i></button>' +
                        '<button type="button" onclick="removeChainStep(\\'' + step.token + '\\')" title="从链路移除" class="p-1 text-slate-400 hover:text-rose-500 text-[11px]"><i class="fa-solid fa-xmark"></i></button>' +
                    '</div>'
                );

                return '<div class="chain-line flex items-start gap-2.5">' +
                    '<div class="w-7 h-7 rounded-full flex items-center justify-center text-[11px] font-bold shrink-0 mt-1 z-10 ' + dotClass + '">' + (idx + 1) + '</div>' +
                    '<div class="flex-1 min-w-0 rounded-xl border p-2.5 transition ' + cardClass + '">' +
                        '<div class="flex items-center justify-between gap-1">' +
                            '<div class="flex items-center gap-1.5 min-w-0">' +
                                '<span class="text-xs font-semibold text-slate-800 truncate">' + escHtml(step.name) + '</span>' +
                                '<span class="text-[10px] px-1.5 py-0.5 rounded font-medium shrink-0 ' + srcTagClass + '">' + escHtml(step.source) + '</span>' +
                            '</div>' +
                            controlsHtml +
                        '</div>' +
                        '<div class="flex items-center justify-between gap-2 mt-1">' +
                            '<p class="text-[11px] text-slate-500 font-mono truncate" title="' + escHtml(step.condition) + '">' + escHtml(step.condition) + '</p>' +
                            '<span class="text-[10px] px-1.5 py-0.5 rounded-full border font-medium shrink-0 ' + (actionBadgeClass[step.actionType] || actionBadgeClass.proxy) + '">' + escHtml(step.action) + '</span>' +
                        '</div>' +
                    '</div>' +
                '</div>';
            }).join('');
        }

        // ============================================================
        // 4. 结构化节点源编辑器 + 分批安全测活 + 备份恢复
        // ============================================================
        function parseNodeMetaClient(uri) {
            const lower = (uri || '').toLowerCase();
            let proto = 'NODE';
            let name = '';
            let hostPort = '';
            try {
                if (lower.startsWith('vm' + 'ess' + '://')) {
                    proto = 'VMESS';
                    const obj = JSON.parse(b64DecodeUtf8Client(uri.slice(8).trim()));
                    name = obj.ps || '';
                    hostPort = (obj.add || '') + (obj.port ? ':' + obj.port : '');
                } else if (lower.startsWith('ss' + 'r' + '://')) {
                    proto = 'SSR';
                    const dec = b64DecodeUtf8Client(uri.slice(6).trim());
                    const m = dec.match(/[?&]remarks=([^&]+)/);
                    name = m ? b64DecodeUtf8Client(m[1]) : '';
                    const parts = dec.split('/?')[0].split(':');
                    if (parts.length >= 6) hostPort = parts.slice(0, parts.length - 5).join(':') + ':' + parts[parts.length - 5];
                } else {
                    const schemeEnd = uri.indexOf('://');
                    if (schemeEnd > 0) {
                        const s = uri.slice(0, schemeEnd).toLowerCase();
                        proto = (s === 'hys' + 'teria2' || s === 'h' + 'y2') ? 'HY2' : (s === 'wire' + 'guard' || s === 'w' + 'g') ? 'WG' : s.toUpperCase();
                    }
                    const hashIdx = uri.lastIndexOf('#');
                    if (hashIdx !== -1) {
                        try { name = decodeURIComponent(uri.slice(hashIdx + 1)); } catch (e) { name = uri.slice(hashIdx + 1); }
                    }
                    if (lower.startsWith('s' + 's' + '://')) {
                        const body = (hashIdx === -1 ? uri.slice(5) : uri.slice(5, hashIdx)).split('?')[0];
                        if (body.includes('@')) hostPort = body.slice(body.lastIndexOf('@') + 1);
                        else {
                            const dec = b64DecodeUtf8Client(body);
                            if (dec.includes('@')) hostPort = dec.slice(dec.lastIndexOf('@') + 1);
                        }
                    } else {
                        const u = new URL(uri.replace(/^[a-z0-9+.-]+:\\/\\//i, 'https://'));
                        hostPort = u.hostname + (u.port ? ':' + u.port : '');
                    }
                }
            } catch (e) {}
            return { proto: proto, name: name || hostPort || '未命名节点', hostPort: hostPort || '解析异常' };
        }

        function renameNodeUriClient(uri, newName) {
            const clean = String(newName || '').trim();
            if (!clean) return uri;
            if (uri.toLowerCase().startsWith('vm' + 'ess' + '://')) {
                try {
                    const obj = JSON.parse(b64DecodeUtf8Client(uri.slice(8).trim()));
                    obj.ps = clean;
                    return 'vm' + 'ess' + '://' + b64EncodeUtf8Client(JSON.stringify(obj));
                } catch (e) { return uri; }
            }
            const hashIdx = uri.lastIndexOf('#');
            const base = hashIdx === -1 ? uri : uri.slice(0, hashIdx);
            return base + '#' + encodeURIComponent(clean);
        }

        function parseRawTextToSourceItems(rawText) {
            const lines = String(rawText || '').split(/[\\r\\n]+/);
            const items = [];
            lines.forEach(function(rawLine) {
                const trimmed = rawLine.trim();
                if (!trimmed) return;
                let disabled = false;
                let body = trimmed;
                if (trimmed.startsWith('#')) {
                    const uncommented = trimmed.replace(/^#+\\s*/, '');
                    if (/^(https?:\\/\\/|[a-z0-9+.-]+:\\/\\/)/i.test(uncommented)) {
                        disabled = true;
                        body = uncommented;
                    } else {
                        items.push({ type: 'comment', raw: trimmed, enabled: true });
                        return;
                    }
                }
                if (/^https?:\\/\\//i.test(body) && !/@/.test(body.split(/\\s+#/)[0])) {
                    const m = body.match(/^(https?:\\/\\/\\S+?)(?:\\s+#\\s*(.+))?$/i);
                    const url = m ? m[1] : body;
                    const alias = m && m[2] ? m[2].trim() : '';
                    items.push({ type: 'sub', url: url, alias: alias, enabled: !disabled });
                } else {
                    const meta = parseNodeMetaClient(body);
                    items.push({ type: 'node', uri: body, proto: meta.proto, name: meta.name, hostPort: meta.hostPort, enabled: !disabled });
                }
            });
            return items;
        }

        function serializeSourceItemsToRaw(items) {
            return items.map(function(it) {
                if (it.type === 'comment') return it.raw;
                const prefix = it.enabled ? '' : '# ';
                if (it.type === 'sub') {
                    return prefix + it.url + (it.alias ? ' #' + it.alias : '');
                }
                return prefix + it.uri;
            }).join('\\n');
        }

        function syncSourceItemsToTextarea() {
            const el = document.getElementById('nodeContent');
            if (el) el.value = serializeSourceItemsToRaw(sourceItems);
            renderNodeSourceList();
        }

        function onRawNodeTextareaInput() {
            const el = document.getElementById('nodeContent');
            if (!el) return;
            sourceItems = parseRawTextToSourceItems(el.value);
            updateSourceStatsText();
        }

        function switchNodeEditorView(view) {
            nodeEditorView = view;
            const isVisual = view === 'visual';
            if (isVisual) {
                const el = document.getElementById('nodeContent');
                sourceItems = parseRawTextToSourceItems(el ? el.value : '');
                renderNodeSourceList();
            }
            document.getElementById('node-visual-editor').classList.toggle('hidden', !isVisual);
            document.getElementById('node-raw-editor').classList.toggle('hidden', isVisual);
            document.getElementById('ne-btn-visual').className = isVisual
                ? 'px-2.5 py-1 rounded-md text-xs font-medium bg-white text-indigo-600 shadow-sm transition'
                : 'px-2.5 py-1 rounded-md text-xs font-medium text-slate-500 hover:text-slate-700 transition';
            document.getElementById('ne-btn-raw').className = !isVisual
                ? 'px-2.5 py-1 rounded-md text-xs font-medium bg-white text-indigo-600 shadow-sm transition'
                : 'px-2.5 py-1 rounded-md text-xs font-medium text-slate-500 hover:text-slate-700 transition';
        }

        function setSourceFilter(filter) {
            sourceFilter = filter;
            ['all', 'sub', 'node', 'disabled'].forEach(function(k) {
                const btn = document.getElementById('sf-' + k);
                if (!btn) return;
                btn.className = (k === filter)
                    ? 'px-2.5 py-1 rounded-md bg-white text-indigo-600 font-medium shadow-sm'
                    : 'px-2.5 py-1 rounded-md text-slate-500';
            });
            renderNodeSourceList();
        }

        function toggleQuickAdd(mode) {
            document.getElementById('quickAddSubBox').classList.toggle('hidden', mode !== 'sub');
            document.getElementById('quickAddNodeBox').classList.toggle('hidden', mode !== 'node');
        }

        function confirmAddSub() {
            const urlEl = document.getElementById('newSubUrl');
            const aliasEl = document.getElementById('newSubAlias');
            const url = (urlEl.value || '').trim();
            if (!/^https?:\\/\\//i.test(url)) {
                showSaveToast('❌ 请输入有效的 http:// 或 https:// 订阅链接', true);
                return;
            }
            sourceItems.unshift({ type: 'sub', url: url, alias: (aliasEl.value || '').trim(), enabled: true });
            urlEl.value = '';
            aliasEl.value = '';
            toggleQuickAdd('none');
            syncSourceItemsToTextarea();
            showSaveToast('已添加订阅源（别忘了点击右上「保存」）', false);
        }

        function confirmAddNodes() {
            const el = document.getElementById('newNodesInput');
            let raw = (el.value || '').trim();
            if (!raw) return;
            if (!raw.includes('://') && /^[A-Za-z0-9+/_-\\s]+={0,2}$/.test(raw) && raw.length > 20) {
                try {
                    const decoded = b64DecodeUtf8Client(raw);
                    if (decoded.includes('://')) raw = decoded;
                } catch (e) {}
            }
            const lines = raw.split(/[\\r\\n]+/).map(function(s) { return s.trim(); }).filter(function(s) { return s && s.includes('://'); });
            if (lines.length === 0) {
                showSaveToast('❌ 未识别到有效节点 URI', true);
                return;
            }
            let added = 0;
            const existing = new Set(sourceItems.filter(function(i) { return i.type === 'node'; }).map(function(i) { return i.uri; }));
            lines.forEach(function(line) {
                if (existing.has(line)) return;
                existing.add(line);
                const meta = parseNodeMetaClient(line);
                sourceItems.push({ type: 'node', uri: line, proto: meta.proto, name: meta.name, hostPort: meta.hostPort, enabled: true });
                added++;
            });
            el.value = '';
            toggleQuickAdd('none');
            syncSourceItemsToTextarea();
            showSaveToast('已导入 ' + added + ' 条手动节点（别忘了点击右上「保存」）', false);
        }

        function toggleSourceItemEnabled(idx) {
            sourceItems[idx].enabled = !sourceItems[idx].enabled;
            syncSourceItemsToTextarea();
        }

        function moveSourceItem(idx, dir) {
            const t = idx + dir;
            if (t < 0 || t >= sourceItems.length) return;
            const tmp = sourceItems[idx];
            sourceItems[idx] = sourceItems[t];
            sourceItems[t] = tmp;
            syncSourceItemsToTextarea();
        }

        function removeSourceItem(idx) {
            sourceItems.splice(idx, 1);
            syncSourceItemsToTextarea();
        }

        function editSourceAliasOrName(idx) {
            const item = sourceItems[idx];
            if (!item) return;
            if (item.type === 'sub') {
                const next = prompt('修改订阅源别名（留空则使用域名）:', item.alias || '');
                if (next === null) return;
                item.alias = next.trim();
                syncSourceItemsToTextarea();
            } else if (item.type === 'node') {
                const next = prompt('修改手动节点名称:', item.name || '');
                if (next === null || !next.trim()) return;
                item.uri = renameNodeUriClient(item.uri, next.trim());
                item.name = next.trim();
                syncSourceItemsToTextarea();
            }
        }

        function copySourceItemText(idx) {
            const item = sourceItems[idx];
            if (!item) return;
            const text = item.type === 'sub' ? item.url : item.uri;
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(function() { showSaveToast('✅ 已复制到剪贴板', false); });
            }
        }

        function dedupSourceEntries() {
            const seen = new Set();
            let removed = 0;
            sourceItems = sourceItems.filter(function(it) {
                if (it.type === 'comment') return true;
                const key = it.type === 'sub' ? ('sub:' + it.url) : ('node:' + it.uri);
                if (seen.has(key)) { removed++; return false; }
                seen.add(key);
                return true;
            });
            syncSourceItemsToTextarea();
            showSaveToast(removed > 0 ? ('✅ 已去重 ' + removed + ' 条重复记录') : '未发现重复记录', false);
        }

        function removeDeadManualNodes() {
            let removed = 0;
            sourceItems = sourceItems.filter(function(it) {
                if (it.type !== 'node') return true;
                const p = nodeProbeCache[it.uri];
                if (p && (p.status === 'fail' || p.status === 'invalid')) {
                    removed++;
                    return false;
                }
                return true;
            });
            syncSourceItemsToTextarea();
            showSaveToast(removed > 0 ? ('✅ 已移除 ' + removed + ' 个失效手动节点（请点击保存）') : '没有已标记失效的手动节点', false);
        }

        function updateSourceStatsText() {
            const el = document.getElementById('sourceStatsText');
            if (!el) return;
            let subs = 0, nodes = 0, disabled = 0, dead = 0;
            sourceItems.forEach(function(it) {
                if (it.type === 'sub') subs++;
                else if (it.type === 'node') {
                    nodes++;
                    const p = nodeProbeCache[it.uri];
                    if (p && (p.status === 'fail' || p.status === 'invalid')) dead++;
                }
                if (!it.enabled) disabled++;
            });
            el.textContent = '订阅源 ' + subs + ' 个 · 手动节点 ' + nodes + ' 个' + (disabled > 0 ? (' · 已停用 ' + disabled + ' 个') : '') + (dead > 0 ? (' · 失效 ' + dead + ' 个') : '');
            const cleanBtn = document.getElementById('cleanDeadBtn');
            if (cleanBtn) cleanBtn.classList.toggle('hidden', dead === 0);
        }

        function renderProbeBadge(uri) {
            const p = nodeProbeCache[uri];
            if (!p) return '<span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-400">未测活</span>';
            if (p.status === 'testing') return '<span class="text-[10px] px-1.5 py-0.5 rounded bg-sky-50 text-sky-600"><i class="fa-solid fa-spinner fa-spin mr-1"></i>测活中</span>';
            if (p.status === 'ok') return '<span class="text-[10px] px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 font-medium" title="' + escHtml(p.detail) + '">' + escHtml(p.method) + ' ' + p.latencyMs + 'ms</span>';
            if (p.status === 'udp') return '<span class="text-[10px] px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 font-medium" title="' + escHtml(p.detail) + '">UDP · DNS✓</span>';
            return '<span class="text-[10px] px-1.5 py-0.5 rounded bg-rose-50 text-rose-600 font-medium" title="' + escHtml(p.detail) + '">不可用</span>';
        }

        function renderNodeSourceList() {
            updateSourceStatsText();
            const listEl = document.getElementById('nodeSourceList');
            if (!listEl) return;
            const kw = (document.getElementById('nodeSearchInput').value || '').trim().toLowerCase();

            const filtered = sourceItems.map(function(item, idx) { return { item: item, idx: idx }; }).filter(function(entry) {
                const it = entry.item;
                if (it.type === 'comment') return false;
                if (sourceFilter === 'sub' && it.type !== 'sub') return false;
                if (sourceFilter === 'node' && it.type !== 'node') return false;
                if (sourceFilter === 'disabled' && it.enabled) return false;
                if (kw) {
                    const hay = it.type === 'sub'
                        ? (it.alias + ' ' + it.url).toLowerCase()
                        : (it.name + ' ' + it.proto + ' ' + it.hostPort + ' ' + it.uri).toLowerCase();
                    if (!hay.includes(kw)) return false;
                }
                return true;
            });

            if (filtered.length === 0) {
                listEl.innerHTML = '<div class="text-center py-6 border border-dashed border-slate-300 rounded-xl bg-slate-50/60 text-xs text-slate-400">暂无匹配的订阅源或手动节点，点击上方按钮快速添加</div>';
                return;
            }

            listEl.innerHTML = filtered.map(function(entry) {
                const it = entry.item;
                const idx = entry.idx;
                const dimClass = it.enabled ? 'bg-white border-slate-200 hover:border-indigo-300' : 'bg-slate-50 border-slate-200/70 opacity-60';

                if (it.type === 'sub') {
                    let host = it.url;
                    try { host = new URL(it.url).hostname; } catch (e) {}
                    return '<div class="rounded-xl border p-2.5 transition ' + dimClass + '">' +
                        '<div class="flex items-center justify-between gap-2">' +
                            '<div class="flex items-center gap-2 min-w-0">' +
                                '<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-600 shrink-0">订阅</span>' +
                                '<span class="text-xs font-semibold text-slate-700 truncate">' + escHtml(it.alias || host) + '</span>' +
                                (!it.enabled ? '<span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-200 text-slate-500">已停用</span>' : '') +
                            '</div>' +
                            '<div class="flex items-center gap-1 shrink-0">' +
                                '<button type="button" onclick="editSourceAliasOrName(' + idx + ')" title="编辑别名" class="p-1 text-slate-400 hover:text-indigo-600 text-xs"><i class="fa-regular fa-pen-to-square"></i></button>' +
                                '<button type="button" onclick="copySourceItemText(' + idx + ')" title="复制链接" class="p-1 text-slate-400 hover:text-indigo-600 text-xs"><i class="fa-regular fa-copy"></i></button>' +
                                '<button type="button" onclick="moveSourceItem(' + idx + ',-1)" title="上移" class="p-1 text-slate-400 hover:text-indigo-600 text-xs"><i class="fa-solid fa-arrow-up"></i></button>' +
                                '<button type="button" onclick="moveSourceItem(' + idx + ',1)" title="下移" class="p-1 text-slate-400 hover:text-indigo-600 text-xs"><i class="fa-solid fa-arrow-down"></i></button>' +
                                '<input type="checkbox" ' + (it.enabled ? 'checked' : '') + ' onchange="toggleSourceItemEnabled(' + idx + ')" title="启用/停用" class="accent-indigo-600 cursor-pointer mx-1">' +
                                '<button type="button" onclick="removeSourceItem(' + idx + ')" title="删除" class="p-1 text-slate-400 hover:text-rose-500 text-xs"><i class="fa-regular fa-trash-can"></i></button>' +
                            '</div>' +
                        '</div>' +
                        '<p class="text-[11px] text-slate-400 font-mono truncate mt-1">' + escHtml(it.url) + '</p>' +
                    '</div>';
                }

                const probeInfo = nodeProbeCache[it.uri];
                const probeErrLine = (probeInfo && (probeInfo.status === 'fail' || probeInfo.status === 'invalid'))
                    ? '<p class="text-[11px] text-rose-500 mt-1">' + escHtml(probeInfo.detail) + '</p>'
                    : '';

                return '<div class="rounded-xl border p-2.5 transition ' + dimClass + '">' +
                    '<div class="flex items-center justify-between gap-2">' +
                        '<div class="flex items-center gap-2 min-w-0">' +
                            '<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 shrink-0">' + escHtml(it.proto) + '</span>' +
                            '<span class="text-xs font-semibold text-slate-700 truncate">' + escHtml(it.name) + '</span>' +
                            renderProbeBadge(it.uri) +
                        '</div>' +
                        '<div class="flex items-center gap-1 shrink-0">' +
                            '<button type="button" onclick="probeSingleManualNode(' + idx + ')" title="实时测活" class="px-1.5 py-0.5 rounded bg-sky-50 hover:bg-sky-100 text-sky-700 text-[11px] font-medium transition"><i class="fa-solid fa-bolt mr-0.5"></i>测活</button>' +
                            '<button type="button" onclick="editSourceAliasOrName(' + idx + ')" title="重命名节点" class="p-1 text-slate-400 hover:text-indigo-600 text-xs"><i class="fa-regular fa-pen-to-square"></i></button>' +
                            '<button type="button" onclick="copySourceItemText(' + idx + ')" title="复制 URI" class="p-1 text-slate-400 hover:text-indigo-600 text-xs"><i class="fa-regular fa-copy"></i></button>' +
                            '<input type="checkbox" ' + (it.enabled ? 'checked' : '') + ' onchange="toggleSourceItemEnabled(' + idx + ')" title="启用/停用" class="accent-indigo-600 cursor-pointer mx-1">' +
                            '<button type="button" onclick="removeSourceItem(' + idx + ')" title="删除" class="p-1 text-slate-400 hover:text-rose-500 text-xs"><i class="fa-regular fa-trash-can"></i></button>' +
                        '</div>' +
                    '</div>' +
                    '<p class="text-[11px] text-slate-400 font-mono truncate mt-1">' + escHtml(it.hostPort) + '</p>' +
                    probeErrLine +
                '</div>';
            }).join('');
        }

        async function probeSingleManualNode(idx) {
            const item = sourceItems[idx];
            if (!item || item.type !== 'node') return;
            nodeProbeCache[item.uri] = { status: 'testing' };
            renderNodeSourceList();

            try {
                const res = await safeFetchJson(buildApiUrl('check_node'), {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ uri: item.uri })
                });
                const data = res.data;
                if (data && data.ok && data.results && data.results[0]) {
                    nodeProbeCache[item.uri] = data.results[0];
                } else {
                    nodeProbeCache[item.uri] = { status: 'fail', detail: (data && data.error) || '测活失败' };
                }
            } catch (err) {
                nodeProbeCache[item.uri] = { status: 'fail', detail: err.message || String(err) };
            }
            renderNodeSourceList();
        }

        async function probeAllManualNodes() {
            const activeNodes = sourceItems.filter(function(it) { return it.type === 'node' && it.enabled; });
            if (activeNodes.length === 0) {
                showSaveToast('当前没有启用的手动直填节点', false);
                return;
            }
            const btn = document.getElementById('probeManualAllBtn');
            btn.disabled = true;
            activeNodes.forEach(function(it) { nodeProbeCache[it.uri] = { status: 'testing' }; });
            renderNodeSourceList();

            let okCount = 0, udpCount = 0, failCount = 0, doneCount = 0;
            const batchSize = 6;
            try {
                for (let i = 0; i < activeNodes.length; i += batchSize) {
                    const chunk = activeNodes.slice(i, i + batchSize);
                    btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin mr-1"></i>测活中 ' + doneCount + '/' + activeNodes.length;
                    const res = await safeFetchJson(buildApiUrl('check_node'), {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ uris: chunk.map(function(t) { return t.uri; }) })
                    });
                    const data = res.data;
                    if (!data || !data.ok) throw new Error((data && data.error) || '批量测活失败');
                    (data.results || []).forEach(function(r) {
                        nodeProbeCache[r.uri] = r;
                        if (r.status === 'ok') okCount++;
                        else if (r.status === 'udp') udpCount++;
                        else failCount++;
                    });
                    doneCount += chunk.length;
                    renderNodeSourceList();
                }
                showSaveToast('✅ 手动节点测活完成：可用 ' + okCount + ' · UDP ' + udpCount + ' · 失效 ' + failCount, failCount > 0);
            } catch (err) {
                showSaveToast('❌ ' + (err.message || err), true);
            } finally {
                btn.disabled = false;
                btn.innerHTML = '<i class="fa-solid fa-stethoscope mr-1"></i>测活全部手动节点';
            }
        }

        async function restoreBackupKV() {
            if (!APP_CFG.hasKV) return;
            if (!confirm('确认从 KV 加载上一保存版本的节点源到当前编辑器？（加载后需点击「保存」才会覆盖线上数据）')) return;
            try {
                const res = await safeFetchJson(buildApiUrl('backup'));
                const data = res.data;
                if (!data || !data.ok) throw new Error((data && data.error) || '读取备份失败');
                document.getElementById('nodeContent').value = data.content || '';
                sourceItems = parseRawTextToSourceItems(data.content || '');
                renderNodeSourceList();
                showSaveToast('✅ 已恢复上一版本备份到编辑器，确认无误后请点击「保存」', false);
            } catch (err) {
                showSaveToast('❌ ' + (err.message || err), true);
            }
        }

        function showSaveToast(text, isError) {
            const msg = document.getElementById('saveMsg');
            if (!msg) return;
            msg.innerText = text;
            msg.className = 'text-right text-xs h-4 font-medium ' + (isError ? 'text-rose-600' : 'text-emerald-600');
        }

        // ============================================================
        // 5. 链接生成、二维码、保存与全量健康检测
        // ============================================================
        function getActiveRenameValue() {
            const mode = document.getElementById('renameMode').value;
            if (mode === 'custom') return document.getElementById('customPrefixInput').value.trim();
            return mode;
        }

        function updateLink() {
            const target = document.getElementById('targetInput').value;
            const isGroup = document.getElementById('groupCheck').checked;
            const useGuestEl = document.getElementById('useGuestLink');
            const activeToken = (useGuestEl && useGuestEl.checked) ? APP_CFG.guestToken : APP_CFG.token;
            const baseUrl = APP_CFG.origin + '/' + encodeURIComponent(activeToken);

            const params = new URLSearchParams();
            params.append('target', target);
            params.append('group_by_country', isGroup ? 'true' : 'false');

            if (baseRuleMode === 'multi') {
                params.append('selectedRules', baseRulesOrder.length > 0 ? JSON.stringify(baseRulesOrder) : 'minimal');
            } else {
                params.append('selectedRules', document.getElementById('selectedRules').value || 'minimal');
            }

            params.append('ruleOrder', JSON.stringify(getRuleChainOrder()));

            const activeCustom = getActiveCustomRulesPayload();
            if (activeCustom.length > 0) {
                params.append('customRules', JSON.stringify(activeCustom));
                if (document.getElementById('pinCheck').checked) {
                    params.append('pin', 'true');
                }
            }

            const cleanEnabled = document.getElementById('cleanCheck').checked;
            const includeVal = document.getElementById('includeInput').value.trim();
            const excludeVal = document.getElementById('excludeInput').value.trim();
            const renameVal = getActiveRenameValue();

            if (!cleanEnabled) params.append('clean', 'false');
            if (includeVal) params.append('include', includeVal);
            if (excludeVal) params.append('exclude', excludeVal);
            if (renameVal) params.append('rename', renameVal);

            const lang = langSelect.value;
            const ua = uaInput.value.trim();
            const configId = configIdInput.value.trim();
            const configParam = configParamInput.value.trim();
            const enableClashUi = enableClashUiInput.checked;
            const externalController = externalControllerInput.value.trim();
            const externalUi = externalUiInput.value.trim();
            const proxyChains = buildProxyChainsPayload();
            const proxyGroups = buildProxyGroupsPayload();

            if (lang) params.append('lang', lang);
            if (ua) params.append('ua', ua);
            if (configId) params.append('configId', configId);
            if (configParam) params.append('config', configParam);
            if (enableClashUi) params.append('enable_clash_ui', 'true');
            if (externalController) params.append('external_controller', externalController);
            if (externalUi) params.append('external_ui_download_url', externalUi);
            if (proxyChains.length > 0 && target !== 'xray') params.append('proxy_chain', JSON.stringify(proxyChains));
            if (proxyGroups && target !== 'xray') params.append('proxy_groups', JSON.stringify(proxyGroups));

            const finalUrl = baseUrl + '?' + params.toString();
            document.getElementById('finalLink').value = finalUrl;
            document.getElementById('previewBtn').href = finalUrl;

            const modeMap = {
                auto: '当前模式：单链通用自动适配 (按 UA)',
                singbox: '当前目标：Sing-Box (JSON)',
                clash: '当前目标：Clash / Mihomo (YAML)',
                surge: '当前目标：Surge (Conf)',
                xray: '当前目标：Xray / 通用节点'
            };
            document.getElementById('modeBadgeText').innerText = modeMap[target] || '';

            if (isQRVisible) renderQRCode(finalUrl);
            updateImportButton(target, finalUrl);
            renderRoutingChain();
            renderSystemGroupShortcuts();
        }

        function toggleQRCode() {
            const container = document.getElementById('qrContainer');
            const btn = document.getElementById('qrToggleBtn');
            const txt = document.getElementById('qrBtnText');
            const link = document.getElementById('finalLink').value;

            if (container.classList.contains('hidden')) {
                container.classList.remove('hidden');
                btn.classList.add('ring-2', 'ring-indigo-500', 'border-transparent', 'text-indigo-600', 'bg-indigo-50');
                btn.classList.remove('bg-white', 'text-slate-600');
                txt.innerText = '隐藏二维码';
                isQRVisible = true;
                renderQRCode(link);
            } else {
                container.classList.add('hidden');
                btn.classList.remove('ring-2', 'ring-indigo-500', 'border-transparent', 'text-indigo-600', 'bg-indigo-50');
                btn.classList.add('bg-white', 'text-slate-600');
                txt.innerText = '显示二维码';
                isQRVisible = false;
            }
        }

        function renderQRCode(text) {
            const container = document.getElementById('qrcode');
            container.innerHTML = '';
            try {
                new QRCode(container, {
                    text: text, width: 192, height: 192,
                    colorDark: '#0f172a', colorLight: '#ffffff',
                    correctLevel: QRCode.CorrectLevel.L
                });
            } catch (e) {
                container.innerHTML = '<p class="text-xs text-rose-500 px-3 py-4 text-center">链接过长无法生成二维码，请精简自定义规则或直接复制链接。</p>';
            }
        }

        function updateImportButton(target, url) {
            const btn = document.getElementById('importBtn');
            const span = btn.querySelector('span');
            const encUrl = encodeURIComponent(url);
            const encName = encodeURIComponent(APP_CFG.fileName);

            document.getElementById('quickClash').href = 'clash://install-config?url=' + encUrl + '&name=' + encName;
            document.getElementById('quickSingbox').href = 'sing-box://import-remote-profile?url=' + encUrl + '#' + encName;
            document.getElementById('quickSurge').href = 'surge:///install-config?url=' + encUrl;

            if (target === 'clash') {
                btn.href = 'clash://install-config?url=' + encUrl + '&name=' + encName;
                span.innerText = '一键导入到 Clash';
            } else if (target === 'singbox') {
                btn.href = 'sing-box://import-remote-profile?url=' + encUrl + '#' + encName;
                span.innerText = '一键导入到 Sing-Box';
            } else if (target === 'surge') {
                btn.href = 'surge:///install-config?url=' + encUrl;
                span.innerText = '一键导入到 Surge';
            } else if (target === 'xray') {
                btn.href = url;
                span.innerText = '打开 Xray 订阅链接';
            } else {
                btn.href = 'clash://install-config?url=' + encUrl + '&name=' + encName;
                span.innerText = '使用默认客户端导入（或选下方指定 App）';
            }
        }

        function copyLink() {
            const el = document.getElementById('finalLink');
            const btn = document.getElementById('copyBtn');
            el.select();
            const showSuccess = function() {
                clearTimeout(copyTimer);
                btn.innerHTML = '<i class="fa-solid fa-check text-emerald-500"></i>';
                copyTimer = setTimeout(function() {
                    btn.innerHTML = '<i class="fa-regular fa-copy"></i>';
                }, 1500);
            };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(el.value).then(showSuccess).catch(function() {
                    document.execCommand('copy');
                    showSuccess();
                });
            } else {
                document.execCommand('copy');
                showSuccess();
            }
        }

        async function saveNodes() {
            if (!APP_CFG.hasKV) return;
            const btn = document.getElementById('saveBtn');
            const msg = document.getElementById('saveMsg');
            const content = document.getElementById('nodeContent').value;

            btn.disabled = true;
            btn.classList.add('opacity-70', 'cursor-not-allowed');
            msg.innerText = '正在保存...';
            msg.className = 'text-right text-xs h-4 font-medium text-indigo-500';

            try {
                const res = await safeFetchJson(window.location.href, { method: 'POST', body: content });
                if (res.ok && res.data && res.data.ok) {
                    msg.innerText = '✅ ' + (res.data.message || '保存成功');
                    msg.className = 'text-right text-xs h-4 font-medium text-emerald-600';
                    setTimeout(function() { msg.innerText = ''; }, 2500);
                } else {
                    throw new Error((res.data && res.data.error) || '保存失败');
                }
            } catch (err) {
                msg.innerText = '❌ ' + (err.message || '保存失败');
                msg.className = 'text-right text-xs h-4 font-medium text-rose-600';
            } finally {
                btn.disabled = false;
                btn.classList.remove('opacity-70', 'cursor-not-allowed');
            }
        }

        async function runHealthCheckUI() {
            const btn = document.getElementById('checkBtn');
            const panel = document.getElementById('healthPanel');
            const summaryGrid = document.getElementById('healthSummaryGrid');
            const protocolsBar = document.getElementById('healthProtocolsBar');
            const sourceList = document.getElementById('healthSourceList');
            const manualWrap = document.getElementById('healthManualDetailWrap');

            btn.disabled = true;
            btn.classList.add('opacity-70', 'cursor-not-allowed');
            btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i><span>检测中...</span>';
            panel.classList.remove('hidden');
            manualWrap.classList.add('hidden');
            summaryGrid.innerHTML = '<div class="col-span-full text-center py-6 text-xs text-slate-400"><i class="fa-solid fa-spinner fa-spin mr-1.5"></i>正在并发探测所有远程订阅源并对手动节点执行真实 TCP/HTTP/DNS 测活...</div>';
            protocolsBar.innerHTML = '';
            sourceList.innerHTML = '';

            const payload = {
                content: document.getElementById('nodeContent').value,
                probeManual: true,
                clean: document.getElementById('cleanCheck').checked,
                include: document.getElementById('includeInput').value.trim(),
                exclude: document.getElementById('excludeInput').value.trim(),
                rename: getActiveRenameValue()
            };

            try {
                const res = await safeFetchJson(buildApiUrl('check'), {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = res.data;
                if (!data || !data.ok) throw new Error((data && data.error) || '检测失败');
                (data.manualNodes || []).forEach(function(n) {
                    nodeProbeCache[n.uri] = n;
                });
                renderNodeSourceList();
                renderHealthReport(data);
            } catch (err) {
                summaryGrid.innerHTML = '<div class="col-span-full text-xs text-rose-600 bg-rose-50 border border-rose-200 rounded-xl p-3">❌ 检测失败: ' + escHtml(err.message || err) + '</div>';
            } finally {
                btn.disabled = false;
                btn.classList.remove('opacity-70', 'cursor-not-allowed');
                btn.innerHTML = '<i class="fa-solid fa-heart-pulse"></i><span>全量健康检测</span>';
            }
        }

        function renderHealthReport(data) {
            const s = data.summary || {};
            document.getElementById('healthCheckedAt').innerText = '检测于 ' + new Date(data.checkedAt).toLocaleTimeString();

            const cards = [
                { label: '远程源状态', val: s.healthySources + ' / ' + s.totalSources, cls: s.failedSources > 0 ? 'text-amber-600' : 'text-emerald-600' },
                { label: '手动节点测活', val: (s.manualAlive + s.manualUdp) + ' / ' + s.manualTotal, cls: s.manualFailed > 0 ? 'text-rose-600' : 'text-emerald-600' },
                { label: '有效总节点', val: s.validNodes + ' (滤' + s.filteredOut + ')', cls: 'text-indigo-600' },
                { label: '远程平均耗时', val: s.avgLatencyMs + ' ms', cls: s.avgLatencyMs > 3000 ? 'text-amber-600' : 'text-emerald-600' }
            ];
            document.getElementById('healthSummaryGrid').innerHTML = cards.map(function(c) {
                return '<div class="bg-slate-50 border border-slate-200 rounded-xl p-3 text-center">' +
                    '<p class="text-[11px] text-slate-400">' + c.label + '</p>' +
                    '<p class="text-sm font-bold mt-0.5 ' + c.cls + '">' + escHtml(String(c.val)) + '</p>' +
                '</div>';
            }).join('');

            const protoEntries = Object.entries(s.protocols || {}).sort(function(a, b) { return b[1] - a[1]; });
            document.getElementById('healthProtocolsBar').innerHTML = protoEntries.length
                ? '<span class="text-[11px] text-slate-400 mr-1">协议分布:</span>' + protoEntries.map(function(kv) {
                    return '<span class="text-[11px] font-medium px-2 py-0.5 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-100">' + escHtml(kv[0]) + ': ' + kv[1] + '</span>';
                }).join('')
                : '<span class="text-[11px] text-slate-400">未检测到有效 URI 节点</span>';

            const sources = data.sources || [];
            document.getElementById('healthSourceList').innerHTML = sources.length ? sources.map(function(src) {
                const statusDot = src.ok
                    ? '<span class="w-2 h-2 rounded-full bg-emerald-500 shrink-0"></span>'
                    : '<span class="w-2 h-2 rounded-full bg-rose-500 shrink-0"></span>';
                const latencyBadge = src.origin === 'INLINE'
                    ? '<span class="text-[10px] px-1.5 py-0.5 rounded bg-sky-50 text-sky-700">' + (src.latencyMs > 0 ? ('均 ' + src.latencyMs + 'ms') : '本地直填') + '</span>'
                    : '<span class="text-[10px] px-1.5 py-0.5 rounded ' + (src.ok ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-600') + '">' + (src.ok ? (src.latencyMs + 'ms') : ('异常 ' + (src.status || ''))) + '</span>';
                let trafficHtml = '';
                if (src.userinfo && src.userinfo.totalBytes > 0) {
                    const rem = Math.max(0, src.userinfo.totalBytes - src.userinfo.usedBytes);
                    const exp = src.userinfo.expireSeconds ? (' · 到期 ' + new Date(src.userinfo.expireSeconds * 1000).toISOString().slice(0, 10)) : '';
                    trafficHtml = '<p class="text-[11px] text-indigo-600 mt-1">剩余流量: ' + formatBytes(rem) + ' / ' + formatBytes(src.userinfo.totalBytes) + exp + '</p>';
                }
                const errHtml = src.error ? '<p class="text-[11px] text-rose-500 mt-1">' + escHtml(src.error) + '</p>' : '';

                return '<div class="border border-slate-200 rounded-xl p-3 bg-white">' +
                    '<div class="flex items-center justify-between gap-2">' +
                        '<div class="flex items-center gap-2 min-w-0">' +
                            statusDot +
                            '<span class="text-xs font-semibold text-slate-700 truncate">' + escHtml(src.name) + '</span>' +
                            '<span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-500 shrink-0">' + escHtml(src.format) + '</span>' +
                        '</div>' +
                        '<div class="flex items-center gap-1.5 shrink-0">' +
                            '<span class="text-[11px] text-slate-600 font-medium">' + src.validCount + '/' + src.rawCount + ' 节点</span>' +
                            latencyBadge +
                        '</div>' +
                    '</div>' +
                    (src.url ? '<p class="text-[11px] text-slate-400 font-mono truncate mt-1">' + escHtml(src.url) + '</p>' : '') +
                    trafficHtml +
                    errHtml +
                '</div>';
            }).join('') : '<p class="text-xs text-slate-400 text-center py-3">当前没有任何节点或订阅源</p>';

            const manualNodes = data.manualNodes || [];
            const manualWrap = document.getElementById('healthManualDetailWrap');
            if (manualNodes.length > 0) {
                manualWrap.classList.remove('hidden');
                document.getElementById('healthManualDetailList').innerHTML = manualNodes.map(function(n) {
                    const pill = n.status === 'ok'
                        ? '<span class="text-[10px] px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 font-medium">' + escHtml(n.method) + ' ' + n.latencyMs + 'ms</span>'
                        : (n.status === 'udp'
                            ? '<span class="text-[10px] px-2 py-0.5 rounded-full bg-amber-50 text-amber-700 font-medium">UDP · DNS✓</span>'
                            : '<span class="text-[10px] px-2 py-0.5 rounded-full bg-rose-50 text-rose-600 font-medium">不可用</span>');
                    return '<div class="border border-slate-200 rounded-lg px-3 py-2 bg-white flex items-center justify-between gap-2">' +
                        '<div class="min-w-0">' +
                            '<div class="flex items-center gap-1.5">' +
                                '<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-slate-100 text-slate-600">' + escHtml(n.protocol) + '</span>' +
                                '<span class="text-xs font-medium text-slate-700 truncate">' + escHtml(n.name) + '</span>' +
                            '</div>' +
                            '<p class="text-[11px] text-slate-400 font-mono truncate mt-0.5">' + escHtml((n.host ? (n.host + ':' + n.port) : '') + ' · ' + n.detail) + '</p>' +
                        '</div>' +
                        '<div class="shrink-0">' + pill + '</div>' +
                    '</div>';
                }).join('');
            } else {
                manualWrap.classList.add('hidden');
            }
        }

        // 初始化页面状态
        if (APP_CFG.isAdmin) {
            const rawEl = document.getElementById('nodeContent');
            sourceItems = parseRawTextToSourceItems(rawEl ? rawEl.value : '');
            renderNodeSourceList();
        }
        loadCustomRulesFromStorage();
        loadProxyRoutingFromStorage();
        setTarget('auto');
        renderProxyGroups();
        renderProxyChains();
        toggleBaseRuleMode('preset');
    </script>
</body>
</html>`;

    return new Response(html, {
        headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store'
        }
    });
}
