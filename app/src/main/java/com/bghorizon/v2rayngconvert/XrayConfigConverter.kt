package com.bghorizon.v2rayngconvert

import org.json.JSONArray
import org.json.JSONObject

internal data class ProfileDraft(
    val configType: String,
    val fields: LinkedHashMap<String, Any?>,
)

internal data class ConvertedOutbound(
    val remarks: String,
    val draft: ProfileDraft,
)

internal data class ConfigConversion(
    val converted: List<ConvertedOutbound>,
    val skipped: List<String>,
    val warnings: List<String>,
)

/**
 * Converts Xray JSON outbound definitions into drafts for regular v2rayNG profiles.
 * Supports both the standard Xray nested layout (vnext/servers/peers) and the
 * flattened layout used by v2rayNG itself.
 */
internal object XrayConfigConverter {
    private class SkipOutbound(message: String) : Exception(message)

    private val SERVICE_PROTOCOLS = setOf("freedom", "blackhole", "dns", "loopback")
    private val SERVICE_TAGS = setOf("direct", "block", "blocked", "dns", "dns-out", "dns-module")
    private val SUPPORTED_PROTOCOLS = setOf(
        "vless", "vmess", "trojan", "shadowsocks", "ss", "socks", "socks5",
        "http", "wireguard", "wg", "hysteria", "hysteria2", "hy2", "masque",
    )

    fun convert(
        rawConfig: String,
        baseRemarks: String,
        formatTaggedRemarks: (base: String, tag: String?, ordinal: Int) -> String,
    ): ConfigConversion {
        val root = try {
            JSONObject(rawConfig)
        } catch (_: Exception) {
            return ConfigConversion(emptyList(), listOf("invalid JSON"), emptyList())
        }

        val outbounds = extractOutbounds(root)
        if (outbounds.isEmpty()) {
            return ConfigConversion(emptyList(), listOf("no outbounds"), emptyList())
        }

        val candidates = outbounds.filter { !isServiceOutbound(it) }
        val converted = mutableListOf<ConvertedOutbound>()
        val skipped = mutableListOf<String>()
        val warnings = mutableListOf<String>()
        val effectiveBase = baseRemarks.trim()

        candidates.forEachIndexed { index, outbound ->
            val protocolName = outbound.str("protocol").orEmpty().lowercase()
            val normalized = normalizeProtocol(protocolName)
                ?: run {
                    skipped += "unsupported protocol ${protocolName.ifBlank { "<empty>" }}"
                    return@forEachIndexed
                }

            try {
                val result = convertOutbound(normalized, outbound)
                warnings += result.second
                val tag = outbound.str("tag")
                val remarks = if (candidates.size > 1) {
                    formatTaggedRemarks(effectiveBase, tag, index)
                } else {
                    effectiveBase
                }
                converted += ConvertedOutbound(remarks, result.first)
            } catch (e: SkipOutbound) {
                skipped += e.message ?: "skipped"
            } catch (e: Exception) {
                skipped += "conversion error (${e.javaClass.simpleName})"
            }
        }

        return ConfigConversion(converted, skipped, warnings)
    }

    private fun extractOutbounds(root: JSONObject): List<JSONObject> {
        val array = root.optJSONArray("outbounds")
        if (array != null) {
            return (0 until array.length()).mapNotNull { array.optJSONObject(it) }
        }
        if (!root.str("protocol").isNullOrBlank()) {
            return listOf(root)
        }
        return emptyList()
    }

    private fun isServiceOutbound(outbound: JSONObject): Boolean {
        val protocol = outbound.str("protocol").orEmpty().lowercase()
        if (protocol in SERVICE_PROTOCOLS) return true
        val tag = outbound.str("tag").orEmpty().lowercase()
        return protocol.isBlank() && tag in SERVICE_TAGS
    }

    private fun normalizeProtocol(protocol: String): String? = when (protocol) {
        "vless", "vmess", "trojan", "http", "masque" -> protocol
        "shadowsocks", "ss" -> "shadowsocks"
        "socks", "socks5" -> "socks"
        "wireguard", "wg" -> "wireguard"
        "hysteria", "hysteria2", "hy2" -> "hysteria"
        else -> null
    }

    private fun convertOutbound(protocol: String, outbound: JSONObject): Pair<ProfileDraft, List<String>> {
        val settings = outbound.optJSONObject("settings") ?: JSONObject()
        val stream = outbound.optJSONObject("streamSettings")
        val warnings = mutableListOf<String>()

        val configType: String
        val fields = LinkedHashMap<String, Any?>()

        when (protocol) {
            "vmess", "vless" -> {
                configType = protocol.uppercase()
                parseVnextOrFlat(protocol, settings, fields)
            }

            "trojan", "shadowsocks" -> {
                configType = protocol.uppercase()
                parseServerOrFlat(protocol, settings, fields)
            }

            "socks", "http" -> {
                configType = protocol.uppercase()
                parseServerOrFlat(protocol, settings, fields)
            }

            "wireguard" -> {
                configType = "WIREGUARD"
                parseWireguard(settings, fields)
            }

            "hysteria" -> {
                configType = "HYSTERIA2"
                parseHysteria(outbound, settings, stream, fields)
            }

            "masque" -> {
                configType = "MASQUE"
                parseMasque(settings, stream, fields)
            }

            else -> throw SkipOutbound("unsupported protocol")
        }

        applyMultiplexer(settings, fields)
        applyStreamSettings(protocol, stream, fields, warnings)

        if (protocol == "hysteria") {
            fields["network"] = "hysteria"
            if (fields["security"].asStringOrNull().isNullOrBlank()) fields["security"] = "tls"
        }
        if (protocol == "masque") {
            fields["network"] = "masque"
            fields["security"] = "tls"
            fields["insecure"] = false
            if (fields["alpn"].asStringOrNull().isNullOrBlank()) fields["alpn"] = "h3"
            val alpn = fields["alpn"].asStringOrNull().orEmpty()
            if (alpn != "h3" && alpn != "h2") {
                throw SkipOutbound("unsupported MASQUE ALPN")
            }
        }

        validateEndpoint(fields)
        validateRequiredFields(protocol, fields)
        return ProfileDraft(configType, fields) to warnings
    }

    private fun parseVnextOrFlat(protocol: String, settings: JSONObject, fields: LinkedHashMap<String, Any?>) {
        var address: String? = null
        var port: Int? = null
        var id: String? = null
        var method: String? = null
        var flow: String? = null

        val vnext = settings.optJSONArray("vnext")
        if (vnext != null && vnext.length() > 0) {
            if (vnext.length() > 1) throw SkipOutbound("multiple vnext servers")
            val node = vnext.optJSONObject(0) ?: throw SkipOutbound("invalid vnext entry")
            address = node.str("address")
            port = node.intOrNull("port")
            val users = node.optJSONArray("users")
            if (users != null && users.length() > 0) {
                if (users.length() > 1) throw SkipOutbound("multiple vnext users")
                val user = users.optJSONObject(0) ?: throw SkipOutbound("invalid vnext user")
                id = user.str("id") ?: user.str("password")
                flow = user.str("flow")
                method = if (protocol == "vmess") {
                    user.str("security") ?: user.str("scy") ?: user.str("cipher")
                } else {
                    user.str("encryption")
                }
            }
            if (id == null) id = node.str("id") ?: node.str("password")
            if (flow == null) flow = node.str("flow")
            if (method == null) {
                method = if (protocol == "vmess") {
                    node.str("security") ?: node.str("scy") ?: node.str("cipher")
                } else {
                    node.str("encryption")
                }
            }
        }

        if (address == null) address = settings.str("address")
        if (port == null) port = settings.intOrNull("port")
        if (id == null) id = settings.str("id") ?: settings.str("password")
        if (flow == null) flow = settings.str("flow")
        if (method == null) {
            method = if (protocol == "vmess") {
                settings.str("security") ?: settings.str("scy") ?: settings.str("cipher")
            } else {
                settings.str("encryption")
            }
        }

        fields["server"] = address
        fields["serverPort"] = port?.toString()
        fields["password"] = id
        fields["method"] = method ?: if (protocol == "vmess") "auto" else "none"
        if (protocol == "vless" && !flow.isNullOrBlank()) fields["flow"] = flow
    }

    private fun parseServerOrFlat(protocol: String, settings: JSONObject, fields: LinkedHashMap<String, Any?>) {
        var address: String? = null
        var port: Int? = null
        var password: String? = null
        var method: String? = null
        var flow: String? = null
        var username: String? = null

        val servers = settings.optJSONArray("servers")
        if (servers != null && servers.length() > 0) {
            if (servers.length() > 1) throw SkipOutbound("multiple servers are not representable")
            val node = servers.optJSONObject(0) ?: throw SkipOutbound("invalid server entry")
            address = node.str("address")
            port = node.intOrNull("port")
            password = node.str("password") ?: node.str("pass")
            method = node.str("method")
            flow = node.str("flow")

            val users = node.optJSONArray("users")
            if (users != null && users.length() > 0) {
                if (users.length() > 1) throw SkipOutbound("multiple users are not representable")
                val user = users.optJSONObject(0) ?: throw SkipOutbound("invalid server user")
                username = user.str("user") ?: user.str("username")
                password = user.str("pass") ?: user.str("password") ?: password
            } else {
                username = node.str("user") ?: node.str("username")
            }

            if (protocol == "socks" || protocol == "http") {
                if (username == null) username = node.str("user") ?: node.str("username")
                if (password == null) password = node.str("pass") ?: node.str("password")
            }
        }

        if (address == null) address = settings.str("address")
        if (port == null) port = settings.intOrNull("port")
        if (password == null) password = settings.str("password") ?: settings.str("pass")
        if (method == null) method = settings.str("method")
        if (flow == null) flow = settings.str("flow")
        if (username == null) username = settings.str("user") ?: settings.str("username")

        fields["server"] = address
        fields["serverPort"] = port?.toString()

        when (protocol) {
            "trojan" -> {
                fields["password"] = password
                if (!flow.isNullOrBlank()) fields["flow"] = flow
            }

            "shadowsocks" -> {
                fields["password"] = password
                fields["method"] = method
            }

            "socks", "http" -> {
                if (!username.isNullOrBlank()) {
                    fields["username"] = username
                    fields["password"] = password.orEmpty()
                }
            }
        }
    }

    private fun parseWireguard(settings: JSONObject, fields: LinkedHashMap<String, Any?>) {
        val secretKey = settings.str("secretKey") ?: settings.str("privateKey")
        val peers = settings.optJSONArray("peers")
        if (peers == null || peers.length() != 1) {
            throw SkipOutbound("WireGuard requires exactly one peer")
        }
        val peer = peers.optJSONObject(0) ?: throw SkipOutbound("invalid WireGuard peer")
        val endpoint = peer.str("endpoint") ?: throw SkipOutbound("WireGuard peer has no endpoint")
        val parsedEndpoint = parseEndpoint(endpoint) ?: throw SkipOutbound("invalid WireGuard endpoint")
        val publicKey = peer.str("publicKey") ?: throw SkipOutbound("WireGuard peer has no public key")

        fields["server"] = parsedEndpoint.first
        fields["serverPort"] = parsedEndpoint.second
        fields["secretKey"] = secretKey
        fields["publicKey"] = publicKey
        fields["preSharedKey"] = peer.str("preSharedKey")
        fields["localAddress"] = joinValue(settings.rawValue("address"))
        fields["remoteDNS"] = joinValue(settings.rawValue("remoteDNS"))
        fields["reserved"] = joinReserved(settings.rawValue("reserved"))
        fields["mtu"] = settings.intOrNull("mtu")
    }

    private fun parseHysteria(
        outbound: JSONObject,
        settings: JSONObject,
        stream: JSONObject?,
        fields: LinkedHashMap<String, Any?>,
    ) {
        val hysteriaSettings = stream?.optJSONObject("hysteriaSettings")
        val version = settings.intOrNull("version") ?: hysteriaSettings?.intOrNull("version")
        val protocolName = outbound.str("protocol").orEmpty().lowercase()
        if (protocolName == "hysteria" && version != null && version != 2) {
            throw SkipOutbound("only Hysteria2 is representable")
        }

        val address = settings.str("address") ?: settings.str("server")
        val port = settings.intOrNull("port") ?: 443
        val auth = settings.str("auth") ?: settings.str("password")
            ?: hysteriaSettings?.str("auth") ?: hysteriaSettings?.str("password")

        fields["server"] = address
        fields["serverPort"] = port.toString()
        fields["password"] = auth
        fields["network"] = "hysteria"
        fields["security"] = normalizeSecurity(stream?.str("security")) ?: "tls"
    }

    private fun parseMasque(settings: JSONObject, stream: JSONObject?, fields: LinkedHashMap<String, Any?>) {
        val address = settings.str("address") ?: settings.str("server")
        val port = settings.intOrNull("port")
        fields["server"] = address
        fields["serverPort"] = port?.toString()
        fields["network"] = "masque"

        val masque = stream?.optJSONObject("masqueSettings")
        val host = joinValue(masque?.rawValue("host")) ?: joinValue(settings.rawValue("host"))
        if (!host.isNullOrBlank()) fields["host"] = host
        val path = masque?.str("path") ?: settings.str("path")
        if (!path.isNullOrBlank()) fields["path"] = path

        val headers = masque?.rawValue("headers") ?: settings.rawValue("headers")
        if (headers != null && headers != JSONObject.NULL) {
            fields["headers"] = jsonText(headers)
        }

        val warp = masque?.optJSONObject("warp") ?: settings.optJSONObject("warp")
        if (warp != null) {
            val privateKey = warp.str("privateKey") ?: warp.str("secretKey")
            val publicKey = warp.str("publicKey")
            val addressList = joinValue(warp.rawValue("address"))
            if (!privateKey.isNullOrBlank()) fields["secretKey"] = privateKey
            if (!publicKey.isNullOrBlank()) fields["publicKey"] = publicKey
            if (!addressList.isNullOrBlank()) fields["localAddress"] = addressList
        }
        val remoteDns = joinValue(settings.rawValue("remoteDNS") ?: masque?.rawValue("remoteDNS"))
        if (!remoteDns.isNullOrBlank()) fields["remoteDNS"] = remoteDns
    }

    private fun applyMultiplexer(settings: JSONObject, fields: LinkedHashMap<String, Any?>) {
        val mux = settings.optJSONObject("multiplex") ?: settings.optJSONObject("mux")
        if (mux == null) {
            fields["muxEnabled"] = false
            return
        }
        val enabled = mux.boolOrNull("enabled") ?: true
        fields["muxEnabled"] = enabled
        if (!enabled) return
        mux.intOrNull("maxInnerConns")?.let { fields["muxMaxInnerConns"] = it }
        (mux.intOrNull("maxConcurrency") ?: mux.intOrNull("maxConnections"))?.let {
            if (!fields.containsKey("muxMaxInnerConns")) fields["muxMaxInnerConns"] = it
        }
        mux.intOrNull("xudpMaxInnerConns")?.let { fields["muxXudpMaxInnerConns"] = it }
        mux.str("xudpProxyUDP443")?.let { fields["muxXudpProxyUDP443"] = it }
        mux.intOrNull("maxReuseTimes")?.let { fields["muxMaxReuseTimes"] = it }
        mux.intOrNull("xudpMaxReuseTimes")?.let { fields["muxXudpMaxReuseTimes"] = it }
    }

    private fun applyStreamSettings(
        protocol: String,
        stream: JSONObject?,
        fields: LinkedHashMap<String, Any?>,
        warnings: MutableList<String>,
    ) {
        if (stream == null) return

        val rawFinalMask = stream.rawValue("finalmask") ?: stream.rawValue("finalMask")
        if (rawFinalMask != null && rawFinalMask != JSONObject.NULL) {
            val text = jsonText(rawFinalMask)
            if (!text.isNullOrBlank() && text != "{}") fields["finalMask"] = text
        }

        if (protocol == "wireguard") {
            return
        }

        val streamNetwork = stream.str("network")?.lowercase()
        val network = when {
            protocol == "hysteria" -> "hysteria"
            protocol == "masque" -> "masque"
            !streamNetwork.isNullOrBlank() -> streamNetwork
            else -> "tcp"
        }
        fields["network"] = network

        when (network) {
            "tcp" -> parseTcp(stream, fields, warnings)
            "kcp" -> parseKcp(stream, fields, rawFinalMask)
            "ws" -> parseWs(stream, fields, warnings)
            "httpupgrade" -> parseHttpUpgrade(stream, fields, warnings)
            "xhttp" -> parseXhttp(stream, fields)
            "http", "h2" -> parseHttp(stream, fields)
            "grpc" -> parseGrpc(stream, fields)
            "xdrive" -> parseXdrive(stream, fields)
            "hysteria" -> parseHysteriaMasks(rawFinalMask, fields)
            "masque" -> parseMasqueStream(stream, fields)
            "quic" -> throw SkipOutbound("QUIC transport is not representable")
            else -> throw SkipOutbound("unsupported transport $network")
        }

        parseTls(stream, fields, warnings)
    }

    private fun parseTcp(stream: JSONObject, fields: LinkedHashMap<String, Any?>, warnings: MutableList<String>) {
        val tcp = stream.optJSONObject("tcpSettings") ?: return
        val header = tcp.optJSONObject("header") ?: return
        val type = header.str("type") ?: "none"
        fields["headerType"] = type
        if (!type.equals("http", ignoreCase = true)) return

        val request = header.optJSONObject("request") ?: return
        joinValue(request.rawValue("path"))?.takeIf { it.isNotBlank() }?.let { fields["path"] = it }
        val headers = request.optJSONObject("headers")
        if (headers != null) {
            val host = joinValue(headers.rawValue("Host") ?: headers.rawValue("host"))
            if (!host.isNullOrBlank()) fields["host"] = host
            val extraHeaders = headers.keys().asSequence()
                .filterNot { it.equals("Host", ignoreCase = true) }
                .any { headers.rawValue(it)?.let(::jsonText)?.let { v -> v.isNotBlank() && v != "[]" } == true }
            if (extraHeaders) warnings += "TCP HTTP header options were omitted"
        }
        if (header.rawValue("response") != null && jsonText(header.rawValue("response")) != "{}") {
            warnings += "TCP HTTP response header options were omitted"
        }
    }

    private fun parseKcp(stream: JSONObject, fields: LinkedHashMap<String, Any?>, rawFinalMask: Any?) {
        fields["network"] = "kcp"
        val kcp = stream.optJSONObject("kcpSettings")
        if (kcp != null) {
            kcp.str("seed")?.let { fields["seed"] = it }
            kcp.intOrNull("mtu")?.let { fields["kcpMtu"] = it }
            kcp.intOrNull("tti")?.let { fields["kcpTti"] = it }
            kcp.optJSONObject("header")?.str("type")?.let { fields["headerType"] = it }
        }
        val mask = findFinalMask(rawFinalMask, "mkcp-legacy")
        if (mask != null) {
            val settings = mask.optJSONObject("settings")
            if (settings != null) {
                if (!fields.containsKey("seed")) settings.str("value")?.let { fields["seed"] = it }
                if (!fields.containsKey("headerType")) {
                    settings.str("header")?.let { header ->
                        fields["headerType"] = if (header == "wechat") "wechat-video" else header
                    }
                }
            }
        }
        if (!fields.containsKey("headerType")) fields["headerType"] = "none"
    }

    private fun parseWs(stream: JSONObject, fields: LinkedHashMap<String, Any?>, warnings: MutableList<String>) {
        val ws = stream.optJSONObject("wsSettings") ?: return
        val headers = ws.optJSONObject("headers")
        var host = joinValue(ws.rawValue("host"))
        if (headers != null) {
            if (host.isNullOrBlank()) host = joinValue(headers.rawValue("Host") ?: headers.rawValue("host"))
            val otherHeaders = headers.keys().asSequence()
                .filterNot { it.equals("Host", ignoreCase = true) }
                .any { headers.rawValue(it)?.let(::jsonText)?.let { v -> v.isNotBlank() && v != "[]" } == true }
            if (otherHeaders) warnings += "WebSocket header options were omitted"
        }
        if (!host.isNullOrBlank()) fields["host"] = host
        ws.str("path")?.let { fields["path"] = it }
    }

    private fun parseHttpUpgrade(stream: JSONObject, fields: LinkedHashMap<String, Any?>, warnings: MutableList<String>) {
        val upgrade = stream.optJSONObject("httpupgradeSettings") ?: return
        joinValue(upgrade.rawValue("host"))?.takeIf { it.isNotBlank() }?.let { fields["host"] = it }
        upgrade.str("path")?.let { fields["path"] = it }
        if (upgrade.rawValue("headers") != null) warnings += "HTTPUpgrade headers were omitted"
    }

    private fun parseXhttp(stream: JSONObject, fields: LinkedHashMap<String, Any?>) {
        val xhttp = stream.optJSONObject("xhttpSettings") ?: return
        joinValue(xhttp.rawValue("host"))?.takeIf { it.isNotBlank() }?.let { fields["host"] = it }
        xhttp.str("path")?.let { fields["path"] = it }
        xhttp.str("mode")?.let { fields["xhttpMode"] = it }
        val extra = xhttp.rawValue("extra")
        if (extra != null && extra != JSONObject.NULL) {
            fields["xhttpExtra"] = jsonText(extra)
        }
    }

    private fun parseHttp(stream: JSONObject, fields: LinkedHashMap<String, Any?>) {
        val http = stream.optJSONObject("httpSettings") ?: return
        joinValue(http.rawValue("host"))?.takeIf { it.isNotBlank() }?.let { fields["host"] = it }
        http.str("path")?.let { fields["path"] = it }
    }

    private fun parseGrpc(stream: JSONObject, fields: LinkedHashMap<String, Any?>) {
        val grpc = stream.optJSONObject("grpcSettings") ?: return
        grpc.str("serviceName")?.let { fields["serviceName"] = it }
        grpc.str("authority")?.let { fields["authority"] = it }
        fields["mode"] = if (grpc.boolOrNull("multiMode") == true) "multi" else "gun"
    }

    private fun parseXdrive(stream: JSONObject, fields: LinkedHashMap<String, Any?>) {
        val xdrive = stream.optJSONObject("xdriveSettings") ?: return
        fields["network"] = "xdrive"
        fields["xdriveExtra"] = xdrive.toString()
        xdrive.str("service")?.let { fields["xdriveService"] = it }
        joinValue(xdrive.rawValue("secrets"))?.takeIf { it.isNotBlank() }?.let {
            fields["xdriveSecrets"] = it
        }
        xdrive.str("remoteFolder")?.let { fields["path"] = it }
    }

    private fun parseHysteriaMasks(rawFinalMask: Any?, fields: LinkedHashMap<String, Any?>) {
        val maskObject = rawFinalMask as? JSONObject ?: return
        val udp = maskObject.optJSONArray("udp") ?: return
        for (i in 0 until udp.length()) {
            val mask = udp.optJSONObject(i) ?: continue
            val type = mask.str("type").orEmpty().lowercase()
            val settings = mask.optJSONObject("settings") ?: JSONObject()
            when (type) {
                "salamander", "gecko" -> {
                    settings.str("password")?.let { fields["obfsPassword"] = it }
                    val packetSize = settings.str("packetSize")
                    if (!packetSize.isNullOrBlank() && packetSize.contains("-")) {
                        val parts = packetSize.split("-", limit = 2)
                        fields["obfs"] = "gecko"
                        parts[0].trim().takeIf { it.isNotEmpty() }?.let { fields["minPacketSize"] = it }
                        parts[1].trim().takeIf { it.isNotEmpty() }?.let { fields["maxPacketSize"] = it }
                    } else {
                        fields["obfs"] = if (type == "gecko") "gecko" else "salamander"
                    }
                }

                "udphop" -> {
                    settings.str("remotePorts")?.let { fields["portHopping"] = it }
                    settings.str("interval")?.let { fields["portHoppingInterval"] = it }
                }
            }
        }
        val quicParams = maskObject.optJSONObject("quicParams")
        if (quicParams != null) {
            quicParams.str("brutalDown")?.let { fields["bandwidthDown"] = it }
            quicParams.str("brutalUp")?.let { fields["bandwidthUp"] = it }
        }
    }

    private fun parseMasqueStream(stream: JSONObject, fields: LinkedHashMap<String, Any?>) {
        val masque = stream.optJSONObject("masqueSettings") ?: return
        masque.str("host")?.let { fields["host"] = it }
        masque.str("path")?.let { fields["path"] = it }
        val headers = masque.optJSONObject("headers")
        if (headers != null) fields["headers"] = headers.toString()
        val warp = masque.optJSONObject("warp")
        if (warp != null) {
            warp.str("privateKey")?.let { fields["secretKey"] = it }
            warp.str("publicKey")?.let { fields["publicKey"] = it }
            joinValue(warp.rawValue("address"))?.takeIf { it.isNotBlank() }?.let {
                fields["localAddress"] = it
            }
        }
    }

    private fun parseTls(stream: JSONObject, fields: LinkedHashMap<String, Any?>, warnings: MutableList<String>) {
        val security = normalizeSecurity(stream.str("security"))
        if (!security.isNullOrBlank()) fields["security"] = security
        if (security.isNullOrBlank()) return

        val tls = if (security == "reality") {
            stream.optJSONObject("realitySettings") ?: stream.optJSONObject("tlsSettings")
        } else {
            stream.optJSONObject("tlsSettings") ?: stream.optJSONObject("realitySettings")
        } ?: return

        tls.str("serverName")?.let { fields["sni"] = it }
        joinValue(tls.rawValue("alpn"))?.takeIf { it.isNotBlank() }?.let { fields["alpn"] = it }
        tls.str("fingerprint")?.let { fields["fingerPrint"] = it }
        tls.boolOrNull("allowInsecure")?.let { fields["insecure"] = it }
        val ech = joinValue(tls.rawValue("echConfigList"))
        if (!ech.isNullOrBlank()) fields["echConfigList"] = ech
        val verifyName = joinValue(tls.rawValue("verifyPeerCertByName"))
        if (!verifyName.isNullOrBlank()) fields["verifyPeerCertByName"] = verifyName
        tls.str("pinnedPeerCertSha256")?.let { fields["pinnedCA256"] = it }
        tls.str("publicKey")?.let { fields["publicKey"] = it }
        tls.str("shortId")?.let { fields["shortId"] = it }
        tls.str("spiderX")?.let { fields["spiderX"] = it }
        tls.str("mldsa65Verify")?.let { fields["mldsa65Verify"] = it }

        val certificates = tls.optJSONArray("certificates")
        if (certificates != null && certificates.length() > 0) {
            warnings += "Custom TLS certificates were omitted"
        }
    }

    private fun normalizeSecurity(value: String?): String? {
        val normalized = value?.trim()?.lowercase().orEmpty()
        return when (normalized) {
            "tls", "reality" -> normalized
            else -> null
        }
    }

    private fun validateEndpoint(fields: LinkedHashMap<String, Any?>) {
        val server = fields["server"].asStringOrNull()
        if (server.isNullOrBlank()) throw SkipOutbound("missing server address")
        val port = fields["serverPort"].asStringOrNull()?.toIntOrNull()
            ?: throw SkipOutbound("missing server port")
        if (port !in 1..65535) throw SkipOutbound("invalid server port")
        fields["serverPort"] = port.toString()
    }

    private fun validateRequiredFields(protocol: String, fields: LinkedHashMap<String, Any?>) {
        when (protocol) {
            "vmess", "vless", "trojan", "shadowsocks" -> {
                if (fields["password"].asStringOrNull().isNullOrBlank()) {
                    throw SkipOutbound("missing credentials")
                }
                if (protocol == "shadowsocks" && fields["method"].asStringOrNull().isNullOrBlank()) {
                    throw SkipOutbound("missing Shadowsocks method")
                }
            }

            "wireguard" -> {
                if (fields["secretKey"].asStringOrNull().isNullOrBlank()) {
                    throw SkipOutbound("missing WireGuard private key")
                }
                if (fields["publicKey"].asStringOrNull().isNullOrBlank()) {
                    throw SkipOutbound("missing WireGuard peer public key")
                }
            }

            "hysteria" -> {
                if (fields["password"].asStringOrNull().isNullOrBlank()) {
                    throw SkipOutbound("missing Hysteria2 password")
                }
            }
        }
    }

    private fun findFinalMask(rawFinalMask: Any?, type: String): JSONObject? {
        val maskObject = rawFinalMask as? JSONObject ?: return null
        val arrays = listOf("udp", "tcp")
        for (arrayName in arrays) {
            val array = maskObject.optJSONArray(arrayName) ?: continue
            for (i in 0 until array.length()) {
                val item = array.optJSONObject(i) ?: continue
                if (item.str("type").orEmpty().equals(type, ignoreCase = true)) return item
            }
        }
        return null
    }

    private fun parseEndpoint(endpoint: String): Pair<String, String>? {
        val value = endpoint.trim()
        if (value.startsWith("[")) {
            val end = value.indexOf(']')
            if (end <= 1) return null
            val rest = value.substring(end + 1)
            if (!rest.startsWith(":")) return null
            return value.substring(1, end) to rest.substring(1)
        }
        val colon = value.lastIndexOf(':')
        if (colon <= 0 || colon == value.lastIndex) return null
        return value.substring(0, colon) to value.substring(colon + 1)
    }

    private fun JSONObject.rawValue(key: String): Any? {
        if (!has(key) || isNull(key)) return null
        return opt(key)
    }

    private fun JSONObject.str(key: String): String? {
        val value = rawValue(key) ?: return null
        return when (value) {
            is String -> value.takeIf { it.isNotBlank() }
            is Number, is Boolean -> value.toString()
            else -> null
        }
    }

    private fun JSONObject.intOrNull(key: String): Int? {
        val value = rawValue(key) ?: return null
        return when (value) {
            is Number -> value.toInt()
            is String -> value.trim().toIntOrNull()
            else -> null
        }
    }

    private fun JSONObject.boolOrNull(key: String): Boolean? {
        val value = rawValue(key) ?: return null
        return when (value) {
            is Boolean -> value
            is Number -> value.toInt() != 0
            is String -> when (value.trim().lowercase()) {
                "true", "1" -> true
                "false", "0" -> false
                else -> null
            }

            else -> null
        }
    }

    private fun joinValue(value: Any?): String? {
        return when (value) {
            null, JSONObject.NULL -> null
            is JSONArray -> (0 until value.length())
                .mapNotNull { jsonScalar(value.opt(it)) }
                .filter { it.isNotBlank() }
                .joinToString(",")
                .takeIf { it.isNotBlank() }

            is String -> value.takeIf { it.isNotBlank() }
            is Number, is Boolean -> value.toString()
            else -> null
        }
    }

    private fun joinReserved(value: Any?): String? {
        return when (value) {
            null, JSONObject.NULL -> null
            is JSONArray -> (0 until value.length())
                .mapNotNull { jsonScalar(value.opt(it)) }
                .filter { it.isNotBlank() }
                .joinToString(",")
                .takeIf { it.isNotBlank() }

            is String -> value.takeIf { it.isNotBlank() }
            else -> null
        }
    }

    private fun jsonScalar(value: Any?): String? = when (value) {
        null, JSONObject.NULL -> null
        is String -> value
        is Number, is Boolean -> value.toString()
        else -> null
    }

    private fun jsonText(value: Any?): String? = when (value) {
        null, JSONObject.NULL -> null
        is JSONObject, is JSONArray -> value.toString()
        is String -> value
        is Number, is Boolean -> value.toString()
        else -> null
    }

    private fun Any?.asStringOrNull(): String? = this as? String
}
