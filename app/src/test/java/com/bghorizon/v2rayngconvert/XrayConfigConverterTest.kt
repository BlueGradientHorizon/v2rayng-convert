package com.bghorizon.v2rayngconvert

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayConfigConverterTest {

    private fun convert(json: String, base: String) =
        XrayConfigConverter.convert(json, base) { baseName, tag, ordinal ->
            val suffix = tag?.trim()?.takeIf { it.isNotEmpty() } ?: "#${ordinal + 1}"
            if (baseName.isBlank()) suffix else "$baseName [$suffix]"
        }

    @Test
    fun convertsVlessVnextWithRealityAndWebSocket() {
        val json = """
            {
              "remarks": "Subscription",
              "outbounds": [
                {
                  "tag": "vless-ws",
                  "protocol": "vless",
                  "settings": {
                    "vnext": [{
                      "address": "example.com",
                      "port": 443,
                      "users": [{
                        "id": "11111111-2222-3333-4444-555555555555",
                        "encryption": "none",
                        "flow": "xtls-rprx-vision"
                      }]
                    }]
                  },
                  "streamSettings": {
                    "network": "ws",
                    "security": "reality",
                    "realitySettings": {
                      "serverName": "sni.example.com",
                      "fingerprint": "chrome",
                      "publicKey": "pub",
                      "shortId": "abcd",
                      "spiderX": "/x"
                    },
                    "wsSettings": {"path": "/ws", "host": "host.example.com"},
                    "sockopt": {"domainStrategy": "UseIP"}
                  }
                },
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "block", "protocol": "blackhole", "settings": {}}
              ]
            }
        """.trimIndent()

        val result = convert(json, "Subscription")
        assertEquals(1, result.converted.size)
        assertEquals(0, result.skipped.size)
        assertEquals("Subscription", result.converted[0].remarks)
        val draft = result.converted[0].draft
        assertEquals("VLESS", draft.configType)
        assertEquals("example.com", draft.fields["server"])
        assertEquals("443", draft.fields["serverPort"])
        assertEquals("11111111-2222-3333-4444-555555555555", draft.fields["password"])
        assertEquals("none", draft.fields["method"])
        assertEquals("xtls-rprx-vision", draft.fields["flow"])
        assertEquals("ws", draft.fields["network"])
        assertEquals("/ws", draft.fields["path"])
        assertEquals("host.example.com", draft.fields["host"])
        assertEquals("reality", draft.fields["security"])
        assertEquals("sni.example.com", draft.fields["sni"])
        assertEquals("chrome", draft.fields["fingerPrint"])
        assertEquals("pub", draft.fields["publicKey"])
        assertEquals("abcd", draft.fields["shortId"])
        assertEquals("/x", draft.fields["spiderX"])
        assertEquals(false, draft.fields["muxEnabled"])
    }

    @Test
    fun appendsTagsWhenMultipleProxyOutboundsAndSkipsServices() {
        val json = """
            {
              "outbounds": [
                {"tag": "node-a", "protocol": "vmess", "settings": {"address": "a.example.com", "port": 80, "id": "id-a", "security": "auto"}},
                {"tag": "node-b", "protocol": "trojan", "settings": {"servers": [{"address": "b.example.com", "port": 443, "password": "pw-b"}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "b.example.com"}}},
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "dns-out", "protocol": "dns"}
              ]
            }
        """.trimIndent()

        val result = convert(json, "Base")
        assertEquals(2, result.converted.size)
        assertEquals("Base [node-a]", result.converted[0].remarks)
        assertEquals("Base [node-b]", result.converted[1].remarks)
        assertEquals("VMESS", result.converted[0].draft.configType)
        assertEquals("TROJAN", result.converted[1].draft.configType)
        assertEquals("tls", result.converted[1].draft.fields["security"])
        assertEquals("b.example.com", result.converted[1].draft.fields["sni"])
    }

    @Test
    fun convertsShadowsocksSocksHttpAndRejectsMultipleServers() {
        val json = """
            [
              {"tag": "ss", "protocol": "shadowsocks", "settings": {"servers": [{"address": "ss.example.com", "port": 8388, "method": "aes-256-gcm", "password": "secret"}]}},
              {"tag": "socks", "protocol": "socks", "settings": {"servers": [{"address": "socks.example.com", "port": 1080, "users": [{"user": "u", "pass": "p"}]}]}},
              {"tag": "http", "protocol": "http", "settings": {"address": "http.example.com", "port": 8080, "user": "hu", "pass": "hp"}},
              {"tag": "multi", "protocol": "trojan", "settings": {"servers": [
                {"address": "one.example.com", "port": 443, "password": "p1"},
                {"address": "two.example.com", "port": 443, "password": "p2"}
              ]}}
            ]
        """.trimIndent()

        // A top-level array is not a single config object.
        assertEquals(1, convert(json, "Base").skipped.size)

        val wrapped = """{"outbounds": $json}"""
        val result = convert(wrapped, "Base")
        assertEquals(3, result.converted.size)
        assertEquals(1, result.skipped.size)

        val ss = result.converted.first { it.draft.configType == "SHADOWSOCKS" }
        assertEquals("aes-256-gcm", ss.draft.fields["method"])
        assertEquals("secret", ss.draft.fields["password"])

        val socks = result.converted.first { it.draft.configType == "SOCKS" }
        assertEquals("u", socks.draft.fields["username"])
        assertEquals("p", socks.draft.fields["password"])

        val http = result.converted.first { it.draft.configType == "HTTP" }
        assertEquals("hu", http.draft.fields["username"])
        assertEquals("hp", http.draft.fields["password"])
    }

    @Test
    fun convertsWireguardWithEndpointAndKeys() {
        val json = """
            {
              "outbounds": [{
                "tag": "wg",
                "protocol": "wireguard",
                "settings": {
                  "secretKey": "private-key",
                  "address": ["172.16.0.2/32", "2606:4700::2/128"],
                  "mtu": 1420,
                  "reserved": [1, 2, 3],
                  "remoteDNS": ["1.1.1.1", "2606:4700:4700::1111"],
                  "peers": [{
                    "publicKey": "peer-public-key",
                    "preSharedKey": "psk",
                    "endpoint": "[2606:4700:110::1]:51820"
                  }]
                }
              }]
            }
        """.trimIndent()

        val result = convert(json, "WG")
        assertEquals(1, result.converted.size)
        val draft = result.converted[0].draft
        assertEquals("WIREGUARD", draft.configType)
        assertEquals("2606:4700:110::1", draft.fields["server"])
        assertEquals("51820", draft.fields["serverPort"])
        assertEquals("private-key", draft.fields["secretKey"])
        assertEquals("peer-public-key", draft.fields["publicKey"])
        assertEquals("psk", draft.fields["preSharedKey"])
        assertEquals("172.16.0.2/32,2606:4700::2/128", draft.fields["localAddress"])
        assertEquals("1,2,3", draft.fields["reserved"])
        assertEquals(1420, draft.fields["mtu"])
    }

    @Test
    fun convertsHysteria2WithFinalMaskSettings() {
        val json = """
            {
              "outbounds": [{
                "tag": "hy2",
                "protocol": "hysteria",
                "settings": {"version": 2, "address": "hy.example.com", "port": 443},
                "streamSettings": {
                  "network": "hysteria",
                  "security": "tls",
                  "tlsSettings": {"serverName": "hy.example.com", "allowInsecure": true},
                  "hysteriaSettings": {"version": 2, "auth": "hy-password"},
                  "finalmask": {
                    "udp": [
                      {"type": "salamander", "settings": {"password": "obfs-pw", "packetSize": "512-1200"}},
                      {"type": "udphop", "settings": {"remotePorts": "20000-30000", "interval": "30"}}
                    ],
                    "quicParams": {"brutalDown": "100 mbps", "brutalUp": "50 mbps"}
                  }
                }
              }]
            }
        """.trimIndent()

        val result = convert(json, "HY")
        assertEquals(1, result.converted.size)
        val draft = result.converted[0].draft
        assertEquals("HYSTERIA2", draft.configType)
        assertEquals("hy.example.com", draft.fields["server"])
        assertEquals("443", draft.fields["serverPort"])
        assertEquals("hy-password", draft.fields["password"])
        assertEquals("hysteria", draft.fields["network"])
        assertEquals("gecko", draft.fields["obfs"])
        assertEquals("obfs-pw", draft.fields["obfsPassword"])
        assertEquals("512", draft.fields["minPacketSize"])
        assertEquals("1200", draft.fields["maxPacketSize"])
        assertEquals("20000-30000", draft.fields["portHopping"])
        assertEquals("30", draft.fields["portHoppingInterval"])
        assertEquals("100 mbps", draft.fields["bandwidthDown"])
        assertEquals("50 mbps", draft.fields["bandwidthUp"])
        assertNotNull(draft.fields["finalMask"])
    }

    @Test
    fun handlesXhttpTcpHttpGrpcAndKcpOptions() {
        val json = """
            {
              "outbounds": [
                {
                  "tag": "xhttp",
                  "protocol": "vless",
                  "settings": {"address": "x.example.com", "port": 443, "id": "id"},
                  "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {"serverName": "sni.example.com", "alpn": ["h2", "http/1.1"], "allowInsecure": true},
                    "xhttpSettings": {"host": "xhost", "path": "/x", "mode": "auto", "extra": {"x": 1}}
                  }
                },
                {
                  "tag": "tcp",
                  "protocol": "vmess",
                  "settings": {"address": "t.example.com", "port": 80, "id": "id2"},
                  "streamSettings": {
                    "network": "tcp",
                    "tcpSettings": {
                      "header": {
                        "type": "http",
                        "request": {"path": ["/p1", "/p2"], "headers": {"Host": ["h1", "h2"], "User-Agent": ["ua"]}}
                      }
                    }
                  }
                },
                {
                  "tag": "grpc",
                  "protocol": "trojan",
                  "settings": {"address": "g.example.com", "port": 443, "password": "pw"},
                  "streamSettings": {
                    "network": "grpc",
                    "security": "tls",
                    "grpcSettings": {"serviceName": "svc", "authority": "auth", "multiMode": true}
                  }
                },
                {
                  "tag": "kcp",
                  "protocol": "vmess",
                  "settings": {"address": "k.example.com", "port": 80, "id": "id3"},
                  "streamSettings": {
                    "network": "kcp",
                    "kcpSettings": {"mtu": 1200, "tti": 30, "seed": "seed", "header": {"type": "wechat-video"}}
                  }
                }
              ]
            }
        """.trimIndent()

        val result = convert(json, "Base")
        assertEquals(4, result.converted.size)
        assertTrue(result.warnings.any { it.contains("TCP HTTP header options") })

        val xhttp = result.converted.first { it.draft.fields["network"] == "xhttp" }.draft
        assertEquals("xhost", xhttp.fields["host"])
        assertEquals("/x", xhttp.fields["path"])
        assertEquals("auto", xhttp.fields["xhttpMode"])
        assertEquals("{\"x\":1}", xhttp.fields["xhttpExtra"])
        assertEquals("h2,http/1.1", xhttp.fields["alpn"])
        assertEquals(true, xhttp.fields["insecure"])

        val tcp = result.converted.first { it.draft.fields["network"] == "tcp" }.draft
        assertEquals("http", tcp.fields["headerType"])
        assertEquals("h1,h2", tcp.fields["host"])
        assertEquals("/p1,/p2", tcp.fields["path"])

        val grpc = result.converted.first { it.draft.fields["network"] == "grpc" }.draft
        assertEquals("svc", grpc.fields["serviceName"])
        assertEquals("auth", grpc.fields["authority"])
        assertEquals("multi", grpc.fields["mode"])

        val kcp = result.converted.first { it.draft.fields["network"] == "kcp" }.draft
        assertEquals(1200, kcp.fields["kcpMtu"])
        assertEquals(30, kcp.fields["kcpTti"])
        assertEquals("seed", kcp.fields["seed"])
        assertEquals("wechat-video", kcp.fields["headerType"])
    }

    @Test
    fun skipsUnsupportedProtocolAndTransport() {
        val json = """
            {
              "outbounds": [
                {"tag": "tuic", "protocol": "tuic", "settings": {"address": "a", "port": 1}},
                {"tag": "quic", "protocol": "vless", "settings": {"address": "b", "port": 443, "id": "id"}, "streamSettings": {"network": "quic"}},
                {"tag": "ok", "protocol": "socks", "settings": {"address": "c", "port": 1080}}
              ]
            }
        """.trimIndent()

        val result = convert(json, "Base")
        assertEquals(1, result.converted.size)
        assertEquals(2, result.skipped.size)
        assertNull(result.converted[0].draft.fields["username"])
    }

    @Test
    fun parsesSingleOutboundConfig() {
        val json = """
            {"tag":"proxy","protocol":"socks","settings":{"address":"single.example.com","port":1080},"streamSettings":{"network":"tcp"}}
        """.trimIndent()

        val result = convert(json, "proxy")
        assertEquals(1, result.converted.size)
        assertEquals("proxy", result.converted[0].remarks)
        assertEquals("SOCKS", result.converted[0].draft.configType)
        assertEquals("single.example.com", result.converted[0].draft.fields["server"])
    }
}
