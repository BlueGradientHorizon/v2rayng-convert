package com.bghorizon.v2rayngconvert

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayConfigConverterExtendedTest {

    private fun convert(json: String, base: String = "Base") =
        XrayConfigConverter.convert(json, base) { baseName, tag, ordinal ->
            val suffix = tag?.trim()?.takeIf { it.isNotEmpty() } ?: "#${ordinal + 1}"
            if (baseName.isBlank()) suffix else "$baseName [$suffix]"
        }

    private fun singleOutbound(protocol: String, extra: String = ""): String = """
        {
          "outbounds": [{
            "tag": "node",
            "protocol": "$protocol",
            $extra
          }]
        }
    """.trimIndent()

    @Test
    fun normalizesProtocolAliasesAndCase() {
        val json = """
            {
              "outbounds": [
                {"tag": "a", "protocol": "SS", "settings": {"address": "ss.example.com", "port": 1, "method": "aes-256-gcm", "password": "p"}},
                {"tag": "b", "protocol": "SOCKS5", "settings": {"address": "s.example.com", "port": 2}},
                {"tag": "c", "protocol": "WG", "settings": {"secretKey": "sk", "peers": [{"publicKey": "pk", "endpoint": "wg.example.com:3"}]}},
                {"tag": "d", "protocol": "HY2", "settings": {"address": "hy.example.com", "port": 4, "password": "pw"}},
                {"tag": "e", "protocol": "hysteria2", "settings": {"address": "hy2.example.com", "port": 5, "password": "pw2"}},
                {"tag": "f", "protocol": "MASQUE", "settings": {"address": "m.example.com", "port": 6}},
                {"tag": "g", "protocol": "VLESS", "settings": {"address": "v.example.com", "port": 7, "id": "id"}}
              ]
            }
        """.trimIndent()

        val result = convert(json, "Aliases")
        assertEquals(7, result.converted.size)
        assertTrue(result.skipped.isEmpty())
        val types = result.converted.map { it.draft.configType }
        assertEquals(
            listOf("SHADOWSOCKS", "SOCKS", "WIREGUARD", "HYSTERIA2", "HYSTERIA2", "MASQUE", "VLESS"),
            types
        )
        assertEquals("Aliases [a]", result.converted[0].remarks)
        assertEquals("Aliases [g]", result.converted[6].remarks)
    }

    @Test
    fun convertsVmessNestedVnextAndDoesNotStoreFlow() {
        val json = singleOutbound(
            "vmess",
            """
            "settings": {
              "vnext": [{
                "address": "vmess.example.com",
                "port": "443",
                "users": [{"id": "uuid-1", "security": "chacha20-poly1305", "flow": "ignored"}]
              }]
            }
            """.trimIndent()
        )

        val draft = convert(json).converted.single().draft
        assertEquals("VMESS", draft.configType)
        assertEquals("vmess.example.com", draft.fields["server"])
        assertEquals("443", draft.fields["serverPort"])
        assertEquals("uuid-1", draft.fields["password"])
        assertEquals("chacha20-poly1305", draft.fields["method"])
        assertNull(draft.fields["flow"])
        assertNull(draft.fields["network"])
        assertEquals(false, draft.fields["muxEnabled"])
    }

    @Test
    fun convertsVmessFlatWithDefaultMethodAuto() {
        val json = singleOutbound(
            "vmess",
            """"settings": {"address": "flat.example.com", "port": 8080, "id": "flat-id"}"""
        )
        val draft = convert(json).converted.single().draft
        assertEquals("flat.example.com", draft.fields["server"])
        assertEquals("8080", draft.fields["serverPort"])
        assertEquals("auto", draft.fields["method"])
    }

    @Test
    fun convertsVlessFlatWithDefaultEncryptionAndFlow() {
        val json = singleOutbound(
            "vless",
            """"settings": {"address": "vless.example.com", "port": 443, "id": "v-id", "flow": "xtls-rprx-vision"}"""
        )
        val draft = convert(json).converted.single().draft
        assertEquals("VLESS", draft.configType)
        assertEquals("none", draft.fields["method"])
        assertEquals("xtls-rprx-vision", draft.fields["flow"])
    }

    @Test
    fun rejectsMultipleVnextServersUsersAndInvalidEntries() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "vless",
                  "settings": {"vnext": [
                    {"address": "a", "port": 1, "users": [{"id": "1"}]},
                    {"address": "b", "port": 2, "users": [{"id": "2"}]}
                  ]}
                },
                {
                  "protocol": "vmess",
                  "settings": {"vnext": [{"address": "a", "port": 1, "users": [{"id": "1"}, {"id": "2"}]}]}
                },
                {
                  "protocol": "vless",
                  "settings": {"vnext": [null]}
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertTrue(result.converted.isEmpty())
        assertEquals(3, result.skipped.size)
        assertTrue(result.skipped.any { it.contains("multiple vnext servers") })
        assertTrue(result.skipped.any { it.contains("multiple vnext users") })
        assertTrue(result.skipped.any { it.contains("invalid vnext entry") })
    }

    @Test
    fun convertsTrojanFlatFlowAndRejectsMissingPassword() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "trojan",
                  "settings": {"address": "t.example.com", "port": 443, "password": "pw", "flow": "xtls-rprx-vision"},
                  "streamSettings": {"network": "tcp", "security": "tls"}
                },
                {
                  "protocol": "trojan",
                  "settings": {"address": "t2.example.com", "port": 443}
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(1, result.converted.size)
        assertEquals(1, result.skipped.size)
        val draft = result.converted.single().draft
        assertEquals("TROJAN", draft.configType)
        assertEquals("pw", draft.fields["password"])
        assertEquals("xtls-rprx-vision", draft.fields["flow"])
        assertEquals("tls", draft.fields["security"])
    }

    @Test
    fun convertsShadowsocksFlatAndRejectsIncompleteConfig() {
        val json = """
            {
              "outbounds": [
                {"protocol": "shadowsocks", "settings": {"address": "s.example.com", "port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "pw"}},
                {"protocol": "ss", "settings": {"address": "s2.example.com", "port": 8388, "password": "pw"}},
                {"protocol": "ss", "settings": {"address": "s3.example.com", "port": 8388, "method": "aes-256-gcm"}}
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(1, result.converted.size)
        assertEquals(2, result.skipped.size)
        val draft = result.converted.single().draft
        assertEquals("SHADOWSOCKS", draft.configType)
        assertEquals("2022-blake3-aes-128-gcm", draft.fields["method"])
        assertEquals("pw", draft.fields["password"])
    }

    @Test
    fun handlesSocksAndHttpWithoutAuthAndWithUsernameOnly() {
        val json = """
            {
              "outbounds": [
                {"protocol": "socks", "settings": {"address": "s.example.com", "port": 1080}},
                {"protocol": "http", "settings": {"address": "h.example.com", "port": 8080, "user": "only-user"}}
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(2, result.converted.size)
        val socks = result.converted[0].draft
        assertNull(socks.fields["username"])
        assertNull(socks.fields["password"])
        val http = result.converted[1].draft
        assertEquals("only-user", http.fields["username"])
        assertEquals("", http.fields["password"])
    }

    @Test
    fun rejectsMultipleServersUsersAndInvalidServerEntries() {
        val json = """
            {
              "outbounds": [
                {"protocol": "trojan", "settings": {"servers": [
                  {"address": "a", "port": 1, "password": "p"},
                  {"address": "b", "port": 2, "password": "p"}
                ]}},
                {"protocol": "socks", "settings": {"servers": [
                  {"address": "a", "port": 1, "users": [{"user": "u1"}, {"user": "u2"}]}
                ]}},
                {"protocol": "http", "settings": {"servers": [null]}}
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertTrue(result.converted.isEmpty())
        assertEquals(3, result.skipped.size)
        assertTrue(result.skipped.any { it.contains("multiple servers") })
        assertTrue(result.skipped.any { it.contains("multiple users") })
        assertTrue(result.skipped.any { it.contains("invalid server entry") })
    }

    @Test
    fun convertsWireguardStringFieldsAndDomainEndpoint() {
        val json = singleOutbound(
            "wireguard",
            """
            "settings": {
              "secretKey": "sk",
              "address": "172.16.0.2/32",
              "remoteDNS": "1.1.1.1",
              "reserved": "4,5,6",
              "peers": [{
                "publicKey": "pk",
                "endpoint": "engage.example.com:2408"
              }]
            }
            """.trimIndent()
        )

        val draft = convert(json).converted.single().draft
        assertEquals("WIREGUARD", draft.configType)
        assertEquals("engage.example.com", draft.fields["server"])
        assertEquals("2408", draft.fields["serverPort"])
        assertEquals("172.16.0.2/32", draft.fields["localAddress"])
        assertEquals("1.1.1.1", draft.fields["remoteDNS"])
        assertEquals("4,5,6", draft.fields["reserved"])
        assertNull(draft.fields["preSharedKey"])
        assertNull(draft.fields["mtu"])
    }

    @Test
    fun rejectsInvalidWireguardConfigurations() {
        val json = """
            {
              "outbounds": [
                {"protocol": "wireguard", "settings": {"secretKey": "sk"}},
                {"protocol": "wireguard", "settings": {"secretKey": "sk", "peers": []}},
                {"protocol": "wireguard", "settings": {"secretKey": "sk", "peers": [
                  {"publicKey": "pk1", "endpoint": "a:1"},
                  {"publicKey": "pk2", "endpoint": "b:2"}
                ]}},
                {"protocol": "wireguard", "settings": {"secretKey": "sk", "peers": [null]}},
                {"protocol": "wireguard", "settings": {"secretKey": "sk", "peers": [{"publicKey": "pk"}]}},
                {"protocol": "wireguard", "settings": {"secretKey": "sk", "peers": [{"publicKey": "pk", "endpoint": "no-port"}]}},
                {"protocol": "wireguard", "settings": {"secretKey": "sk", "peers": [{"publicKey": "pk", "endpoint": "[bad"}]}},
                {"protocol": "wireguard", "settings": {"secretKey": "sk", "peers": [{"endpoint": "a:1"}]}},
                {"protocol": "wireguard", "settings": {"peers": [{"publicKey": "pk", "endpoint": "a:1"}]}}
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertTrue(result.converted.isEmpty())
        assertEquals(9, result.skipped.size)
    }

    @Test
    fun convertsHysteriaAliasesWithAuthSourcesAndDefaultPort() {
        val json = """
            {
              "outbounds": [
                {"protocol": "hy2", "settings": {"address": "a.example.com", "password": "pw1"}},
                {"protocol": "hysteria2", "settings": {"server": "b.example.com", "port": "8443", "auth": "pw2"}},
                {
                  "protocol": "hysteria",
                  "settings": {"version": 2, "address": "c.example.com", "port": 9443},
                  "streamSettings": {"hysteriaSettings": {"version": 2, "auth": "pw3"}}
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(3, result.converted.size)
        val first = result.converted[0].draft
        assertEquals("a.example.com", first.fields["server"])
        assertEquals("443", first.fields["serverPort"])
        assertEquals("pw1", first.fields["password"])
        assertEquals("tls", first.fields["security"])
        assertEquals("hysteria", first.fields["network"])
        val second = result.converted[1].draft
        assertEquals("b.example.com", second.fields["server"])
        assertEquals("8443", second.fields["serverPort"])
        assertEquals("pw2", second.fields["password"])
        val third = result.converted[2].draft
        assertEquals("pw3", third.fields["password"])
        assertEquals("9443", third.fields["serverPort"])
    }

    @Test
    fun rejectsHysteriaV1AndMissingHysteriaFields() {
        val json = """
            {
              "outbounds": [
                {"protocol": "hysteria", "settings": {"version": 1, "address": "a.example.com", "port": 443, "password": "pw"}},
                {"protocol": "hy2", "settings": {"port": 443, "password": "pw"}},
                {"protocol": "hy2", "settings": {"address": "a.example.com", "port": 443}}
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertTrue(result.converted.isEmpty())
        assertEquals(3, result.skipped.size)
        assertTrue(result.skipped.any { it.contains("Hysteria2") })
    }

    @Test
    fun parsesHysteriaFinalMaskVariants() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "hy2",
                  "settings": {"address": "a.example.com", "port": 443, "password": "pw"},
                  "streamSettings": {
                    "finalmask": {
                      "udp": [{"type": "salamander", "settings": {"password": "obfs"}}]
                    }
                  }
                },
                {
                  "protocol": "hy2",
                  "settings": {"address": "b.example.com", "port": 443, "password": "pw"},
                  "streamSettings": {
                    "finalMask": {
                      "udp": [
                        {"type": "gecko", "settings": {"password": "obfs2"}},
                        {"type": "unknown", "settings": {}}
                      ]
                    }
                  }
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(2, result.converted.size)
        val first = result.converted[0].draft
        assertEquals("salamander", first.fields["obfs"])
        assertEquals("obfs", first.fields["obfsPassword"])
        assertNull(first.fields["minPacketSize"])
        assertNull(first.fields["maxPacketSize"])
        assertTrue(first.fields["finalMask"] is String)

        val second = result.converted[1].draft
        assertEquals("gecko", second.fields["obfs"])
        assertEquals("obfs2", second.fields["obfsPassword"])
        assertNull(second.fields["minPacketSize"])
    }

    @Test
    fun parsesPartialHysteriaFinalMaskFields() {
        val json = singleOutbound(
            "hy2",
            """
            "settings": {"address": "a.example.com", "port": 443, "password": "pw"},
            "streamSettings": {
              "finalmask": {
                "udp": [{"type": "udphop", "settings": {"remotePorts": "1000-2000"}}],
                "quicParams": {"brutalUp": "20 mbps"}
              }
            }
            """.trimIndent()
        )

        val draft = convert(json).converted.single().draft
        assertEquals("1000-2000", draft.fields["portHopping"])
        assertNull(draft.fields["portHoppingInterval"])
        assertEquals("20 mbps", draft.fields["bandwidthUp"])
        assertNull(draft.fields["bandwidthDown"])
    }

    @Test
    fun convertsMasqueWithWarpHeadersAndDefaults() {
        val json = singleOutbound(
            "masque",
            """
            "settings": {"address": "m.example.com", "port": 443, "remoteDNS": ["1.1.1.1", "8.8.8.8"]},
            "streamSettings": {
              "masqueSettings": {
                "host": "masque.example.com",
                "path": "/tunnel",
                "headers": {"X-Test": "value"},
                "warp": {
                  "privateKey": "private",
                  "publicKey": "public",
                  "address": ["172.16.0.2/32", "2606:4700::2/128"]
                }
              }
            }
            """.trimIndent()
        )

        val draft = convert(json).converted.single().draft
        assertEquals("MASQUE", draft.configType)
        assertEquals("m.example.com", draft.fields["server"])
        assertEquals("443", draft.fields["serverPort"])
        assertEquals("masque", draft.fields["network"])
        assertEquals("tls", draft.fields["security"])
        assertEquals(false, draft.fields["insecure"])
        assertEquals("h3", draft.fields["alpn"])
        assertEquals("masque.example.com", draft.fields["host"])
        assertEquals("/tunnel", draft.fields["path"])
        assertEquals("private", draft.fields["secretKey"])
        assertEquals("public", draft.fields["publicKey"])
        assertEquals("172.16.0.2/32,2606:4700::2/128", draft.fields["localAddress"])
        assertEquals("1.1.1.1,8.8.8.8", draft.fields["remoteDNS"])
        val headers = JSONObject(draft.fields["headers"] as String)
        assertEquals("value", headers.getString("X-Test"))
    }

    @Test
    fun convertsMasqueWithFlatSettingsAndH2Alpn() {
        val json = singleOutbound(
            "masque",
            """
            "settings": {
              "address": "m.example.com",
              "port": 8443,
              "host": ["h1.example.com", "h2.example.com"],
              "path": "/flat",
              "headers": {"X-Flat": "1"},
              "remoteDNS": "9.9.9.9",
              "warp": {"secretKey": "sk", "publicKey": "pk", "address": "10.0.0.2/32"}
            },
            "streamSettings": {
              "security": "tls",
              "tlsSettings": {"alpn": ["h2"]}
            }
            """.trimIndent()
        )

        val draft = convert(json).converted.single().draft
        assertEquals("h1.example.com,h2.example.com", draft.fields["host"])
        assertEquals("/flat", draft.fields["path"])
        assertEquals("h2", draft.fields["alpn"])
        assertEquals("sk", draft.fields["secretKey"])
        assertEquals("pk", draft.fields["publicKey"])
        assertEquals("10.0.0.2/32", draft.fields["localAddress"])
        assertEquals("9.9.9.9", draft.fields["remoteDNS"])
        assertEquals("1", JSONObject(draft.fields["headers"] as String).getString("X-Flat"))
    }

    @Test
    fun rejectsMasqueWithInvalidAlpnOrEndpoint() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "masque",
                  "settings": {"address": "m.example.com", "port": 443},
                  "streamSettings": {"security": "tls", "tlsSettings": {"alpn": ["h4"]}}
                },
                {"protocol": "masque", "settings": {"port": 443}},
                {"protocol": "masque", "settings": {"address": "m.example.com"}}
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertTrue(result.converted.isEmpty())
        assertEquals(3, result.skipped.size)
        assertTrue(result.skipped.any { it.contains("ALPN") })
    }

    @Test
    fun handlesHttpUpgradeAndHttpH2Transports() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "vless",
                  "settings": {"address": "a.example.com", "port": 443, "id": "id"},
                  "streamSettings": {
                    "network": "httpupgrade",
                    "httpupgradeSettings": {
                      "host": ["a1.example.com", "a2.example.com"],
                      "path": "/up",
                      "headers": {"X-Header": "1"}
                    }
                  }
                },
                {
                  "protocol": "vmess",
                  "settings": {"address": "b.example.com", "port": 443, "id": "id"},
                  "streamSettings": {
                    "network": "h2",
                    "httpSettings": {"host": ["b1.example.com", "b2.example.com"], "path": "/h2"}
                  }
                },
                {
                  "protocol": "vmess",
                  "settings": {"address": "c.example.com", "port": 443, "id": "id"},
                  "streamSettings": {
                    "network": "http",
                    "httpSettings": {"host": "c1.example.com", "path": "/http"}
                  }
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(3, result.converted.size)
        val upgrade = result.converted[0].draft
        assertEquals("httpupgrade", upgrade.fields["network"])
        assertEquals("a1.example.com,a2.example.com", upgrade.fields["host"])
        assertEquals("/up", upgrade.fields["path"])
        val h2 = result.converted[1].draft
        assertEquals("h2", h2.fields["network"])
        assertEquals("b1.example.com,b2.example.com", h2.fields["host"])
        assertEquals("/h2", h2.fields["path"])
        val http = result.converted[2].draft
        assertEquals("http", http.fields["network"])
        assertEquals("c1.example.com", http.fields["host"])
        assertEquals("/http", http.fields["path"])
        assertTrue(result.warnings.any { it.contains("HTTPUpgrade headers") })
    }

    @Test
    fun handlesWebSocketHeadersAndMissingWsSettings() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "vless",
                  "settings": {"address": "a.example.com", "port": 443, "id": "id"},
                  "streamSettings": {
                    "network": "ws",
                    "wsSettings": {
                      "path": "/ws",
                      "headers": {
                        "Host": ["h1.example.com", "h2.example.com"],
                        "User-Agent": ["ua"]
                      }
                    }
                  }
                },
                {
                  "protocol": "vmess",
                  "settings": {"address": "b.example.com", "port": 443, "id": "id"},
                  "streamSettings": {"network": "ws"}
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(2, result.converted.size)
        val first = result.converted[0].draft
        assertEquals("ws", first.fields["network"])
        assertEquals("h1.example.com,h2.example.com", first.fields["host"])
        assertEquals("/ws", first.fields["path"])
        val second = result.converted[1].draft
        assertEquals("ws", second.fields["network"])
        assertNull(second.fields["host"])
        assertNull(second.fields["path"])
        assertTrue(result.warnings.any { it.contains("WebSocket header") })
    }

    @Test
    fun handlesTcpHeaderVariantsAndWarnings() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "vmess",
                  "settings": {"address": "a.example.com", "port": 80, "id": "id"},
                  "streamSettings": {
                    "network": "tcp",
                    "tcpSettings": {"header": {"type": "srtp"}}
                  }
                },
                {
                  "protocol": "vmess",
                  "settings": {"address": "b.example.com", "port": 80, "id": "id"},
                  "streamSettings": {
                    "network": "tcp",
                    "tcpSettings": {
                      "header": {
                        "type": "http",
                        "request": {
                          "path": "/path",
                          "headers": {"host": "lower.example.com", "Pragma": "no-cache"}
                        },
                        "response": {"version": {"value": "1.1"}}
                      }
                    }
                  }
                },
                {
                  "protocol": "vmess",
                  "settings": {"address": "c.example.com", "port": 80, "id": "id"},
                  "streamSettings": {"network": "tcp"}
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(3, result.converted.size)
        assertEquals("srtp", result.converted[0].draft.fields["headerType"])
        val http = result.converted[1].draft
        assertEquals("http", http.fields["headerType"])
        assertEquals("/path", http.fields["path"])
        assertEquals("lower.example.com", http.fields["host"])
        assertNull(result.converted[2].draft.fields["headerType"])
        assertEquals(2, result.warnings.size)
        assertTrue(result.warnings.any { it.contains("TCP HTTP header options") })
        assertTrue(result.warnings.any { it.contains("TCP HTTP response header options") })
    }

    @Test
    fun handlesGrpcDefaultModeAndMissingSettings() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "trojan",
                  "settings": {"address": "a.example.com", "port": 443, "password": "pw"},
                  "streamSettings": {
                    "network": "grpc",
                    "grpcSettings": {"serviceName": "svc", "multiMode": false}
                  }
                },
                {
                  "protocol": "trojan",
                  "settings": {"address": "b.example.com", "port": 443, "password": "pw"},
                  "streamSettings": {"network": "grpc"}
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(2, result.converted.size)
        assertEquals("gun", result.converted[0].draft.fields["mode"])
        assertEquals("svc", result.converted[0].draft.fields["serviceName"])
        assertEquals("grpc", result.converted[1].draft.fields["network"])
        assertNull(result.converted[1].draft.fields["mode"])
    }

    @Test
    fun handlesKcpFallbackFromFinalMask() {
        val json = singleOutbound(
            "vmess",
            """
            "settings": {"address": "k.example.com", "port": 443, "id": "id"},
            "streamSettings": {
              "network": "kcp",
              "finalmask": {
                "tcp": [{
                  "type": "mkcp-legacy",
                  "settings": {"value": "mask-seed", "header": "wechat"}
                }]
              }
            }
            """.trimIndent()
        )

        val draft = convert(json).converted.single().draft
        assertEquals("kcp", draft.fields["network"])
        assertEquals("mask-seed", draft.fields["seed"])
        assertEquals("wechat-video", draft.fields["headerType"])
        assertTrue(draft.fields["finalMask"] is String)
    }

    @Test
    fun handlesXdriveTransport() {
        val json = singleOutbound(
            "vless",
            """
            "settings": {"address": "x.example.com", "port": 443, "id": "id"},
            "streamSettings": {
              "network": "xdrive",
              "xdriveSettings": {
                "service": "google-drive",
                "remoteFolder": "/folder",
                "secrets": ["secret1", "secret2"],
                "concurrency": 4
              }
            }
            """.trimIndent()
        )

        val draft = convert(json).converted.single().draft
        assertEquals("xdrive", draft.fields["network"])
        assertEquals("google-drive", draft.fields["xdriveService"])
        assertEquals("secret1,secret2", draft.fields["xdriveSecrets"])
        assertEquals("/folder", draft.fields["path"])
        val extra = JSONObject(draft.fields["xdriveExtra"] as String)
        assertEquals(4, extra.getInt("concurrency"))
        assertEquals("google-drive", extra.getString("service"))
    }

    @Test
    fun handlesXhttpHostArrayAndStringExtra() {
        val json = singleOutbound(
            "vless",
            """
            "settings": {"address": "x.example.com", "port": 443, "id": "id"},
            "streamSettings": {
              "network": "xhttp",
              "xhttpSettings": {
                "host": ["h1.example.com", "h2.example.com"],
                "path": "/xhttp",
                "mode": "packet-up",
                "extra": "{\"scMaxEachPostBytes\":1000000}"
              }
            }
            """.trimIndent()
        )

        val draft = convert(json).converted.single().draft
        assertEquals("xhttp", draft.fields["network"])
        assertEquals("h1.example.com,h2.example.com", draft.fields["host"])
        assertEquals("/xhttp", draft.fields["path"])
        assertEquals("packet-up", draft.fields["xhttpMode"])
        assertEquals("{\"scMaxEachPostBytes\":1000000}", draft.fields["xhttpExtra"])
    }

    @Test
    fun handlesTlsFieldsAndCertificatesWarning() {
        val json = singleOutbound(
            "vless",
            """
            "settings": {"address": "tls.example.com", "port": 443, "id": "id"},
            "streamSettings": {
              "network": "tcp",
              "security": "tls",
              "tlsSettings": {
                "serverName": "sni.example.com",
                "alpn": ["h2", "http/1.1"],
                "fingerprint": "firefox",
                "allowInsecure": "true",
                "echConfigList": ["ech1", "ech2"],
                "verifyPeerCertByName": ["verify.example.com"],
                "pinnedPeerCertSha256": "pinned",
                "mldsa65Verify": "mldsa",
                "certificates": [{"usage": "verify"}]
              }
            }
            """.trimIndent()
        )

        val result = convert(json)
        val draft = result.converted.single().draft
        assertEquals("tls", draft.fields["security"])
        assertEquals("sni.example.com", draft.fields["sni"])
        assertEquals("h2,http/1.1", draft.fields["alpn"])
        assertEquals("firefox", draft.fields["fingerPrint"])
        assertEquals(true, draft.fields["insecure"])
        assertEquals("ech1,ech2", draft.fields["echConfigList"])
        assertEquals("verify.example.com", draft.fields["verifyPeerCertByName"])
        assertEquals("pinned", draft.fields["pinnedCA256"])
        assertEquals("mldsa", draft.fields["mldsa65Verify"])
        assertEquals(1, result.warnings.size)
        assertTrue(result.warnings.single().contains("TLS certificates"))
    }

    @Test
    fun handlesRealityFallbackAndIgnoresUnknownSecurity() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "vless",
                  "settings": {"address": "r.example.com", "port": 443, "id": "id"},
                  "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "tlsSettings": {
                      "serverName": "reality.example.com",
                      "fingerprint": "chrome",
                      "publicKey": "pub",
                      "shortId": "sid",
                      "spiderX": "/spx",
                      "mldsa65Verify": "pq"
                    }
                  }
                },
                {
                  "protocol": "vless",
                  "settings": {"address": "n.example.com", "port": 443, "id": "id"},
                  "streamSettings": {"network": "tcp", "security": "none"}
                },
                {
                  "protocol": "vless",
                  "settings": {"address": "u.example.com", "port": 443, "id": "id"},
                  "streamSettings": {"network": "tcp", "security": "xtls", "tlsSettings": {"serverName": "ignored"}}
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(3, result.converted.size)
        val reality = result.converted[0].draft
        assertEquals("reality", reality.fields["security"])
        assertEquals("reality.example.com", reality.fields["sni"])
        assertEquals("pub", reality.fields["publicKey"])
        assertEquals("sid", reality.fields["shortId"])
        assertEquals("/spx", reality.fields["spiderX"])
        assertEquals("pq", reality.fields["mldsa65Verify"])
        assertNull(result.converted[1].draft.fields["security"])
        assertNull(result.converted[2].draft.fields["security"])
        assertNull(result.converted[2].draft.fields["sni"])
    }

    @Test
    fun handlesMuxVariantsAndAliases() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "vless",
                  "settings": {
                    "address": "a.example.com", "port": 443, "id": "id",
                    "mux": {"enabled": "false", "maxInnerConns": 8}
                  }
                },
                {
                  "protocol": "vless",
                  "settings": {
                    "address": "b.example.com", "port": 443, "id": "id",
                    "multiplex": {"maxConcurrency": 4}
                  }
                },
                {
                  "protocol": "vless",
                  "settings": {
                    "address": "c.example.com", "port": 443, "id": "id",
                    "multiplex": {
                      "enabled": true,
                      "maxInnerConns": 16,
                      "maxConcurrency": 99,
                      "xudpMaxInnerConns": 8,
                      "xudpProxyUDP443": "reject",
                      "maxReuseTimes": 10,
                      "xudpMaxReuseTimes": 20
                    }
                  }
                },
                {
                  "protocol": "vless",
                  "settings": {
                    "address": "d.example.com", "port": 443, "id": "id",
                    "multiplex": {"enabled": 0, "maxInnerConns": 1}
                  }
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(4, result.converted.size)
        val disabled = result.converted[0].draft
        assertEquals(false, disabled.fields["muxEnabled"])
        assertNull(disabled.fields["muxMaxInnerConns"])
        val alias = result.converted[1].draft
        assertEquals(true, alias.fields["muxEnabled"])
        assertEquals(4, alias.fields["muxMaxInnerConns"])
        val full = result.converted[2].draft
        assertEquals(true, full.fields["muxEnabled"])
        assertEquals(16, full.fields["muxMaxInnerConns"])
        assertEquals(8, full.fields["muxXudpMaxInnerConns"])
        assertEquals("reject", full.fields["muxXudpProxyUDP443"])
        assertEquals(10, full.fields["muxMaxReuseTimes"])
        assertEquals(20, full.fields["muxXudpMaxReuseTimes"])
        assertEquals(false, result.converted[3].draft.fields["muxEnabled"])
    }

    @Test
    fun storesCamelCaseFinalMaskAndIgnoresEmptyMask() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "vless",
                  "settings": {"address": "a.example.com", "port": 443, "id": "id"},
                  "streamSettings": {
                    "network": "tcp",
                    "finalMask": {"tcp": [{"type": "fragment"}]}
                  }
                },
                {
                  "protocol": "vless",
                  "settings": {"address": "b.example.com", "port": 443, "id": "id"},
                  "streamSettings": {"network": "tcp", "finalmask": {}}
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertTrue((result.converted[0].draft.fields["finalMask"] as String).contains("fragment"))
        assertNull(result.converted[1].draft.fields["finalMask"])
    }

    @Test
    fun skipsServiceOutboundsAndReportsUnsupportedOnes() {
        val json = """
            {
              "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
                {"tag": "dns-out", "protocol": "dns"},
                {"tag": "loop", "protocol": "loopback"},
                {"tag": "direct", "protocol": ""},
                {"tag": "blocked"},
                {"tag": "dns-module"},
                {},
                {"tag": "tuic", "protocol": "tuic", "settings": {"address": "a", "port": 1}}
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertTrue(result.converted.isEmpty())
        assertEquals(2, result.skipped.size)
        assertTrue(result.skipped.any { it.contains("unsupported protocol tuic") })
        assertTrue(result.skipped.any { it.contains("<empty>") })
    }

    @Test
    fun handlesInvalidJsonEmptyAndMalformedOutbounds() {
        assertEquals(listOf("invalid JSON"), convert("{not json").skipped)
        assertEquals(listOf("no outbounds"), convert("{}").skipped)
        assertEquals(listOf("no outbounds"), convert("""{"outbounds": []}""").skipped)
        assertEquals(listOf("no outbounds"), convert("""{"outbounds": ["x", 1, null]}""").skipped)
        assertEquals(listOf("invalid JSON"), convert("[]").skipped)
    }

    @Test
    fun validatesMissingAddressesPortsAndPortRanges() {
        val json = """
            {
              "outbounds": [
                {"protocol": "socks", "settings": {"port": 1080}},
                {"protocol": "http", "settings": {"address": "   ", "port": 8080}},
                {"protocol": "socks", "settings": {"address": "a.example.com"}},
                {"protocol": "http", "settings": {"address": "b.example.com", "port": "abc"}},
                {"protocol": "socks", "settings": {"address": "c.example.com", "port": 0}},
                {"protocol": "http", "settings": {"address": "d.example.com", "port": 65536}},
                {"protocol": "socks", "settings": {"address": "e.example.com", "port": -1}},
                {"protocol": "socks", "settings": {"address": "ok.example.com", "port": "443"}}
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(1, result.converted.size)
        assertEquals(7, result.skipped.size)
        assertEquals("ok.example.com", result.converted.single().draft.fields["server"])
        assertEquals("443", result.converted.single().draft.fields["serverPort"])
    }

    @Test
    fun formatterRunsOnlyForMultipleCandidatesAndReceivesTrimmedBase() {
        var calls = mutableListOf<Triple<String, String?, Int>>()
        val formatter: (String, String?, Int) -> String = { base, tag, ordinal ->
            calls += Triple(base, tag, ordinal)
            "$base<$tag#$ordinal>"
        }

        val single = singleOutbound(
            "socks",
            """"settings": {"address": "a.example.com", "port": 1080}"""
        )
        val singleResult = XrayConfigConverter.convert(single, "  Trimmed  ", formatter)
        assertEquals("Trimmed", singleResult.converted.single().remarks)
        assertTrue(calls.isEmpty())

        val multiple = """
            {
              "outbounds": [
                {"protocol": "freedom"},
                {"tag": "first", "protocol": "socks", "settings": {"address": "a.example.com", "port": 1080}},
                {"protocol": "http", "settings": {"address": "b.example.com", "port": 8080}},
                {"tag": "unsupported", "protocol": "tuic"}
              ]
            }
        """.trimIndent()
        val multipleResult = XrayConfigConverter.convert(multiple, " Base ", formatter)
        assertEquals(2, multipleResult.converted.size)
        assertEquals(1, multipleResult.skipped.size)
        assertEquals("Base<first#0>", multipleResult.converted[0].remarks)
        assertEquals("Base<null#1>", multipleResult.converted[1].remarks)
        assertEquals(listOf(Triple("Base", "first", 0), Triple("Base", null, 1)), calls)
    }

    @Test
    fun handlesMixedOutboundsArrayAndIgnoresRootProtocolWhenArrayExists() {
        val json = """
            {
              "protocol": "http",
              "settings": {"address": "root.example.com", "port": 8080},
              "outbounds": [
                "junk",
                {"protocol": "socks", "settings": {"address": "array.example.com", "port": 1080}},
                42,
                null
              ]
            }
        """.trimIndent()

        val result = convert(json, "Root")
        assertEquals(1, result.converted.size)
        assertEquals("SOCKS", result.converted.single().draft.configType)
        assertEquals("array.example.com", result.converted.single().draft.fields["server"])
    }

    @Test
    fun toleratesMalformedNestedObjects() {
        val json = """
            {
              "outbounds": [
                {
                  "protocol": "vless",
                  "settings": {"address": "a.example.com", "port": 443, "id": "id", "mux": ["bad"]},
                  "streamSettings": {"network": "tcp", "tlsSettings": "bad"}
                },
                {
                  "protocol": "vless",
                  "settings": {"address": "b.example.com", "port": 443, "id": "id"},
                  "streamSettings": ["bad"]
                }
              ]
            }
        """.trimIndent()

        val result = convert(json)
        assertEquals(2, result.converted.size)
        assertEquals(false, result.converted[0].draft.fields["muxEnabled"])
        assertNull(result.converted[1].draft.fields["network"])
        assertFalse(result.converted[1].draft.fields.containsKey("security"))
        assertTrue(result.warnings.isEmpty())
    }
}
