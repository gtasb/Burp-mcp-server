package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.PAUSED
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.core.Range
import burp.api.montoya.http.HttpMode
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.intruder.HttpRequestTemplate
import burp.api.montoya.intruder.HttpRequestTemplateGenerationOptions
import burp.api.montoya.scanner.AuditConfiguration
import burp.api.montoya.scanner.BuiltInAuditConfiguration
import burp.api.montoya.scanner.ReportFormat
import burp.api.montoya.scanner.audit.Audit
import burp.api.montoya.utilities.CompressionType
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.schema.toSerializableForm
import net.portswigger.mcp.schema.toSiteMapEntry
import net.portswigger.mcp.security.HistoryAccessSecurity
import net.portswigger.mcp.security.HistoryAccessType
import net.portswigger.mcp.security.HttpRequestSecurity
import java.awt.KeyboardFocusManager
import java.security.MessageDigest
import java.util.Base64
import java.util.regex.Pattern
import javax.swing.JTextArea

private suspend fun checkHistoryPermissionOrDeny(
    accessType: HistoryAccessType, config: McpConfig, api: MontoyaApi, logMessage: String
): Boolean {
    val allowed = HistoryAccessSecurity.checkHistoryAccessPermission(accessType, config)
    if (!allowed) {
        api.logging().logToOutput("MCP $logMessage access denied")
        return false
    }
    api.logging().logToOutput("MCP $logMessage access granted")
    return true
}

private fun truncateIfNeeded(serialized: String): String {
    return if (serialized.length > 5000) {
        serialized.substring(0, 5000) + "... (truncated)"
    } else {
        serialized
    }
}

/**
 * Normalizes HTTP request line endings and updates Content-Length header.
 * When MCP clients send requests with LF-only line endings, body length changes after CRLF conversion.
 */
private fun normalizeHttpRequest(content: String): String {
    val normalized = content.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    val separatorIndex = normalized.indexOf("\r\n\r\n")
    if (separatorIndex < 0) return normalized
    val headerSection = normalized.substring(0, separatorIndex)
    val body = normalized.substring(separatorIndex + 4)
    if (body.isEmpty()) return normalized
    val bodyBytes = body.toByteArray(Charsets.UTF_8)
    val bodyLength = bodyBytes.size
    val lines = headerSection.split("\r\n").toMutableList()
    val contentLengthIndex = lines.indexOfFirst { it.startsWith("Content-Length:", ignoreCase = true) }
    if (contentLengthIndex >= 0) {
        lines[contentLengthIndex] = "Content-Length: $bodyLength"
    }
    return lines.joinToString("\r\n") + "\r\n\r\n" + body
}

private fun diffLines(a: String, b: String): String {
    val left = a.replace("\r", "").split("\n")
    val right = b.replace("\r", "").split("\n")
    val max = maxOf(left.size, right.size)
    return buildString {
        appendLine("--- request_a")
        appendLine("+++ request_b")
        for (i in 0 until max) {
            val l = left.getOrNull(i)
            val r = right.getOrNull(i)
            if (l == r) {
                if (l != null) appendLine(" $l")
            } else {
                if (l != null) appendLine("-$l")
                if (r != null) appendLine("+$r")
            }
        }
    }.trim()
}

private fun countOccurrences(haystack: String, needle: String): Int {
    if (needle.isEmpty()) return 0
    var count = 0
    var idx = 0
    while (true) {
        val found = haystack.indexOf(needle, idx)
        if (found == -1) return count
        count++
        idx = found + needle.length
    }
}

private fun parseHighlightColor(raw: String?): HighlightColor? {
    val name = raw?.trim().orEmpty()
    if (name.isBlank()) return null
    return try {
        HighlightColor.valueOf(name.uppercase())
    } catch (_: Exception) {
        null
    }
}

private fun decodeJwt(token: String): String {
    val parts = token.split(".")
    if (parts.size < 2) return "Invalid JWT: expected header.payload.signature"
    val decoder = Base64.getUrlDecoder()
    val header = runCatching { String(decoder.decode(parts[0]), Charsets.UTF_8) }.getOrNull() ?: "<invalid header>"
    val payload = runCatching { String(decoder.decode(parts[1]), Charsets.UTF_8) }.getOrNull() ?: "<invalid payload>"
    val signature = if (parts.size > 2) parts[2] else ""
    return buildString {
        appendLine("header=$header")
        appendLine("payload=$payload")
        appendLine("signature=$signature")
    }.trim()
}

private fun normalizeHashAlgorithm(raw: String): String {
    val algo = raw.trim().uppercase()
    return when (algo) {
        "SHA1" -> "SHA-1"
        "SHA256" -> "SHA-256"
        "SHA512" -> "SHA-512"
        else -> algo
    }
}

private fun applyReplacements(content: String, replacements: Map<String, String>): String {
    if (replacements.isEmpty()) return content
    var output = content
    replacements.forEach { (key, value) ->
        output = output.replace(key, value)
    }
    return output
}

private fun resolveAuditConfig(mode: String): BuiltInAuditConfiguration {
    return when (mode.trim().lowercase()) {
        "active", "active_checks", "legacy_active" -> BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS
        "passive", "passive_checks", "legacy_passive" -> BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS
        else -> BuiltInAuditConfiguration.valueOf(mode.trim().uppercase())
    }
}

private fun resolveReportPath(raw: String): java.nio.file.Path {
    val trimmed = raw.trim()
    if (trimmed.isBlank()) throw IllegalArgumentException("Report path is empty")
    val rawPath = java.nio.file.Path.of(trimmed)
    val home = java.nio.file.Path.of(System.getProperty("user.home")).normalize()
    val resolved = if (rawPath.isAbsolute) rawPath.normalize() else home.resolve(rawPath).normalize()
    if (!resolved.startsWith(home)) throw IllegalArgumentException("Report path must be under $home")
    return resolved
}

fun Server.registerTools(api: MontoyaApi, config: McpConfig) {

    mcpTool("status", "Returns basic extension and Burp version status.") {
        val version = api.burpSuite().version()
        buildString {
            appendLine("extension=burp-mcp-server")
            appendLine("burp_version=${version.name()}")
            appendLine("burp_edition=${version.edition().name}")
        }.trim()
    }

    mcpTool<SendHttp1Request>("Issues an HTTP/1.1 request and returns the response.") {
        val allowed = runBlocking {
            HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, content, api)
        }
        if (!allowed) {
            api.logging().logToOutput("MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/1.1 request: $targetHostname:$targetPort")

        val fixedContent = normalizeHttpRequest(content)

        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        val response = api.http().sendRequest(request)

        response?.toString() ?: "<no response>"
    }

    mcpTool<SendHttp2Request>("Issues an HTTP/2 request and returns the response. Do NOT pass headers to the body parameter.") {
        val http2RequestDisplay = buildString {
            pseudoHeaders.forEach { (key, value) ->
                val headerName = if (key.startsWith(":")) key else ":$key"
                appendLine("$headerName: $value")
            }
            headers.forEach { (key, value) ->
                appendLine("$key: $value")
            }
            if (requestBody.isNotBlank()) {
                appendLine()
                append(requestBody)
            }
        }

        val allowed = runBlocking {
            HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, http2RequestDisplay, api)
        }
        if (!allowed) {
            api.logging().logToOutput("MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/2 request: $targetHostname:$targetPort")

        val orderedPseudoHeaderNames = listOf(":scheme", ":method", ":path", ":authority")

        val fixedPseudoHeaders = LinkedHashMap<String, String>().apply {
            orderedPseudoHeaderNames.forEach { name ->
                val value = pseudoHeaders[name.removePrefix(":")] ?: pseudoHeaders[name]
                if (value != null) {
                    put(name, value)
                }
            }

            pseudoHeaders.forEach { (key, value) ->
                val properKey = if (key.startsWith(":")) key else ":$key"
                if (!containsKey(properKey)) {
                    put(properKey, value)
                }
            }
        }

        val headerList = (fixedPseudoHeaders + headers).map { HttpHeader.httpHeader(it.key.lowercase(), it.value) }

        val request = HttpRequest.http2Request(toMontoyaService(), headerList, requestBody)
        val response = api.http().sendRequest(request, HttpMode.HTTP_2)

        response?.toString() ?: "<no response>"
    }

    mcpTool<CreateRepeaterTab>("Creates a new Repeater tab with the specified HTTP request and optional tab name. Make sure to use carriage returns appropriately.") {
        val request = HttpRequest.httpRequest(toMontoyaService(), content)
        api.repeater().sendToRepeater(request, tabName)
    }

    mcpToolWithInput<RepeaterTabWithPayload>(
        "repeater_tab_with_payload",
        "Creates a Repeater tab after applying placeholder replacements to the request."
    ) {
        val rendered = applyReplacements(content, replacements)
        val request = HttpRequest.httpRequest(toMontoyaService(), rendered)
        api.repeater().sendToRepeater(request, tabName)
        "Repeater tab created"
    }

    mcpTool<SendToIntruder>("Sends an HTTP request to Intruder with the specified HTTP request and optional tab name. Make sure to use carriage returns appropriately.") {
        val request = HttpRequest.httpRequest(toMontoyaService(), content)
        api.intruder().sendToIntruder(request, tabName)
    }

    mcpToolWithInput<IntruderPrepare>(
        "intruder_prepare",
        "Creates an Intruder tab with explicit insertion points."
    ) {
        val fixed = content.replace("\r", "").replace("\n", "\r\n")
        val byteArray = burp.api.montoya.core.ByteArray.byteArray(fixed)
        val template = if (insertionPoints.isNotEmpty()) {
            val ranges = insertionPoints.map { Range.range(it.start, it.end) }
            HttpRequestTemplate.httpRequestTemplate(byteArray, ranges)
        } else {
            val option = HttpRequestTemplateGenerationOptions.valueOf(mode.trim().uppercase())
            HttpRequestTemplate.httpRequestTemplate(byteArray, option)
        }
        api.intruder().sendToIntruder(toMontoyaService(), template, tabName)
        "Intruder tab created"
    }

    mcpToolWithInput<InsertionPoints>(
        "insertion_points",
        "Lists insertion point offsets for a request."
    ) {
        val request = HttpRequest.httpRequest(content)
        val option = HttpRequestTemplateGenerationOptions.valueOf(mode.trim().uppercase())
        val template = HttpRequestTemplate.httpRequestTemplate(request, option)
        template.insertionPointOffsets().joinToString(separator = "\n") { range ->
            "start=${range.startIndexInclusive()} end=${range.endIndexExclusive()}"
        }
    }

    mcpToolWithInput<ExtractParams>(
        "params_extract",
        "Extracts parameters from a request."
    ) {
        val request = HttpRequest.httpRequest(content)
        request.parameters().joinToString(separator = "\n") { param ->
            "type=${param.type()} name=${param.name()} value=${param.value()}"
        }
    }

    mcpToolWithInput<DiffRequests>(
        "diff_requests",
        "Produces a line diff between two requests."
    ) {
        diffLines(requestA, requestB)
    }

    mcpToolWithInput<RequestParse>(
        "request_parse",
        "Parses a raw HTTP request into method, path, headers, parameters, and body."
    ) {
        val request = HttpRequest.httpRequest(content)
        val parsed = ParsedRequest(
            method = request.method(),
            path = request.path(),
            url = request.url(),
            headers = request.headers().associate { it.name() to it.value() },
            parameters = request.parameters().map { param ->
                ParsedParam(type = param.type().name, name = param.name(), value = param.value())
            },
            body = if (includeBody) request.bodyToString() else null,
            bodyLength = request.body().length()
        )
        Json.encodeToString(parsed)
    }

    mcpToolWithInput<ResponseParse>(
        "response_parse",
        "Parses a raw HTTP response into status, headers, and body."
    ) {
        val response = burp.api.montoya.http.message.responses.HttpResponse.httpResponse(content)
        val parsed = ParsedResponse(
            statusCode = response.statusCode().toInt(),
            headers = response.headers().associate { it.name() to it.value() },
            body = if (includeBody) response.bodyToString() else null,
            bodyLength = response.body().length()
        )
        Json.encodeToString(parsed)
    }

    mcpToolWithInput<FindReflected>(
        "find_reflected",
        "Finds reflected parameter values in a response."
    ) {
        val request = HttpRequest.httpRequest(request)
        val responseText = response
        val hits = request.parameters().mapNotNull { param ->
            val value = param.value()
            if (value.isBlank()) return@mapNotNull null
            val cnt = countOccurrences(responseText, value)
            if (cnt > 0) "name=${param.name()} type=${param.type()} count=$cnt" else null
        }
        if (hits.isEmpty()) "No reflections found" else hits.joinToString(separator = "\n")
    }

    mcpToolWithInput<ComparerSend>(
        "comparer_send",
        "Sends one or more items to Burp Comparer."
    ) {
        val byteArrays = items.map { burp.api.montoya.core.ByteArray.byteArray(it) }
        api.comparer().sendToComparer(*byteArrays.toTypedArray())
        "Sent ${items.size} item(s) to Comparer"
    }

    mcpTool<UrlEncode>("URL encodes the input string") {
        api.utilities().urlUtils().encode(content)
    }

    mcpTool<UrlDecode>("URL decodes the input string") {
        api.utilities().urlUtils().decode(content)
    }

    mcpTool<Base64Encode>("Base64 encodes the input string") {
        api.utilities().base64Utils().encodeToString(content)
    }

    mcpTool<Base64Decode>("Base64 decodes the input string") {
        api.utilities().base64Utils().decode(content).toString()
    }

    mcpTool<GenerateRandomString>("Generates a random string of specified length and character set") {
        api.utilities().randomUtils().randomString(length, characterSet)
    }

    mcpToolWithInput<HashCompute>(
        "hash_compute",
        "Computes a hash for input text (MD5/SHA1/SHA256/SHA512)."
    ) {
        val algo = normalizeHashAlgorithm(algorithm)
        val digest = MessageDigest.getInstance(algo)
        val bytes = digest.digest(content.toByteArray(Charsets.UTF_8))
        bytes.joinToString("") { "%02x".format(it) }
    }

    mcpToolWithInput<JwtDecode>(
        "jwt_decode",
        "Decodes JWT header/payload without verifying the signature."
    ) {
        decodeJwt(token)
    }

    mcpToolWithInput<DecodeAs>(
        "decode_as",
        "Decodes base64 content using compression codecs (gzip/deflate/brotli)."
    ) {
        val decoded = api.utilities().base64Utils().decode(base64)
        val codec = encoding.trim().uppercase()
        if (codec == "IDENTITY" || codec == "RAW") {
            decoded.toString()
        } else {
            val type = CompressionType.valueOf(codec)
            api.utilities().compressionUtils().decompress(decoded, type).toString()
        }
    }

    mcpToolWithInput<CookieJarGet>(
        "cookie_jar_get",
        "Returns cookies from Burp's cookie jar."
    ) {
        val cookies = api.http().cookieJar().cookies()
        val domainFilter = domain?.trim().orEmpty().removePrefix(".").lowercase().ifBlank { null }
        val results = cookies.asSequence()
            .filter { cookie ->
                if (domainFilter == null) return@filter true
                val cookieDomain = cookie.domain().removePrefix(".").lowercase()
                if (includeSubdomains) {
                    cookieDomain == domainFilter || cookieDomain.endsWith(".$domainFilter")
                } else {
                    cookieDomain == domainFilter
                }
            }
            .filter { cookie ->
                if (!scopeOnly) return@filter true
                val cookieDomain = cookie.domain().removePrefix(".")
                val httpUrl = "http://$cookieDomain/"
                val httpsUrl = "https://$cookieDomain/"
                api.scope().isInScope(httpUrl) || api.scope().isInScope(httpsUrl)
            }
            .map { cookie ->
                CookieEntry(
                    name = cookie.name(),
                    value = if (includeValues) cookie.value() else "[REDACTED]",
                    domain = cookie.domain(),
                    path = cookie.path(),
                    expiresAt = cookie.expiration().map { it.toString() }.orElse(null)
                )
            }
            .toList()
        Json.encodeToString(results)
    }

    mcpToolWithInput<CollaboratorGenerate>(
        "collaborator_generate",
        "Generates a Burp Collaborator payload."
    ) {
        val client = api.collaborator().createClient()
        val opts = options.mapNotNull { opt ->
            runCatching { burp.api.montoya.collaborator.PayloadOption.valueOf(opt.trim().uppercase()) }.getOrNull()
        }.toTypedArray()
        val payload = if (customData.isNullOrBlank()) {
            client.generatePayload(*opts)
        } else {
            client.generatePayload(customData.trim(), *opts)
        }
        val secretKey = client.getSecretKey().toString()
        CollaboratorRegistry.put(secretKey, client)
        buildString {
            appendLine("payload=${payload.toString()}")
            appendLine("interaction_id=${payload.id().toString()}")
            appendLine("secret_key=$secretKey")
        }.trim()
    }

    mcpToolWithInput<CollaboratorPoll>(
        "collaborator_poll",
        "Fetches interactions for a Collaborator secret key."
    ) {
        val key = secretKey.trim()
        val client = CollaboratorRegistry.get(key)
            ?: api.collaborator().restoreClient(burp.api.montoya.collaborator.SecretKey.secretKey(key))
        val interactions = client.getAllInteractions()
        if (interactions.isEmpty()) return@mcpToolWithInput "No interactions"
        interactions.joinToString(separator = "\n\n") { interaction ->
            buildString {
                appendLine("id=${interaction.id()}")
                appendLine("type=${interaction.type()}")
                appendLine("time=${interaction.timeStamp()}")
                appendLine("client_ip=${interaction.clientIp().hostAddress}")
                appendLine("client_port=${interaction.clientPort()}")
                interaction.customData().ifPresent { appendLine("custom_data=$it") }
                interaction.dnsDetails().ifPresent { dns ->
                    appendLine("dns_type=${dns.queryType()}")
                    appendLine("dns_query=${dns.query().toString()}")
                }
                if (includeHttp) {
                    interaction.httpDetails().ifPresent { http ->
                        val rr = http.requestResponse()
                        appendLine("http_request=${rr.request()?.toString().orEmpty()}")
                        appendLine("http_response=${rr.response()?.toString().orEmpty()}")
                    }
                }
                interaction.smtpDetails().ifPresent { smtp ->
                    appendLine("smtp=${smtp.toString()}")
                }
            }.trim()
        }
    }

    mcpTool(
        "output_project_options",
        "Outputs current project-level configuration in JSON format. You can use this to determine the schema for available config options."
    ) {
        api.burpSuite().exportProjectOptionsAsJson()
    }

    mcpTool(
        "output_user_options",
        "Outputs current user-level configuration in JSON format. You can use this to determine the schema for available config options."
    ) {
        api.burpSuite().exportUserOptionsAsJson()
    }

    val toolingDisabledMessage =
        "User has disabled configuration editing. They can enable it in the MCP tab in Burp by selecting 'Enable tools that can edit your config'"

    mcpTool<SetProjectOptions>("Sets project-level configuration in JSON format. This will be merged with existing configuration. Make sure to export before doing this, so you know what the schema is. Make sure the JSON has a top level 'user_options' object!") {
        if (config.configEditingTooling) {
            api.logging().logToOutput("Setting project-level configuration: $json")
            api.burpSuite().importProjectOptionsFromJson(json)

            "Project configuration has been applied"
        } else {
            toolingDisabledMessage
        }
    }


    mcpTool<SetUserOptions>("Sets user-level configuration in JSON format. This will be merged with existing configuration. Make sure to export before doing this, so you know what the schema is. Make sure the JSON has a top level 'project_options' object!") {
        if (config.configEditingTooling) {
            api.logging().logToOutput("Setting user-level configuration: $json")
            api.burpSuite().importUserOptionsFromJson(json)

            "User configuration has been applied"
        } else {
            toolingDisabledMessage
        }
    }

    if (api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL) {
        mcpPaginatedTool<GetScannerIssues>("Displays information about issues identified by the scanner") {
            api.siteMap().issues().asSequence().map { Json.encodeToString(it.toSerializableForm()) }
        }

        mcpToolWithInput<StartAudit>(
            "scan_audit_start",
            "Starts a Burp Scanner audit using a built-in configuration"
        ) {
            val cfg = AuditConfiguration.auditConfiguration(
                BuiltInAuditConfiguration.valueOf(builtInConfiguration)
            )
            val audit = api.scanner().startAudit(cfg)
            val id = ScannerTaskRegistry.put(audit)
            "Started audit: id=$id status=${audit.statusMessage()}"
        }

        mcpToolWithInput<StartAuditMode>(
            "scan_audit_start_mode",
            "Starts a Burp Scanner audit in active or passive mode"
        ) {
            val cfg = AuditConfiguration.auditConfiguration(resolveAuditConfig(mode))
            val audit = api.scanner().startAudit(cfg)
            val service = toMontoyaServiceOrNull()
            if (requests.isNotEmpty() && service == null) {
                return@mcpToolWithInput "Error: targetHostname/targetPort required when providing requests"
            }
            for (raw in requests) {
                val fixed = raw.replace("\r", "").replace("\n", "\r\n")
                val req = HttpRequest.httpRequest(service ?: toMontoyaService(), fixed)
                audit.addRequest(req)
            }
            val id = ScannerTaskRegistry.put(audit)
            if (requests.isEmpty()) {
                "Started audit: id=$id status=${audit.statusMessage()}"
            } else {
                "Started audit with requests: id=$id status=${audit.statusMessage()}"
            }
        }

        mcpToolWithInput<StartAuditWithRequests>(
            "scan_audit_start_requests",
            "Starts an audit and adds provided HTTP requests to it"
        ) {
            val cfg = AuditConfiguration.auditConfiguration(
                BuiltInAuditConfiguration.valueOf(builtInConfiguration)
            )
            val audit = api.scanner().startAudit(cfg)
            val service = toMontoyaService()
            for (raw in requests) {
                val fixed = raw.replace("\r", "").replace("\n", "\r\n")
                val req = HttpRequest.httpRequest(service, fixed)
                audit.addRequest(req)
            }
            val id = ScannerTaskRegistry.put(audit)
            "Started audit with requests: id=$id status=${audit.statusMessage()}"
        }

        mcpToolWithInput<StartCrawl>(
            "scan_crawl_start",
            "Starts a Burp Scanner crawl with seed URLs"
        ) {
            val crawl = api.scanner().startCrawl(
                burp.api.montoya.scanner.CrawlConfiguration.crawlConfiguration(*seedUrls.toTypedArray())
            )
            val id = ScannerTaskRegistry.put(crawl)
            "Started crawl: id=$id status=${crawl.statusMessage()}"
        }

        mcpToolWithInput<GetScanTaskStatus>(
            "scan_task_status",
            "Gets status for a crawl/audit task started via MCP"
        ) {
            val task = ScannerTaskRegistry.get(taskId) ?: return@mcpToolWithInput "Task not found: $taskId"
            val base = "status=${task.statusMessage()} requests=${task.requestCount()} errors=${task.errorCount()}"
            val audit = task as? Audit
            if (audit != null) {
                "$base issues=${audit.issues().size}"
            } else {
                base
            }
        }

        mcpToolWithInput<DeleteScanTask>(
            "scan_task_delete",
            "Deletes a crawl/audit task started via MCP"
        ) {
            val task = ScannerTaskRegistry.remove(taskId) ?: return@mcpToolWithInput "Task not found: $taskId"
            task.delete()
            "Deleted task: $taskId"
        }

        mcpToolWithInput<GenerateScannerReport>(
            "scan_report",
            "Generates a scanner report for a task or all issues to a path"
        ) {
            val formatEnum = ReportFormat.valueOf(format)
            val pathObj = try {
                resolveReportPath(path)
            } catch (e: IllegalArgumentException) {
                return@mcpToolWithInput "Error: ${e.message}"
            }
            val issues = when {
                taskId != null -> {
                    val task = ScannerTaskRegistry.get(taskId)
                    val audit = task as? Audit ?: return@mcpToolWithInput "Task not found or not an audit: $taskId"
                    audit.issues()
                }
                allIssues -> api.siteMap().issues()
                else -> return@mcpToolWithInput "Provide taskId or set allIssues=true"
            }
            api.scanner().generateReport(issues, formatEnum, pathObj)
            "Report generated: $path"
        }
    }

    mcpPaginatedTool<GetProxyHttpHistory>("Displays items within the proxy HTTP history") {
        val allowed = runBlocking {
            checkHistoryPermissionOrDeny(HistoryAccessType.HTTP_HISTORY, config, api, "HTTP history")
        }
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Burp Suite")
        }

        api.proxy().history().asSequence().map { truncateIfNeeded(Json.encodeToString(it.toSerializableForm())) }
    }

    mcpPaginatedTool<GetProxyHttpHistoryRegex>("Displays items matching a specified regex within the proxy HTTP history") {
        val allowed = runBlocking {
            checkHistoryPermissionOrDeny(HistoryAccessType.HTTP_HISTORY, config, api, "HTTP history")
        }
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Burp Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        api.proxy().history { it.contains(compiledRegex) }.asSequence()
            .map { truncateIfNeeded(Json.encodeToString(it.toSerializableForm())) }
    }

    mcpPaginatedTool<GetProxyWebsocketHistory>("Displays items within the proxy WebSocket history") {
        val allowed = runBlocking {
            checkHistoryPermissionOrDeny(HistoryAccessType.WEBSOCKET_HISTORY, config, api, "WebSocket history")
        }
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("WebSocket history access denied by Burp Suite")
        }

        api.proxy().webSocketHistory().asSequence()
            .map { truncateIfNeeded(Json.encodeToString(it.toSerializableForm())) }
    }

    mcpPaginatedTool<GetProxyWebsocketHistoryRegex>("Displays items matching a specified regex within the proxy WebSocket history") {
        val allowed = runBlocking {
            checkHistoryPermissionOrDeny(HistoryAccessType.WEBSOCKET_HISTORY, config, api, "WebSocket history")
        }
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("WebSocket history access denied by Burp Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        api.proxy().webSocketHistory { it.contains(compiledRegex) }.asSequence()
            .map { truncateIfNeeded(Json.encodeToString(it.toSerializableForm())) }
    }

    mcpToolWithInput<ProxyHistoryAnnotate>(
        "proxy_history_annotate",
        "Adds notes and optional highlight color to proxy history items matching a regex."
    ) {
        val allowed = runBlocking {
            checkHistoryPermissionOrDeny(HistoryAccessType.HTTP_HISTORY, config, api, "HTTP history")
        }
        if (!allowed) {
            return@mcpToolWithInput "HTTP history access denied by Burp Suite"
        }
        val compiledRegex = Pattern.compile(regex)
        val items = api.proxy().history { it.contains(compiledRegex) }
        val highlightColor = parseHighlightColor(highlight)
        val limitValue = limit.coerceAtLeast(1).coerceAtMost(500)
        val annotated = mutableListOf<String>()
        for (item in items) {
            val url = item.request()?.url() ?: continue
            if (scopeOnly && !api.scope().isInScope(url)) continue
            if (note.isNotBlank()) {
                item.annotations().setNotes(note)
            }
            if (highlightColor != null) {
                item.annotations().setHighlightColor(highlightColor)
            }
            annotated.add(url.toString())
            if (annotated.size >= limitValue) break
        }
        if (annotated.isEmpty()) {
            "No matching proxy history items"
        } else {
            buildString {
                appendLine("Annotated ${annotated.size} item(s):")
                annotated.forEach { appendLine("url=$it") }
            }.trim()
        }
    }

    mcpToolWithInput<ResponseBodySearch>(
        "response_body_search",
        "Searches response bodies in proxy history for a regex and returns matches."
    ) {
        val allowed = runBlocking {
            checkHistoryPermissionOrDeny(HistoryAccessType.HTTP_HISTORY, config, api, "HTTP history")
        }
        if (!allowed) {
            return@mcpToolWithInput "HTTP history access denied by Burp Suite"
        }
        val compiledRegex = Pattern.compile(regex)
        val matches = mutableListOf<String>()
        api.proxy().history().forEach { item ->
            val url = item.request()?.url() ?: return@forEach
            if (scopeOnly && !api.scope().isInScope(url)) return@forEach
            val response = item.response()?.toString().orEmpty()
            if (response.isBlank()) return@forEach
            val body = response.substringAfter("\r\n\r\n", "")
            val matcher = compiledRegex.matcher(body)
            var count = 0
            while (matcher.find()) count++
            if (count > 0) {
                matches.add("url=$url matches=$count response_bytes=${body.toByteArray(Charsets.UTF_8).size}")
            }
        }
        val slice = matches.drop(offset.coerceAtLeast(0)).take(count.coerceAtLeast(1))
        if (slice.isEmpty()) "No matches found" else slice.joinToString(separator = "\n")
    }

    mcpPaginatedToolWithInput<GetSiteMap>(
        "site_map",
        "Displays items within the Burp site map"
    ) {
        api.siteMap().requestResponses().asSequence()
            .map { truncateIfNeeded(Json.encodeToString(it.toSiteMapEntry())) }
    }

    mcpPaginatedToolWithInput<GetSiteMapRegex>(
        "site_map_regex",
        "Displays site map items matching a regex"
    ) {
        val compiledRegex = Pattern.compile(regex)
        val filter = burp.api.montoya.sitemap.SiteMapFilter { node ->
            compiledRegex.matcher(node.url()).find()
        }
        api.siteMap().requestResponses(filter).asSequence()
            .map { truncateIfNeeded(Json.encodeToString(it.toSiteMapEntry())) }
    }

    mcpToolWithInput<ScopeCheck>(
        "scope_check",
        "Checks whether a URL is in scope."
    ) {
        "in_scope=${api.scope().isInScope(url)}"
    }

    mcpToolWithInput<ScopeUpdate>(
        "scope_include",
        "Includes a URL in scope."
    ) {
        api.scope().includeInScope(url)
        "Scope include applied"
    }

    mcpToolWithInput<ScopeUpdate>(
        "scope_exclude",
        "Excludes a URL from scope."
    ) {
        api.scope().excludeFromScope(url)
        "Scope exclude applied"
    }

    mcpTool<SetTaskExecutionEngineState>("Sets the state of Burp's task execution engine (paused or unpaused)") {
        api.burpSuite().taskExecutionEngine().state = if (running) RUNNING else PAUSED

        "Task execution engine is now ${if (running) "running" else "paused"}"
    }

    mcpTool<SetProxyInterceptState>("Enables or disables Burp Proxy Intercept") {
        if (intercepting) {
            api.proxy().enableIntercept()
        } else {
            api.proxy().disableIntercept()
        }

        "Intercept has been ${if (intercepting) "enabled" else "disabled"}"
    }

    mcpTool("get_active_editor_contents", "Outputs the contents of the user's active message editor") {
        getActiveEditor(api)?.text ?: "<No active editor>"
    }

    mcpTool<SetActiveEditorContents>("Sets the content of the user's active message editor") {
        val editor = getActiveEditor(api) ?: return@mcpTool "<No active editor>"

        if (!editor.isEditable) {
            return@mcpTool "<Current editor is not editable>"
        }

        editor.text = text

        "Editor text has been set"
    }

    if (api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL) {
        mcpToolWithInput<CreateAuditIssue>(
            "issue_create",
            "Creates a custom audit issue in Burp's issue list. Use this to report findings discovered by AI analysis."
        ) {
            val severityEnum = try {
                burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.valueOf(severity.uppercase())
            } catch (_: Exception) {
                return@mcpToolWithInput "Invalid severity: $severity. Use: HIGH, MEDIUM, LOW, INFORMATION"
            }
            val confidenceEnum = try {
                burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.valueOf(confidence.uppercase())
            } catch (_: Exception) {
                return@mcpToolWithInput "Invalid confidence: $confidence. Use: CERTAIN, FIRM, TENTATIVE"
            }
            val typicalSeverityEnum = try {
                burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.valueOf((typicalSeverity ?: severity).uppercase())
            } catch (_: Exception) {
                severityEnum
            }
            val requestResponseList = if (httpRequest != null && targetHostname.isNotBlank()) {
                val service = toMontoyaService()
                val fixedRequest = httpRequest.replace("\r", "").replace("\n", "\r\n")
                val request = HttpRequest.httpRequest(service, fixedRequest)
                val httpResponse = if (httpResponseContent != null) {
                    val fixedResponse = httpResponseContent.replace("\r", "").replace("\n", "\r\n")
                    burp.api.montoya.http.message.responses.HttpResponse.httpResponse(fixedResponse)
                } else null
                val rr = if (httpResponse != null) {
                    burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(request, httpResponse)
                } else {
                    burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(request, null)
                }
                listOf(rr)
            } else {
                emptyList()
            }
            val issueNameWithPrefix = if (name.trim().startsWith("[AI]", ignoreCase = true)) name.trim() else "[AI] ${name.trim()}"
            val issue = burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue(
                issueNameWithPrefix,
                detail,
                remediation ?: "",
                baseUrl,
                severityEnum,
                confidenceEnum,
                background ?: "",
                remediationBackground ?: "",
                typicalSeverityEnum,
                requestResponseList
            )
            api.siteMap().add(issue)
            "Issue created: $issueNameWithPrefix (Severity: $severity, Confidence: $confidence)"
        }
    }
}

fun getActiveEditor(api: MontoyaApi): JTextArea? {
    val frame = api.userInterface().swingUtils().suiteFrame()

    val focusManager = KeyboardFocusManager.getCurrentKeyboardFocusManager()
    val permanentFocusOwner = focusManager.permanentFocusOwner

    val isInBurpWindow = generateSequence(permanentFocusOwner) { it.parent }.any { it == frame }

    return if (isInBurpWindow && permanentFocusOwner is JTextArea) {
        permanentFocusOwner
    } else {
        null
    }
}

interface HttpServiceParams {
    val targetHostname: String
    val targetPort: Int
    val usesHttps: Boolean

    fun toMontoyaService(): HttpService = HttpService.httpService(targetHostname, targetPort, usesHttps)
}

@Serializable
data class SendHttp1Request(
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class SendHttp2Request(
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class CreateRepeaterTab(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class SendToIntruder(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class UrlEncode(val content: String)

@Serializable
data class UrlDecode(val content: String)

@Serializable
data class Base64Encode(val content: String)

@Serializable
data class Base64Decode(val content: String)

@Serializable
data class GenerateRandomString(val length: Int, val characterSet: String)

@Serializable
data class SetProjectOptions(val json: String)

@Serializable
data class SetUserOptions(val json: String)

@Serializable
data class SetTaskExecutionEngineState(val running: Boolean)

@Serializable
data class SetProxyInterceptState(val intercepting: Boolean)

@Serializable
data class SetActiveEditorContents(val text: String)

@Serializable
data class GetScannerIssues(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyHttpHistory(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyHttpHistoryRegex(val regex: String, override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyWebsocketHistory(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyWebsocketHistoryRegex(val regex: String, override val count: Int, override val offset: Int) :
    Paginated

@Serializable
data class RepeaterTabWithPayload(
    val tabName: String?,
    val content: String,
    val replacements: Map<String, String>,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class IntruderPrepare(
    val tabName: String?,
    val content: String,
    val insertionPoints: List<InsertionPointRange> = emptyList(),
    val mode: String = "REPLACE_BASE_PARAMETER_VALUE_WITH_OFFSETS",
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class InsertionPointRange(val start: Int, val end: Int)

@Serializable
data class InsertionPoints(val content: String, val mode: String = "REPLACE_BASE_PARAMETER_VALUE_WITH_OFFSETS")

@Serializable
data class ExtractParams(val content: String)

@Serializable
data class DiffRequests(val requestA: String, val requestB: String)

@Serializable
data class RequestParse(val content: String, val includeBody: Boolean = false)

@Serializable
data class ResponseParse(val content: String, val includeBody: Boolean = false)

@Serializable
data class ParsedParam(val type: String, val name: String, val value: String)

@Serializable
data class ParsedRequest(
    val method: String,
    val path: String,
    val url: String,
    val headers: Map<String, String>,
    val parameters: List<ParsedParam>,
    val body: String? = null,
    val bodyLength: Int
)

@Serializable
data class ParsedResponse(
    val statusCode: Int,
    val headers: Map<String, String>,
    val body: String? = null,
    val bodyLength: Int
)

@Serializable
data class FindReflected(val request: String, val response: String)

@Serializable
data class ComparerSend(val items: List<String>)

@Serializable
data class HashCompute(val content: String, val algorithm: String)

@Serializable
data class JwtDecode(val token: String)

@Serializable
data class DecodeAs(val base64: String, val encoding: String)

@Serializable
data class CookieJarGet(
    val domain: String? = null,
    val includeSubdomains: Boolean = true,
    val scopeOnly: Boolean = true,
    val includeValues: Boolean = false
)

@Serializable
data class CookieEntry(
    val name: String,
    val value: String,
    val domain: String,
    val path: String,
    val expiresAt: String? = null
)

@Serializable
data class CollaboratorGenerate(
    val customData: String? = null,
    val options: List<String> = emptyList()
)

@Serializable
data class CollaboratorPoll(
    val secretKey: String,
    val includeHttp: Boolean = false
)

@Serializable
data class ProxyHistoryAnnotate(
    val regex: String,
    val note: String,
    val highlight: String? = null,
    val scopeOnly: Boolean = true,
    val limit: Int = 20
)

@Serializable
data class ResponseBodySearch(
    val regex: String,
    val count: Int = 5,
    val offset: Int = 0,
    val scopeOnly: Boolean = true
)

@Serializable
data class GetSiteMap(override val count: Int = 5, override val offset: Int = 0) : Paginated

@Serializable
data class GetSiteMapRegex(
    val regex: String,
    override val count: Int = 5,
    override val offset: Int = 0
) : Paginated

@Serializable
data class ScopeCheck(val url: String = "") {
    init { require(url.isNotBlank()) { "'url' is required for scope_check. Provide the URL to check." } }
}

@Serializable
data class ScopeUpdate(val url: String = "") {
    init { require(url.isNotBlank()) { "'url' is required for scope_include/scope_exclude. Provide the URL to modify." } }
}

@Serializable
data class StartAudit(val builtInConfiguration: String)

@Serializable
data class StartAuditMode(
    val mode: String,
    val requests: List<String> = emptyList(),
    override val targetHostname: String = "",
    override val targetPort: Int = 0,
    override val usesHttps: Boolean = true
) : HttpServiceParams {
    fun toMontoyaServiceOrNull(): HttpService? {
        if (targetHostname.isBlank() || targetPort <= 0) return null
        return HttpService.httpService(targetHostname, targetPort, usesHttps)
    }
}

@Serializable
data class StartAuditWithRequests(
    val builtInConfiguration: String,
    val requests: List<String>,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class StartCrawl(val seedUrls: List<String>)

@Serializable
data class GetScanTaskStatus(val taskId: String)

@Serializable
data class DeleteScanTask(val taskId: String)

@Serializable
data class GenerateScannerReport(
    val taskId: String?,
    val allIssues: Boolean,
    val format: String,
    val path: String
)

@Serializable
data class CreateAuditIssue(
    val name: String,
    val detail: String,
    val baseUrl: String,
    val severity: String,
    val confidence: String,
    val remediation: String? = null,
    val background: String? = null,
    val remediationBackground: String? = null,
    val typicalSeverity: String? = null,
    val httpRequest: String? = null,
    val httpResponseContent: String? = null,
    override val targetHostname: String = "",
    override val targetPort: Int = 443,
    override val usesHttps: Boolean = true
) : HttpServiceParams