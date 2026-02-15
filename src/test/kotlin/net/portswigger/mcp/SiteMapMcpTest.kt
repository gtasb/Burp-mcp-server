package net.portswigger.mcp

import io.modelcontextprotocol.kotlin.sdk.TextContent
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test

/**
 * 手动测试：连接真实运行的 Burp MCP 服务器并调用 site_map 工具。
 * 运行前需：1) 启动 Burp Suite 2) 加载扩展 3) 启用 MCP 服务器
 * 运行: ./gradlew test --tests "net.portswigger.mcp.SiteMapMcpTest"
 */
class SiteMapMcpTest {

    @Test
    fun `call site_map on running Burp MCP server`() = runBlocking {
        val sseUrl = "http://127.0.0.1:9876"
        val client = TestSseMcpClient()

        try {
            client.connectToServer(sseUrl)
            val tools = client.listTools()
            val hasSiteMap = tools.any { it.name == "site_map" }
            if (!hasSiteMap) {
                throw AssertionError("site_map 工具未在列表中。可用工具: ${tools.map { it.name }.joinToString(", ")}")
            }

            val result = client.callTool("site_map", mapOf("count" to 5, "offset" to 0))
                ?: throw AssertionError("site_map 返回 null")

            val text = (result.content.firstOrNull() as? TextContent)?.text ?: result.content.toString()
            println("site_map 结果: $text")
        } catch (e: Exception) {
            println("错误: ${e.message}")
            throw e
        } finally {
            if (client.isConnected()) {
                client.close()
            }
        }
    }
}
