package logrisk

import logrisk.parser.NginxParser

class NginxParserSuite extends munit.FunSuite {

  test("parses a standard combined log line") {
    val line = """127.0.0.1 - - [04/May/2026:12:34:56 +0000] "GET /index.html HTTP/1.1" 200 612 "-" "Mozilla/5.0""""
    val entry = NginxParser.parseLine(line)
    assert(entry.isDefined)
    val e = entry.get
    assertEquals(e.remoteAddr, "127.0.0.1")
    assertEquals(e.method, "GET")
    assertEquals(e.path, "/index.html")
    assertEquals(e.status, 200)
    assertEquals(e.bodyBytes, 612L)
    assertEquals(e.userAgent, "Mozilla/5.0")
  }

  test("strips the query string from the path") {
    val line = """10.0.0.1 - - [04/May/2026:12:34:56 +0000] "GET /search?q=abc&p=2 HTTP/1.1" 200 10 "-" "UA""""
    assertEquals(NginxParser.parseLine(line).map(_.path), Some("/search"))
  }

  test("treats '-' body size as zero") {
    val line = """10.0.0.1 - - [04/May/2026:12:34:56 +0000] "GET / HTTP/1.1" 304 - "-" "UA""""
    assertEquals(NginxParser.parseLine(line).map(_.bodyBytes), Some(0L))
  }

  test("returns None for malformed lines") {
    assertEquals(NginxParser.parseLine("not a log line"), None)
    assertEquals(NginxParser.parseLine(""), None)
  }
}
