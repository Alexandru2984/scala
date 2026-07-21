package logrisk.pipeline

import logrisk.domain.{LogEntry, RiskEvent}
import java.security.MessageDigest
import java.time.Instant
import scala.collection.mutable
import java.net.URLDecoder
import scala.util.Try

/** Tunable detection thresholds (populated from configuration). */
final case class RiskThresholds(
  http404: Int,
  burst: Int,
  authFail: Int,
  scannerUnique404: Int
)

object RiskThresholds {
  val default: RiskThresholds = RiskThresholds(http404 = 20, burst = 1000, authFail = 5, scannerUnique404 = 15)
}

object Aggregator {

  def hashIp(ip: String, secret: String): String = {
    val md = MessageDigest.getInstance("SHA-256")
    val hashedBytes = md.digest((ip + secret).getBytes("UTF-8"))
    hashedBytes.map("%02x".format(_)).mkString.substring(0, 16)
  }

  private val sensitivePaths = Set(
    "/.env", "/wp-admin", "/wp-login.php", "/.git", "/phpmyadmin", "/admin",
    "/server-status", "/actuator", "/debug", "/.aws", "/.ssh", "/config.php",
    "/.htaccess", "/backup", "/.vscode", "/.DS_Store", "/vendor/phpunit"
  )

  private val suspiciousUserAgentsSet = Set(
    "curl", "python-requests", "go-http-client", "masscan", "nmap", "sqlmap",
    "nikto", "zgrab", "fuzz", "wpscan", "dirbuster", "gobuster", "feroxbuster",
    "acunetix", "nessus", "nuclei", "httpx", "hydra", "wfuzz", "semrush"
  )

  private val anomalousMethods = Set("TRACE", "TRACK", "DEBUG", "CONNECT", "PROPFIND", "MKCOL", "MOVE", "PATCH")

  // Detection signatures. Kept as simple alternations over a bounded path/UA to
  // avoid catastrophic backtracking.
  private val sqliRegex =
    "(?i)(union\\s+select|select.+from|insert\\s+into|drop\\s+table|update.+set|%27|'\\s*or\\s*'|\"\\s*or\\s*\"|sleep\\(|benchmark\\(|information_schema)".r
  private val xssRegex =
    "(?i)(<script|%3cscript|javascript:|onerror\\s*=|onload\\s*=|eval\\(|<img|<svg|document\\.cookie)".r
  private val traversalRegex =
    "(?i)(\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd|/etc/shadow|win\\.ini|boot\\.ini|/proc/self)".r
  private val jndiRegex =
    "(?i)(\\$\\{jndi:|\\$\\{lower:|\\$\\{upper:|\\$\\{env:|\\$\\{sys:|\\$\\{ctx:|\\$\\{::-)".r
  private val cmdiRegex =
    "(?i)(;\\s*(wget|curl|nc|bash|sh|cat|chmod|rm)\\b|\\|\\s*(sh|bash|wget|curl)\\b|\\$\\(|%60|/bin/sh|/bin/bash|\\bwget\\s+http|\\bcurl\\s+-)".r

  private def addCapped(m: mutable.Map[String, mutable.Set[String]], key: String, value: String, cap: Int): Unit = {
    val s = m.getOrElseUpdate(key, mutable.Set.empty[String])
    if (s.size < cap) s += value
  }

  def aggregate(
    entries: List[LogEntry],
    ipHashSecret: String,
    thresholds: RiskThresholds = RiskThresholds.default
  ): (Map[String, Int], Map[Int, Int], Map[String, Int], List[RiskEvent]) = {

    val topEndpoints    = mutable.Map.empty[String, Int].withDefaultValue(0)
    val statusBreakdown = mutable.Map.empty[Int, Int].withDefaultValue(0)
    val suspiciousAgents = mutable.Map.empty[String, Int].withDefaultValue(0)

    val ip404Count       = mutable.Map.empty[String, Int].withDefaultValue(0)
    val ipRequestCount   = mutable.Map.empty[String, Int].withDefaultValue(0)
    val ipFailedAuthCount = mutable.Map.empty[String, Int].withDefaultValue(0)

    val ipSensitivePaths   = mutable.Map.empty[String, mutable.Set[String]]
    val ipSqliAttempts     = mutable.Map.empty[String, mutable.Set[String]]
    val ipXssAttempts      = mutable.Map.empty[String, mutable.Set[String]]
    val ipTraversal        = mutable.Map.empty[String, mutable.Set[String]]
    val ipJndi             = mutable.Map.empty[String, mutable.Set[String]]
    val ipCmdi             = mutable.Map.empty[String, mutable.Set[String]]
    val ipAnomalousMethods = mutable.Map.empty[String, mutable.Set[String]]
    val ip404Paths         = mutable.Map.empty[String, mutable.Set[String]]

    val riskEvents = mutable.ListBuffer.empty[RiskEvent]

    if (entries.isEmpty) return (Map.empty, Map.empty, Map.empty, List.empty)

    val start = entries.map(_.timestamp).minOption.getOrElse(Instant.now())
    val end   = entries.map(_.timestamp).maxOption.getOrElse(Instant.now())

    entries.foreach { entry =>
      val ipHash = hashIp(entry.remoteAddr, ipHashSecret)

      topEndpoints(entry.path) += 1
      statusBreakdown(entry.status) += 1
      ipRequestCount(ipHash) += 1

      if (entry.status == 404) {
        ip404Count(ipHash) += 1
        addCapped(ip404Paths, ipHash, entry.path, 60)
      }

      if (entry.method == "POST" && (entry.status == 401 || entry.status == 403)) {
        val lowerPath = entry.path.toLowerCase
        if (lowerPath.contains("login") || lowerPath.contains("auth") || lowerPath.contains("token")) {
          ipFailedAuthCount(ipHash) += 1
        }
      }

      val agentLower = entry.userAgent.toLowerCase
      val isSuspiciousAgent = suspiciousUserAgentsSet.exists(agentLower.contains) || entry.userAgent.trim.isEmpty
      if (isSuspiciousAgent) suspiciousAgents(entry.userAgent) += 1

      if (anomalousMethods.contains(entry.method)) addCapped(ipAnomalousMethods, ipHash, entry.method, 8)

      // Detection runs on the full request target (incl. query string), decoded,
      // since most injection payloads live in the query string.
      val decodedPath = Try(URLDecoder.decode(entry.rawPath, "UTF-8")).getOrElse(entry.rawPath)
      // JNDI/Log4Shell payloads commonly ride in the User-Agent and Referer too.
      val headerHaystack = s"$decodedPath ${entry.userAgent} ${entry.referer}"

      if (sqliRegex.findFirstIn(decodedPath).isDefined) addCapped(ipSqliAttempts, ipHash, entry.rawPath, 5)
      if (xssRegex.findFirstIn(decodedPath).isDefined) addCapped(ipXssAttempts, ipHash, entry.rawPath, 5)
      if (traversalRegex.findFirstIn(decodedPath).isDefined) addCapped(ipTraversal, ipHash, entry.rawPath, 5)
      if (jndiRegex.findFirstIn(headerHaystack).isDefined) addCapped(ipJndi, ipHash, entry.rawPath, 5)
      if (cmdiRegex.findFirstIn(decodedPath).isDefined) addCapped(ipCmdi, ipHash, entry.rawPath, 5)
      if (sensitivePaths.exists(entry.path.contains)) addCapped(ipSensitivePaths, ipHash, entry.path, 5)
    }

    def emitPathEvents(m: mutable.Map[String, mutable.Set[String]], score: Int, severity: String, reason: String): Unit =
      m.foreach { case (ipHash, paths) =>
        val examples = paths.take(3).mkString(", ") + (if (paths.size > 3) "..." else "")
        riskEvents += RiskEvent(
          score = score, severity = severity, reason = reason,
          evidence = s"Matched: $examples",
          firstSeen = start, lastSeen = end, requestCount = paths.size,
          relatedIpHash = Some(ipHash)
        )
      }

    emitPathEvents(ipCmdi, 95, "critical", "Command injection attempt")
    emitPathEvents(ipSqliAttempts, 100, "critical", "SQL Injection attempt")
    emitPathEvents(ipJndi, 100, "critical", "Log4Shell / JNDI injection attempt")
    emitPathEvents(ipXssAttempts, 90, "high", "Cross-Site Scripting (XSS) attempt")
    emitPathEvents(ipTraversal, 90, "high", "Path traversal attempt")
    emitPathEvents(ipSensitivePaths, 80, "high", "Multiple sensitive path probes")

    ipAnomalousMethods.foreach { case (ipHash, methods) =>
      riskEvents += RiskEvent(
        score = 50, severity = "medium", reason = "Anomalous HTTP methods",
        evidence = s"Methods: ${methods.mkString(", ")}",
        firstSeen = start, lastSeen = end, requestCount = methods.size,
        relatedIpHash = Some(ipHash)
      )
    }

    ip404Paths.foreach { case (ipHash, paths) =>
      if (paths.size >= thresholds.scannerUnique404) {
        riskEvents += RiskEvent(
          score = 70, severity = "high", reason = "Endpoint scanning",
          evidence = s"${paths.size}+ distinct 404 paths probed",
          firstSeen = start, lastSeen = end, requestCount = paths.size,
          relatedIpHash = Some(ipHash)
        )
      }
    }

    ipFailedAuthCount.foreach { case (ipHash, count) =>
      if (count > thresholds.authFail) {
        riskEvents += RiskEvent(
          score = 85, severity = "high", reason = "Authentication Brute-Force",
          evidence = s"$count failed POST auth requests",
          firstSeen = start, lastSeen = end, requestCount = count,
          relatedIpHash = Some(ipHash)
        )
      }
    }

    ip404Count.foreach { case (ipHash, count) =>
      if (count > thresholds.http404) {
        riskEvents += RiskEvent(
          score = 60, severity = "medium", reason = "High 404 count",
          evidence = s"$count 404s recorded",
          firstSeen = start, lastSeen = end, requestCount = count,
          relatedIpHash = Some(ipHash)
        )
      }
    }

    ipRequestCount.foreach { case (ipHash, count) =>
      if (count > thresholds.burst) {
        riskEvents += RiskEvent(
          score = 90, severity = "critical", reason = "Burst traffic / DoS attempt",
          evidence = s"$count requests recorded in window",
          firstSeen = start, lastSeen = end, requestCount = count,
          relatedIpHash = Some(ipHash)
        )
      }
    }

    (
      topEndpoints.toSeq.sortBy(-_._2).take(10).toMap,
      statusBreakdown.toMap,
      suspiciousAgents.toSeq.sortBy(-_._2).take(10).toMap,
      riskEvents.sortBy(-_.score).toList
    )
  }
}
