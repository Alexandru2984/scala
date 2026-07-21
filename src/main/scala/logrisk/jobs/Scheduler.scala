package logrisk.jobs

import cats.effect.*
import cats.syntax.all.*
import logrisk.{Config, AppConfig}
import logrisk.domain.{LogEntry, Report, RiskEvent}
import logrisk.parser.NginxParser
import logrisk.pipeline.{Aggregator, RiskThresholds}
import logrisk.storage.ReportRepository
import fs2.io.file.{Files, Path}
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID
import scala.concurrent.duration.*
import io.circe.syntax.*
import io.circe.Json
import doobie.implicits.*
import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}

object Scheduler {

  private val ChunkSize = 64 * 1024
  // On the very first sighting of a file we look back at most this many bytes,
  // so we never load a multi-GB historical log into memory in one shot.
  private val InitialLookbackBytes = 10L * 1024 * 1024
  // Hard cap on how much we read in a single run, bounding memory usage.
  private val MaxWindowBytes = 32L * 1024 * 1024

  /**
   * Reads only the log lines added since `lastOffset` and returns the parsed
   * entries together with the new byte offset to persist. Handles log rotation
   * (file shrank -> restart at 0) and partial trailing lines (only consume up to
   * the last newline, leaving an incomplete line for the next run).
   */
  def readNewEntries(pathStr: String, lastOffset: Option[Long]): IO[(List[LogEntry], Long)] = {
    val path = Path(pathStr)
    Files[IO].exists(path).flatMap {
      case false => IO.pure((List.empty[LogEntry], lastOffset.getOrElse(0L)))
      case true =>
        Files[IO].size(path).flatMap { size =>
          val rawStart = lastOffset match {
            case None                    => math.max(0L, size - InitialLookbackBytes)
            case Some(off) if off > size => 0L // rotated or truncated
            case Some(off)               => off
          }
          val start = if (size - rawStart > MaxWindowBytes) size - MaxWindowBytes else rawStart
          if (start >= size) {
            IO.pure((List.empty[LogEntry], size))
          } else {
            Files[IO].readRange(path, ChunkSize, start, size).compile.to(Array).map { bytes =>
              val lastNewline = bytes.lastIndexOf('\n'.toByte)
              if (lastNewline < 0) {
                (List.empty[LogEntry], start) // no complete line yet
              } else {
                val text = new String(bytes, 0, lastNewline + 1, StandardCharsets.UTF_8)
                val entries = text.split("\n").iterator.flatMap(NginxParser.parseLine).toList
                (entries, start + lastNewline + 1)
              }
            }
          }
        }
    }
  }

  /** Only http/https webhooks are allowed, to avoid SSRF via file:/gopher:/etc. */
  private def isAllowedWebhook(url: String): Boolean =
    try {
      val scheme = URI.create(url).getScheme
      scheme != null && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
    } catch { case _: Throwable => false }

  def sendWebhookAlert(webhookUrl: String, riskEvents: List[RiskEvent]): IO[Unit] = IO.blocking {
    val hasAlert = riskEvents.exists(r => r.severity == "critical" || r.severity == "high")
    if (webhookUrl.nonEmpty && isAllowedWebhook(webhookUrl) && hasAlert) {
      val criticals = riskEvents.count(_.severity == "critical")
      val highs = riskEvents.count(_.severity == "high")

      val text = s"🚨 LogRisk Alert 🚨\nDetected $criticals Critical and $highs High risk events in the latest log analysis.\nPlease check the dashboard for details."
      // Build the JSON with circe so the payload is always well-formed and escaped.
      val json = Json.obj("content" -> Json.fromString(text)).noSpaces

      val client = HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds(5)).build()
      val request = HttpRequest.newBuilder()
        .uri(URI.create(webhookUrl))
        .timeout(java.time.Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(json))
        .build()

      client.send(request, HttpResponse.BodyHandlers.ofString())
    }
  }.attempt.void

  def runAnalysis(config: AppConfig, sourceName: String = "scheduled"): IO[Unit] = {
    val paths = config.logInputPaths.split(",").map(_.trim).filter(_.nonEmpty).toList

    for {
      _ <- IO.println(s"Starting analysis for paths: $paths")
      // Read each file incrementally and persist its new offset.
      results <- paths.traverse { p =>
        ReportRepository.getOffset(p).transact(ReportRepository.transactor).flatMap { off =>
          readNewEntries(p, off).flatTap { case (_, newOffset) =>
            ReportRepository.setOffset(p, newOffset).transact(ReportRepository.transactor)
          }
        }
      }
      entries = results.flatMap(_._1)

      _ <- IO.println(s"Parsed ${entries.size} new log entries.")
      
      _ <- if (entries.nonEmpty) {
        val thresholds = RiskThresholds(config.risk404Threshold, config.riskBurstThreshold, config.riskAuthFailThreshold, config.riskScannerThreshold)
        val (topEndpoints, statusBreakdown, suspiciousAgents, riskEvents) = Aggregator.aggregate(entries, config.ipHashSecret, thresholds)

        val start = entries.map(_.timestamp).minOption.getOrElse(Instant.now())
        val end = entries.map(_.timestamp).maxOption.getOrElse(Instant.now())
        val uniqueClients = entries.map(e => Aggregator.hashIp(e.remoteAddr, config.ipHashSecret)).toSet.size
        
        val report = Report(
          id = UUID.randomUUID().toString,
          sourceName = sourceName,
          analyzedAt = Instant.now(),
          timeRangeStart = start,
          timeRangeEnd = end,
          totalRequests = entries.size,
          uniqueClients = uniqueClients,
          topEndpointsJson = topEndpoints.asJson.noSpaces,
          statusBreakdownJson = statusBreakdown.asJson.noSpaces,
          suspiciousAgentsJson = suspiciousAgents.asJson.noSpaces,
          riskEventsJson = riskEvents.asJson.noSpaces,
          notes = s"Analyzed ${paths.size} files."
        )
        
        ReportRepository.insert(report).transact(ReportRepository.transactor) *>
        ReportRepository.cleanup(config.maxReports).transact(ReportRepository.transactor) *>
        sendWebhookAlert(config.alertWebhookUrl, riskEvents) *>
        IO.println(s"Saved report ${report.id}")
      } else {
        IO.println("No entries to analyze.")
      }
    } yield ()
  }

  def startBackgroundJob(config: AppConfig): IO[Unit] = {
    val interval = config.analysisIntervalMinutes.minutes
    val loop = runAnalysis(config).attempt.flatMap {
      case Left(err) => IO.println(s"Error in scheduled analysis: ${err.getMessage}")
      case Right(_) => IO.unit
    } >> IO.sleep(interval)
    
    loop.foreverM
  }
}
