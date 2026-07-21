package logrisk.web

import cats.effect.IO
import io.circe.generic.auto.*
import io.circe.syntax.*
import io.circe.Json
import org.typelevel.ci.CIString
import logrisk.AppConfig
import logrisk.domain.*
import logrisk.jobs.Scheduler
import logrisk.parser.NginxParser
import logrisk.pipeline.{Aggregator, RiskThresholds}
import logrisk.storage.ReportRepository
import org.http4s.*
import org.http4s.circe.*
import org.http4s.dsl.io.*
import org.http4s.server.staticcontent.*
import doobie.implicits.*
import cats.syntax.all.*
import java.time.Instant
import java.util.UUID

object Routes {
  implicit val reportEncoder: EntityEncoder[IO, Report] = jsonEncoderOf[IO, Report]
  implicit val reportListEncoder: EntityEncoder[IO, List[Report]] = jsonEncoderOf[IO, List[Report]]

  private def decodeRisks(json: String): List[RiskEvent] =
    io.circe.parser.decode[List[RiskEvent]](json).getOrElse(Nil)

  def publicRoutes(config: AppConfig): HttpRoutes[IO] = HttpRoutes.of[IO] {
    case GET -> Root / "health" =>
      Ok("""{"status":"ok","service":"scala-logrisk-pipeline"}""")

    case GET -> Root / "api" / "version" =>
      Ok("""{"name":"scala-logrisk-pipeline","version":"0.1.0"}""")
  }

  def protectedApiRoutes(config: AppConfig): HttpRoutes[IO] = HttpRoutes.of[IO] {
    case GET -> Root / "api" / "reports" =>
      ReportRepository.getAll().transact(ReportRepository.transactor).flatMap(Ok(_))

    case GET -> Root / "api" / "reports" / id =>
      ReportRepository.getById(id).transact(ReportRepository.transactor).flatMap {
        case Some(report) => Ok(report)
        case None => NotFound()
      }

    case GET -> Root / "api" / "reports" / id / "export" =>
      ReportRepository.getById(id).transact(ReportRepository.transactor).flatMap {
        case Some(report) =>
          Ok(report).map(_.putHeaders(
            Header.Raw(CIString("Content-Disposition"), s"""attachment; filename="report_$id.json"""")
          ))
        case None => NotFound()
      }

    case DELETE -> Root / "api" / "reports" / id =>
      ReportRepository.deleteById(id).transact(ReportRepository.transactor).flatMap { n =>
        if (n > 0) Ok("""{"status":"deleted"}""") else NotFound()
      }

    case GET -> Root / "api" / "summary" =>
      ReportRepository.getAll().transact(ReportRepository.transactor).flatMap { reports =>
        val allEvents = reports.flatMap(r => decodeRisks(r.riskEventsJson))
        val bySeverity = allEvents.groupBy(_.severity).view.mapValues(_.size).toMap
        // Chronological trend for time-series charting.
        val trend = reports.reverse.map { r =>
          val risks = decodeRisks(r.riskEventsJson)
          val high = risks.count(e => e.severity == "high" || e.severity == "critical")
          Json.obj(
            "analyzedAt"    -> Json.fromString(r.analyzedAt.toString),
            "totalRequests" -> Json.fromInt(r.totalRequests),
            "highRisk"      -> Json.fromInt(high)
          )
        }
        val summary = Json.obj(
          "totalReports"       -> Json.fromInt(reports.size),
          "totalRequests"      -> Json.fromLong(reports.map(_.totalRequests.toLong).sum),
          "totalUniqueClients" -> Json.fromLong(reports.map(_.uniqueClients.toLong).sum),
          "totalRiskEvents"    -> Json.fromInt(allEvents.size),
          "severityCounts"     -> bySeverity.asJson,
          "latestAnalyzedAt"   -> reports.headOption.map(_.analyzedAt.toString).map(Json.fromString).getOrElse(Json.Null),
          "trend"              -> Json.arr(trend*)
        )
        Ok(summary)
      }

    case POST -> Root / "api" / "analyze" =>
      Scheduler.runAnalysis(config, "manual").flatMap(_ => Ok("""{"status":"analysis_started"}"""))
      
    case req @ POST -> Root / "api" / "analyze" / "sample" =>
      val maxBytes = config.maxSampleBytes
      // Read at most maxBytes+1 from the body stream so an oversized payload is
      // rejected without ever buffering the whole thing into memory.
      req.body.take(maxBytes.toLong + 1).compile.toVector.flatMap { bytes =>
        if (bytes.length > maxBytes) {
          BadRequest("""{"error":"Sample too large"}""")
        } else {
          val body = new String(bytes.toArray, java.nio.charset.StandardCharsets.UTF_8)
          val lines = body.split("\n").toList
          val entries = lines.flatMap(NginxParser.parseLine)

          val thresholds = RiskThresholds(config.risk404Threshold, config.riskBurstThreshold, config.riskAuthFailThreshold, config.riskScannerThreshold)
          val (topEndpoints, statusBreakdown, suspiciousAgents, riskEvents) = Aggregator.aggregate(entries, config.ipHashSecret, thresholds)
          
          val start = entries.map(_.timestamp).minOption.getOrElse(Instant.now())
          val end = entries.map(_.timestamp).maxOption.getOrElse(Instant.now())
          val uniqueClients = entries.map(e => Aggregator.hashIp(e.remoteAddr, config.ipHashSecret)).toSet.size
          
          val report = Report(
            id = UUID.randomUUID().toString,
            sourceName = "sample",
            analyzedAt = Instant.now(),
            timeRangeStart = start,
            timeRangeEnd = end,
            totalRequests = entries.size,
            uniqueClients = uniqueClients,
            topEndpointsJson = topEndpoints.asJson.noSpaces,
            statusBreakdownJson = statusBreakdown.asJson.noSpaces,
            suspiciousAgentsJson = suspiciousAgents.asJson.noSpaces,
            riskEventsJson = riskEvents.asJson.noSpaces,
            notes = "Sample analysis"
          )
          
          ReportRepository.insert(report).transact(ReportRepository.transactor) *>
          ReportRepository.cleanup(config.maxReports).transact(ReportRepository.transactor) *>
          Ok(report)
        }
      }
  }

  def staticRoutes(): HttpRoutes[IO] = resourceServiceBuilder[IO]("/public").toRoutes

  def dashboardRoutes(): HttpRoutes[IO] = HttpRoutes.of[IO] {
    case request @ GET -> Root =>
      StaticFile.fromResource("/public/index.html", Some(request)).getOrElseF(NotFound())
    case request @ GET -> Root / "report" / id =>
      StaticFile.fromResource("/public/report.html", Some(request)).getOrElseF(NotFound())
  }
}
