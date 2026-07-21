package logrisk

import cats.effect.{IO, IOApp}
import com.comcast.ip4s.*
import logrisk.jobs.Scheduler
import logrisk.storage.ReportRepository
import logrisk.web.{Auth, Routes}
import org.http4s.ember.server.EmberServerBuilder
import org.http4s.server.Router
import org.http4s.implicits.*
import cats.implicits.*

object Main extends IOApp.Simple {

  def run: IO[Unit] = {
    val config = Config.load()

    val publicRoutes = Routes.publicRoutes(config)
    val static = Routes.staticRoutes()

    for {
      _ <- IO.println(s"Starting Scala LogRisk Pipeline in ${config.appEnv}")
      _ <- ReportRepository.init(config.maxReports)
      auth <- Auth.create(config)

      // Auth-protected routes are composed LAST: the auth wrapper responds to
      // every request that reaches it, so public + static must be tried first.
      protectedRoutes = auth.withAuth(Routes.dashboardRoutes() <+> Routes.protectedApiRoutes(config))
      httpApp = (publicRoutes <+> static <+> protectedRoutes).orNotFound

      server = EmberServerBuilder
        .default[IO]
        .withHost(Ipv4Address.fromString(config.appHost).getOrElse(ipv4"127.0.0.1"))
        .withPort(Port.fromInt(config.appPort).getOrElse(port"8080"))
        .withHttpApp(httpApp)
        .build

      backgroundJob = Scheduler.startBackgroundJob(config)

      _ <- (server.useForever, backgroundJob).parTupled
    } yield ()
  }
}
