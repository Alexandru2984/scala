package logrisk.web

import cats.data.{Kleisli, OptionT}
import cats.effect.IO
import cats.effect.kernel.Ref
import logrisk.AppConfig
import org.http4s.*
import org.http4s.headers.{Authorization, `WWW-Authenticate`}
import org.mindrot.jbcrypt.BCrypt
import org.typelevel.ci.CIString

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * HTTP Basic Auth with brute-force protection.
 *
 * Security note: the credential check happens BEFORE the wrapped routes run,
 * so unauthenticated requests never trigger any handler side effects
 * (log analysis, DB writes, etc.). Because this wrapper returns a response for
 * every request that reaches it, it must be composed LAST, after the public and
 * static routes.
 */
final class Auth private (config: AppConfig, failures: Ref[IO, Map[String, Auth.Attempt]]) {
  import Auth.*

  private val challenge: Response[IO] =
    Response[IO](Status.Unauthorized)
      .putHeaders(`WWW-Authenticate`(Challenge("Basic", "LogRisk")))

  private val tooManyRequests: Response[IO] =
    Response[IO](Status.TooManyRequests)
      .withEntity("Too many failed authentication attempts. Please wait and try again.")

  /** Constant-time comparison to avoid leaking the username via response timing. */
  private def secureEquals(a: String, b: String): Boolean =
    MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8))

  /** Never throws: an empty or malformed hash simply fails the check. */
  private def passwordMatches(candidate: String): Boolean =
    config.authPasswordHash.startsWith("$2") &&
      (try BCrypt.checkpw(candidate, config.authPasswordHash)
       catch { case _: Throwable => false })

  /** Best-effort client identity for rate limiting (behind Cloudflare + nginx). */
  private def clientKey(req: Request[IO]): String = {
    def header(name: String): Option[String] =
      req.headers.get(CIString(name)).map(_.head.value.trim).filter(_.nonEmpty)
    header("CF-Connecting-IP")
      .orElse(header("X-Forwarded-For").map(_.takeWhile(_ != ',').trim))
      .orElse(header("X-Real-IP"))
      .orElse(req.remoteAddr.map(_.toString))
      .getOrElse("unknown")
  }

  private def credentialsValid(req: Request[IO]): Boolean =
    req.headers.get[Authorization] match {
      case Some(Authorization(BasicCredentials(user, pass))) =>
        // Evaluate both sides unconditionally so a wrong username still pays the
        // bcrypt cost (no timing oracle for username existence).
        val userOk = secureEquals(user, config.authUsername)
        val passOk = passwordMatches(pass)
        userOk && passOk
      case _ => false
    }

  private def check(req: Request[IO]): IO[Either[Response[IO], Unit]] = {
    val key = clientKey(req)
    val now = System.currentTimeMillis()
    failures.get.flatMap { current =>
      val active = current.get(key).filter(a => now - a.windowStart < WindowMillis)
      if (active.exists(_.count >= MaxFailures)) {
        IO.pure(Left(tooManyRequests))
      } else req.headers.get[Authorization] match {
        case None =>
          IO.pure(Left(challenge))
        case Some(_) =>
          if (credentialsValid(req)) {
            failures.update(_ - key).as(Right(()))
          } else {
            val next = active match {
              case Some(a) => a.copy(count = a.count + 1)
              case None    => Attempt(1, now)
            }
            failures.update(_ + (key -> next)).as(Left(challenge))
          }
      }
    }
  }

  def withAuth(routes: HttpRoutes[IO]): HttpRoutes[IO] = Kleisli { req =>
    OptionT.liftF(check(req)).flatMap {
      case Right(_)   => routes(req)
      case Left(resp) => OptionT.pure[IO](resp)
    }
  }
}

object Auth {
  private val MaxFailures  = 10
  private val WindowMillis = 5L * 60L * 1000L // 5 minutes

  final case class Attempt(count: Int, windowStart: Long)

  def create(config: AppConfig): IO[Auth] =
    Ref.of[IO, Map[String, Attempt]](Map.empty).map(new Auth(config, _))
}
