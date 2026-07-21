package logrisk

case class AppConfig(
  appEnv: String,
  appHost: String,
  appPort: Int,
  appBaseUrl: String,
  authUsername: String,
  authPasswordHash: String,
  logInputPaths: String,
  analysisIntervalMinutes: Int,
  maxSampleBytes: Int,
  storeRawLogs: Boolean,
  anonymizeIps: Boolean,
  ipHashSecret: String,
  maxReports: Int,
  alertWebhookUrl: String,
  risk404Threshold: Int,
  riskBurstThreshold: Int,
  riskAuthFailThreshold: Int,
  riskScannerThreshold: Int
)

object Config {
  def load(): AppConfig = {
    // Load .env properties to System properties if missing (useful for local run)
    io.github.cdimascio.dotenv.Dotenv.configure().ignoreIfMissing().load().entries().forEach(entry =>
      if (System.getProperty(entry.getKey) == null) System.setProperty(entry.getKey, entry.getValue)
    )

    def getEnv(key: String, default: String = ""): String =
      sys.env.getOrElse(key, System.getProperty(key, default))

    // Tolerant parsing: a malformed value falls back to the default instead of
    // crashing the whole process on startup.
    def getInt(key: String, default: Int): Int =
      getEnv(key, default.toString).trim.toIntOption.getOrElse(default)

    def getBool(key: String, default: Boolean): Boolean =
      getEnv(key, default.toString).trim.toLowerCase match {
        case "true" | "1" | "yes" | "on"  => true
        case "false" | "0" | "no" | "off" => false
        case _                            => default
      }

    AppConfig(
      appEnv = getEnv("APP_ENV", "production"),
      appHost = getEnv("APP_HOST", "127.0.0.1"),
      appPort = getInt("APP_PORT", 8080),
      appBaseUrl = getEnv("APP_BASE_URL", "http://127.0.0.1:8080"),
      authUsername = getEnv("AUTH_USERNAME", "admin"),
      authPasswordHash = getEnv("AUTH_PASSWORD_HASH", ""),
      logInputPaths = getEnv("LOG_INPUT_PATHS", "/var/log/nginx/access.log"),
      analysisIntervalMinutes = math.max(1, getInt("ANALYSIS_INTERVAL_MINUTES", 15)),
      maxSampleBytes = math.max(1024, getInt("MAX_SAMPLE_BYTES", 262144)),
      storeRawLogs = getBool("STORE_RAW_LOGS", false),
      anonymizeIps = getBool("ANONYMIZE_IPS", true),
      ipHashSecret = getEnv("IP_HASH_SECRET", "change-me-in-env"),
      maxReports = math.max(1, getInt("MAX_REPORTS", 100)),
      alertWebhookUrl = getEnv("ALERT_WEBHOOK_URL", ""),
      risk404Threshold = math.max(1, getInt("RISK_404_THRESHOLD", 20)),
      riskBurstThreshold = math.max(1, getInt("RISK_BURST_THRESHOLD", 1000)),
      riskAuthFailThreshold = math.max(1, getInt("RISK_AUTHFAIL_THRESHOLD", 5)),
      riskScannerThreshold = math.max(1, getInt("RISK_SCANNER_THRESHOLD", 15))
    )
  }
}
