"""Shared environment configuration for the current Flask app and future API."""
from dataclasses import dataclass
import os


@dataclass(frozen=True)
class Settings:
    data_file: str
    sqlite_file: str
    secret_key: str
    host: str
    port: int
    debug: bool
    rate_limit: int
    rate_window: int
    ssh_brute_force_threshold: int
    ssh_brute_force_window: int
    ssh_password_spray_threshold: int
    ssh_password_spray_window: int
    ssh_invalid_user_threshold: int
    ssh_invalid_user_window: int
    ssh_success_failure_threshold: int
    ssh_success_failure_window: int
    ssh_multi_account_threshold: int
    ssh_multi_ip_threshold: int
    ssh_multi_activity_window: int
    apache_sensitive_path_threshold: int
    apache_sensitive_path_window: int
    apache_signature_window: int
    apache_suspicious_method_threshold: int
    apache_404_threshold: int
    apache_request_threshold: int
    apache_error_threshold: int
    apache_activity_window: int
    structured_detection_window: int
    dns_query_threshold: int
    dns_txt_query_threshold: int
    dns_nxdomain_threshold: int
    database_failed_login_threshold: int
    database_bulk_rows_threshold: int
    dhcp_lease_min_seconds: int
    dhcp_lease_max_seconds: int
    incident_correlation_window: int
    environment: str
    auth_username: str
    auth_password: str


def load_settings() -> Settings:
    return Settings(
        data_file=os.path.abspath(os.getenv(
            "SENTINEL_DATA_FILE", os.path.join(os.path.dirname(__file__), "data.json")
        )),
        sqlite_file=os.path.abspath(os.getenv(
            "SENTINEL_SQLITE_FILE", os.path.join(os.path.dirname(__file__), "data", "sentinel.db")
        )),
        secret_key=os.getenv("SECRET_KEY") or os.urandom(24).hex(),
        host=os.getenv("SENTINEL_HOST", "127.0.0.1"),
        port=int(os.getenv("SENTINEL_PORT", "8000")),
        debug=os.getenv("SENTINEL_DEBUG", "false").lower() in {"1", "true", "yes"},
        rate_limit=int(os.getenv("SENTINEL_RATE_LIMIT", "60")),
        rate_window=int(os.getenv("SENTINEL_RATE_WINDOW", "60")),
        ssh_brute_force_threshold=int(os.getenv("SENTINEL_SSH_BRUTE_FORCE_THRESHOLD", "5")),
        ssh_brute_force_window=int(os.getenv("SENTINEL_SSH_BRUTE_FORCE_WINDOW", "2")),
        ssh_password_spray_threshold=int(os.getenv("SENTINEL_SSH_PASSWORD_SPRAY_THRESHOLD", "5")),
        ssh_password_spray_window=int(os.getenv("SENTINEL_SSH_PASSWORD_SPRAY_WINDOW", "2")),
        ssh_invalid_user_threshold=int(os.getenv("SENTINEL_SSH_INVALID_USER_THRESHOLD", "3")),
        ssh_invalid_user_window=int(os.getenv("SENTINEL_SSH_INVALID_USER_WINDOW", "5")),
        ssh_success_failure_threshold=int(os.getenv("SENTINEL_SSH_SUCCESS_FAILURE_THRESHOLD", "5")),
        ssh_success_failure_window=int(os.getenv("SENTINEL_SSH_SUCCESS_FAILURE_WINDOW", "10")),
        ssh_multi_account_threshold=int(os.getenv("SENTINEL_SSH_MULTI_ACCOUNT_THRESHOLD", "3")),
        ssh_multi_ip_threshold=int(os.getenv("SENTINEL_SSH_MULTI_IP_THRESHOLD", "3")),
        ssh_multi_activity_window=int(os.getenv("SENTINEL_SSH_MULTI_ACTIVITY_WINDOW", "10")),
        apache_sensitive_path_threshold=int(os.getenv("SENTINEL_APACHE_SENSITIVE_PATH_THRESHOLD", "3")),
        apache_sensitive_path_window=int(os.getenv("SENTINEL_APACHE_SENSITIVE_PATH_WINDOW", "2")),
        apache_signature_window=int(os.getenv("SENTINEL_APACHE_SIGNATURE_WINDOW", "5")),
        apache_suspicious_method_threshold=int(os.getenv("SENTINEL_APACHE_SUSPICIOUS_METHOD_THRESHOLD", "1")),
        apache_404_threshold=int(os.getenv("SENTINEL_APACHE_404_THRESHOLD", "10")),
        apache_request_threshold=int(os.getenv("SENTINEL_APACHE_REQUEST_THRESHOLD", "60")),
        apache_error_threshold=int(os.getenv("SENTINEL_APACHE_ERROR_THRESHOLD", "20")),
        apache_activity_window=int(os.getenv("SENTINEL_APACHE_ACTIVITY_WINDOW", "1")),
        structured_detection_window=int(os.getenv("SENTINEL_STRUCTURED_DETECTION_WINDOW", "5")),
        dns_query_threshold=int(os.getenv("SENTINEL_DNS_QUERY_THRESHOLD", "25")),
        dns_txt_query_threshold=int(os.getenv("SENTINEL_DNS_TXT_QUERY_THRESHOLD", "10")),
        dns_nxdomain_threshold=int(os.getenv("SENTINEL_DNS_NXDOMAIN_THRESHOLD", "10")),
        database_failed_login_threshold=int(os.getenv("SENTINEL_DATABASE_FAILED_LOGIN_THRESHOLD", "5")),
        database_bulk_rows_threshold=int(os.getenv("SENTINEL_DATABASE_BULK_ROWS_THRESHOLD", "10000")),
        dhcp_lease_min_seconds=int(os.getenv("SENTINEL_DHCP_LEASE_MIN_SECONDS", "60")),
        dhcp_lease_max_seconds=int(os.getenv("SENTINEL_DHCP_LEASE_MAX_SECONDS", "2592000")),
        incident_correlation_window=int(os.getenv("SENTINEL_INCIDENT_CORRELATION_WINDOW", "60")),
        environment=os.getenv("SENTINEL_ENV", "production").lower(),
        auth_username=os.getenv("SENTINEL_USERNAME", "admin"),
        auth_password=os.getenv("SENTINEL_PASSWORD", ""),
    )


settings = load_settings()