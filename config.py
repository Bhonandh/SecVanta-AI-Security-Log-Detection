"""Shared environment configuration for the current Flask app and future API."""
from dataclasses import dataclass
import ipaddress
import os


def get_env(name: str, default: str = "") -> str:
    """Prefer the SecVanta name, falling back to its legacy Sentinel name."""
    new_name = f"SECVANTA_{name}"
    if new_name in os.environ:
        return os.environ[new_name]
    return os.getenv(f"SENTINEL_{name}", default)


def load_ioc_ips():
    values = get_env("IOC_IPS").split(",")
    path = get_env("IOC_FILE")
    if path:
        with open(path, encoding="utf-8") as source:
            values.extend(line.split("#", 1)[0].strip() for line in source)
    return frozenset(str(ipaddress.ip_address(value.strip())) for value in values if value.strip())


KNOWN_BAD_IPS = load_ioc_ips()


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
        data_file=os.path.abspath(get_env(
            "DATA_FILE", os.path.join(os.path.dirname(__file__), "data.json")
        )),
        sqlite_file=os.path.abspath(get_env(
            "SQLITE_FILE", os.path.join(os.path.dirname(__file__), "data", "sentinel.db")
        )),
        secret_key=os.getenv("SECRET_KEY") or os.urandom(24).hex(),
        host=get_env("HOST", "127.0.0.1"),
        port=int(get_env("PORT", "8000")),
        debug=get_env("DEBUG", "false").lower() in {"1", "true", "yes"},
        rate_limit=int(get_env("RATE_LIMIT", "60")),
        rate_window=int(get_env("RATE_WINDOW", "60")),
        ssh_brute_force_threshold=int(get_env("SSH_BRUTE_FORCE_THRESHOLD", "5")),
        ssh_brute_force_window=int(get_env("SSH_BRUTE_FORCE_WINDOW", "2")),
        ssh_password_spray_threshold=int(get_env("SSH_PASSWORD_SPRAY_THRESHOLD", "5")),
        ssh_password_spray_window=int(get_env("SSH_PASSWORD_SPRAY_WINDOW", "2")),
        ssh_invalid_user_threshold=int(get_env("SSH_INVALID_USER_THRESHOLD", "3")),
        ssh_invalid_user_window=int(get_env("SSH_INVALID_USER_WINDOW", "5")),
        ssh_success_failure_threshold=int(get_env("SSH_SUCCESS_FAILURE_THRESHOLD", "5")),
        ssh_success_failure_window=int(get_env("SSH_SUCCESS_FAILURE_WINDOW", "10")),
        ssh_multi_account_threshold=int(get_env("SSH_MULTI_ACCOUNT_THRESHOLD", "3")),
        ssh_multi_ip_threshold=int(get_env("SSH_MULTI_IP_THRESHOLD", "3")),
        ssh_multi_activity_window=int(get_env("SSH_MULTI_ACTIVITY_WINDOW", "10")),
        apache_sensitive_path_threshold=int(get_env("APACHE_SENSITIVE_PATH_THRESHOLD", "3")),
        apache_sensitive_path_window=int(get_env("APACHE_SENSITIVE_PATH_WINDOW", "2")),
        apache_signature_window=int(get_env("APACHE_SIGNATURE_WINDOW", "5")),
        apache_suspicious_method_threshold=int(get_env("APACHE_SUSPICIOUS_METHOD_THRESHOLD", "1")),
        apache_404_threshold=int(get_env("APACHE_404_THRESHOLD", "10")),
        apache_request_threshold=int(get_env("APACHE_REQUEST_THRESHOLD", "300")),
        apache_error_threshold=int(get_env("APACHE_ERROR_THRESHOLD", "20")),
        apache_activity_window=int(get_env("APACHE_ACTIVITY_WINDOW", "1")),
        structured_detection_window=int(get_env("STRUCTURED_DETECTION_WINDOW", "5")),
        dns_query_threshold=int(get_env("DNS_QUERY_THRESHOLD", "25")),
        dns_txt_query_threshold=int(get_env("DNS_TXT_QUERY_THRESHOLD", "10")),
        dns_nxdomain_threshold=int(get_env("DNS_NXDOMAIN_THRESHOLD", "10")),
        database_failed_login_threshold=int(get_env("DATABASE_FAILED_LOGIN_THRESHOLD", "5")),
        database_bulk_rows_threshold=int(get_env("DATABASE_BULK_ROWS_THRESHOLD", "10000")),
        dhcp_lease_min_seconds=int(get_env("DHCP_LEASE_MIN_SECONDS", "60")),
        dhcp_lease_max_seconds=int(get_env("DHCP_LEASE_MAX_SECONDS", "2592000")),
        incident_correlation_window=int(get_env("INCIDENT_CORRELATION_WINDOW", "60")),
        environment=get_env("ENV", "production").lower(),
        auth_username=get_env("USERNAME", "admin"),
        auth_password=get_env("PASSWORD"),
    )


settings = load_settings()