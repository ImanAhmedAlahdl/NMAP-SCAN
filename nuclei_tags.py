"""Chooses which Nuclei templates are relevant for a detected service (by tag).

Running every template against every port is slow and noisy. Here a service is mapped to the
Nuclei tags of its product, and only those templates are run. A service with no mapping that is
not a web service is NOT tested, and the report says "Not Tested" instead of pretending."""

# keyword found in the nmap service/product name -> Nuclei tags
TAG_MAP = [
    ("apache", ["apache"]), ("httpd", ["apache"]), ("nginx", ["nginx"]),
    ("tomcat", ["tomcat"]), ("jetty", ["jetty"]), ("iis", ["iis"]),
    ("lighttpd", ["lighttpd"]), ("php", ["php"]), ("wordpress", ["wordpress"]),
    ("jenkins", ["jenkins"]), ("grafana", ["grafana"]), ("phpmyadmin", ["phpmyadmin"]),
    ("openssh", ["ssh"]), ("ssh", ["ssh"]), ("dropbear", ["ssh"]),
    ("vsftpd", ["ftp"]), ("proftpd", ["ftp"]), ("pure-ftpd", ["ftp"]), ("ftp", ["ftp"]),
    ("mysql", ["mysql"]), ("mariadb", ["mysql"]), ("postgresql", ["postgres"]),
    ("postgres", ["postgres"]), ("mongodb", ["mongodb"]), ("redis", ["redis"]),
    ("memcached", ["memcached"]), ("elasticsearch", ["elasticsearch"]),
    ("microsoft-ds", ["smb"]), ("netbios-ssn", ["smb"]), ("smb", ["smb"]), ("samba", ["smb"]),
    ("telnet", ["telnet"]), ("smtp", ["smtp"]), ("postfix", ["smtp"]), ("exim", ["smtp"]),
    ("pop3", ["pop3"]), ("imap", ["imap"]), ("ldap", ["ldap"]), ("rdp", ["rdp"]),
    ("ms-wbt-server", ["rdp"]), ("vnc", ["vnc"]), ("snmp", ["snmp"]), ("rsync", ["rsync"]),
    ("zookeeper", ["zookeeper"]), ("kafka", ["kafka"]), ("rabbitmq", ["rabbitmq"]),
    ("docker", ["docker"]), ("kubernetes", ["kubernetes"]), ("mqtt", ["mqtt"]),
]

# Used for web services whose product is unknown
GENERIC_WEB_TAGS = ["tech", "exposure", "misconfig", "default-login"]


def tags_for(service, product=None):
    """Sorted list of Nuclei tags for a service, or [] when nothing is known about it."""
    text = f"{service or ''} {product or ''}".lower()
    tags = set()
    for key, t in TAG_MAP:
        if key in text:
            tags.update(t)
    return sorted(tags)
