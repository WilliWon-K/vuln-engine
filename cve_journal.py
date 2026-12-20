"""
Journal CVE — log TOUTES les CVE détectées avant matching.
Fichier rotatif pour ne pas exploser le disque.
"""
import logging
from logging.handlers import RotatingFileHandler
from models import VulnAlert

# Logger dédié avec son propre fichier rotatif
# 2 MB max, 2 backups → 6 MB max sur disque
journal = logging.getLogger("cve-journal")
journal.setLevel(logging.INFO)
journal.propagate = False

handler = RotatingFileHandler(
    "cve_journal.log",
    maxBytes=2 * 1024 * 1024,  # 2 MB
    backupCount=2,
)
handler.setFormatter(logging.Formatter("%(message)s"))
journal.addHandler(handler)


def log_alerts(alerts: list[VulnAlert]):
    """Log chaque alerte collectée dans le journal."""
    for a in alerts:
        journal.info(
            f"{a.detected_at:%Y-%m-%d %H:%M} | {a.severity.value:<8} | "
            f"{a.source.value:<16} | {a.cve_id or 'NO-CVE':<20} | "
            f"{a.title[:80]}"
        )
