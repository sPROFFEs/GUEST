"""Render config from DB and reload services. Atomic, validated."""
from __future__ import annotations

import logging
import shutil
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Tuple

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.config import Config
from app import db as dbmod

log = logging.getLogger("gateway.apply")


_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates_cfg"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape([]),
    keep_trailing_newline=True,
)


class ApplyError(RuntimeError):
    pass


def _peers_meta(conn: sqlite3.Connection) -> dict:
    rows = conn.execute("SELECT pubkey, label, blocked, tor_routed FROM peer_meta").fetchall()
    return {r["pubkey"]: dict(r) for r in rows}


def _peer_ips_for(pubkey: str, allowed_ips_by_pk: dict) -> list[str]:
    """Every IPv4 the peer is allowed on. Empty if the peer isn't in wg show
    (e.g. configured but never handshaked, or pubkey mismatch)."""
    a = allowed_ips_by_pk.get(pubkey, "")
    out: list[str] = []
    for chunk in a.split(","):
        chunk = chunk.strip()
        if not chunk or ":" in chunk:   # skip empties and IPv6
            continue
        ip = chunk.split("/")[0]
        if ip:
            out.append(ip)
    return out


def render(conn: sqlite3.Connection, cfg: Config) -> Tuple[str, str]:
    """Render nft fragment + dnsmasq hosts file as strings."""
    from app.services.wg_sync import list_peers
    peers = list_peers(cfg.wg_show_cmd, fail_on_timeout=True)
    allowed_by_pk = {p.pubkey: p.allowed_ips for p in peers}

    meta = _peers_meta(conn)

    blocked_peer_ips: list[str] = []
    tor_peer_ips: list[str] = []
    for pk, m in meta.items():
        ips = _peer_ips_for(pk, allowed_by_pk)
        if not ips:
            continue
        if m["blocked"]:
            blocked_peer_ips.extend(ips)
        if m["tor_routed"]:
            tor_peer_ips.extend(ips)

    hosts = conn.execute(
        "SELECT mac, ip, hostname, static, blocked, tor_routed FROM internal_hosts"
    ).fetchall()
    blocked_host_ips = [h["ip"] for h in hosts if h["blocked"] and h["ip"]]
    tor_host_ips     = [h["ip"] for h in hosts if h["tor_routed"] and h["ip"]]
    static_hosts = [
        {"mac": h["mac"], "ip": h["ip"], "hostname": h["hostname"] or ""}
        for h in hosts if h["static"] and h["ip"]
    ]

    # ACL rules: peer pubkey -> peer IP -> rule list
    acls = []
    for r in conn.execute(
        "SELECT peer_pubkey, dst_cidr, proto, dport, action "
        "FROM acl_rules WHERE enabled=1 ORDER BY id"
    ).fetchall():
        ips = _peer_ips_for(r["peer_pubkey"], allowed_by_pk)
        for ip in ips:
            acls.append({
                "src_ip": ip,
                "dst_cidr": r["dst_cidr"],
                "proto": r["proto"],
                "dport": r["dport"],
                "action": r["action"],
            })

    # LAN egress: restricted subnets + allowlist exceptions
    restricted = [
        r["cidr"] for r in conn.execute(
            "SELECT cidr FROM lan_restricted_subnets WHERE enabled=1"
        ).fetchall()
    ]
    egress_allow = [
        {"dst_cidr": r["dst_cidr"], "proto": r["proto"], "dport": r["dport"]}
        for r in conn.execute(
            "SELECT dst_cidr, proto, dport FROM lan_egress_rules WHERE enabled=1"
        ).fetchall()
    ]

    nft_text = _env.get_template("nftables.j2").render(
        blocked_peer_ips=blocked_peer_ips,
        tor_peer_ips=tor_peer_ips,
        blocked_host_ips=blocked_host_ips,
        tor_host_ips=tor_host_ips,
        acls=acls,
        lan_restricted=restricted,
        lan_egress_allow=egress_allow,
    )
    dnsmasq_text = _env.get_template("dnsmasq.j2").render(
        static_hosts=static_hosts,
    )
    return nft_text, dnsmasq_text


def _snapshot(cfg: Config) -> Path:
    cfg.snapshots_dir.mkdir(parents=True, exist_ok=True)
    snap = Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=cfg.snapshots_dir))
    for src in (cfg.nft_panel_fragment, cfg.dnsmasq_hosts):
        if src.exists():
            shutil.copy2(src, snap / src.name)
    return snap


def _sudo(*args: str, check: bool = True, timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sudo", "-n", *args], check=check, capture_output=True, text=True, timeout=timeout,
    )


def _write_via_sudo(staged: Path, dst: Path) -> None:
    _sudo("/usr/bin/install", "-m", "0644", str(staged), str(dst))


def _reload(cfg: Config, dhcp_enabled: bool) -> None:
    _sudo("/usr/sbin/nft", "-f", str(cfg.nft_main))
    if dhcp_enabled:
        _sudo("/usr/bin/systemctl", "restart", "dnsmasq", timeout=45)


def _error_message(exc: Exception) -> str:
    stderr = getattr(exc, "stderr", None)
    if isinstance(stderr, bytes):
        stderr = stderr.decode(errors="replace")
    return (stderr or str(exc)).strip()


def apply(conn: sqlite3.Connection, cfg: Config, actor: str) -> None:
    """Apply one DB snapshot and keep any concurrent edits pending."""
    files = (
        (cfg.render_dir / "50-panel.nft.new", cfg.nft_panel_fragment),
        (cfg.render_dir / "gateway-hosts.conf.new", cfg.dnsmasq_hosts),
    )
    snap = None
    touched = []
    try:
        # Put the watermark and render queries in the same read snapshot.
        # Concurrent writes can proceed in WAL mode during service reloads.
        with dbmod.transaction(conn):
            watermark = conn.execute("SELECT COALESCE(MAX(id), 0) FROM audit_log").fetchone()[0]
            contents = render(conn, cfg)
            dhcp_enabled = dbmod.get_setting(conn, "dhcp_enabled", "true") == "true"

        cfg.render_dir.mkdir(parents=True, exist_ok=True)
        for (staged, _), content in zip(files, contents):
            staged.write_text(content)

        pre = _sudo("/usr/sbin/nft", "-c", "-f", str(files[0][0]), check=False)
        if pre.returncode and "syntax error" in pre.stderr.lower():
            raise subprocess.CalledProcessError(pre.returncode, pre.args, stderr=pre.stderr)
        if pre.returncode:
            # Fragments can depend on the active ruleset. Validate the complete
            # ruleset after staging the files on their final include paths.
            log.info("Apply fragment pre-check: %s", pre.stderr.strip()[:500])

        snap = _snapshot(cfg)
        for staged, target in files:
            touched.append((staged, target))
            _write_via_sudo(staged, target)
        _sudo("/usr/sbin/nft", "-c", "-f", str(cfg.nft_main))
        _reload(cfg, dhcp_enabled)
    except (OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        message = _error_message(exc)
        rollback_failed = False
        for staged, target in touched:
            try:
                saved = snap / target.name
                if saved.exists():
                    shutil.copy2(saved, staged)
                else:
                    # An empty include is equivalent to an absent include and
                    # uses the same fixed install command from existing sudoers.
                    staged.write_text("")
                _write_via_sudo(staged, target)
            except (OSError, subprocess.SubprocessError):
                log.exception("Could not restore %s", target)
                rollback_failed = True
        if touched:
            try:
                _reload(cfg, dhcp_enabled)
            except (OSError, subprocess.SubprocessError):
                log.exception("Could not reload restored configuration")
                rollback_failed = True
        if rollback_failed:
            message += f" Automatic rollback was incomplete. Snapshot: {snap}."
        elif touched:
            message += " The previous configuration was restored."
        log.warning("Apply failed: %s", message)
        dbmod.audit(conn, actor, "apply.fail", detail=message[:500])
        raise ApplyError(message) from exc

    with dbmod.transaction(conn, immediate=True):
        dbmod.audit(conn, actor, "apply.ok", target=str(snap))
        dbmod.set_setting(conn, "applied_audit_id", str(watermark))
        if dbmod.pending_count(conn, after=watermark) == 0:
            dbmod.mark_clean(conn)
    log.info("Apply completed, snapshot=%s", snap)
